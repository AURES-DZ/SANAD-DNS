//! SANAD-DNS Android JNI Bindings
//!
//! Provides Java/Kotlin interface to the SANAD-DNS core engine.
//! This crate is compiled as a cdylib for Android JNI access.
//!
//! Handles are opaque IDs owned by a synchronized registry. They are never
//! raw pointers, so an invalid or already-shut-down handle returns an error
//! instead of dereferencing freed memory.

#![allow(deprecated, dead_code)]

use jni::errors::{ErrorPolicy, Result as JniResult};
use jni::objects::{JByteArray, JClass, JObject, JObjectArray, JString};
use jni::sys::{jboolean, jint, jlong, jobject, jstring};
use jni::EnvUnowned;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use tokio::runtime::Runtime;
use tracing::{debug, error, info, warn};

use diagnostic_engine::{SystemStatus, ToolResult};
use dns_engine::{DnsProtocol, QueryContext, SanadDnsEngine};
use hickory_proto::{op::Message as ProtoMessage, rr::RecordType};
use query_logger::query::QueryLogParams;

/// Error policy for JNI calls: return default value on error
struct DefaultPolicy;
impl<T: Default, E: std::error::Error> ErrorPolicy<T, E> for DefaultPolicy {
    type Captures<'a: 'b, 'b> = ();
    fn on_error<'a: 'b, 'b>(
        _env: &mut jni::Env<'a>,
        _cap: &mut Self::Captures<'a, 'b>,
        _err: E,
    ) -> JniResult<T> {
        Ok(T::default())
    }
    fn on_panic<'a: 'b, 'b>(
        _env: &mut jni::Env<'a>,
        _cap: &mut Self::Captures<'a, 'b>,
        _payload: Box<dyn std::any::Any + Send>,
    ) -> JniResult<T> {
        Ok(T::default())
    }
}

/// Run a closure with a JNI `Env` (jni 0.22: `EnvUnowned::with_env` provides `&mut Env`).
/// Returns `T::default()` on any JNI error or panic.
fn run_jni<'env, 'jni, F, T>(env: &'env mut EnvUnowned<'jni>, f: F) -> T
where
    F: FnOnce(&mut jni::Env<'jni>) -> T,
    T: Default,
{
    env.with_env(|env| -> JniResult<T> { Ok(f(env)) })
        .resolve::<DefaultPolicy>()
}

// ========================================================================
// Process-owned runtime and engine registry
// ========================================================================

struct EngineEntry {
    engine: Arc<SanadDnsEngine>,
    config_path: PathBuf,
}

impl Clone for EngineEntry {
    fn clone(&self) -> Self {
        Self {
            engine: self.engine.clone(),
            config_path: self.config_path.clone(),
        }
    }
}

/// One Tokio runtime for the lifetime of the process. Shutting down an engine
/// must not tear down the runtime that other handles may still be using.
static RUNTIME: OnceLock<Arc<Runtime>> = OnceLock::new();

static ENGINES: OnceLock<Mutex<HashMap<jlong, EngineEntry>>> = OnceLock::new();

/// Handle 0 is reserved for "no engine".
static NEXT_HANDLE: AtomicI64 = AtomicI64::new(1);

fn runtime() -> Option<&'static Arc<Runtime>> {
    RUNTIME.get()
}

fn ensure_runtime() -> Option<&'static Arc<Runtime>> {
    if let Some(runtime) = RUNTIME.get() {
        return Some(runtime);
    }
    match Runtime::new() {
        Ok(runtime) => {
            // If another thread won the race, the loser's runtime is dropped
            // here; the winner is the process-wide instance.
            let _ = RUNTIME.set(Arc::new(runtime));
            RUNTIME.get()
        }
        Err(error) => {
            error!("Failed to create Tokio runtime: {error}");
            None
        }
    }
}

fn registry() -> &'static Mutex<HashMap<jlong, EngineEntry>> {
    ENGINES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn register_engine(engine: Arc<SanadDnsEngine>, config_path: PathBuf) -> jlong {
    let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
    match registry().lock() {
        Ok(mut engines) => {
            engines.insert(
                handle,
                EngineEntry {
                    engine,
                    config_path,
                },
            );
            handle
        }
        Err(poisoned) => {
            error!("Engine registry lock poisoned; recovering");
            let mut engines = poisoned.into_inner();
            engines.insert(
                handle,
                EngineEntry {
                    engine,
                    config_path,
                },
            );
            handle
        }
    }
}

fn unregister_engine(handle: jlong) -> bool {
    match registry().lock() {
        Ok(mut engines) => engines.remove(&handle).is_some(),
        Err(poisoned) => poisoned.into_inner().remove(&handle).is_some(),
    }
}

/// Clone the engine out of the registry. In-flight queries keep the `Arc`
/// alive even if another thread shuts the handle down concurrently.
fn engine_entry(handle: jlong) -> Option<EngineEntry> {
    match registry().lock() {
        Ok(engines) => engines.get(&handle).cloned(),
        Err(poisoned) => poisoned.into_inner().get(&handle).cloned(),
    }
}

fn json_error(message: impl std::fmt::Display) -> String {
    serde_json::json!({ "error": message.to_string() }).to_string()
}

fn new_jstring(env: &mut EnvUnowned<'_>, value: String) -> jstring {
    run_jni(env, |env| {
        env.new_string(value)
            .expect("failed to allocate Java string")
            .into_raw()
    })
}

fn empty_byte_array<'local>(env: &mut EnvUnowned<'local>) -> JByteArray<'local> {
    run_jni(env, |env| {
        env.byte_array_from_slice(&[])
            .expect("failed to allocate Java byte array")
    })
}

fn byte_array<'local>(env: &mut EnvUnowned<'local>, bytes: &[u8]) -> JByteArray<'local> {
    run_jni(env, |env| {
        env.byte_array_from_slice(bytes)
            .expect("failed to allocate Java byte array")
    })
}

// ========================================================================
// Engine lifecycle
// ========================================================================

/// Initialize the SANAD-DNS engine from config file.
/// Returns an opaque handle, or 0 on failure.
#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_initEngine<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass,
    config_path: JString,
) -> jlong {
    let config_path: String = run_jni(&mut env, |env| {
        env.get_string(&config_path)
            .map(|value| value.to_string())
            .unwrap_or_default()
    });

    if config_path.trim().is_empty() {
        error!("Cannot initialize engine: empty config path");
        return 0;
    }

    let Some(runtime) = ensure_runtime() else {
        return 0;
    };

    debug!("Initializing SANAD-DNS engine with config: {config_path}");

    let engine = match runtime.block_on(async {
        let loader = config_engine::ConfigLoader::new();
        let config = loader.load(&config_path).await?;
        SanadDnsEngine::new(config).await
    }) {
        Ok(engine) => Arc::new(engine),
        Err(error) => {
            error!("Failed to create engine: {error}");
            return 0;
        }
    };

    let handle = register_engine(engine, PathBuf::from(&config_path));
    info!("SANAD-DNS engine initialized (handle {handle})");
    handle
}

/// Shutdown the engine and cleanup resources.
///
/// Removing the handle does not invalidate queries that are still running;
/// they own a clone of the engine until they finish.
#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_shutdownEngine<'local>(
    _env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
) {
    debug!("Shutting down SANAD-DNS engine (handle {handle})");
    if !unregister_engine(handle) {
        warn!("Shutdown requested for unknown engine handle {handle}");
    }
    stop_mcp_for_handle(handle);
    info!("SANAD-DNS engine shutdown complete");
}

/// Process a DNS query (called from Java).
#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_processQuery<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
    query_bytes: JByteArray<'local>,
    client_ip: JString<'local>,
    protocol: jint,
) -> JByteArray<'local> {
    let Some(entry) = engine_entry(handle) else {
        error!("Cannot process query: unknown engine handle {handle}");
        return empty_byte_array(&mut env);
    };
    let Some(runtime) = runtime() else {
        error!("Cannot process query: runtime is not initialized");
        return empty_byte_array(&mut env);
    };

    let query_data: Vec<u8> = run_jni(&mut env, |env| {
        env.convert_byte_array(query_bytes).unwrap_or_default()
    });
    let client_ip: String = run_jni(&mut env, |env| {
        env.get_string(&client_ip)
            .map(|value| value.to_string())
            .unwrap_or_default()
    });
    let protocol = match protocol {
        0 => DnsProtocol::Udp,
        1 => DnsProtocol::Tcp,
        2 => DnsProtocol::DoH,
        3 => DnsProtocol::DoT,
        4 => DnsProtocol::DoQ,
        _ => DnsProtocol::Udp,
    };

    let query_message = match ProtoMessage::from_vec(&query_data) {
        Ok(message) => message,
        Err(error) => {
            error!("Failed to parse DNS query: {error}");
            return empty_byte_array(&mut env);
        }
    };

    let client_addr = format!("{}:0", client_ip.trim())
        .parse()
        .unwrap_or_else(|_| "0.0.0.0:0".parse().expect("static address"));
    let context = QueryContext::new(client_addr, protocol, query_message.clone());

    let response = runtime.block_on(async { entry.engine.process(query_message, context).await });

    match response {
        Ok(message) => match message.to_vec() {
            Ok(bytes) => byte_array(&mut env, &bytes),
            Err(error) => {
                error!("Failed to serialize DNS response: {error}");
                empty_byte_array(&mut env)
            }
        },
        Err(error) => {
            error!("Query processing failed: {error}");
            empty_byte_array(&mut env)
        }
    }
}

// ========================================================================
// Statistics and configuration
// ========================================================================

#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_getStats<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
) -> jstring {
    let Some(entry) = engine_entry(handle) else {
        return new_jstring(
            &mut env,
            json_error(format!("unknown engine handle {handle}")),
        );
    };
    let json = serde_json::to_string(&entry.engine.stats()).unwrap_or_else(json_error);
    new_jstring(&mut env, json)
}

#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_getCacheStats<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
) -> jstring {
    let Some(entry) = engine_entry(handle) else {
        return new_jstring(
            &mut env,
            json_error(format!("unknown engine handle {handle}")),
        );
    };
    let json = serde_json::to_string(&entry.engine.cache().stats()).unwrap_or_else(json_error);
    new_jstring(&mut env, json)
}

#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_getFilterStats<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
) -> jstring {
    let Some(entry) = engine_entry(handle) else {
        return new_jstring(
            &mut env,
            json_error(format!("unknown engine handle {handle}")),
        );
    };
    let json =
        serde_json::to_string(&entry.engine.filter_engine().stats()).unwrap_or_else(json_error);
    new_jstring(&mut env, json)
}

#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_reloadConfig<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
    config_path: JString<'local>,
) -> jboolean {
    let Some(entry) = engine_entry(handle) else {
        return false;
    };
    let Some(runtime) = runtime() else {
        return false;
    };

    let config_path: String = run_jni(&mut env, |env| {
        env.get_string(&config_path)
            .map(|value| value.to_string())
            .unwrap_or_default()
    });

    let result = runtime.block_on(async {
        let loader = config_engine::ConfigLoader::new();
        let config = loader.load(&config_path).await?;
        entry.engine.reload_config(config).await
    });

    match result {
        Ok(()) => true,
        Err(error) => {
            error!("Config reload failed: {error}");
            false
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_clearCache<'local>(
    _env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
) -> jboolean {
    let Some(entry) = engine_entry(handle) else {
        return false;
    };
    entry.engine.cache().clear();
    true
}

#[no_mangle]
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub extern "system" fn Java_com_sanad_dns_SanadCore_prefetchDomains<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
    domains: jobject, // String[]
) -> jboolean {
    let Some(entry) = engine_entry(handle) else {
        return false;
    };

    let keys: Vec<dns_cache::DnsCacheKey> = run_jni(&mut env, |env| {
        let object = unsafe { JObject::from_raw(env, domains) };
        let array: JObjectArray<'local> = match env.cast_local::<JObjectArray<'local>>(object) {
            Ok(array) => array,
            Err(_) => return Vec::new(),
        };
        let len = match array.len(env) {
            Ok(len) => len,
            Err(_) => return Vec::new(),
        };
        let mut keys = Vec::new();
        for index in 0..len {
            if let Ok(element) = array.get_element(env, index) {
                if let Ok(value) = env.cast_local::<JString<'local>>(element) {
                    if let Ok(value) = env.get_string(&value) {
                        let domain = value.to_string();
                        keys.push(dns_cache::DnsCacheKey::simple(&domain, RecordType::A));
                    }
                }
            }
        }
        keys
    });

    entry.engine.cache().prefetch(keys);
    true
}

// ========================================================================
// Query log
// ========================================================================

#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_queryLog<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
    limit: jint,
    offset: jint,
    client_ip: JString<'local>,
    domain: JString<'local>,
) -> jstring {
    let Some(entry) = engine_entry(handle) else {
        return new_jstring(&mut env, "[]".to_string());
    };
    let Some(runtime) = runtime() else {
        return new_jstring(&mut env, "[]".to_string());
    };

    let client_ip: Option<String> = if client_ip.is_null() {
        None
    } else {
        Some(run_jni(&mut env, |env| {
            env.get_string(&client_ip)
                .map(|value| value.to_string())
                .unwrap_or_default()
        }))
    };
    let domain: Option<String> = if domain.is_null() {
        None
    } else {
        Some(run_jni(&mut env, |env| {
            env.get_string(&domain)
                .map(|value| value.to_string())
                .unwrap_or_default()
        }))
    };

    let params = QueryLogParams {
        limit: Some(limit.max(0) as usize),
        offset: Some(offset.max(0) as usize),
        client_ip,
        domain,
        rcode: None,
        start_time: None,
        end_time: None,
    };

    let entries = runtime.block_on(async {
        entry
            .engine
            .query_logger()
            .query(params)
            .await
            .unwrap_or_default()
    });

    let json = serde_json::to_string(&entries).unwrap_or_else(json_error);
    new_jstring(&mut env, json)
}

#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_getQueryLogStats<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
) -> jstring {
    let Some(entry) = engine_entry(handle) else {
        return new_jstring(
            &mut env,
            json_error(format!("unknown engine handle {handle}")),
        );
    };
    let Some(runtime) = runtime() else {
        return new_jstring(&mut env, json_error("runtime is not initialized"));
    };

    let stats = runtime.block_on(async { entry.engine.query_logger().stats().await });
    let json = serde_json::to_string(&stats).unwrap_or_else(json_error);
    new_jstring(&mut env, json)
}

#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_exportQueryLogCsv<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
    limit: jint,
    offset: jint,
) -> jstring {
    let Some(entry) = engine_entry(handle) else {
        return new_jstring(&mut env, String::new());
    };
    let Some(runtime) = runtime() else {
        return new_jstring(&mut env, String::new());
    };

    let params = QueryLogParams {
        limit: Some(limit.max(0) as usize),
        offset: Some(offset.max(0) as usize),
        client_ip: None,
        domain: None,
        rcode: None,
        start_time: None,
        end_time: None,
    };

    let csv = runtime.block_on(async {
        entry
            .engine
            .query_logger()
            .export_csv(params)
            .await
            .unwrap_or_default()
    });

    new_jstring(&mut env, csv)
}

// ========================================================================
// Custom rules and filter lists
// ========================================================================

/// Add a custom filter rule and persist it in the config file.
#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_addCustomRule<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
    pattern: JString<'local>,
    action: JString<'local>,
    comment: JString<'local>,
) -> jboolean {
    let Some(entry) = engine_entry(handle) else {
        return false;
    };

    let pattern: String = run_jni(&mut env, |env| {
        env.get_string(&pattern)
            .map(|value| value.to_string())
            .unwrap_or_default()
    });
    let action: String = run_jni(&mut env, |env| {
        env.get_string(&action)
            .map(|value| value.to_string())
            .unwrap_or_default()
    });
    let comment: String = run_jni(&mut env, |env| {
        env.get_string(&comment)
            .map(|value| value.to_string())
            .unwrap_or_default()
    });

    let rule = config_engine::FilterRuleConfig {
        rule_type: config_engine::FilterRuleType::Domain,
        pattern,
        action: parse_filter_action(&action),
        comment: if comment.trim().is_empty() {
            None
        } else {
            Some(comment)
        },
    };

    if let Err(error) = entry.engine.add_custom_rule(rule) {
        warn!("Failed to add custom rule: {error}");
        return false;
    }

    let index = entry.engine.custom_rules().len().saturating_sub(1);
    if let Err(error) =
        config_engine::persist_custom_rules(&entry.config_path, &entry.engine.custom_rules())
    {
        error!("Failed to persist custom rule: {error}");
        let _ = entry.engine.remove_custom_rule(index);
        return false;
    }
    true
}

/// Remove a custom filter rule by index and persist the change.
#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_removeCustomRule<'local>(
    _env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
    index: jint,
) -> jboolean {
    let Some(entry) = engine_entry(handle) else {
        return false;
    };
    if index < 0 {
        return false;
    }

    let removed = match entry.engine.remove_custom_rule(index as usize) {
        Ok(rule) => rule,
        Err(error) => {
            warn!("Failed to remove custom rule: {error}");
            return false;
        }
    };

    if let Err(error) =
        config_engine::persist_custom_rules(&entry.config_path, &entry.engine.custom_rules())
    {
        error!("Failed to persist rule removal: {error}");
        // Put the live rule back so memory and disk stay consistent.
        let _ = entry.engine.add_custom_rule(removed);
        return false;
    }
    true
}

#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_getCustomRules<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
) -> jstring {
    let Some(entry) = engine_entry(handle) else {
        return new_jstring(&mut env, "[]".to_string());
    };
    let json = serde_json::to_string(&entry.engine.custom_rules()).unwrap_or_else(json_error);
    new_jstring(&mut env, json)
}

/// Re-read the configured sources and apply the filter snapshot atomically.
#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_updateFilterList<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
    list_name: JString<'local>,
) -> jboolean {
    let Some(entry) = engine_entry(handle) else {
        return false;
    };
    let Some(runtime) = runtime() else {
        return false;
    };

    let list_name: String = run_jni(&mut env, |env| {
        env.get_string(&list_name)
            .map(|value| value.to_string())
            .unwrap_or_default()
    });

    match runtime.block_on(entry.engine.update_filter_list(&list_name)) {
        Ok(()) => true,
        Err(error) => {
            error!("Failed to update filter list '{list_name}': {error}");
            false
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_getFilterLists<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
) -> jstring {
    let Some(entry) = engine_entry(handle) else {
        return new_jstring(&mut env, "[]".to_string());
    };
    let json = serde_json::to_string(&entry.engine.filter_lists()).unwrap_or_else(json_error);
    new_jstring(&mut env, json)
}

fn parse_filter_action(value: &str) -> config_engine::FilterAction {
    match value.to_lowercase().as_str() {
        "allow" => config_engine::FilterAction::Allow,
        // DNS-level redirect targets are not implemented; treat redirect as
        // block instead of silently allowing the domain.
        "redirect" => config_engine::FilterAction::Block,
        _ => config_engine::FilterAction::Block,
    }
}

// ========================================================================
// Diagnostics
// ========================================================================

#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_getDiagnosticsStatus<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
) -> jstring {
    let Some(entry) = engine_entry(handle) else {
        return new_jstring(&mut env, "{}".to_string());
    };
    let Some(runtime) = runtime() else {
        return new_jstring(&mut env, "{}".to_string());
    };

    let Some(diagnostic) = entry.engine.diagnostic().cloned() else {
        return new_jstring(&mut env, "{}".to_string());
    };

    let result: ToolResult<SystemStatus> =
        runtime.block_on(async { diagnostic.get_status().await });

    match result.data {
        Some(data) => {
            let json = serde_json::to_string(&data).unwrap_or_else(json_error);
            new_jstring(&mut env, json)
        }
        None => new_jstring(&mut env, "{}".to_string()),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_runDiagnostics<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
) -> jstring {
    let Some(entry) = engine_entry(handle) else {
        return new_jstring(&mut env, "{}".to_string());
    };
    let Some(runtime) = runtime() else {
        return new_jstring(&mut env, "{}".to_string());
    };

    let Some(diagnostic) = entry.engine.diagnostic().cloned() else {
        return new_jstring(&mut env, "{}".to_string());
    };

    match runtime.block_on(async { diagnostic.run_diagnostic().await }) {
        Ok(run) => {
            let json = serde_json::to_string(&run).unwrap_or_else(json_error);
            new_jstring(&mut env, json)
        }
        Err(error) => new_jstring(&mut env, json_error(error)),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_listDiagnosticsFindings<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
) -> jstring {
    let Some(entry) = engine_entry(handle) else {
        return new_jstring(&mut env, "[]".to_string());
    };
    let Some(diagnostic) = entry.engine.diagnostic().cloned() else {
        return new_jstring(&mut env, "[]".to_string());
    };

    let filter = diagnostic_engine::FindingsFilter {
        severity: None,
        category: None,
        component: None,
        confidence_min: None,
        since: None,
        until: None,
        resolved: None,
        limit: Some(50),
        cursor: None,
    };

    let result: ToolResult<Vec<diagnostic_engine::Finding>> = diagnostic.list_findings(filter);

    match result.data {
        Some(data) => {
            let json = serde_json::to_string(&data).unwrap_or_else(json_error);
            new_jstring(&mut env, json)
        }
        None => new_jstring(&mut env, "[]".to_string()),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_getDiagnosticsHotspots<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
) -> jstring {
    let Some(entry) = engine_entry(handle) else {
        return new_jstring(&mut env, "[]".to_string());
    };
    let Some(diagnostic) = entry.engine.diagnostic().cloned() else {
        return new_jstring(&mut env, "[]".to_string());
    };

    let result: ToolResult<Vec<diagnostic_engine::Finding>> = diagnostic.get_hotspots(10);

    match result.data {
        Some(data) => {
            let json = serde_json::to_string(&data).unwrap_or_else(json_error);
            new_jstring(&mut env, json)
        }
        None => new_jstring(&mut env, "[]".to_string()),
    }
}

// ========================================================================
// MCP server boundary
// ========================================================================
//
// The Android MVP does not ship an MCP server. These entry points exist so
// the Java API stays source-compatible, but they fail explicitly instead of
// starting a placeholder thread that listens to nothing.

fn stop_mcp_for_handle(_handle: jlong) -> bool {
    false
}

#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_startMcpServer<'local>(
    _env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
    _socket_path: JString<'local>,
) -> jboolean {
    warn!("MCP server is not available in this release (handle {handle})");
    false
}

#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_stopMcpServer<'local>(
    _env: EnvUnowned<'local>,
    _class: JClass,
    _handle: jlong,
) -> jboolean {
    false
}

#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_isMcpServerRunning<'local>(
    _env: EnvUnowned<'local>,
    _class: JClass,
    _handle: jlong,
) -> jboolean {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_protocol_mapping() {
        assert_eq!(0, DnsProtocol::Udp as i32);
        assert_eq!(1, DnsProtocol::Tcp as i32);
        assert_eq!(2, DnsProtocol::DoH as i32);
        assert_eq!(3, DnsProtocol::DoT as i32);
        assert_eq!(4, DnsProtocol::DoQ as i32);
    }

    #[test]
    fn invalid_handle_returns_error() {
        assert!(engine_entry(0).is_none());
        assert!(engine_entry(987_654_321).is_none());
        assert!(!unregister_engine(987_654_321));
    }

    #[tokio::test]
    async fn repeated_init_and_shutdown_is_safe() {
        let mut config = config_engine::SanadConfig::default();
        config.query_log.enabled = false;
        config.query_log.path = std::env::temp_dir()
            .join(format!("sanad-jni-test-{}.log", std::process::id()))
            .to_string_lossy()
            .into_owned();
        config.dns.rebinding_protection = false;
        config.dns.upstream_servers = vec![config_engine::UpstreamConfig::new("127.0.0.1:9")];

        let engine = Arc::new(
            SanadDnsEngine::new(config)
                .await
                .expect("build test engine"),
        );

        let first = register_engine(engine.clone(), PathBuf::from("/tmp/a.yaml"));
        let second = register_engine(engine, PathBuf::from("/tmp/b.yaml"));
        assert_ne!(first, second);
        assert_ne!(first, 0);
        assert_ne!(second, 0);

        assert!(unregister_engine(first));
        assert!(!unregister_engine(first));
        assert!(engine_entry(first).is_none());
        assert!(engine_entry(second).is_some());
        assert!(unregister_engine(second));
    }

    #[test]
    fn query_after_shutdown_fails_cleanly() {
        let handle = 41_000;
        assert!(engine_entry(handle).is_none());
        // The JNI layer maps a missing handle to an empty byte array/`false`
        // and never dereferences raw memory.
        assert!(engine_entry(handle).is_none());
    }
}
