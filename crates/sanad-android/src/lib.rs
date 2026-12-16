//! SANAD-DNS Android JNI Bindings
//!
//! Provides Java/Kotlin interface to the SANAD-DNS core engine.
//! This crate is compiled as a cdylib for Android JNI access.

#![allow(
    deprecated,
    unused_variables,
    unused_mut,
    dead_code,
    unsafe_op_in_unsafe_fn,
    static_mut_refs
)]

use jni::errors::{ErrorPolicy, Result as JniResult};
use jni::objects::{JByteArray, JClass, JObject, JObjectArray, JString};
use jni::sys::{jboolean, jint, jlong, jobject, jstring};
use jni::EnvUnowned;
use std::sync::Arc;
use tokio::runtime::Runtime;
use tracing::{debug, error, info};

use diagnostic_engine::{SystemStatus, ToolResult};
use dns_engine::{DnsProtocol, QueryContext, SanadDnsEngine};
use hickory_proto::{op::Message as ProtoMessage, rr::RecordType};
use query_logger::query::QueryLogParams;

/// Global engine instance pointer (managed by Java side)
static mut ENGINE_PTR: Option<Arc<SanadDnsEngine>> = None;
static mut RUNTIME_PTR: Option<Runtime> = None;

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
    env.with_env(|mut env| -> JniResult<T> { Ok(f(env)) })
        .resolve::<DefaultPolicy>()
}

/// Initialize the SANAD-DNS engine from config file
/// Returns a handle (pointer) to the engine instance
#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_initEngine<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass,
    config_path: JString,
) -> jlong {
    let config_path: String = run_jni(&mut env, |env| {
        env.get_string(&config_path)
            .expect("Invalid config path")
            .to_string()
    });

    debug!("Initializing SANAD-DNS engine with config: {}", config_path);

    // Create Tokio runtime
    let runtime = match Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            error!("Failed to create Tokio runtime: {}", e);
            return 0;
        }
    };

    // Load config and create engine
    let engine = match runtime.block_on(async {
        let loader = config_engine::ConfigLoader::new();
        let config = loader.load(&config_path).await?;
        SanadDnsEngine::new(config).await
    }) {
        Ok(e) => Arc::new(e),
        Err(e) => {
            error!("Failed to create engine: {}", e);
            return 0;
        }
    };

    // Store engine and runtime globally (unsafe but managed by Java lifecycle)
    unsafe {
        ENGINE_PTR = Some(engine.clone());
        RUNTIME_PTR = Some(runtime);
    }

    // Return pointer as jlong
    Arc::into_raw(engine) as jlong
}

/// Shutdown the engine and cleanup resources
#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_shutdownEngine<'local>(
    _env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
) {
    debug!("Shutting down SANAD-DNS engine");

    // Reclaim the Arc and drop it
    unsafe {
        if handle != 0 {
            let _engine = Arc::from_raw(handle as *const SanadDnsEngine);
            ENGINE_PTR = None;
        }
        RUNTIME_PTR = None;
    }

    info!("SANAD-DNS engine shutdown complete");
}

/// Process a DNS query (called from Java)
#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_processQuery<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
    query_bytes: JByteArray<'local>,
    client_ip: JString<'local>,
    protocol: jint,
) -> JByteArray<'local> {
    let runtime = unsafe { RUNTIME_PTR.as_ref() };
    let engine = unsafe { ENGINE_PTR.as_ref() };

    if runtime.is_none() || engine.is_none() {
        error!("Engine not initialized");
        return run_jni(&mut env, |env| env.byte_array_from_slice(&[]).unwrap());
    }

    let runtime = runtime.unwrap();
    let engine = engine.unwrap();

    // Convert input
    let query_data: Vec<u8> = run_jni(&mut env, |env| {
        env.convert_byte_array(query_bytes).unwrap_or_default()
    });
    let client_ip_str: String = run_jni(&mut env, |env| {
        env.get_string(&client_ip)
            .map(|s| s.to_string())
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

    // Parse DNS query
    let query_msg = match ProtoMessage::from_vec(&query_data) {
        Ok(msg) => msg,
        Err(e) => {
            error!("Failed to parse query: {}", e);
            return run_jni(&mut env, |env| env.byte_array_from_slice(&[]).unwrap());
        }
    };

    // Create query context
    let client_addr = format!("{}:0", client_ip_str)
        .parse()
        .unwrap_or_else(|_| "0.0.0.0:0".parse().unwrap());
    let context = QueryContext::new(client_addr, protocol, query_msg.clone());

    // Process query
    let response = runtime.block_on(async { engine.process(query_msg, context).await });

    // Serialize response
    match response {
        Ok(msg) => {
            let bytes = msg.to_vec().unwrap_or_default();
            run_jni(&mut env, |env| env.byte_array_from_slice(&bytes).unwrap())
        }
        Err(e) => {
            error!("Query processing failed: {}", e);
            run_jni(&mut env, |env| env.byte_array_from_slice(&[]).unwrap())
        }
    }
}

/// Get engine statistics
#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_getStats<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
) -> jstring {
    let engine = unsafe { ENGINE_PTR.as_ref() };

    if engine.is_none() {
        return run_jni(&mut env, |env| env.new_string("{}").unwrap().into_raw());
    }

    let engine = engine.unwrap();
    let stats = engine.stats();

    let json = serde_json::to_string(&stats).unwrap_or_default();
    run_jni(&mut env, |env| env.new_string(json).unwrap().into_raw())
}

/// Get cache statistics
#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_getCacheStats<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
) -> jstring {
    let engine = unsafe { ENGINE_PTR.as_ref() };

    if engine.is_none() {
        return run_jni(&mut env, |env| env.new_string("{}").unwrap().into_raw());
    }

    let engine = engine.unwrap();
    let stats = engine.cache().stats();

    let json = serde_json::to_string(&stats).unwrap_or_default();
    run_jni(&mut env, |env| env.new_string(json).unwrap().into_raw())
}

/// Get filter statistics
#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_getFilterStats<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
) -> jstring {
    let engine = unsafe { ENGINE_PTR.as_ref() };

    if engine.is_none() {
        return run_jni(&mut env, |env| env.new_string("{}").unwrap().into_raw());
    }

    let engine = engine.unwrap();
    let stats = engine.filter_engine().stats();

    let json = serde_json::to_string(&stats).unwrap_or_default();
    run_jni(&mut env, |env| env.new_string(json).unwrap().into_raw())
}

/// Reload configuration
#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_reloadConfig<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
    config_path: JString<'local>,
) -> jboolean {
    let runtime = unsafe { RUNTIME_PTR.as_ref() };
    let engine = unsafe { ENGINE_PTR.as_ref() };

    if runtime.is_none() || engine.is_none() {
        return false;
    }

    let config_path: String = run_jni(&mut env, |env| {
        env.get_string(&config_path)
            .map(|s| s.to_string())
            .unwrap_or_default()
    });
    let runtime = runtime.unwrap();
    let engine = engine.unwrap();

    let result = runtime.block_on(async {
        let loader = config_engine::ConfigLoader::new();
        let config = loader.load(&config_path).await?;
        engine.reload_config(config).await
    });

    match result {
        Ok(_) => true,
        Err(e) => {
            error!("Config reload failed: {}", e);
            false
        }
    }
}

/// Clear DNS cache
#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_clearCache<'local>(
    _env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
) -> jboolean {
    let engine = unsafe { ENGINE_PTR.as_ref() };

    if engine.is_none() {
        return false;
    }

    let engine = engine.unwrap();
    engine.cache().clear();
    true
}

/// Prefetch domains into cache
#[no_mangle]
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub extern "system" fn Java_com_sanad_dns_SanadCore_prefetchDomains<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
    domains: jobject, // String[]
) -> jboolean {
    let engine = unsafe { ENGINE_PTR.as_ref() };

    if engine.is_none() {
        return false;
    }

    let engine = engine.unwrap();

    // Convert Java String[] to Vec<String> using jni 0.22 API
    let keys: Vec<dns_cache::DnsCacheKey> = run_jni(&mut env, |env| {
        let jobj = unsafe { JObject::from_raw(env, domains) };
        let array: JObjectArray<'local> = match env.cast_local::<JObjectArray<'local>>(jobj) {
            Ok(a) => a,
            Err(_) => return Vec::new(),
        };
        let len = match array.len(env) {
            Ok(l) => l,
            Err(_) => return Vec::new(),
        };
        let mut keys = Vec::new();
        for i in 0..len {
            if let Ok(obj) = array.get_element(env, i) {
                if let Ok(jstr_obj) = env.cast_local::<JString<'local>>(obj) {
                    if let Ok(s) = env.get_string(&jstr_obj).map(|s| s.to_string()) {
                        let domain = s;
                        keys.push(dns_cache::DnsCacheKey::simple(&domain, RecordType::A));
                    }
                }
            }
        }
        keys
    });

    engine.cache().prefetch(keys);
    true
}

/// Query log search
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
    let engine = unsafe { ENGINE_PTR.as_ref() };

    if engine.is_none() {
        return run_jni(&mut env, |env| env.new_string("[]").unwrap().into_raw());
    }

    let engine = engine.unwrap();
    let runtime = unsafe { RUNTIME_PTR.as_ref().unwrap() };

    let client_ip_opt: Option<String> = if client_ip.is_null() {
        None
    } else {
        Some(run_jni(&mut env, |env| {
            env.get_string(&client_ip)
                .map(|s| s.to_string())
                .unwrap_or_default()
        }))
    };
    let domain_opt: Option<String> = if domain.is_null() {
        None
    } else {
        Some(run_jni(&mut env, |env| {
            env.get_string(&domain)
                .map(|s| s.to_string())
                .unwrap_or_default()
        }))
    };

    let params = QueryLogParams {
        limit: Some(limit as usize),
        offset: Some(offset as usize),
        client_ip: client_ip_opt,
        domain: domain_opt,
        rcode: None,
        start_time: None,
        end_time: None,
    };

    let entries = runtime.block_on(async {
        engine
            .query_logger()
            .query(params)
            .await
            .unwrap_or_default()
    });

    let json = serde_json::to_string(&entries).unwrap_or_default();
    run_jni(&mut env, |env| env.new_string(json).unwrap().into_raw())
}

/// Get query log statistics
#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_getQueryLogStats<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
) -> jstring {
    let engine = unsafe { ENGINE_PTR.as_ref() };

    if engine.is_none() {
        return run_jni(&mut env, |env| env.new_string("{}").unwrap().into_raw());
    }

    let engine = engine.unwrap();
    let runtime = unsafe { RUNTIME_PTR.as_ref().unwrap() };

    let stats = runtime.block_on(async { engine.query_logger().stats().await });

    let json = serde_json::to_string(&stats).unwrap_or_default();
    run_jni(&mut env, |env| env.new_string(json).unwrap().into_raw())
}

/// Export query log as CSV
#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_exportQueryLogCsv<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
    limit: jint,
    offset: jint,
) -> jstring {
    let engine = unsafe { ENGINE_PTR.as_ref() };

    if engine.is_none() {
        return run_jni(&mut env, |env| env.new_string("").unwrap().into_raw());
    }

    let engine = engine.unwrap();
    let runtime = unsafe { RUNTIME_PTR.as_ref().unwrap() };

    let params = QueryLogParams {
        limit: Some(limit as usize),
        offset: Some(offset as usize),
        client_ip: None,
        domain: None,
        rcode: None,
        start_time: None,
        end_time: None,
    };

    let csv = runtime.block_on(async {
        engine
            .query_logger()
            .export_csv(params)
            .await
            .unwrap_or_default()
    });

    run_jni(&mut env, |env| env.new_string(csv).unwrap().into_raw())
}

/// Add custom filter rule
#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_addCustomRule<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
    pattern: JString<'local>,
    action: JString<'local>,
    comment: JString<'local>,
) -> jboolean {
    let engine = unsafe { ENGINE_PTR.as_ref() };

    if engine.is_none() {
        return false;
    }

    let _engine = engine.unwrap();
    let _runtime = unsafe { RUNTIME_PTR.as_ref().unwrap() };

    let pattern: String = run_jni(&mut env, |env| {
        env.get_string(&pattern)
            .map(|s| s.to_string())
            .unwrap_or_default()
    });
    let action: String = run_jni(&mut env, |env| {
        env.get_string(&action)
            .map(|s| s.to_string())
            .unwrap_or_default()
    });
    let comment: String = run_jni(&mut env, |env| {
        env.get_string(&comment)
            .map(|s| s.to_string())
            .unwrap_or_default()
    });

    let _rule = config_engine::FilterRuleConfig {
        rule_type: config_engine::FilterRuleType::Domain,
        pattern: pattern.clone(),
        action: parse_filter_action(&action),
        comment: Some(comment),
    };

    // Not implemented. The engine builds its filter index in
    // `SanadDnsEngine::new` and `reload_config` does not rebuild it, so a rule
    // pushed here could never take effect. Returning `true` (as this used to)
    // made the app report a rule that did not exist. The app manages rules in
    // its own config (`filtering.customRules`) instead.
    tracing::warn!(
        pattern = %pattern,
        "addCustomRule: not implemented in the JNI bridge; returning false"
    );
    false
}

/// Remove custom filter rule by index
#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_removeCustomRule<'local>(
    _env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
    index: jint,
) -> jboolean {
    let _engine = unsafe { ENGINE_PTR.as_ref() };
    let _runtime = unsafe { RUNTIME_PTR.as_ref() };

    // Not implemented: no index mutation is exposed and `reload_config` does
    // not rebuild the filter index. Returning `true` here reported success for
    // a rule that never existed.
    tracing::warn!(index, "removeCustomRule: not implemented; returning false");
    false
}

/// Explicit "unsupported" answer for `getCustomRules`.
///
/// The JNI rule list was a stub returning `[]`, which the app could not tell
/// apart from "no rules configured". Rules are stored by the app and rendered
/// into `filtering.customRules` of the generated `sanad.yaml`.
const NO_CUSTOM_RULES_JNI: &str = r#"{"unsupported":true,"reason":"custom rules live in the app config (filtering.customRules), not behind this JNI call"}"#;

/// Get custom rules list
#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_getCustomRules<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
) -> jstring {
    let _engine = unsafe { ENGINE_PTR.as_ref() };

    run_jni(&mut env, |env| {
        env.new_string(NO_CUSTOM_RULES_JNI).unwrap().into_raw()
    })
}

/// Update filter list
#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_updateFilterList<'local>(
    _env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
    list_name: JString<'local>,
) -> jboolean {
    let _engine = unsafe { ENGINE_PTR.as_ref() };
    let _runtime = unsafe { RUNTIME_PTR.as_ref() };

    // Not implemented: `filtering.filterLists` is parsed from config and then
    // ignored by `SanadDnsEngine::new`, and there is no list downloader/
    // updater reachable from this bridge. Returning `true` claimed a list was
    // enabled when nothing was loaded.
    tracing::warn!("updateFilterList: not implemented; returning false");
    false
}

/// Explicit "unsupported" answer for `getFilterLists`.
const NO_FILTER_LISTS_JNI: &str = r#"{"unsupported":true,"reason":"filter lists are not indexed by the engine in this build; add domains as custom rules"}"#;

/// Get filter lists
#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_getFilterLists<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
) -> jstring {
    let _engine = unsafe { ENGINE_PTR.as_ref() };

    run_jni(&mut env, |env| {
        env.new_string(NO_FILTER_LISTS_JNI).unwrap().into_raw()
    })
}

/// Parse filter action from string
fn parse_filter_action(s: &str) -> config_engine::FilterAction {
    match s.to_lowercase().as_str() {
        "allow" => config_engine::FilterAction::Allow,
        "redirect" => config_engine::FilterAction::Redirect,
        _ => config_engine::FilterAction::Block,
    }
}

/// Get diagnostic system status
#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_getDiagnosticsStatus<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
) -> jstring {
    let runtime = unsafe { RUNTIME_PTR.as_ref() };
    let engine = unsafe { ENGINE_PTR.as_ref() };

    if runtime.is_none() || engine.is_none() {
        return run_jni(&mut env, |env| env.new_string("{}").unwrap().into_raw());
    }

    let runtime = runtime.unwrap();
    let engine = engine.unwrap();

    let diagnostic = match engine.diagnostic() {
        Some(d) => d.clone(),
        None => {
            return run_jni(&mut env, |env| env.new_string("{}").unwrap().into_raw());
        }
    };

    let result: ToolResult<SystemStatus> =
        runtime.block_on(async { diagnostic.get_status().await });

    match result.data {
        Some(data) => {
            let json = serde_json::to_string(&data).unwrap_or_default();
            run_jni(&mut env, |env| env.new_string(json).unwrap().into_raw())
        }
        None => run_jni(&mut env, |env| env.new_string("{}").unwrap().into_raw()),
    }
}

/// Run a full diagnostic scan
#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_runDiagnostics<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
) -> jstring {
    let runtime = unsafe { RUNTIME_PTR.as_ref() };
    let engine = unsafe { ENGINE_PTR.as_ref() };

    if runtime.is_none() || engine.is_none() {
        return run_jni(&mut env, |env| env.new_string("{}").unwrap().into_raw());
    }

    let runtime = runtime.unwrap();
    let engine = engine.unwrap();

    let diagnostic = match engine.diagnostic() {
        Some(d) => d.clone(),
        None => {
            return run_jni(&mut env, |env| env.new_string("{}").unwrap().into_raw());
        }
    };

    let run = runtime.block_on(async { diagnostic.run_diagnostic().await });

    match run {
        Ok(run_data) => {
            let json = serde_json::to_string(&run_data).unwrap_or_default();
            run_jni(&mut env, |env| env.new_string(json).unwrap().into_raw())
        }
        Err(e) => {
            let json = serde_json::to_string(&serde_json::json!({ "error": e.to_string() }))
                .unwrap_or_default();
            run_jni(&mut env, |env| env.new_string(json).unwrap().into_raw())
        }
    }
}

/// List diagnostic findings
#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_listDiagnosticsFindings<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
) -> jstring {
    let engine = unsafe { ENGINE_PTR.as_ref() };

    if engine.is_none() {
        return run_jni(&mut env, |env| env.new_string("[]").unwrap().into_raw());
    }

    let engine = engine.unwrap();
    let diagnostic = match engine.diagnostic() {
        Some(d) => d.clone(),
        None => {
            return run_jni(&mut env, |env| env.new_string("[]").unwrap().into_raw());
        }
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
            let json = serde_json::to_string(&data).unwrap_or_default();
            run_jni(&mut env, |env| env.new_string(json).unwrap().into_raw())
        }
        None => run_jni(&mut env, |env| env.new_string("[]").unwrap().into_raw()),
    }
}

/// Get diagnostic hotspots
#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_getDiagnosticsHotspots<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
) -> jstring {
    let engine = unsafe { ENGINE_PTR.as_ref() };

    if engine.is_none() {
        return run_jni(&mut env, |env| env.new_string("[]").unwrap().into_raw());
    }

    let engine = engine.unwrap();
    let diagnostic = match engine.diagnostic() {
        Some(d) => d.clone(),
        None => {
            return run_jni(&mut env, |env| env.new_string("[]").unwrap().into_raw());
        }
    };

    let result: ToolResult<Vec<diagnostic_engine::Finding>> = diagnostic.get_hotspots(10);

    match result.data {
        Some(data) => {
            let json = serde_json::to_string(&data).unwrap_or_default();
            run_jni(&mut env, |env| env.new_string(json).unwrap().into_raw())
        }
        None => run_jni(&mut env, |env| env.new_string("[]").unwrap().into_raw()),
    }
}

// ========================================================================
// MCP Server JNI Bindings
// ========================================================================

/// Global MCP server instance pointer
static mut MCP_SERVER_PTR: Option<Arc<sanad_mcp::SanadMcpServer>> = None;

/// Start MCP server with socket transport (for Android)
/// @param socketPath Path to Unix domain socket
/// @return true if started successfully
#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_startMcpServer<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
    socket_path: JString<'local>,
) -> jboolean {
    let runtime = unsafe { RUNTIME_PTR.as_ref() };
    let engine = unsafe { ENGINE_PTR.as_ref() };

    if runtime.is_none() || engine.is_none() {
        return false;
    }

    let socket_path: String = run_jni(&mut env, |env| {
        env.get_string(&socket_path)
            .map(|s| s.to_string())
            .unwrap_or_default()
    });

    if socket_path.is_empty() {
        return false;
    }

    let runtime = runtime.unwrap();
    let engine = engine.unwrap();

    // Create MCP server config
    let config = sanad_mcp::McpServerConfig {
        enable_write_tools: true,
        require_user_consent: true,
        ..Default::default()
    };

    // Create MCP server
    let diagnostic = engine.diagnostic().cloned();
    let security = Arc::new(sanad_mcp::security::SecurityManager::new());

    let mcp_server = match runtime.block_on(async {
        sanad_mcp::SanadMcpServer::new(config, engine.clone(), security, diagnostic).await
    }) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            error!("Failed to create MCP server: {}", e);
            return false;
        }
    };

    // Store MCP server globally
    unsafe {
        MCP_SERVER_PTR = Some(mcp_server.clone());
    }

    // Start MCP server on socket in background
    let server_clone = mcp_server.clone();
    let socket_path_clone = socket_path.clone();
    std::thread::spawn(move || {
        // Create a local socket for MCP communication
        // Note: This is a simplified implementation. In production, you'd use
        // a proper Unix domain socket listener.
        info!("MCP server would start on socket: {}", socket_path_clone);
        // For now, we just keep the server alive
        std::thread::park();
    });

    true
}

/// Stop MCP server
#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_stopMcpServer<'local>(
    _env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
) -> jboolean {
    unsafe {
        if let Some(server) = MCP_SERVER_PTR.take() {
            // Server will be dropped when Arc count reaches 0
            drop(server);
            true
        } else {
            false
        }
    }
}

/// Check if MCP server is running
#[no_mangle]
pub extern "system" fn Java_com_sanad_dns_SanadCore_isMcpServerRunning<'local>(
    _env: EnvUnowned<'local>,
    _class: JClass,
    handle: jlong,
) -> jboolean {
    unsafe { MCP_SERVER_PTR.is_some() }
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
}
