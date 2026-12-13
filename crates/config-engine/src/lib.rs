//! SANAD-DNS Configuration Engine
//!
//! Handles configuration loading, validation, and hot-reloading.
//! Compatible with AdGuardHome.yaml format.

pub mod config;
pub mod error;
pub mod loader;
pub mod validator;
pub mod watcher;

pub use config::*;
pub use error::ConfigError;
pub use loader::ConfigLoader;
pub use loader::persist_custom_rules;
pub use validator::ConfigValidator;
pub use watcher::ConfigWatcher;
