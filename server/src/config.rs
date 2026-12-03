//! Configuration loading (`figment` TOML + `GLPI_HIVE_SECTION__KEY` environment overrides)
//! and validation for `glpi-hive`.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use figment::Figment;
use figment::providers::{Env, Format, Serialized, Toml};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::connectors::fileshare::FileShareSourceConfig;
use crate::connectors::sharepoint::SharePointSourceConfig;

/// Configuration errors returned by [`Config::load`] and [`Config::validate`].
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to load configuration: {0}")]
    Figment(#[from] Box<figment::Error>),
    #[error("invalid configuration: {0}")]
    Invalid(String),
}

/// Top-level `glpi-hive` server configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Config {
    pub valkey: ValkeyConfig,
    pub llm: LlmConfig,
    pub routing: RoutingPolicy,
    pub realtime: RealtimeConfig,
    pub tools: ToolsConfig,
    pub connectors: ConnectorsConfig,
    pub logging: LoggingConfig,
}

/// Valkey connection and queue settings (dedicated `rt-ai` ACL user).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ValkeyConfig {
    /// Valkey URL (`redis://127.0.0.1:6379/6` or `redis-unix:///run/valkey/valkey.sock?db=6`).
    pub url: String,
    /// Dedicated least-privilege Valkey ACL username (`rt-ai`).
    pub username: Option<String>,
    /// Valkey ACL password (supply via env `GLPI_HIVE_VALKEY__PASSWORD` or root-only file).
    pub password: Option<String>,
    /// Primary job queue list key (`ai:jobs`).
    pub queue_key: String,
    /// Dead-letter list key for unrecoverable jobs (`ai:jobs:dead`).
    pub dead_letter_key: String,
    /// Blocking pop timeout in seconds.
    pub brpop_timeout_secs: u64,
}

impl Default for ValkeyConfig {
    fn default() -> Self {
        Self {
            url: "redis://127.0.0.1:6379/6".to_owned(),
            username: Some("rt-ai".to_owned()),
            password: None,
            queue_key: "ai:jobs".to_owned(),
            dead_letter_key: "ai:jobs:dead".to_owned(),
            brpop_timeout_secs: 5,
        }
    }
}

/// An OpenAI-compatible LLM or embedding endpoint profile (local or cloud).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LlmProfile {
    pub name: String,
    pub base_url: String,
    pub model: String,
    #[serde(default)]
    pub api_key: Option<String>,
    #[serde(default = "default_true")]
    pub is_local: bool,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
}

fn default_true() -> bool {
    true
}

fn default_timeout_secs() -> u64 {
    30
}

/// Collection of named OpenAI-compatible LLM profiles.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct LlmConfig {
    pub profiles: HashMap<String, LlmProfile>,
}

impl Default for LlmConfig {
    fn default() -> Self {
        let mut profiles = HashMap::new();
        profiles.insert(
            "local_chat".to_owned(),
            LlmProfile {
                name: "local_chat".to_owned(),
                base_url: "http://127.0.0.1:11434/v1".to_owned(),
                model: "mistral:7b".to_owned(),
                api_key: None,
                is_local: true,
                timeout_secs: 60,
            },
        );
        profiles.insert(
            "local_embed".to_owned(),
            LlmProfile {
                name: "local_embed".to_owned(),
                base_url: "http://127.0.0.1:11434/v1".to_owned(),
                model: "nomic-embed-text".to_owned(),
                api_key: None,
                is_local: true,
                timeout_secs: 30,
            },
        );
        Self { profiles }
    }
}

/// Hybrid LLM routing policy enforcing data sovereignty.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct RoutingPolicy {
    pub default_chat_profile: String,
    pub default_embedding_profile: String,
    pub force_local_for_embeddings: bool,
    pub force_local_for_restricted: bool,
    pub local_only_entities: HashSet<i64>,
}

impl Default for RoutingPolicy {
    fn default() -> Self {
        Self {
            default_chat_profile: "local_chat".to_owned(),
            default_embedding_profile: "local_embed".to_owned(),
            force_local_for_embeddings: true,
            force_local_for_restricted: true,
            local_only_entities: HashSet::new(),
        }
    }
}

/// Optional `glpi-realtime` shared draft streaming configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct RealtimeConfig {
    pub enabled: bool,
    pub draft_ttl_secs: u64,
    pub bot_user_id: i64,
    pub bot_name: String,
}

impl Default for RealtimeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            draft_ttl_secs: 1800,
            bot_user_id: 0,
            bot_name: "Hive AI".to_owned(),
        }
    }
}

/// Allowlisted n8n workflow entry in configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct N8nWorkflowEntry {
    pub name: String,
    pub description: String,
    pub endpoint: String,
    /// `"read_only"` or `"action"`.
    pub risk: String,
    #[serde(default)]
    pub use_mcp: bool,
    #[serde(default)]
    pub allowed_entities: HashSet<i64>,
    #[serde(default)]
    pub allowed_profiles: HashSet<String>,
}

/// Read-only Dynatrace observability configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DynatraceConfig {
    pub base_url: String,
    pub api_token: Option<String>,
    /// Must always be `true`; write/mutation operations are forbidden for Dynatrace.
    #[serde(default = "default_true")]
    pub read_only: bool,
    #[serde(default)]
    pub allowed_entities: HashSet<i64>,
    #[serde(default)]
    pub allowed_profiles: HashSet<String>,
}

/// Operational tool integrations configuration (n8n allowlist + Dynatrace read-only).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ToolsConfig {
    pub n8n_allowlist: Vec<N8nWorkflowEntry>,
    pub dynatrace: Option<DynatraceConfig>,
}

/// Optional enterprise document connector sources (file shares & SharePoint Online).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ConnectorsConfig {
    pub file_shares: Vec<FileShareSourceConfig>,
    pub sharepoint: Vec<SharePointSourceConfig>,
}

/// Structured logging configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct LoggingConfig {
    pub level: String,
    pub json: bool,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "info".to_owned(),
            json: false,
        }
    }
}

impl Config {
    /// Load configuration from defaults, an optional TOML file, and `GLPI_HIVE_*` env vars.
    ///
    /// Nested keys use double underscores, e.g. `GLPI_HIVE_VALKEY__URL` or
    /// `GLPI_HIVE_ROUTING__FORCE_LOCAL_FOR_RESTRICTED=true`.
    pub fn load(path: Option<&Path>) -> Result<Self, ConfigError> {
        let mut figment = Figment::from(Serialized::defaults(Config::default()));
        if let Some(p) = path {
            figment = figment.merge(Toml::file(p));
        }
        figment = figment.merge(Env::prefixed("GLPI_HIVE_").split("__"));

        let cfg: Config = figment.extract().map_err(Box::new)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate security and operational invariants.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.valkey.url.trim().is_empty() {
            return Err(ConfigError::Invalid(
                "valkey.url must not be empty".to_owned(),
            ));
        }
        if !self.valkey.queue_key.starts_with("ai:") {
            return Err(ConfigError::Invalid(
                "valkey.queue_key must start with 'ai:' to stay within rt-ai ACL scope".to_owned(),
            ));
        }
        if !self.valkey.dead_letter_key.starts_with("ai:") {
            return Err(ConfigError::Invalid(
                "valkey.dead_letter_key must start with 'ai:' to stay within rt-ai ACL scope"
                    .to_owned(),
            ));
        }
        if self.llm.profiles.is_empty() {
            return Err(ConfigError::Invalid(
                "at least one LLM profile must be configured".to_owned(),
            ));
        }
        if !self
            .llm
            .profiles
            .contains_key(&self.routing.default_chat_profile)
        {
            return Err(ConfigError::Invalid(format!(
                "routing.default_chat_profile '{}' not found in llm.profiles",
                self.routing.default_chat_profile
            )));
        }
        if !self
            .llm
            .profiles
            .contains_key(&self.routing.default_embedding_profile)
        {
            return Err(ConfigError::Invalid(format!(
                "routing.default_embedding_profile '{}' not found in llm.profiles",
                self.routing.default_embedding_profile
            )));
        }
        if let Some(dt) = &self.tools.dynatrace {
            if !dt.read_only {
                return Err(ConfigError::Invalid(
                    "tools.dynatrace.read_only must be true (Dynatrace write operations are forbidden)"
                        .to_owned(),
                ));
            }
            if dt.base_url.trim().is_empty() {
                return Err(ConfigError::Invalid(
                    "tools.dynatrace.base_url must not be empty".to_owned(),
                ));
            }
        }
        for entry in &self.tools.n8n_allowlist {
            if entry.name.trim().is_empty() {
                return Err(ConfigError::Invalid(
                    "tools.n8n_allowlist entry name must not be empty".to_owned(),
                ));
            }
            if entry.risk != "read_only" && entry.risk != "action" {
                return Err(ConfigError::Invalid(format!(
                    "tools.n8n_allowlist '{}' has invalid risk '{}' (expected 'read_only' or 'action')",
                    entry.name, entry.risk
                )));
            }
        }
        for fs_src in &self.connectors.file_shares {
            if fs_src.name.trim().is_empty() {
                return Err(ConfigError::Invalid(
                    "connectors.file_shares entry name must not be empty".to_owned(),
                ));
            }
            if fs_src.max_file_bytes == 0 {
                return Err(ConfigError::Invalid(format!(
                    "connectors.file_shares '{}' max_file_bytes must be > 0",
                    fs_src.name
                )));
            }
        }
        for sp_src in &self.connectors.sharepoint {
            if sp_src.name.trim().is_empty()
                || sp_src.tenant_id.trim().is_empty()
                || sp_src.client_id.trim().is_empty()
                || sp_src.site_id.trim().is_empty()
                || sp_src.drive_id.trim().is_empty()
            {
                return Err(ConfigError::Invalid(
                    "connectors.sharepoint entries must set name, tenant_id, client_id, site_id, and drive_id"
                        .to_owned(),
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn default_config_is_valid() {
        let cfg = Config::default();
        assert!(cfg.validate().is_ok());
        assert_eq!(cfg.valkey.queue_key, "ai:jobs");
        assert_eq!(cfg.valkey.username.as_deref(), Some("rt-ai"));
        assert!(cfg.routing.force_local_for_restricted);
        assert!(cfg.routing.force_local_for_embeddings);
    }

    #[test]
    fn loads_toml_and_validates() {
        let mut file = NamedTempFile::new().expect("temp file");
        writeln!(
            file,
            r#"
[valkey]
url = "redis://127.0.0.1:6379/7"
queue_key = "ai:jobs"

[realtime]
enabled = true
draft_ttl_secs = 900

[tools.dynatrace]
base_url = "https://tenant.live.dynatrace.com"
read_only = true
"#
        )
        .expect("write toml");

        let cfg = Config::load(Some(file.path())).expect("load valid toml");
        assert_eq!(cfg.valkey.url, "redis://127.0.0.1:6379/7");
        assert!(cfg.realtime.enabled);
        assert_eq!(cfg.realtime.draft_ttl_secs, 900);
        assert!(cfg.tools.dynatrace.is_some());
    }

    #[test]
    fn rejects_non_ai_queue_key() {
        let mut cfg = Config::default();
        cfg.valkey.queue_key = "rt:s:hijack".to_owned();
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("ai:"));
    }

    #[test]
    fn rejects_dynatrace_write_mode() {
        let mut cfg = Config::default();
        cfg.tools.dynatrace = Some(DynatraceConfig {
            base_url: "https://tenant.live.dynatrace.com".to_owned(),
            api_token: None,
            read_only: false,
            allowed_entities: HashSet::new(),
            allowed_profiles: HashSet::new(),
        });
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("read_only"));
    }
}
