use std::{collections::BTreeMap, fs, path::Path, sync::Arc};

use serde::Deserialize;
use ucr_bridge::{BridgeDriver, BridgeProvider};
use ucr_model::AccountMode;
use zeroize::Zeroizing;

use crate::bridge_rpc::{RpcBridgeProvider, RpcBridgeTransport};

/// Feature flag enabling personal-account bridges. Strictly OFF by default.
pub const PERSONAL_BRIDGES_FEATURE_ENV: &str = "UCR_ENABLE_PERSONAL_BRIDGES";
/// Optional JSON file describing external sidecar drivers.
pub const BRIDGE_DRIVERS_CONFIG_FILE_ENV: &str = "UCR_BRIDGE_DRIVERS_CONFIG_FILE";

/// Returns true only when `UCR_ENABLE_PERSONAL_BRIDGES` is explicitly set to `1` or `true`.
#[must_use]
pub fn personal_bridges_enabled_from_env() -> bool {
    #[cfg(test)]
    if let Some(enabled) = test_override::get().map(|o| o.personal_enabled) {
        return enabled;
    }
    std::env::var(PERSONAL_BRIDGES_FEATURE_ENV)
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true"))
}

#[derive(Debug, Clone, Deserialize)]
pub struct ExternalDriverConfigEntry {
    pub provider_id: String,
    #[serde(default = "default_bot_mode")]
    pub account_mode: String,
    pub endpoint: String,
    pub hmac_secret_file: String,
}

fn default_bot_mode() -> String {
    "bot".to_owned()
}

#[derive(Debug, Clone)]
pub struct RegisteredExternalDriver {
    pub provider_id: String,
    pub account_mode: AccountMode,
    pub driver: Arc<RpcBridgeProvider>,
}

/// Configurable driver registry supporting both built-in in-process bot adapters
/// (`telegram`, `vk`, `max`) and out-of-process local-only sidecar drivers.
#[derive(Debug, Default)]
pub struct BridgeDriverRegistry {
    personal_enabled: bool,
    external_drivers: BTreeMap<String, RegisteredExternalDriver>,
}

impl BridgeDriverRegistry {
    #[must_use]
    pub const fn new(personal_enabled: bool) -> Self {
        Self {
            personal_enabled,
            external_drivers: BTreeMap::new(),
        }
    }

    /// Loads external driver definitions from `UCR_BRIDGE_DRIVERS_CONFIG_FILE` (if set)
    /// while respecting the `UCR_ENABLE_PERSONAL_BRIDGES` feature gate.
    ///
    /// # Errors
    /// Fails closed on malformed JSON, non-loopback endpoints, missing/short HMAC secret files,
    /// duplicate provider IDs, or personal drivers when the feature flag is off.
    pub fn from_env() -> Result<Self, String> {
        let personal_enabled = personal_bridges_enabled_from_env();
        let mut registry = Self::new(personal_enabled);
        #[cfg(test)]
        if let Some(config_path) = test_override::get().and_then(|o| o.drivers_config_file) {
            registry.load_config_file(Path::new(&config_path))?;
            return Ok(registry);
        }
        if let Ok(config_path) = std::env::var(BRIDGE_DRIVERS_CONFIG_FILE_ENV)
            && !config_path.trim().is_empty()
        {
            registry.load_config_file(Path::new(config_path.trim()))?;
        }
        Ok(registry)
    }

    /// Loads external sidecar drivers from a JSON configuration file.
    ///
    /// # Errors
    /// Fails closed on invalid config, non-local endpoints, or disabled personal-bridge mode.
    pub fn load_config_file(&mut self, path: &Path) -> Result<(), String> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Config {
            Entries(Vec<ExternalDriverConfigEntry>),
            Object {
                drivers: Vec<ExternalDriverConfigEntry>,
            },
        }
        let raw =
            fs::read_to_string(path).map_err(|_| "read bridge drivers config file".to_owned())?;
        let config: Config = serde_json::from_str(&raw)
            .map_err(|_| "parse bridge drivers config JSON".to_owned())?;
        let entries = match config {
            Config::Entries(entries) | Config::Object { drivers: entries } => entries,
        };
        for entry in entries {
            self.register_external_entry(&entry)?;
        }
        Ok(())
    }

    /// Registers one external sidecar driver entry.
    ///
    /// # Errors
    /// Fails closed on non-loopback endpoint, short HMAC secret, or personal mode when disabled.
    pub fn register_external_entry(
        &mut self,
        entry: &ExternalDriverConfigEntry,
    ) -> Result<(), String> {
        let mode = match entry.account_mode.trim().to_ascii_lowercase().as_str() {
            "bot" => AccountMode::Bot,
            "personal" => AccountMode::Personal,
            _ => return Err("unsupported bridge driver account_mode".to_owned()),
        };
        if mode == AccountMode::Personal && !self.personal_enabled {
            return Err(format!(
                "personal bridge driver '{}' requires {PERSONAL_BRIDGES_FEATURE_ENV}=1",
                entry.provider_id
            ));
        }
        let transport = RpcBridgeTransport::parse_local_endpoint(&entry.endpoint)?;
        let secret_bytes = Zeroizing::new(
            fs::read(&entry.hmac_secret_file)
                .map_err(|_| "read bridge driver HMAC secret file".to_owned())?,
        );
        let trimmed = Zeroizing::new(
            String::from_utf8(secret_bytes.to_vec())
                .map_or_else(|_| secret_bytes.to_vec(), |s| s.trim().as_bytes().to_vec()),
        );
        let driver = Arc::new(RpcBridgeProvider::new(
            entry.provider_id.clone(),
            transport,
            trimmed,
        )?);
        if self.external_drivers.contains_key(&entry.provider_id) {
            return Err(format!("duplicate bridge driver '{}'", entry.provider_id));
        }
        self.external_drivers.insert(
            entry.provider_id.clone(),
            RegisteredExternalDriver {
                provider_id: entry.provider_id.clone(),
                account_mode: mode,
                driver,
            },
        );
        Ok(())
    }

    #[must_use]
    pub const fn personal_enabled(&self) -> bool {
        self.personal_enabled
    }

    #[must_use]
    pub fn external_driver(&self, provider_id: &str) -> Option<Arc<dyn BridgeDriver>> {
        self.external_drivers
            .get(provider_id)
            .filter(|entry| self.personal_enabled && entry.account_mode == AccountMode::Personal)
            .map(|entry| Arc::clone(&entry.driver) as Arc<dyn BridgeDriver>)
    }

    #[must_use]
    pub fn external_provider(&self, provider_id: &str) -> Option<Arc<dyn BridgeProvider>> {
        self.external_drivers
            .get(provider_id)
            .map(|entry| Arc::clone(&entry.driver) as Arc<dyn BridgeProvider>)
    }

    #[must_use]
    pub fn registered_external_ids(&self) -> Vec<String> {
        self.external_drivers.keys().cloned().collect()
    }

    /// Resolves a `BridgeProvider` by name: checks registered external sidecar drivers first,
    /// then inline single-driver env (`UCR_BRIDGE_DRIVER_ENDPOINT`), then built-in bot adapters
    /// (`telegram`, `vk`, `max`) with full backwards compatibility.
    ///
    /// # Errors
    /// Returns an explicit error for unknown providers or invalid/missing configuration.
    pub fn resolve_provider_from_env(
        &self,
        provider_name: &str,
    ) -> Result<Box<dyn BridgeProvider>, String> {
        if let Some(entry) = self.external_drivers.get(provider_name) {
            if entry.account_mode == AccountMode::Personal && !self.personal_enabled {
                return Err(format!(
                    "personal bridge driver '{provider_name}' requires {PERSONAL_BRIDGES_FEATURE_ENV}=1"
                ));
            }
            return Ok(Box::new(ArcDriverAdapter(Arc::clone(&entry.driver))));
        }

        if let Ok(endpoint) = std::env::var("UCR_BRIDGE_DRIVER_ENDPOINT")
            && !endpoint.trim().is_empty()
        {
            let secret_file = std::env::var("UCR_BRIDGE_DRIVER_HMAC_SECRET_FILE")
                .map_err(|_| "UCR_BRIDGE_DRIVER_HMAC_SECRET_FILE is required".to_owned())?;
            let transport = RpcBridgeTransport::parse_local_endpoint(&endpoint)?;
            let raw = fs::read(&secret_file)
                .map_err(|_| "read UCR_BRIDGE_DRIVER_HMAC_SECRET_FILE".to_owned())?;
            let secret = Zeroizing::new(
                String::from_utf8(raw.clone()).map_or(raw, |s| s.trim().as_bytes().to_vec()),
            );
            let rpc = RpcBridgeProvider::new(provider_name.to_owned(), transport, secret)?;
            return Ok(Box::new(rpc));
        }

        builtin_bot_provider_from_env(provider_name)
    }
}

/// Keeps existing built-in in-process bot adapters (`telegram`, `vk`, `max`) working unchanged.
fn builtin_bot_provider_from_env(provider_name: &str) -> Result<Box<dyn BridgeProvider>, String> {
    fn required(name: &str) -> Result<String, String> {
        std::env::var(name).map_err(|_| format!("{name} is required"))
    }
    let token_path = required("UCR_BRIDGE_TOKEN_FILE")?;
    let token = Zeroizing::new(
        fs::read_to_string(token_path).map_err(|_| "read bridge token file".to_owned())?,
    );
    let provider: Box<dyn BridgeProvider> = match provider_name {
        "telegram" => Box::new(ucr_bridge_telegram::TelegramProvider::new(
            ucr_bridge_telegram::TelegramBotApiClient::new(
                ucr_bridge_telegram::TelegramBotToken::new(token.trim())
                    .map_err(|_| "invalid Telegram token".to_owned())?,
            ),
        )),
        "vk" => Box::new(ucr_bridge_vk::VkProvider::new(
            ucr_bridge_vk::VkHttpApiClient::new(
                ucr_bridge_vk::VkAccessToken::new(token.trim())
                    .map_err(|_| "invalid VK token".to_owned())?,
                ucr_bridge_vk::VkGroupId::new(
                    required("UCR_BRIDGE_VK_GROUP_ID")?
                        .parse()
                        .map_err(|_| "invalid VK group id".to_owned())?,
                )
                .map_err(|_| "invalid VK group id".to_owned())?,
            ),
        )),
        "max" => Box::new(ucr_bridge_max::MaxProvider::new(
            ucr_bridge_max::MaxBotApiClient::new(
                ucr_bridge_max::MaxBotToken::new(token.trim())
                    .map_err(|_| "invalid MAX token".to_owned())?,
            ),
        )),
        _ => return Err("unsupported bridge provider".to_owned()),
    };
    Ok(provider)
}

#[derive(Debug)]
struct ArcDriverAdapter(Arc<RpcBridgeProvider>);

impl BridgeProvider for ArcDriverAdapter {
    fn manifest(&self) -> ucr_model::BridgeProviderManifest {
        self.0.manifest()
    }

    fn execute(
        &self,
        action: &ucr_model::BridgeAction,
    ) -> Result<ucr_model::BridgeProviderAcceptance, ucr_bridge::BridgeProviderFailure> {
        self.0.execute(action)
    }

    fn poll_events(
        &self,
        scope: &ucr_model::TenantScope,
        integration_id: &ucr_model::IntegrationId,
        cursor: Option<&ucr_model::BridgeEventCursor>,
        limit: usize,
    ) -> Result<ucr_model::BridgeEventPage, ucr_bridge::BridgeProviderFailure> {
        self.0.poll_events(scope, integration_id, cursor, limit)
    }
}

/// Test-only, thread-local configuration override (the crate forbids unsafe env mutation).
#[cfg(test)]
pub mod test_override {
    use std::path::PathBuf;

    #[derive(Clone, Debug, Default)]
    pub struct BridgeTestConfig {
        pub personal_enabled: bool,
        pub drivers_config_file: Option<PathBuf>,
        pub session_key_file: Option<PathBuf>,
    }

    thread_local! {
        static CONFIG: std::cell::RefCell<Option<BridgeTestConfig>> =
            const { std::cell::RefCell::new(None) };
    }

    pub fn set(config: Option<BridgeTestConfig>) {
        CONFIG.with(|c| *c.borrow_mut() = config);
    }

    #[must_use]
    pub fn get() -> Option<BridgeTestConfig> {
        CONFIG.with(|c| c.borrow().clone())
    }
}
