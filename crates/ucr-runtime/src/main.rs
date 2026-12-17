#![forbid(unsafe_code)]

mod turn_secret_reconcile;

use std::{fs, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};

use ucr_api_grpc::{
    MachineTokenVerificationKeyProvider, SfuNodeMediaClientTlsConfig, SfuPlacementRoutingPolicy,
};
use ucr_core::{RecordingMediaProvider, WebhookDispatchOutcome};
use ucr_crypto::{MAX_MACHINE_TOKEN_JWKS_BYTES, MachineTokenPublicKeySet};
use ucr_model::OpaqueId;
use ucr_protocol::{CanonicalError, CanonicalErrorCode};
use ucr_recording::EncryptedArchiveRecordingProvider;
use ucr_runtime::{
    DEFAULT_OPERATOR_BIND, DEFAULT_RECORDING_PROVIDER_POLL_INTERVAL,
    DEFAULT_RECORDING_RETENTION_POLL_INTERVAL, DEFAULT_RUNTIME_BIND,
    DEFAULT_WEBHOOK_WORKER_POLL_INTERVAL, MAX_RECORDING_PROVIDER_POLL_INTERVAL,
    MIN_RECORDING_PROVIDER_POLL_INTERVAL, MachineAuthRuntimeConfig, MachineBearerRuntimeConfig,
    ProductionRuntime, RealtimeRuntimeConfig, SfuNodeMediaRuntimeConfig,
    SfuPlacementMediaRuntimeConfig,
};
use ucr_secrets::{
    MAX_SECRET_BYTES, ReloadingFileSecretProvider, ReloadingFileTlsSecretProvider, SecretHandle,
    SecretProvider, SecretPurpose,
};
use zeroize::Zeroizing;

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("ucr-runtime: {error}");
        std::process::exit(2);
    }
}

async fn run() -> Result<(), String> {
    let parsed = parse_args()?;
    let command = parsed.command;
    let database = parsed.database;
    let bind = parsed.bind;
    let operator_bind = parsed.operator_bind;
    let join_base_url = parsed.join_base_url;
    let tenant_id = parsed.tenant_id;
    let namespace_id = parsed.namespace_id;
    let subscription_id = parsed.subscription_id;
    let turn_database = parsed.turn_database;
    let turn_realm = parsed.turn_realm;
    let exclusive_turn_realm = parsed.exclusive_turn_realm;

    if command == "reconcile-turn-secrets" {
        return reconcile_turn_secrets_command(turn_database, turn_realm, exclusive_turn_realm);
    }

    let database = database.ok_or_else(|| format!("--database is required; {}", usage()))?;
    match command.as_str() {
        "init" => {
            let diagnostics = ProductionRuntime::initialize_database(&database)?;
            println!("UCR_RUNTIME_INITIALIZED");
            println!("{}", diagnostics.json());
            Ok(())
        }
        "check" => {
            let runtime = ProductionRuntime::open_existing(&database)?;
            println!("UCR_RUNTIME_CHECK_OK");
            println!("{}", runtime.diagnostics()?.json());
            Ok(())
        }
        "metrics" => {
            let runtime = ProductionRuntime::open_existing(&database)?;
            print!("{}", runtime.diagnostics()?.prometheus());
            Ok(())
        }
        "serve" => {
            let bind: SocketAddr = bind
                .parse()
                .map_err(|error| format!("invalid --bind address: {error}"))?;
            let runtime = Arc::new(ProductionRuntime::open_existing(&database)?);
            let operator_bind: SocketAddr = operator_bind
                .parse()
                .map_err(|error| format!("invalid --operator-bind address: {error}"))?;
            match machine_bearer_config_from_env()? {
                Some(config) => {
                    runtime
                        .serve_with_machine_bearer_and_operator(bind, operator_bind, config)
                        .await
                }
                None => runtime.serve_with_operator(bind, operator_bind).await,
            }
        }
        "serve-realtime" => {
            serve_realtime_command(&database, &bind, &operator_bind, join_base_url).await
        }
        "serve-auth" => serve_auth_command(&database, &bind, &operator_bind).await,
        "dispatch-webhook-once" => dispatch_webhook_once(
            &database,
            tenant_id,
            namespace_id.as_deref(),
            subscription_id,
        ),
        "check-bridge-worker" => {
            let (scope, integration) = bridge_worker_target(tenant_id, namespace_id.as_deref())?;
            let runtime = ProductionRuntime::open_existing(&database)?;
            println!(
                "{}",
                bridge_worker_status_json(
                    runtime.bridge_ingress_lease_active_for(&scope, &integration)?,
                    runtime.bridge_ingress_halt_for(&scope, &integration)?,
                )
            );
            Ok(())
        }
        "acknowledge-bridge-history-gap" => {
            acknowledge_bridge_history_gap(&database, tenant_id, namespace_id.as_deref())
        }
        "run-bridge-worker" => {
            run_bridge_worker(&database, tenant_id, namespace_id.as_deref()).await
        }
        "run-webhook-worker" => run_webhook_worker(&database).await,
        "run-recording-retention-worker" => run_recording_retention_worker(&database).await,
        _ => Err(usage()),
    }
}

#[derive(Debug)]
struct ParsedArgs {
    command: String,
    database: Option<PathBuf>,
    bind: String,
    operator_bind: String,
    join_base_url: Option<String>,
    tenant_id: Option<String>,
    namespace_id: Option<String>,
    subscription_id: Option<String>,
    turn_database: Option<PathBuf>,
    turn_realm: Option<String>,
    exclusive_turn_realm: bool,
}

fn parse_args() -> Result<ParsedArgs, String> {
    let mut args = std::env::args().skip(1);
    let command = args.next().ok_or_else(usage)?;
    let mut parsed = ParsedArgs {
        command,
        database: None,
        bind: DEFAULT_RUNTIME_BIND.to_owned(),
        operator_bind: DEFAULT_OPERATOR_BIND.to_owned(),
        join_base_url: None,
        tenant_id: None,
        namespace_id: None,
        subscription_id: None,
        turn_database: None,
        turn_realm: None,
        exclusive_turn_realm: false,
    };

    while let Some(argument) = args.next() {
        match argument.as_str() {
            "--database" => {
                parsed.database = Some(PathBuf::from(
                    args.next()
                        .ok_or_else(|| "--database requires a path".to_owned())?,
                ));
            }
            "--bind" => {
                parsed.bind = args
                    .next()
                    .ok_or_else(|| "--bind requires an address".to_owned())?;
            }
            "--operator-bind" => {
                parsed.operator_bind = args
                    .next()
                    .ok_or_else(|| "--operator-bind requires an address".to_owned())?;
            }
            "--join-base-url" => {
                parsed.join_base_url = Some(
                    args.next()
                        .ok_or_else(|| "--join-base-url requires an HTTPS URL".to_owned())?,
                );
            }
            "--tenant-id" => {
                parsed.tenant_id = Some(
                    args.next()
                        .ok_or_else(|| "--tenant-id requires an opaque identifier".to_owned())?,
                );
            }
            "--namespace-id" => {
                parsed.namespace_id =
                    Some(args.next().ok_or_else(|| {
                        "--namespace-id requires an opaque identifier".to_owned()
                    })?);
            }
            "--subscription-id" => {
                parsed.subscription_id =
                    Some(args.next().ok_or_else(|| {
                        "--subscription-id requires an opaque identifier".to_owned()
                    })?);
            }
            "--turn-database" => {
                parsed.turn_database =
                    Some(PathBuf::from(args.next().ok_or_else(|| {
                        "--turn-database requires a path".to_owned()
                    })?));
            }
            "--turn-realm" => {
                parsed.turn_realm = Some(
                    args.next()
                        .ok_or_else(|| "--turn-realm requires a realm".to_owned())?,
                );
            }
            "--exclusive-turn-realm" => parsed.exclusive_turn_realm = true,
            _ => return Err(format!("unknown option: {argument}; {}", usage())),
        }
    }
    Ok(parsed)
}

type ConfiguredSecretProvider = (Arc<dyn SecretProvider>, SecretHandle);

fn secret_provider_from_env(
    provider_variable: &str,
    manifest_variable: &str,
    secret_id_variable: &str,
    default_secret_id: &str,
    purpose: SecretPurpose,
) -> Result<Option<ConfiguredSecretProvider>, String> {
    let Some(provider_kind) = std::env::var(provider_variable).ok() else {
        return Ok(None);
    };
    if provider_kind != "file-reload" {
        return Err(format!(
            "{provider_variable} must be file-reload when configured"
        ));
    }
    let manifest_file = PathBuf::from(required_env(manifest_variable)?);
    let secret_id =
        std::env::var(secret_id_variable).unwrap_or_else(|_| default_secret_id.to_owned());
    let handle = SecretHandle {
        secret_id: OpaqueId::new(&secret_id)
            .map_err(|_| format!("{secret_id_variable} is invalid"))?,
        purpose,
    };
    let provider: Arc<dyn SecretProvider> = Arc::new(
        ReloadingFileSecretProvider::new(handle.clone(), manifest_file)
            .map_err(|error| format!("load secret provider manifest: {error:?}"))?,
    );
    Ok(Some((provider, handle)))
}

struct ConfiguredRecordingProvider {
    provider: Arc<dyn RecordingMediaProvider>,
    poll_interval: Duration,
}

fn recording_provider_from_env() -> Result<Option<ConfiguredRecordingProvider>, String> {
    const DEPENDENT_VARIABLES: [&str; 5] = [
        "UCR_RECORDING_ARCHIVE_ROOT",
        "UCR_RECORDING_AT_REST_SECRET_PROVIDER",
        "UCR_RECORDING_AT_REST_SECRET_FILE",
        "UCR_RECORDING_AT_REST_SECRET_ID",
        "UCR_RECORDING_PROVIDER_POLL_INTERVAL_MS",
    ];

    let Some(provider_kind) = std::env::var("UCR_RECORDING_PROVIDER").ok() else {
        if let Some(variable) = DEPENDENT_VARIABLES
            .into_iter()
            .find(|variable| std::env::var_os(variable).is_some())
        {
            return Err(format!(
                "{variable} requires UCR_RECORDING_PROVIDER=encrypted-archive-v1"
            ));
        }
        return Ok(None);
    };
    if provider_kind != "encrypted-archive-v1" {
        return Err(
            "UCR_RECORDING_PROVIDER must be encrypted-archive-v1 when configured".to_owned(),
        );
    }

    let poll_interval = std::env::var("UCR_RECORDING_PROVIDER_POLL_INTERVAL_MS")
        .ok()
        .map(|value| {
            value
                .parse::<u64>()
                .map(Duration::from_millis)
                .map_err(|_| {
                    "UCR_RECORDING_PROVIDER_POLL_INTERVAL_MS must be an unsigned integer".to_owned()
                })
        })
        .transpose()?
        .unwrap_or(DEFAULT_RECORDING_PROVIDER_POLL_INTERVAL);
    if !(MIN_RECORDING_PROVIDER_POLL_INTERVAL..=MAX_RECORDING_PROVIDER_POLL_INTERVAL)
        .contains(&poll_interval)
    {
        return Err(
            "UCR_RECORDING_PROVIDER_POLL_INTERVAL_MS must be between 100 and 60000".to_owned(),
        );
    }

    let archive_root = PathBuf::from(required_env("UCR_RECORDING_ARCHIVE_ROOT")?);
    if !archive_root.is_absolute() {
        return Err("UCR_RECORDING_ARCHIVE_ROOT must be an absolute path".to_owned());
    }
    let (secret_provider, secret_handle) = secret_provider_from_env(
        "UCR_RECORDING_AT_REST_SECRET_PROVIDER",
        "UCR_RECORDING_AT_REST_SECRET_FILE",
        "UCR_RECORDING_AT_REST_SECRET_ID",
        "recording-at-rest",
        SecretPurpose::RecordingAtRest,
    )?
    .ok_or_else(|| {
        "UCR_RECORDING_AT_REST_SECRET_PROVIDER=file-reload is required when recording is configured"
            .to_owned()
    })?;
    let provider: Arc<dyn RecordingMediaProvider> = Arc::new(
        EncryptedArchiveRecordingProvider::new(archive_root, secret_provider, secret_handle)
            .map_err(|error| format!("configure encrypted recording archive: {error:?}"))?,
    );
    Ok(Some(ConfiguredRecordingProvider {
        provider,
        poll_interval,
    }))
}

async fn serve_realtime_with_optional_recording_provider(
    runtime: Arc<ProductionRuntime>,
    bind: SocketAddr,
    operator_bind: SocketAddr,
    config: RealtimeRuntimeConfig,
    machine_bearer: Option<MachineBearerRuntimeConfig>,
    recording: Option<ConfiguredRecordingProvider>,
) -> Result<(), String> {
    let server_runtime = Arc::clone(&runtime);
    let server = async move {
        match machine_bearer {
            Some(machine_bearer) => {
                server_runtime
                    .serve_realtime_with_machine_bearer_and_operator(
                        bind,
                        operator_bind,
                        config,
                        machine_bearer,
                    )
                    .await
            }
            None => {
                server_runtime
                    .serve_realtime_with_operator(bind, operator_bind, config)
                    .await
            }
        }
    };

    let Some(recording) = recording else {
        return server.await;
    };
    let worker = Arc::clone(&runtime)
        .run_recording_provider_worker(recording.provider, recording.poll_interval);
    tokio::pin!(worker);
    tokio::pin!(server);

    tokio::select! {
        biased;
        worker_result = &mut worker => worker_result,
        server_result = &mut server => server_result,
    }
}

fn reconcile_turn_secrets_command(
    turn_database: Option<PathBuf>,
    turn_realm: Option<String>,
    exclusive_turn_realm: bool,
) -> Result<(), String> {
    let turn_database = turn_database
        .ok_or_else(|| "--turn-database is required for reconcile-turn-secrets".to_owned())?;
    let turn_realm = turn_realm
        .ok_or_else(|| "--turn-realm is required for reconcile-turn-secrets".to_owned())?;
    let (provider, handle) = secret_provider_from_env(
        "UCR_WEBRTC_TURN_SECRET_PROVIDER",
        "UCR_WEBRTC_TURN_SECRET_FILE",
        "UCR_WEBRTC_TURN_SECRET_ID",
        "webrtc-turn-root",
        SecretPurpose::TurnCredentials,
    )?
    .ok_or_else(|| {
        "UCR_WEBRTC_TURN_SECRET_PROVIDER=file-reload is required for reconcile-turn-secrets"
            .to_owned()
    })?;
    let outcome = turn_secret_reconcile::reconcile_coturn_sqlite_secret_set(
        provider.as_ref(),
        &handle,
        &turn_database,
        &turn_realm,
        exclusive_turn_realm,
    )
    .map_err(|error| format!("reconcile coturn dynamic secrets: {error:?}"))?;
    println!("UCR_TURN_SECRET_RECONCILE_OK");
    println!("desired={}", outcome.desired);
    println!("inserted={}", outcome.inserted);
    println!("removed={}", outcome.removed);
    println!("retained={}", outcome.retained);
    Ok(())
}

async fn serve_auth_command(
    database: &PathBuf,
    bind: &str,
    operator_bind: &str,
) -> Result<(), String> {
    let bind: SocketAddr = bind
        .parse()
        .map_err(|error| format!("invalid --bind address: {error}"))?;
    let operator_bind: SocketAddr = operator_bind
        .parse()
        .map_err(|error| format!("invalid --operator-bind address: {error}"))?;
    let issuer = required_env("UCR_MACHINE_TOKEN_ISSUER")?;
    let audience = required_env("UCR_MACHINE_TOKEN_AUDIENCE")?;
    let token_endpoint = required_env("UCR_MACHINE_TOKEN_ENDPOINT")?;
    let jwks_uri = required_env("UCR_MACHINE_TOKEN_JWKS_URI")?;
    let max_ttl_seconds = std::env::var("UCR_MACHINE_TOKEN_MAX_TTL_SECONDS")
        .ok()
        .map(|value| {
            value.parse::<u32>().map_err(|_| {
                "UCR_MACHINE_TOKEN_MAX_TTL_SECONDS must be an unsigned integer".to_owned()
            })
        })
        .transpose()?
        .unwrap_or(900);

    let config = if let Some((provider, handle)) = secret_provider_from_env(
        "UCR_MACHINE_TOKEN_SECRET_PROVIDER",
        "UCR_MACHINE_TOKEN_SIGNING_SECRET_FILE",
        "UCR_MACHINE_TOKEN_SIGNING_SECRET_ID",
        "machine-token-signing",
        SecretPurpose::MachineTokenSigning,
    )? {
        MachineAuthRuntimeConfig::with_secret_provider(
            issuer,
            audience,
            provider,
            handle,
            token_endpoint,
            jwks_uri,
            max_ttl_seconds,
        )?
    } else {
        let signing_key_id = required_env("UCR_MACHINE_TOKEN_SIGNING_KEY_ID")?;
        let signing_key_file = required_env("UCR_MACHINE_TOKEN_SIGNING_KEY_FILE")?;
        let signing_seed = read_machine_token_signing_key(&signing_key_file)?;
        let mut config = MachineAuthRuntimeConfig::new(
            issuer,
            audience,
            signing_key_id,
            signing_seed,
            token_endpoint,
            jwks_uri,
            max_ttl_seconds,
        )?;
        let previous_key_id = std::env::var("UCR_MACHINE_TOKEN_PREVIOUS_SIGNING_KEY_ID").ok();
        let previous_key_file = std::env::var("UCR_MACHINE_TOKEN_PREVIOUS_SIGNING_KEY_FILE").ok();
        match (previous_key_id, previous_key_file) {
            (Some(key_id), Some(key_file)) => {
                let previous_seed = read_machine_token_signing_key(&key_file)?;
                config = config.with_previous_signing_key(key_id, previous_seed)?;
            }
            (None, None) => {}
            _ => {
                return Err(
                    "UCR_MACHINE_TOKEN_PREVIOUS_SIGNING_KEY_ID and UCR_MACHINE_TOKEN_PREVIOUS_SIGNING_KEY_FILE must be configured together"
                        .to_owned(),
                );
            }
        }
        config
    };

    Arc::new(ProductionRuntime::open_existing(database)?)
        .serve_machine_auth_with_operator(bind, operator_bind, config)
        .await
}

#[derive(Debug, Clone)]
struct ReloadingMachineTokenJwksProvider {
    jwks_file: PathBuf,
}

impl ReloadingMachineTokenJwksProvider {
    fn read_keys(&self) -> Result<MachineTokenPublicKeySet, CanonicalError> {
        let metadata = fs::symlink_metadata(&self.jwks_file)
            .map_err(|_| CanonicalError::new(CanonicalErrorCode::TemporarilyUnavailable))?;
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() > MAX_MACHINE_TOKEN_JWKS_BYTES as u64
        {
            return Err(CanonicalError::new(
                CanonicalErrorCode::TemporarilyUnavailable,
            ));
        }
        let encoded = fs::read_to_string(&self.jwks_file)
            .map_err(|_| CanonicalError::new(CanonicalErrorCode::TemporarilyUnavailable))?;
        if encoded.len() > MAX_MACHINE_TOKEN_JWKS_BYTES {
            return Err(CanonicalError::new(
                CanonicalErrorCode::TemporarilyUnavailable,
            ));
        }
        MachineTokenPublicKeySet::from_jwks_json(&encoded)
            .map_err(|_| CanonicalError::new(CanonicalErrorCode::TemporarilyUnavailable))
    }
}

impl MachineTokenVerificationKeyProvider for ReloadingMachineTokenJwksProvider {
    fn current_verification_keys(&self) -> Result<MachineTokenPublicKeySet, CanonicalError> {
        self.read_keys()
    }
}

fn machine_bearer_config_from_env() -> Result<Option<MachineBearerRuntimeConfig>, String> {
    let Some(jwks_file) = std::env::var("UCR_MACHINE_TOKEN_VERIFICATION_JWKS_FILE").ok() else {
        return Ok(None);
    };
    let issuer = std::env::var("UCR_MACHINE_TOKEN_ISSUER").map_err(|_| {
        "UCR_MACHINE_TOKEN_ISSUER is required when machine Bearer verification is enabled"
            .to_owned()
    })?;
    let audience = std::env::var("UCR_MACHINE_TOKEN_AUDIENCE").map_err(|_| {
        "UCR_MACHINE_TOKEN_AUDIENCE is required when machine Bearer verification is enabled"
            .to_owned()
    })?;
    let max_ttl_seconds = std::env::var("UCR_MACHINE_TOKEN_MAX_TTL_SECONDS")
        .ok()
        .map(|value| {
            value.parse::<u32>().map_err(|_| {
                "UCR_MACHINE_TOKEN_MAX_TTL_SECONDS must be an unsigned integer".to_owned()
            })
        })
        .transpose()?
        .unwrap_or(900);

    if std::env::var("UCR_MACHINE_TOKEN_VERIFICATION_PROVIDER")
        .ok()
        .as_deref()
        == Some("file-reload")
    {
        let provider = Arc::new(ReloadingMachineTokenJwksProvider {
            jwks_file: PathBuf::from(jwks_file),
        });
        return MachineBearerRuntimeConfig::with_verification_provider(
            issuer,
            audience,
            max_ttl_seconds,
            provider,
        )
        .map(Some);
    }

    let metadata = fs::metadata(&jwks_file)
        .map_err(|error| format!("inspect machine token verification JWKS file: {error}"))?;
    if !metadata.is_file() || metadata.len() > MAX_MACHINE_TOKEN_JWKS_BYTES as u64 {
        return Err("machine token verification JWKS must be a bounded regular file".to_owned());
    }
    let encoded = fs::read_to_string(&jwks_file)
        .map_err(|error| format!("read machine token verification JWKS file: {error}"))?;
    if encoded.len() > MAX_MACHINE_TOKEN_JWKS_BYTES {
        return Err("machine token verification JWKS exceeds the bounded size".to_owned());
    }
    let verification_keys = MachineTokenPublicKeySet::from_jwks_json(&encoded)
        .map_err(|error| format!("parse machine token verification JWKS: {error:?}"))?;
    MachineBearerRuntimeConfig::new(issuer, audience, max_ttl_seconds, verification_keys).map(Some)
}

fn required_env(variable: &str) -> Result<String, String> {
    std::env::var(variable).map_err(|_| format!("{variable} is required for serve-auth"))
}

fn read_machine_token_signing_key(path: &str) -> Result<[u8; 32], String> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| format!("inspect machine token signing key file: {error}"))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err("machine token signing key path must be a regular non-symlink file".to_owned());
    }
    if metadata.len() > 256 {
        return Err("machine token signing key file exceeds the bounded size".to_owned());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(
                "machine token signing key file must not be readable or writable by group/others"
                    .to_owned(),
            );
        }
    }

    let mut bytes = Zeroizing::new(
        fs::read(path).map_err(|error| format!("read machine token signing key file: {error}"))?,
    );
    while bytes.last().is_some_and(u8::is_ascii_whitespace) {
        bytes.pop();
    }
    let encoded = std::str::from_utf8(bytes.as_slice())
        .map_err(|_| "machine token signing key file must contain ASCII hex".to_owned())?;
    decode_key_hex_named(encoded, "machine token signing key file")
}

fn sfu_node_media_config_from_env() -> Result<Option<SfuNodeMediaRuntimeConfig>, String> {
    let dependent_variables = [
        "UCR_SFU_NODE_CERT_FILE",
        "UCR_SFU_NODE_KEY_FILE",
        "UCR_SFU_NODE_CLIENT_CA_FILE",
        "UCR_SFU_NODE_PREVIOUS_CERT_FILE",
        "UCR_SFU_NODE_PREVIOUS_KEY_FILE",
        "UCR_SFU_NODE_PREVIOUS_CLIENT_CA_FILE",
    ];
    let Some(bind) = std::env::var("UCR_SFU_NODE_BIND").ok() else {
        if dependent_variables
            .iter()
            .any(|variable| std::env::var(variable).is_ok())
        {
            return Err(
                "UCR_SFU_NODE_BIND is required when SFU node TLS configuration is present"
                    .to_owned(),
            );
        }
        return Ok(None);
    };

    let bind = bind
        .parse::<SocketAddr>()
        .map_err(|error| format!("invalid UCR_SFU_NODE_BIND address: {error}"))?;
    let certificate_path = std::env::var("UCR_SFU_NODE_CERT_FILE")
        .map_err(|_| "UCR_SFU_NODE_CERT_FILE is required with UCR_SFU_NODE_BIND".to_owned())?;
    let private_key_path = std::env::var("UCR_SFU_NODE_KEY_FILE")
        .map_err(|_| "UCR_SFU_NODE_KEY_FILE is required with UCR_SFU_NODE_BIND".to_owned())?;
    let client_ca_path = std::env::var("UCR_SFU_NODE_CLIENT_CA_FILE")
        .map_err(|_| "UCR_SFU_NODE_CLIENT_CA_FILE is required with UCR_SFU_NODE_BIND".to_owned())?;
    let previous_certificate_path = std::env::var("UCR_SFU_NODE_PREVIOUS_CERT_FILE").ok();
    let previous_private_key_path = std::env::var("UCR_SFU_NODE_PREVIOUS_KEY_FILE").ok();
    let previous_client_ca_path = std::env::var("UCR_SFU_NODE_PREVIOUS_CLIENT_CA_FILE").ok();
    let certificate_secret_id = std::env::var("UCR_SFU_NODE_CERT_SECRET_ID")
        .unwrap_or_else(|_| "sfu-node-certificate".to_owned());
    let private_key_secret_id = std::env::var("UCR_SFU_NODE_KEY_SECRET_ID")
        .unwrap_or_else(|_| "sfu-node-private-key".to_owned());

    let provider = Arc::new(ReloadingFileTlsSecretProvider::new(
        certificate_path,
        private_key_path,
        previous_certificate_path,
        previous_private_key_path,
        &certificate_secret_id,
        &private_key_secret_id,
    )?);
    let certificate_handle = provider.certificate_handle();
    let private_key_handle = provider.private_key_handle();
    let client_ca_pem = read_sfu_ca_file(&client_ca_path, "SFU node client CA")?;
    let previous_client_ca_pem = previous_client_ca_path
        .as_deref()
        .map(|path| read_sfu_ca_file(path, "SFU node previous client CA"))
        .transpose()?;
    let provider: Arc<dyn SecretProvider> = provider;
    SfuNodeMediaRuntimeConfig::new(
        bind,
        provider,
        certificate_handle,
        private_key_handle,
        client_ca_pem,
        previous_client_ca_pem,
    )
    .map(Some)
}

fn read_sfu_ca_file(path: &str, label: &str) -> Result<Vec<u8>, String> {
    let metadata =
        fs::symlink_metadata(path).map_err(|error| format!("inspect {label} file: {error}"))?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.len() == 0
        || metadata.len() > MAX_SECRET_BYTES as u64
    {
        return Err(format!(
            "{label} must be a non-empty bounded regular non-symlink file"
        ));
    }
    fs::read(path).map_err(|error| format!("read {label} file: {error}"))
}

fn sfu_placement_media_config_from_env() -> Result<Option<SfuPlacementMediaRuntimeConfig>, String> {
    let enabled = bool_env("UCR_SFU_PLACEMENT_MEDIA_ENABLED")?.unwrap_or(false);
    let dependent_variables = [
        "UCR_SFU_ROUTER_CLIENT_CERT_FILE",
        "UCR_SFU_ROUTER_CLIENT_KEY_FILE",
        "UCR_SFU_ROUTER_SERVER_CA_FILE",
        "UCR_SFU_ROUTER_PREVIOUS_CLIENT_CERT_FILE",
        "UCR_SFU_ROUTER_PREVIOUS_CLIENT_KEY_FILE",
        "UCR_SFU_ROUTER_PREVIOUS_SERVER_CA_FILE",
        "UCR_SFU_ROUTER_SERVER_NAME",
        "UCR_SFU_ROUTER_PREFERRED_REGION",
        "UCR_SFU_ROUTER_ALLOW_CROSS_REGION_FAILOVER",
    ];
    if !enabled {
        if dependent_variables
            .iter()
            .any(|variable| std::env::var(variable).is_ok())
        {
            return Err(
                "SFU router configuration requires UCR_SFU_PLACEMENT_MEDIA_ENABLED=true".to_owned(),
            );
        }
        return Ok(None);
    }

    let certificate_path = std::env::var("UCR_SFU_ROUTER_CLIENT_CERT_FILE").map_err(|_| {
        "UCR_SFU_ROUTER_CLIENT_CERT_FILE is required when placement media routing is enabled"
            .to_owned()
    })?;
    let private_key_path = std::env::var("UCR_SFU_ROUTER_CLIENT_KEY_FILE").map_err(|_| {
        "UCR_SFU_ROUTER_CLIENT_KEY_FILE is required when placement media routing is enabled"
            .to_owned()
    })?;
    let server_ca_path = std::env::var("UCR_SFU_ROUTER_SERVER_CA_FILE").map_err(|_| {
        "UCR_SFU_ROUTER_SERVER_CA_FILE is required when placement media routing is enabled"
            .to_owned()
    })?;
    let server_name = std::env::var("UCR_SFU_ROUTER_SERVER_NAME").map_err(|_| {
        "UCR_SFU_ROUTER_SERVER_NAME is required when placement media routing is enabled".to_owned()
    })?;
    let previous_certificate_path = std::env::var("UCR_SFU_ROUTER_PREVIOUS_CLIENT_CERT_FILE").ok();
    let previous_private_key_path = std::env::var("UCR_SFU_ROUTER_PREVIOUS_CLIENT_KEY_FILE").ok();
    let previous_server_ca_path = std::env::var("UCR_SFU_ROUTER_PREVIOUS_SERVER_CA_FILE").ok();
    let certificate_secret_id = std::env::var("UCR_SFU_ROUTER_CLIENT_CERT_SECRET_ID")
        .unwrap_or_else(|_| "sfu-router-client-certificate".to_owned());
    let private_key_secret_id = std::env::var("UCR_SFU_ROUTER_CLIENT_KEY_SECRET_ID")
        .unwrap_or_else(|_| "sfu-router-client-private-key".to_owned());

    let provider = Arc::new(ReloadingFileTlsSecretProvider::new(
        certificate_path,
        private_key_path,
        previous_certificate_path,
        previous_private_key_path,
        &certificate_secret_id,
        &private_key_secret_id,
    )?);
    let certificate_handle = provider.certificate_handle();
    let private_key_handle = provider.private_key_handle();
    let server_ca_pem = read_sfu_ca_file(&server_ca_path, "SFU router server CA")?;
    let previous_server_ca_pem = previous_server_ca_path
        .as_deref()
        .map(|path| read_sfu_ca_file(path, "SFU router previous server CA"))
        .transpose()?;
    let provider: Arc<dyn SecretProvider> = provider;
    let node_tls = SfuNodeMediaClientTlsConfig::new(
        provider,
        certificate_handle,
        private_key_handle,
        server_ca_pem,
        previous_server_ca_pem,
        server_name,
    )?;
    let policy = SfuPlacementRoutingPolicy::new(
        std::env::var("UCR_SFU_ROUTER_PREFERRED_REGION").ok(),
        bool_env("UCR_SFU_ROUTER_ALLOW_CROSS_REGION_FAILOVER")?.unwrap_or(false),
    )?;
    Ok(Some(SfuPlacementMediaRuntimeConfig::new(node_tls, policy)))
}

async fn serve_realtime_command(
    database: &PathBuf,
    bind: &str,
    operator_bind: &str,
    join_base_url: Option<String>,
) -> Result<(), String> {
    let bind: SocketAddr = bind
        .parse()
        .map_err(|error| format!("invalid --bind address: {error}"))?;
    let operator_bind: SocketAddr = operator_bind
        .parse()
        .map_err(|error| format!("invalid --operator-bind address: {error}"))?;
    let join_base_url =
        join_base_url.ok_or_else(|| "--join-base-url is required for serve-realtime".to_owned())?;
    let mut config = if let Some((provider, handle)) = secret_provider_from_env(
        "UCR_REALTIME_JOIN_SECRET_PROVIDER",
        "UCR_REALTIME_JOIN_SECRET_FILE",
        "UCR_REALTIME_JOIN_SECRET_ID",
        "realtime-join-signing",
        SecretPurpose::JoinSigning,
    )? {
        RealtimeRuntimeConfig::with_join_secret_provider(join_base_url, provider, handle)?
    } else {
        let key_hex =
            Zeroizing::new(std::env::var("UCR_REALTIME_JOIN_KEY_HEX").map_err(|_| {
                "UCR_REALTIME_JOIN_KEY_HEX is required for serve-realtime".to_owned()
            })?);
        RealtimeRuntimeConfig::new(join_base_url, decode_key_hex(&key_hex)?)?
    };
    let turn_ttl_seconds = std::env::var("UCR_WEBRTC_TURN_TTL_SECONDS")
        .ok()
        .map(|value| {
            value
                .parse::<u32>()
                .map_err(|_| "UCR_WEBRTC_TURN_TTL_SECONDS must be an unsigned integer".to_owned())
        })
        .transpose()?
        .unwrap_or(300);
    let stun_urls = csv_env("UCR_WEBRTC_STUN_URLS");
    let turn_urls = csv_env("UCR_WEBRTC_TURN_URLS");
    let relay_only = bool_env("UCR_WEBRTC_RELAY_ONLY")?.unwrap_or(false);
    config = if let Some((provider, handle)) = secret_provider_from_env(
        "UCR_WEBRTC_TURN_SECRET_PROVIDER",
        "UCR_WEBRTC_TURN_SECRET_FILE",
        "UCR_WEBRTC_TURN_SECRET_ID",
        "webrtc-turn-root",
        SecretPurpose::TurnCredentials,
    )? {
        config.with_webrtc_ice_secret_provider(
            stun_urls,
            turn_urls,
            provider,
            handle,
            turn_ttl_seconds,
            relay_only,
        )?
    } else {
        let turn_rest_secret = std::env::var("UCR_WEBRTC_TURN_SECRET_HEX")
            .ok()
            .map(|value| decode_key_hex_named(&value, "UCR_WEBRTC_TURN_SECRET_HEX"))
            .transpose()?;
        config.with_webrtc_ice(
            stun_urls,
            turn_urls,
            turn_rest_secret,
            turn_ttl_seconds,
            relay_only,
        )?
    };
    config = config.with_browser_realtime_gateway(
        bool_env("UCR_BROWSER_REALTIME_GATEWAY_ENABLED")?.unwrap_or(false),
    );
    config = config.with_sfu_placement_lifecycle(
        bool_env("UCR_SFU_PLACEMENT_LIFECYCLE_ENABLED")?.unwrap_or(false),
    );
    if let Some(sfu_node_media) = sfu_node_media_config_from_env()? {
        config = config.with_sfu_node_media(sfu_node_media);
    }
    if let Some(sfu_placement_media) = sfu_placement_media_config_from_env()? {
        config = config.with_sfu_placement_media(sfu_placement_media);
    }
    let recording = recording_provider_from_env()?;
    let machine_bearer = machine_bearer_config_from_env()?;
    let runtime = Arc::new(ProductionRuntime::open_existing(database)?);
    serve_realtime_with_optional_recording_provider(
        runtime,
        bind,
        operator_bind,
        config,
        machine_bearer,
        recording,
    )
    .await
}

fn dispatch_webhook_once(
    database: &PathBuf,
    tenant_id: Option<String>,
    namespace_id: Option<&str>,
    subscription_id: Option<String>,
) -> Result<(), String> {
    let tenant_id =
        tenant_id.ok_or_else(|| "--tenant-id is required for dispatch-webhook-once".to_owned())?;
    let subscription_id = subscription_id
        .ok_or_else(|| "--subscription-id is required for dispatch-webhook-once".to_owned())?;
    let runtime = ProductionRuntime::open_existing(database)?;
    let outcome = if let Some((provider, handle)) = secret_provider_from_env(
        "UCR_WEBHOOK_SECRET_PROVIDER",
        "UCR_WEBHOOK_SIGNING_SECRET_FILE",
        "UCR_WEBHOOK_SIGNING_SECRET_ID",
        "webhook-signing",
        SecretPurpose::WebhookSigning,
    )? {
        runtime.dispatch_webhook_once_with_secret_provider(
            &tenant_id,
            namespace_id,
            &subscription_id,
            provider,
            handle,
        )?
    } else {
        let key_hex =
            Zeroizing::new(std::env::var("UCR_WEBHOOK_SIGNING_KEY_HEX").map_err(|_| {
                "UCR_WEBHOOK_SIGNING_KEY_HEX is required for dispatch-webhook-once".to_owned()
            })?);
        runtime.dispatch_webhook_once(
            &tenant_id,
            namespace_id,
            &subscription_id,
            decode_key_hex_named(&key_hex, "UCR_WEBHOOK_SIGNING_KEY_HEX")?,
        )?
    };
    match outcome {
        WebhookDispatchOutcome::Idle => println!("UCR_WEBHOOK_DISPATCH outcome=idle"),
        WebhookDispatchOutcome::RetryAfter { retry_after_ms } => {
            println!("UCR_WEBHOOK_DISPATCH outcome=retry_after retry_after_ms={retry_after_ms}");
        }
        WebhookDispatchOutcome::Delivered => {
            println!("UCR_WEBHOOK_DISPATCH outcome=delivered");
        }
        WebhookDispatchOutcome::RetryScheduled => {
            println!("UCR_WEBHOOK_DISPATCH outcome=retry_scheduled");
        }
        WebhookDispatchOutcome::DeadLettered => {
            println!("UCR_WEBHOOK_DISPATCH outcome=dead_lettered");
        }
    }
    Ok(())
}

fn bridge_worker_target(
    tenant_id: Option<String>,
    namespace_id: Option<&str>,
) -> Result<(ucr_model::TenantScope, ucr_model::IntegrationId), String> {
    use ucr_model::{IntegrationId, NamespaceId, TenantId, TenantScope};
    fn opaque(value: String) -> Result<OpaqueId, String> {
        OpaqueId::new(value).map_err(|_| "invalid bridge identifier".to_owned())
    }
    let scope = TenantScope {
        tenant_id: TenantId::from_opaque(opaque(
            tenant_id.ok_or_else(|| "--tenant-id is required".to_owned())?,
        )?),
        namespace_id: namespace_id
            .map(|value| opaque(value.to_owned()).map(NamespaceId::from_opaque))
            .transpose()?,
    };
    let integration = IntegrationId::from_opaque(opaque(
        std::env::var("UCR_BRIDGE_INTEGRATION_ID")
            .map_err(|_| "UCR_BRIDGE_INTEGRATION_ID is required".to_owned())?,
    )?);
    Ok((scope, integration))
}

async fn run_bridge_worker(
    database: &PathBuf,
    tenant_id: Option<String>,
    namespace_id: Option<&str>,
) -> Result<(), String> {
    use ucr_model::{PrincipalId, PrincipalKind, PrincipalRef, ScopedPrincipal};
    fn required(name: &str) -> Result<String, String> {
        std::env::var(name).map_err(|_| format!("{name} is required"))
    }
    let (scope, integration) = bridge_worker_target(tenant_id, namespace_id)?;
    let poller = ScopedPrincipal {
        scope,
        principal: PrincipalRef {
            principal_id: PrincipalId::from_opaque(
                OpaqueId::new(required("UCR_BRIDGE_POLLER_ID")?)
                    .map_err(|_| "invalid bridge identifier".to_owned())?,
            ),
            kind: PrincipalKind::ServiceAccount,
        },
    };
    let namespace = required("UCR_BRIDGE_EXTERNAL_NAMESPACE")?;
    let provider = bridge_provider_from_env()?;
    let runtime = Arc::new(ProductionRuntime::open_existing(database)?);
    let provider: Arc<dyn ucr_bridge::BridgeProvider> = Arc::from(provider);
    println!("UCR_BRIDGE_WORKER_READY");
    let shutdown = tokio::signal::ctrl_c();
    tokio::pin!(shutdown);
    let mut retry_delay = Duration::from_secs(2);
    let mut halted_delay = Duration::from_mins(1);
    let runtime_status = Arc::clone(&runtime);
    let status_scope = poller.scope.clone();
    let status_integration = integration.clone();
    loop {
        let runtime = Arc::clone(&runtime);
        let provider = Arc::clone(&provider);
        let poller = poller.clone();
        let integration = integration.clone();
        let namespace = namespace.clone();
        let mut attempt = tokio::task::spawn_blocking(move || {
            runtime.dispatch_bridge_ingress_once(
                &poller,
                &integration,
                provider.as_ref(),
                &namespace,
            )
        });
        let result = tokio::select! {
            result = &mut attempt => result,
            signal = &mut shutdown => {
                signal.map_err(|error| format!("bridge worker shutdown signal: {error}"))?;
                let _ = attempt.await.map_err(|_| "bridge worker task failed".to_owned())??;
                println!("UCR_BRIDGE_WORKER_STOPPED");
                return Ok(());
            }
        };
        let outcome = result.map_err(|_| "bridge worker task failed".to_owned())??;
        let mut delay = bridge_retry_delay(outcome, &mut retry_delay);
        if outcome.is_none()
            && runtime_status
                .bridge_ingress_halt_for(&status_scope, &status_integration)?
                .is_some()
        {
            delay = halted_delay;
            eprintln!("UCR_BRIDGE_INGRESS_HALTED recheck_ms={}", delay.as_millis());
            halted_delay = (halted_delay * 2).min(BRIDGE_HALTED_RETRY_CAP);
        } else {
            halted_delay = Duration::from_mins(1);
        }
        tokio::select! {
            signal = &mut shutdown => {
                signal.map_err(|error| format!("bridge worker shutdown signal: {error}"))?;
                println!("UCR_BRIDGE_WORKER_STOPPED");
                return Ok(());
            }
            () = tokio::time::sleep(delay) => {}
        }
    }
}

/// Status API for one integration: lease plus an operator-visible halt with
/// a clear reason and the exact command that resumes it.
fn bridge_worker_status_json(
    lease_active: bool,
    halt: Option<ucr_model::BridgeIngressHalt>,
) -> String {
    match halt {
        None => format!(
            "{{\"bridge_ingress_lease_active\":{lease_active},\"ingress_state\":\"running\"}}"
        ),
        Some(halt) => {
            let reason = match halt.reason {
                ucr_model::BridgeIngressHaltReason::HistoryGapRequiresAcknowledgement => {
                    "history_gap_requires_ack"
                }
            };
            format!(
                "{{\"bridge_ingress_lease_active\":{lease_active},\"ingress_state\":\"halted\",\"halt_reason\":\"{reason}\",\"halted_since_unix_ms\":{},\"resume_with\":\"acknowledge-bridge-history-gap\"}}",
                halt.since_unix_ms
            )
        }
    }
}

fn acknowledge_bridge_history_gap(
    database: &PathBuf,
    tenant_id: Option<String>,
    namespace_id: Option<&str>,
) -> Result<(), String> {
    use ucr_model::{PrincipalId, PrincipalKind, PrincipalRef, ScopedPrincipal};
    let (scope, integration) = bridge_worker_target(tenant_id, namespace_id)?;
    let operator_id = std::env::var("UCR_BRIDGE_OPERATOR_ID")
        .map_err(|_| "UCR_BRIDGE_OPERATOR_ID is required".to_owned())?;
    let operator = ScopedPrincipal {
        scope,
        principal: PrincipalRef {
            principal_id: PrincipalId::from_opaque(
                OpaqueId::new(operator_id).map_err(|_| "invalid bridge identifier".to_owned())?,
            ),
            kind: PrincipalKind::ServiceAccount,
        },
    };
    let provider = bridge_provider_from_env()?;
    let runtime = ProductionRuntime::open_existing(database)?;
    runtime.acknowledge_bridge_history_gap(&operator, &integration, provider.as_ref())?;
    println!("UCR_BRIDGE_HISTORY_GAP_ACKNOWLEDGED");
    Ok(())
}

/// Halted ingress (history gap awaiting an operator) is re-checked slowly
/// with bounded backoff up to 5 minutes instead of the 1 minute transient cap.
const BRIDGE_HALTED_RETRY_CAP: Duration = Duration::from_mins(5);

fn bridge_retry_delay(outcome: Option<usize>, retry_delay: &mut Duration) -> Duration {
    if let Some(count) = outcome {
        if count > 0 {
            println!("UCR_BRIDGE_INGRESS accepted={count}");
        }
        *retry_delay = Duration::from_secs(2);
        return *retry_delay;
    }
    let delay = *retry_delay;
    eprintln!("UCR_BRIDGE_INGRESS_RETRY delay_ms={}", delay.as_millis());
    *retry_delay = (delay * 2).min(Duration::from_mins(1));
    delay
}

fn bridge_provider_from_env() -> Result<Box<dyn ucr_bridge::BridgeProvider>, String> {
    fn required(name: &str) -> Result<String, String> {
        std::env::var(name).map_err(|_| format!("{name} is required"))
    }
    let token_path = required("UCR_BRIDGE_TOKEN_FILE")?;
    let token = Zeroizing::new(
        fs::read_to_string(token_path).map_err(|_| "read bridge token file".to_owned())?,
    );
    let provider: Box<dyn ucr_bridge::BridgeProvider> =
        match required("UCR_BRIDGE_PROVIDER")?.as_str() {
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

async fn run_webhook_worker(database: &PathBuf) -> Result<(), String> {
    let poll_interval = std::env::var("UCR_WEBHOOK_POLL_INTERVAL_MS")
        .ok()
        .map(|value| {
            value
                .parse::<u64>()
                .map(Duration::from_millis)
                .map_err(|_| "UCR_WEBHOOK_POLL_INTERVAL_MS must be an unsigned integer".to_owned())
        })
        .transpose()?
        .unwrap_or(DEFAULT_WEBHOOK_WORKER_POLL_INTERVAL);
    let runtime = Arc::new(ProductionRuntime::open_existing(database)?);
    if let Some((provider, handle)) = secret_provider_from_env(
        "UCR_WEBHOOK_SECRET_PROVIDER",
        "UCR_WEBHOOK_SIGNING_SECRET_FILE",
        "UCR_WEBHOOK_SIGNING_SECRET_ID",
        "webhook-signing",
        SecretPurpose::WebhookSigning,
    )? {
        runtime
            .run_webhook_worker_with_secret_provider(provider, handle, poll_interval)
            .await
    } else {
        let key_hex =
            Zeroizing::new(std::env::var("UCR_WEBHOOK_SIGNING_KEY_HEX").map_err(|_| {
                "UCR_WEBHOOK_SIGNING_KEY_HEX is required for run-webhook-worker".to_owned()
            })?);
        runtime
            .run_webhook_worker(
                decode_key_hex_named(&key_hex, "UCR_WEBHOOK_SIGNING_KEY_HEX")?,
                poll_interval,
            )
            .await
    }
}

async fn run_recording_retention_worker(database: &PathBuf) -> Result<(), String> {
    let poll_interval = std::env::var("UCR_RECORDING_RETENTION_POLL_INTERVAL_MS")
        .ok()
        .map(|value| {
            value
                .parse::<u64>()
                .map(Duration::from_millis)
                .map_err(|_| {
                    "UCR_RECORDING_RETENTION_POLL_INTERVAL_MS must be an unsigned integer"
                        .to_owned()
                })
        })
        .transpose()?
        .unwrap_or(DEFAULT_RECORDING_RETENTION_POLL_INTERVAL);
    Arc::new(ProductionRuntime::open_existing(database)?)
        .run_recording_retention_worker(poll_interval)
        .await
}

fn csv_env(variable: &str) -> Vec<String> {
    std::env::var(variable)
        .ok()
        .into_iter()
        .flat_map(|value| {
            value
                .split(',')
                .map(str::trim)
                .filter(|entry| !entry.is_empty())
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .collect()
}

fn bool_env(variable: &str) -> Result<Option<bool>, String> {
    let Ok(value) = std::env::var(variable) else {
        return Ok(None);
    };
    match value.as_str() {
        "1" | "true" | "TRUE" => Ok(Some(true)),
        "0" | "false" | "FALSE" => Ok(Some(false)),
        _ => Err(format!("{variable} must be true/false or 1/0")),
    }
}

fn decode_key_hex(value: &str) -> Result<[u8; 32], String> {
    decode_key_hex_named(value, "UCR_REALTIME_JOIN_KEY_HEX")
}

fn decode_key_hex_named(value: &str, variable: &str) -> Result<[u8; 32], String> {
    if value.len() != 64 {
        return Err(format!(
            "{variable} must contain exactly 64 hexadecimal characters"
        ));
    }
    let mut output = [0_u8; 32];
    let bytes = value.as_bytes();
    for index in 0..32 {
        let high = hex_nibble(bytes[index * 2])?;
        let low = hex_nibble(bytes[index * 2 + 1])?;
        output[index] = (high << 4) | low;
    }
    Ok(output)
}

fn hex_nibble(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err("key contains a non-hexadecimal character".to_owned()),
    }
}

fn usage() -> String {
    "usage: ucr-runtime <init|check|metrics|serve|serve-auth|serve-realtime|dispatch-webhook-once|run-webhook-worker|check-bridge-worker|run-bridge-worker|acknowledge-bridge-history-gap|run-recording-retention-worker> --database PATH [--bind ADDR] [--operator-bind LOOPBACK_ADDR] [...] | ucr-runtime reconcile-turn-secrets --turn-database PATH --turn-realm REALM --exclusive-turn-realm"
        .to_owned()
}
