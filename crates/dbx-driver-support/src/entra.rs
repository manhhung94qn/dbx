//! Shared Microsoft Entra ID (Azure AD) authentication for SQL Server and PostgreSQL.
//!
//! Supports:
//! - `ActiveDirectoryInteractive`: OAuth2 Authorization Code + PKCE in the system browser
//!   (via injected desktop opener or fallback `open::that_detached`), with optional saved
//!   account lookup and automatic refresh-token renewal.
//! - `ActiveDirectoryDefault`: Azure CLI (`az account get-access-token`) falling back to
//!   Azure Developer CLI (`azd auth token`).
//! - `ActiveDirectoryDeviceCode`: OAuth2 Device Authorization Grant (RFC 8628) through the
//!   Microsoft Account Manager.
//! - `ActiveDirectoryServicePrincipal`: OAuth2 Client Credentials grant using either a saved
//!   Service Principal account or inline `clientId` + `tenantId` + client secret.
//!
//! Also provides a shared [`EntraAccountVault`] (backed by an optional encrypted persistence
//! callback) so users can sign in once in the Microsoft Account Manager (similar to Azure Data
//! Studio), discover their accessible Azure tenants, and reuse sessions across both Azure SQL
//! Database and Azure Database for PostgreSQL connections.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::Mutex;

/// Public client ID of the Microsoft JDBC driver (`JDBC_FEDAUTH_CLIENT_ID` in mssql-jdbc).
pub const SQL_JDBC_PUBLIC_CLIENT_ID: &str = "7f98cb04-cd1e-40df-9140-3bf7e2cea4db";
/// Microsoft Azure CLI first-party public client ID. Pre-authorized for Azure SQL,
/// Azure Database for PostgreSQL (`ossrdbms-aad`), and Azure Resource Manager (`management.azure.com`),
/// with `http://localhost` loopback redirect URIs registered.
pub const AZURE_CLI_PUBLIC_CLIENT_ID: &str = "04b07795-8ddb-461a-bbee-02f9e1bf7b46";

pub const DEFAULT_AUTHORITY_TENANT: &str = "organizations";
const ENTRA_LOGIN_BASE: &str = "https://login.microsoftonline.com";
const ARM_TENANTS_URL: &str = "https://management.azure.com/tenants?api-version=2022-12-01";

/// Refresh a cached access token this long before it expires so connections never present a stale token.
pub const REFRESH_MARGIN: Duration = Duration::from_secs(5 * 60);
/// How long to wait for the user to finish signing in to the browser.
pub const SIGN_IN_WAIT: Duration = Duration::from_secs(180);
const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(30);

pub type EntraBrowserOpener = Arc<dyn Fn(&str) -> Result<(), String> + Send + Sync>;

pub type EntraVaultPersistFn =
    Arc<dyn Fn(String) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send>> + Send + Sync>;

/// Target Azure resource audience for Microsoft Entra access tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntraResource {
    /// Azure SQL Database, Azure SQL Managed Instance, and Azure Synapse Analytics.
    AzureSql,
    /// Azure Database for PostgreSQL (Flexible Server / Single Server).
    AzurePostgres,
    /// Azure Cache for Redis and Azure Managed Redis.
    AzureRedis,
    /// Azure Resource Manager (used to enumerate accessible tenants).
    AzureManagement,
}

impl EntraResource {
    pub fn resource_uri(self) -> &'static str {
        match self {
            Self::AzureSql => "https://database.windows.net/",
            Self::AzurePostgres => "https://ossrdbms-aad.database.windows.net",
            Self::AzureRedis => "https://redis.azure.com",
            Self::AzureManagement => "https://management.azure.com/",
        }
    }

    /// OAuth2 v2 `.default` scope string.
    /// Note: Azure SQL keeps its trailing slash before `.default` (`https://database.windows.net//.default`).
    pub fn default_scope(self) -> &'static str {
        match self {
            Self::AzureSql => "https://database.windows.net//.default",
            Self::AzurePostgres => "https://ossrdbms-aad.database.windows.net/.default",
            Self::AzureRedis => "https://redis.azure.com/.default",
            Self::AzureManagement => "https://management.azure.com/.default",
        }
    }

    pub fn interactive_scope(self) -> String {
        format!("{} offline_access openid profile", self.default_scope())
    }

    pub fn default_public_client_id(self) -> &'static str {
        match self {
            Self::AzureSql => SQL_JDBC_PUBLIC_CLIENT_ID,
            Self::AzurePostgres | Self::AzureRedis | Self::AzureManagement => AZURE_CLI_PUBLIC_CLIENT_ID,
        }
    }
}

/// Microsoft Entra sign-in method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum EntraAuthMode {
    /// Token from signed-in `az` or `azd` CLI.
    Default,
    /// Browser sign-in (Authorization Code + PKCE) or saved interactive account.
    Interactive,
    /// Saved device-code account (or interactive account with refresh token).
    DeviceCode,
    /// OAuth2 client credentials grant (`tenantId`, `clientId`, `clientSecret`).
    ServicePrincipal,
}

impl EntraAuthMode {
    pub fn parse_param(raw: &str) -> Result<Option<Self>, String> {
        let normalized: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
        if normalized.eq_ignore_ascii_case("ActiveDirectoryDefault") || normalized.eq_ignore_ascii_case("EntraDefault")
        {
            return Ok(Some(Self::Default));
        }
        if normalized.eq_ignore_ascii_case("ActiveDirectoryInteractive")
            || normalized.eq_ignore_ascii_case("EntraInteractive")
        {
            return Ok(Some(Self::Interactive));
        }
        if normalized.eq_ignore_ascii_case("ActiveDirectoryDeviceCode")
            || normalized.eq_ignore_ascii_case("EntraDeviceCode")
        {
            return Ok(Some(Self::DeviceCode));
        }
        if normalized.eq_ignore_ascii_case("ActiveDirectoryServicePrincipal")
            || normalized.eq_ignore_ascii_case("EntraServicePrincipal")
        {
            return Ok(Some(Self::ServicePrincipal));
        }
        if normalized.eq_ignore_ascii_case("SqlPassword") || normalized.eq_ignore_ascii_case("Password") {
            return Ok(None);
        }
        Err(format!(
            "Unsupported Microsoft Entra authentication `{raw}`: expected SqlPassword, ActiveDirectoryInteractive, ActiveDirectoryDefault, ActiveDirectoryDeviceCode, or ActiveDirectoryServicePrincipal"
        ))
    }
}

/// Per-connection Microsoft Entra configuration parsed from connection URL parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntraConnectionOptions {
    pub mode: EntraAuthMode,
    pub tenant_id: Option<String>,
    pub account_id: Option<String>,
    pub client_id: Option<String>,
}

/// Runtime dependencies supplied by the host (desktop app / web server / CLI) for Entra auth.
#[derive(Clone, Default)]
pub struct EntraRuntimeContext {
    pub browser_opener: Option<EntraBrowserOpener>,
    pub vault: Option<Arc<EntraAccountVault>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedToken {
    pub token: String,
    pub expires_at: SystemTime,
}

pub fn is_fresh(token: &CachedToken, now: SystemTime) -> bool {
    token.expires_at.duration_since(now).is_ok_and(|left| left > REFRESH_MARGIN)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntraTenant {
    pub tenant_id: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_domain: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum EntraAccountKind {
    Interactive,
    DeviceCode,
    ServicePrincipal,
}

/// Public representation of a saved Microsoft account (contains no secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntraAccountPublic {
    pub id: String,
    pub kind: EntraAccountKind,
    pub username: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home_tenant_id: Option<String>,
    #[serde(default)]
    pub tenants: Vec<EntraTenant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// Internal persisted record including encrypted secret material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntraAccountRecord {
    pub public: EntraAccountPublic,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntraDeviceCodeStart {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub expires_in_secs: u64,
    pub interval_secs: u64,
    pub message: String,
    pub tenant_id: String,
    pub client_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntraDeviceCodePollResult {
    /// One of `"pending"`, `"slow_down"`, `"authorized"`, `"expired"`, `"error"`.
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<EntraAccountPublic>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl AcquiredEntraToken {
    fn new(access_token: String, account_username: Option<String>) -> Self {
        let account_oid = jwt_object_id(&access_token);
        let account_username = account_username.or_else(|| jwt_username(&access_token));
        Self { access_token, account_username, account_oid }
    }
}

#[derive(Debug, Clone)]
pub struct AcquiredEntraToken {
    pub access_token: String,
    pub account_username: Option<String>,
    /// Microsoft Entra Object ID (`oid`) extracted from the JWT access token claims.
    /// Used as the ACL username for Azure Cache for Redis / Azure Managed Redis.
    pub account_oid: Option<String>,
}

/// Parses Microsoft Entra options from standard query-style `url_params` (`&` or `;` separated).
pub fn parse_entra_options_from_url_params(url_params: Option<&str>) -> Result<Option<EntraConnectionOptions>, String> {
    let mut auth_raw: Option<String> = None;
    let mut tenant_id: Option<String> = None;
    let mut account_id: Option<String> = None;
    let mut client_id: Option<String> = None;

    let source = url_params.unwrap_or("").trim().trim_start_matches('?');
    for part in source.split(['&', ';']) {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((raw_key, raw_value)) = trimmed.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        let value = raw_value.trim();
        let decoded_value = reqwest::Url::parse(&format!("http://localhost/?v={value}"))
            .ok()
            .and_then(|u| u.query_pairs().next().map(|(_, v)| v.into_owned()))
            .unwrap_or_else(|| value.to_owned());
        let decoded_value = decoded_value.trim().to_owned();
        if key.eq_ignore_ascii_case("authentication") || key.eq_ignore_ascii_case("entraAuth") {
            auth_raw = Some(decoded_value);
        } else if key.eq_ignore_ascii_case("tenantId") || key.eq_ignore_ascii_case("entraTenantId") {
            if !decoded_value.is_empty() {
                tenant_id = Some(decoded_value);
            }
        } else if key.eq_ignore_ascii_case("entraAccountId") {
            if !decoded_value.is_empty() {
                account_id = Some(decoded_value);
            }
        } else if key.eq_ignore_ascii_case("entraClientId") || key.eq_ignore_ascii_case("clientId") {
            if !decoded_value.is_empty() {
                client_id = Some(decoded_value);
            }
        }
    }

    let Some(raw) = auth_raw.filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    let Some(mode) = EntraAuthMode::parse_param(&raw)? else {
        return Ok(None);
    };
    Ok(Some(EntraConnectionOptions { mode, tenant_id, account_id, client_id }))
}

/// Extracts the `oid` (Object ID) claim from an Entra JWT access token.
pub fn jwt_object_id(jwt: &str) -> Option<String> {
    decode_jwt_claims(jwt)?
        .get("oid")?
        .as_str()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

/// Extracts the `upn` / `preferred_username` claim from an Entra JWT access token.
pub fn jwt_username(jwt: &str) -> Option<String> {
    let claims = decode_jwt_claims(jwt)?;
    account_from_claims(&claims)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TokenSession {
    access: CachedToken,
    refresh_token: Option<String>,
    account: Option<String>,
    display_name: Option<String>,
    tenant_id: Option<String>,
}

#[derive(Default)]
struct VaultState {
    records: Vec<EntraAccountRecord>,
    /// Keyed by `(account_or_user_key, tenant, scope)` so each account/tenant/resource is isolated.
    token_cache: HashMap<(String, String, String), CachedToken>,
    /// Ephemeral in-memory interactive sessions for connections not linked to a saved account.
    ephemeral_sessions: BTreeMap<String, TokenSession>,
}

/// Process-wide vault for saved Microsoft Entra accounts and cached access tokens.
pub struct EntraAccountVault {
    state: Mutex<VaultState>,
    persist: Option<EntraVaultPersistFn>,
}

impl EntraAccountVault {
    pub fn new(initial_records: Vec<EntraAccountRecord>, persist: Option<EntraVaultPersistFn>) -> Self {
        Self { state: Mutex::new(VaultState { records: initial_records, ..Default::default() }), persist }
    }

    pub fn from_serialized(json: Option<&str>, persist: Option<EntraVaultPersistFn>) -> Self {
        let records = json
            .filter(|text| !text.trim().is_empty())
            .and_then(|text| match serde_json::from_str::<Vec<EntraAccountRecord>>(text) {
                Ok(records) => Some(records),
                Err(error) => {
                    log::warn!("Failed to parse persisted Microsoft Entra accounts: {error}");
                    None
                }
            })
            .unwrap_or_default();
        Self::new(records, persist)
    }

    async fn save_records(&self, records: &[EntraAccountRecord]) -> Result<(), String> {
        let Some(persist) = self.persist.as_ref() else {
            return Ok(());
        };
        let serialized = serde_json::to_string(records)
            .map_err(|error| format!("Failed to serialize Microsoft Entra accounts: {error}"))?;
        persist(serialized).await
    }

    pub async fn list_accounts(&self) -> Vec<EntraAccountPublic> {
        let state = self.state.lock().await;
        state.records.iter().map(|record| record.public.clone()).collect()
    }

    pub async fn get_account(&self, account_id: &str) -> Option<EntraAccountRecord> {
        let state = self.state.lock().await;
        state.records.iter().find(|record| record.public.id == account_id).cloned()
    }

    pub async fn find_account_by_username(&self, username: &str) -> Option<EntraAccountRecord> {
        let trimmed = username.trim();
        if trimmed.is_empty() {
            return None;
        }
        let state = self.state.lock().await;
        state
            .records
            .iter()
            .find(|record| {
                record.public.kind != EntraAccountKind::ServicePrincipal
                    && record.public.username.eq_ignore_ascii_case(trimmed)
            })
            .cloned()
    }

    pub async fn upsert_account(&self, record: EntraAccountRecord) -> Result<EntraAccountPublic, String> {
        let (public, snapshot) = {
            let mut state = self.state.lock().await;
            if let Some(existing) = state.records.iter_mut().find(|item| {
                item.public.id == record.public.id
                    || (item.public.kind != EntraAccountKind::ServicePrincipal
                        && record.public.kind != EntraAccountKind::ServicePrincipal
                        && item.public.username.eq_ignore_ascii_case(&record.public.username)
                        && item.public.client_id == record.public.client_id)
            }) {
                let preserved_id = existing.public.id.clone();
                let preserved_created = existing.public.created_at.clone();
                let mut updated = record;
                updated.public.id = preserved_id;
                updated.public.created_at = preserved_created;
                if updated.refresh_token.is_none() {
                    updated.refresh_token = existing.refresh_token.clone();
                }
                if updated.client_secret.is_none() {
                    updated.client_secret = existing.client_secret.clone();
                }
                if updated.public.tenants.is_empty() && !existing.public.tenants.is_empty() {
                    updated.public.tenants = existing.public.tenants.clone();
                }
                *existing = updated.clone();
                (updated.public, state.records.clone())
            } else {
                let public = record.public.clone();
                state.records.push(record);
                (public, state.records.clone())
            }
        };
        self.save_records(&snapshot).await?;
        Ok(public)
    }

    pub async fn update_refresh_token(&self, account_id: &str, refresh_token: String) {
        let snapshot = {
            let mut state = self.state.lock().await;
            let Some(record) = state.records.iter_mut().find(|item| item.public.id == account_id) else {
                return;
            };
            record.refresh_token = Some(refresh_token);
            record.public.updated_at = now_rfc3339();
            state.records.clone()
        };
        if let Err(error) = self.save_records(&snapshot).await {
            log::warn!("Failed to persist rotated Microsoft Entra refresh token: {error}");
        }
    }

    pub async fn update_tenants(&self, account_id: &str, tenants: Vec<EntraTenant>) -> Result<EntraAccountPublic, String> {
        let (public, snapshot) = {
            let mut state = self.state.lock().await;
            let record = state
                .records
                .iter_mut()
                .find(|item| item.public.id == account_id)
                .ok_or_else(|| format!("Microsoft account `{account_id}` was not found."))?;
            record.public.tenants = tenants;
            record.public.updated_at = now_rfc3339();
            (record.public.clone(), state.records.clone())
        };
        self.save_records(&snapshot).await?;
        Ok(public)
    }

    pub async fn remove_account(&self, account_id: &str) -> Result<bool, String> {
        let (removed, snapshot) = {
            let mut state = self.state.lock().await;
            let before = state.records.len();
            state.records.retain(|item| item.public.id != account_id);
            state.token_cache.retain(|(key, _, _), _| key != account_id);
            (state.records.len() != before, state.records.clone())
        };
        if removed {
            self.save_records(&snapshot).await?;
        }
        Ok(removed)
    }

    async fn get_cached_token(&self, cache_key: &str, tenant: &str, scope: &str) -> Option<String> {
        let state = self.state.lock().await;
        let key = (cache_key.to_owned(), tenant.to_ascii_lowercase(), scope.to_owned());
        state.token_cache.get(&key).filter(|token| is_fresh(token, SystemTime::now())).map(|token| token.token.clone())
    }

    async fn put_cached_token(&self, cache_key: &str, tenant: &str, scope: &str, token: CachedToken) {
        let mut state = self.state.lock().await;
        let key = (cache_key.to_owned(), tenant.to_ascii_lowercase(), scope.to_owned());
        state.token_cache.insert(key, token);
    }

    async fn get_ephemeral_session(&self, key: &str) -> Option<TokenSession> {
        let state = self.state.lock().await;
        state.ephemeral_sessions.get(key).cloned()
    }

    async fn put_ephemeral_session(&self, key: String, session: TokenSession) {
        let mut state = self.state.lock().await;
        state.ephemeral_sessions.insert(key, session);
    }

    async fn remove_ephemeral_session(&self, key: &str) {
        let mut state = self.state.lock().await;
        state.ephemeral_sessions.remove(key);
    }
}

/// Global fallback vault used when a caller does not pass an explicit `EntraAccountVault`
/// (e.g., unit/live driver tests or standalone CLI).
fn fallback_vault() -> &'static Arc<EntraAccountVault> {
    static FALLBACK: std::sync::OnceLock<Arc<EntraAccountVault>> = std::sync::OnceLock::new();
    FALLBACK.get_or_init(|| Arc::new(EntraAccountVault::new(Vec::new(), None)))
}

fn effective_vault(ctx: &EntraRuntimeContext) -> Arc<EntraAccountVault> {
    ctx.vault.clone().unwrap_or_else(|| Arc::clone(fallback_vault()))
}

fn normalized_tenant(tenant_id: Option<&str>) -> String {
    tenant_id
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(DEFAULT_AUTHORITY_TENANT)
        .to_owned()
}

fn authority_base(tenant: &str) -> String {
    format!("{ENTRA_LOGIN_BASE}/{tenant}/oauth2/v2.0")
}

fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339()
}

fn open_system_browser(url: &str, opener: Option<&EntraBrowserOpener>) -> Result<(), String> {
    if let Some(opener) = opener {
        opener(url)
    } else {
        open::that_detached(url)
            .map_err(|error| format!("could not open the browser for Microsoft Entra sign-in: {error}"))
    }
}

/// Acquires an Entra access token for the given Azure resource and connection options.
pub async fn acquire_access_token(
    resource: EntraResource,
    options: &EntraConnectionOptions,
    username: &str,
    password: &str,
    timeout: Duration,
    ctx: &EntraRuntimeContext,
) -> Result<AcquiredEntraToken, String> {
    let mut acquired = match options.mode {
        EntraAuthMode::Default => {
            let token = entra_default_token(resource, options.tenant_id.as_deref(), timeout).await?;
            let account_username = non_empty_owned(username).or_else(|| jwt_username(&token));
            let account_oid = jwt_object_id(&token);
            AcquiredEntraToken { access_token: token, account_username, account_oid }
        }
        EntraAuthMode::Interactive => {
            acquire_interactive_token(resource, options, username, timeout, ctx).await?
        }
        EntraAuthMode::DeviceCode => {
            acquire_saved_account_token(resource, options, username, timeout, ctx).await?
        }
        EntraAuthMode::ServicePrincipal => {
            acquire_service_principal_token(resource, options, username, password, timeout, ctx).await?
        }
    };
    if acquired.account_oid.is_none() {
        acquired.account_oid = jwt_object_id(&acquired.access_token);
    }
    if acquired.account_username.is_none() {
        acquired.account_username = jwt_username(&acquired.access_token);
    }
    Ok(acquired)
}

/// Signs in interactively through the Microsoft Account Manager, discovers accessible Azure
/// tenants, and stores the account + refresh token in the vault.
pub async fn sign_in_account_interactive(
    vault: &EntraAccountVault,
    opener: Option<&EntraBrowserOpener>,
    tenant_id: Option<&str>,
    client_id: Option<&str>,
    login_hint: Option<&str>,
    timeout: Duration,
) -> Result<EntraAccountPublic, String> {
    let tenant = normalized_tenant(tenant_id);
    let effective_client_id = client_id
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(AZURE_CLI_PUBLIC_CLIENT_ID);
    let scope = EntraResource::AzureManagement.interactive_scope();
    let session = browser_sign_in(
        &tenant,
        effective_client_id,
        &scope,
        login_hint.unwrap_or(""),
        timeout.max(DEFAULT_HTTP_TIMEOUT),
        opener,
    )
    .await?;

    let tenants = fetch_tenants_with_token(&session.access.token, timeout.max(DEFAULT_HTTP_TIMEOUT))
        .await
        .unwrap_or_else(|error| {
            log::info!("Could not list Azure tenants after sign-in (continuing with home tenant): {error}");
            fallback_home_tenant(session.tenant_id.as_deref())
        });

    let username = session
        .account
        .clone()
        .ok_or_else(|| "Microsoft Entra sign-in succeeded, but the ID token did not identify the account.".to_owned())?;
    let display_name = session.display_name.clone().unwrap_or_else(|| username.clone());
    let now = now_rfc3339();
    let record = EntraAccountRecord {
        public: EntraAccountPublic {
            id: uuid::Uuid::new_v4().to_string(),
            kind: EntraAccountKind::Interactive,
            username,
            display_name,
            home_tenant_id: session.tenant_id.clone().or_else(|| tenant_id.map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned)),
            tenants,
            client_id: client_id.map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned),
            created_at: now.clone(),
            updated_at: now,
        },
        refresh_token: session.refresh_token,
        client_secret: None,
    };
    let public = vault.upsert_account(record).await?;
    vault
        .put_cached_token(&public.id, &tenant, EntraResource::AzureManagement.default_scope(), session.access)
        .await;
    Ok(public)
}

/// Starts an OAuth2 Device Code flow for signing in a Microsoft account.
pub async fn start_device_code_sign_in(
    tenant_id: Option<&str>,
    client_id: Option<&str>,
    timeout: Duration,
) -> Result<EntraDeviceCodeStart, String> {
    let tenant = normalized_tenant(tenant_id);
    let effective_client_id = client_id
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(AZURE_CLI_PUBLIC_CLIENT_ID);
    let scope = EntraResource::AzureManagement.interactive_scope();
    let form = [("client_id", effective_client_id), ("scope", scope.as_str())];
    let body: serde_json::Value = reqwest::Client::new()
        .post(format!("{}/devicecode", authority_base(&tenant)))
        .form(&form)
        .timeout(timeout.max(DEFAULT_HTTP_TIMEOUT))
        .send()
        .await
        .map_err(|error| format!("Microsoft Entra device code request failed: {error}"))?
        .json()
        .await
        .map_err(|error| format!("Unexpected Microsoft Entra device code response: {error}"))?;
    if let Some(error) = body.get("error_description").or_else(|| body.get("error")).and_then(serde_json::Value::as_str) {
        return Err(format!("Microsoft Entra device code failed: {}", error.lines().next().unwrap_or(error)));
    }
    let device_code = json_str(&body, "device_code")?;
    let user_code = json_str(&body, "user_code")?;
    let verification_uri = body
        .get("verification_uri")
        .or_else(|| body.get("verification_url"))
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.is_empty())
        .unwrap_or("https://microsoft.com/devicelogin")
        .to_owned();
    let expires_in_secs = body.get("expires_in").and_then(serde_json::Value::as_u64).unwrap_or(900);
    let interval_secs = body.get("interval").and_then(serde_json::Value::as_u64).unwrap_or(5).max(3);
    let message = body
        .get("message")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| format!("Open {verification_uri} and enter code {user_code} to sign in."));
    Ok(EntraDeviceCodeStart {
        device_code,
        user_code,
        verification_uri,
        expires_in_secs,
        interval_secs,
        message,
        tenant_id: tenant,
        client_id: effective_client_id.to_owned(),
    })
}

/// Polls Microsoft Entra once for completion of a Device Code sign-in.
pub async fn poll_device_code_sign_in(
    vault: &EntraAccountVault,
    tenant_id: &str,
    client_id: &str,
    device_code: &str,
    timeout: Duration,
) -> Result<EntraDeviceCodePollResult, String> {
    let tenant = normalized_tenant(Some(tenant_id));
    let effective_client_id = if client_id.trim().is_empty() { AZURE_CLI_PUBLIC_CLIENT_ID } else { client_id.trim() };
    let form = [
        ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
        ("client_id", effective_client_id),
        ("device_code", device_code),
    ];
    let body: serde_json::Value = reqwest::Client::new()
        .post(format!("{}/token", authority_base(&tenant)))
        .form(&form)
        .timeout(timeout.max(DEFAULT_HTTP_TIMEOUT))
        .send()
        .await
        .map_err(|error| format!("Microsoft Entra device code poll failed: {error}"))?
        .json()
        .await
        .map_err(|error| format!("Unexpected Microsoft Entra device code poll response: {error}"))?;

    if let Some(error_code) = body.get("error").and_then(serde_json::Value::as_str) {
        return match error_code {
            "authorization_pending" => Ok(EntraDeviceCodePollResult {
                status: "pending".into(),
                account: None,
                interval_secs: None,
                error: None,
            }),
            "slow_down" => Ok(EntraDeviceCodePollResult {
                status: "slow_down".into(),
                account: None,
                interval_secs: Some(10),
                error: None,
            }),
            "expired_token" => Ok(EntraDeviceCodePollResult {
                status: "expired".into(),
                account: None,
                interval_secs: None,
                error: Some("The device sign-in code expired. Start again to get a new code.".into()),
            }),
            _ => {
                let description = body
                    .get("error_description")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or(error_code);
                Ok(EntraDeviceCodePollResult {
                    status: "error".into(),
                    account: None,
                    interval_secs: None,
                    error: Some(description.lines().next().unwrap_or(description).to_owned()),
                })
            }
        };
    }

    let session = parse_token_response(&body, SystemTime::now())?;
    let tenants = fetch_tenants_with_token(&session.access.token, timeout.max(DEFAULT_HTTP_TIMEOUT))
        .await
        .unwrap_or_else(|_| fallback_home_tenant(session.tenant_id.as_deref()));
    let username = session
        .account
        .clone()
        .ok_or_else(|| "Microsoft Entra token response did not identify the signed-in account.".to_owned())?;
    let display_name = session.display_name.clone().unwrap_or_else(|| username.clone());
    let now = now_rfc3339();
    let custom_client_id =
        (!effective_client_id.eq_ignore_ascii_case(AZURE_CLI_PUBLIC_CLIENT_ID)).then(|| effective_client_id.to_owned());
    let record = EntraAccountRecord {
        public: EntraAccountPublic {
            id: uuid::Uuid::new_v4().to_string(),
            kind: EntraAccountKind::DeviceCode,
            username,
            display_name,
            home_tenant_id: session.tenant_id.clone(),
            tenants,
            client_id: custom_client_id,
            created_at: now.clone(),
            updated_at: now,
        },
        refresh_token: session.refresh_token,
        client_secret: None,
    };
    let public = vault.upsert_account(record).await?;
    vault
        .put_cached_token(&public.id, &tenant, EntraResource::AzureManagement.default_scope(), session.access)
        .await;
    Ok(EntraDeviceCodePollResult { status: "authorized".into(), account: Some(public), interval_secs: None, error: None })
}

/// Validates and stores a Microsoft Entra Service Principal in the account vault.
pub async fn add_service_principal_account(
    vault: &EntraAccountVault,
    tenant_id: &str,
    client_id: &str,
    client_secret: &str,
    display_name: Option<&str>,
    timeout: Duration,
) -> Result<EntraAccountPublic, String> {
    let tenant_id = tenant_id.trim();
    let client_id = client_id.trim();
    let client_secret = client_secret.trim();
    if tenant_id.is_empty() || client_id.is_empty() || client_secret.is_empty() {
        return Err("Tenant ID, Client ID, and Client Secret are all required for a Service Principal.".to_owned());
    }
    // Validate the credentials against Azure SQL or Azure PostgreSQL scope before saving.
    let validated = redeem_client_credentials(
        tenant_id,
        client_id,
        client_secret,
        EntraResource::AzureSql.default_scope(),
        timeout.max(DEFAULT_HTTP_TIMEOUT),
    )
    .await;
    if let Err(sql_err) = validated {
        redeem_client_credentials(
            tenant_id,
            client_id,
            client_secret,
            EntraResource::AzurePostgres.default_scope(),
            timeout.max(DEFAULT_HTTP_TIMEOUT),
        )
        .await
        .map_err(|_| sql_err)?;
    }

    let now = now_rfc3339();
    let label = display_name
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("Service Principal ({client_id})"));
    let record = EntraAccountRecord {
        public: EntraAccountPublic {
            id: uuid::Uuid::new_v4().to_string(),
            kind: EntraAccountKind::ServicePrincipal,
            username: client_id.to_owned(),
            display_name: label,
            home_tenant_id: Some(tenant_id.to_owned()),
            tenants: vec![EntraTenant {
                tenant_id: tenant_id.to_owned(),
                display_name: tenant_id.to_owned(),
                default_domain: None,
            }],
            client_id: Some(client_id.to_owned()),
            created_at: now.clone(),
            updated_at: now,
        },
        refresh_token: None,
        client_secret: Some(client_secret.to_owned()),
    };
    vault.upsert_account(record).await
}

/// Refreshes the accessible Azure tenant list for a saved Microsoft account.
pub async fn refresh_account_tenants(
    vault: &EntraAccountVault,
    account_id: &str,
    timeout: Duration,
) -> Result<EntraAccountPublic, String> {
    let record = vault
        .get_account(account_id)
        .await
        .ok_or_else(|| format!("Microsoft account `{account_id}` was not found."))?;
    if record.public.kind == EntraAccountKind::ServicePrincipal {
        return Ok(record.public);
    }
    let refresh_token = record
        .refresh_token
        .as_deref()
        .ok_or_else(|| "This Microsoft account has no refresh token; sign in again.".to_owned())?;
    let tenant = normalized_tenant(record.public.home_tenant_id.as_deref());
    let client_id = record.public.client_id.as_deref().unwrap_or(AZURE_CLI_PUBLIC_CLIENT_ID);
    let session = redeem_token(
        &tenant,
        client_id,
        &EntraResource::AzureManagement.interactive_scope(),
        &[("grant_type", "refresh_token"), ("refresh_token", refresh_token)],
        timeout.max(DEFAULT_HTTP_TIMEOUT),
    )
    .await?;
    if let Some(new_rt) = session.refresh_token {
        vault.update_refresh_token(account_id, new_rt).await;
    }
    let tenants = fetch_tenants_with_token(&session.access.token, timeout.max(DEFAULT_HTTP_TIMEOUT)).await?;
    vault.update_tenants(account_id, tenants).await
}

async fn acquire_interactive_token(
    resource: EntraResource,
    options: &EntraConnectionOptions,
    username: &str,
    timeout: Duration,
    ctx: &EntraRuntimeContext,
) -> Result<AcquiredEntraToken, String> {
    let vault = effective_vault(ctx);
    let http_timeout = timeout.max(DEFAULT_HTTP_TIMEOUT);
    let user = username.trim();

    // 1. If a saved account is explicitly chosen (or matches the connection's username), use its
    //    persisted refresh token to mint a resource-scoped access token without opening the browser.
    let saved_account = match options.account_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(account_id) => Some(vault.get_account(account_id).await.ok_or_else(|| {
            format!(
                "The selected Microsoft account (`{account_id}`) is no longer signed in. Sign in again in the Microsoft Account Manager or pick another account."
            )
        })?),
        None if !user.is_empty() => vault.find_account_by_username(user).await,
        None => None,
    };

    if let Some(record) = saved_account {
        if record.public.kind == EntraAccountKind::ServicePrincipal {
            return acquire_token_from_service_principal_record(
                &vault,
                &record,
                resource,
                options.tenant_id.as_deref(),
                http_timeout,
            )
            .await;
        }
        let target_tenant =
            normalized_tenant(options.tenant_id.as_deref().or(record.public.home_tenant_id.as_deref()));
        let scope = resource.default_scope();
        if let Some(cached) = vault.get_cached_token(&record.public.id, &target_tenant, scope).await {
            return Ok(AcquiredEntraToken::new(cached, Some(record.public.username.clone())));
        }
        let client_id = options
            .client_id
            .as_deref()
            .or(record.public.client_id.as_deref())
            .unwrap_or(AZURE_CLI_PUBLIC_CLIENT_ID);
        if let Some(refresh_token) = record.refresh_token.as_deref() {
            match redeem_token(
                &target_tenant,
                client_id,
                &resource.interactive_scope(),
                &[("grant_type", "refresh_token"), ("refresh_token", refresh_token)],
                http_timeout,
            )
            .await
            {
                Ok(session) => {
                    if let Some(new_rt) = session.refresh_token {
                        vault.update_refresh_token(&record.public.id, new_rt).await;
                    }
                    let token = session.access.token.clone();
                    vault.put_cached_token(&record.public.id, &target_tenant, scope, session.access).await;
                    return Ok(AcquiredEntraToken::new(token, Some(record.public.username.clone())));
                }
                Err(error) => {
                    log::info!(
                        "Microsoft Entra silent token refresh failed for `{}` (falling back to browser sign-in): {error}",
                        record.public.username
                    );
                }
            }
        }
        // Refresh failed (e.g. Conditional Access / MFA claim required for this tenant/resource):
        // re-authenticate interactively in the browser and update the saved account.
        let session = browser_sign_in(
            &target_tenant,
            client_id,
            &resource.interactive_scope(),
            &record.public.username,
            http_timeout,
            ctx.browser_opener.as_ref(),
        )
        .await?;
        check_account(&session, &record.public.username)?;
        if let Some(new_rt) = session.refresh_token {
            vault.update_refresh_token(&record.public.id, new_rt).await;
        }
        let token = session.access.token.clone();
        vault.put_cached_token(&record.public.id, &target_tenant, scope, session.access).await;
        return Ok(AcquiredEntraToken::new(token, Some(record.public.username)));
    }

    // 2. No saved account: fall back to direct interactive OAuth2 PKCE flow (preserving DBX's
    //    existing zero-config experience while fixing mutex contention and adding tenantId/opener).
    let tenant = normalized_tenant(options.tenant_id.as_deref());
    let client_id = options
        .client_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| resource.default_public_client_id());
    let scope = resource.interactive_scope();

    if user.is_empty() {
        let session = browser_sign_in(&tenant, client_id, &scope, "", http_timeout, ctx.browser_opener.as_ref()).await?;
        return Ok(AcquiredEntraToken::new(session.access.token, session.account));
    }

    let session_key = format!(
        "{}|{}|{}|{}",
        user.to_lowercase(),
        tenant.to_ascii_lowercase(),
        client_id.to_ascii_lowercase(),
        resource.default_scope()
    );
    if let Some(existing) = vault.get_ephemeral_session(&session_key).await {
        if is_fresh(&existing.access, SystemTime::now()) {
            return Ok(AcquiredEntraToken::new(existing.access.token, existing.account));
        }
        if let Some(refresh_token) = existing.refresh_token.as_deref() {
            match redeem_token(
                &tenant,
                client_id,
                &scope,
                &[("grant_type", "refresh_token"), ("refresh_token", refresh_token)],
                http_timeout,
            )
            .await
            {
                Ok(refreshed) => {
                    let merged = TokenSession {
                        refresh_token: refreshed.refresh_token.or(existing.refresh_token),
                        account: refreshed.account.or(existing.account),
                        display_name: refreshed.display_name.or(existing.display_name),
                        tenant_id: refreshed.tenant_id.or(existing.tenant_id),
                        access: refreshed.access,
                    };
                    check_account(&merged, user)?;
                    let token = merged.access.token.clone();
                    let account_username = merged.account.clone();
                    vault.put_ephemeral_session(session_key, merged).await;
                    return Ok(AcquiredEntraToken::new(token, account_username));
                }
                Err(error) => {
                    log::info!("Microsoft Entra ephemeral token refresh failed, signing in again: {error}");
                    vault.remove_ephemeral_session(&session_key).await;
                }
            }
        }
    }

    let session = browser_sign_in(&tenant, client_id, &scope, user, http_timeout, ctx.browser_opener.as_ref()).await?;
    check_account(&session, user)?;
    let token = session.access.token.clone();
    let account_username = session.account.clone();
    vault.put_ephemeral_session(session_key, session).await;
    Ok(AcquiredEntraToken::new(token, account_username))
}

async fn acquire_saved_account_token(
    resource: EntraResource,
    options: &EntraConnectionOptions,
    username: &str,
    timeout: Duration,
    ctx: &EntraRuntimeContext,
) -> Result<AcquiredEntraToken, String> {
    let vault = effective_vault(ctx);
    let record = match options.account_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(id) => vault.get_account(id).await,
        None => vault.find_account_by_username(username).await,
    }
    .ok_or_else(|| {
        "Device Code authentication requires a signed-in Microsoft account. Open Microsoft Account Manager to sign in with Device Code first."
            .to_owned()
    })?;

    if record.public.kind == EntraAccountKind::ServicePrincipal {
        return acquire_token_from_service_principal_record(
            &vault,
            &record,
            resource,
            options.tenant_id.as_deref(),
            timeout.max(DEFAULT_HTTP_TIMEOUT),
        )
        .await;
    }

    let tenant = normalized_tenant(options.tenant_id.as_deref().or(record.public.home_tenant_id.as_deref()));
    let scope = resource.default_scope();
    if let Some(cached) = vault.get_cached_token(&record.public.id, &tenant, scope).await {
        return Ok(AcquiredEntraToken::new(cached, Some(record.public.username)));
    }
    let refresh_token = record.refresh_token.as_deref().ok_or_else(|| {
        format!(
            "Microsoft account `{}` has no refresh token. Sign in again in the Microsoft Account Manager.",
            record.public.username
        )
    })?;
    let client_id = options
        .client_id
        .as_deref()
        .or(record.public.client_id.as_deref())
        .unwrap_or(AZURE_CLI_PUBLIC_CLIENT_ID);
    let session = redeem_token(
        &tenant,
        client_id,
        &resource.interactive_scope(),
        &[("grant_type", "refresh_token"), ("refresh_token", refresh_token)],
        timeout.max(DEFAULT_HTTP_TIMEOUT),
    )
    .await?;
    if let Some(new_rt) = session.refresh_token {
        vault.update_refresh_token(&record.public.id, new_rt).await;
    }
    let token = session.access.token.clone();
    vault.put_cached_token(&record.public.id, &tenant, scope, session.access).await;
    Ok(AcquiredEntraToken::new(token, Some(record.public.username)))
}

async fn acquire_service_principal_token(
    resource: EntraResource,
    options: &EntraConnectionOptions,
    username: &str,
    password: &str,
    timeout: Duration,
    ctx: &EntraRuntimeContext,
) -> Result<AcquiredEntraToken, String> {
    let vault = effective_vault(ctx);
    let http_timeout = timeout.max(DEFAULT_HTTP_TIMEOUT);
    if let Some(account_id) = options.account_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let record = vault.get_account(account_id).await.ok_or_else(|| {
            format!("Service Principal account `{account_id}` was not found in Microsoft Account Manager.")
        })?;
        return acquire_token_from_service_principal_record(
            &vault,
            &record,
            resource,
            options.tenant_id.as_deref(),
            http_timeout,
        )
        .await;
    }

    let tenant_id = options
        .tenant_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Service Principal authentication requires a Tenant ID (`tenantId`).".to_owned())?;
    let client_id = options
        .client_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| non_empty_str(username))
        .ok_or_else(|| "Service Principal authentication requires a Client ID (`entraClientId` or User).".to_owned())?;
    let client_secret = password.trim();
    if client_secret.is_empty() {
        return Err(
            "Service Principal authentication requires a Client Secret (either select a saved Service Principal in Microsoft Account Manager or provide the secret in Password)."
                .to_owned(),
        );
    }
    let cache_key = format!("sp:{tenant_id}:{client_id}");
    let scope = resource.default_scope();
    if let Some(cached) = vault.get_cached_token(&cache_key, tenant_id, scope).await {
        return Ok(AcquiredEntraToken::new(cached, non_empty_owned(username)));
    }
    let cached = redeem_client_credentials(tenant_id, client_id, client_secret, scope, http_timeout).await?;
    let token = cached.token.clone();
    vault.put_cached_token(&cache_key, tenant_id, scope, cached).await;
    Ok(AcquiredEntraToken::new(token, non_empty_owned(username)))
}

async fn acquire_token_from_service_principal_record(
    vault: &EntraAccountVault,
    record: &EntraAccountRecord,
    resource: EntraResource,
    override_tenant: Option<&str>,
    timeout: Duration,
) -> Result<AcquiredEntraToken, String> {
    let tenant_id = override_tenant
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(record.public.home_tenant_id.as_deref())
        .ok_or_else(|| "This Service Principal account has no Tenant ID configured.".to_owned())?;
    let client_id = record
        .public
        .client_id
        .as_deref()
        .unwrap_or(&record.public.username);
    let client_secret = record
        .client_secret
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "This Service Principal account is missing its Client Secret.".to_owned())?;
    let scope = resource.default_scope();
    if let Some(cached) = vault.get_cached_token(&record.public.id, tenant_id, scope).await {
        return Ok(AcquiredEntraToken::new(cached, Some(record.public.display_name.clone())));
    }
    let cached = redeem_client_credentials(tenant_id, client_id, client_secret, scope, timeout).await?;
    let token = cached.token.clone();
    vault.put_cached_token(&record.public.id, tenant_id, scope, cached).await;
    Ok(AcquiredEntraToken::new(token, Some(record.public.display_name.clone())))
}

/// Returns an Entra access token from the developer's signed-in Azure CLI (`az`) or Azure Developer CLI (`azd`).
pub async fn entra_default_token(
    resource: EntraResource,
    tenant_id: Option<&str>,
    timeout: Duration,
) -> Result<String, String> {
    let mut failures = Vec::new();
    let tenant = tenant_id.map(str::trim).filter(|value| !value.is_empty());
    for source in [CliTokenSource::AzureCli, CliTokenSource::AzureDeveloperCli] {
        match source.fetch(resource, tenant, timeout).await {
            Ok(token) => return Ok(token.token),
            Err(error) => failures.push(format!("{}: {error}", source.label())),
        }
    }
    Err(format!(
        "Microsoft Entra sign-in failed. Run `az login` (or `azd auth login`) with an account that has access \
         to this database, then reconnect.\n{}",
        failures.join("\n")
    ))
}

#[derive(Debug, Clone, Copy)]
enum CliTokenSource {
    AzureCli,
    AzureDeveloperCli,
}

impl CliTokenSource {
    fn label(self) -> &'static str {
        match self {
            Self::AzureCli => "Azure CLI",
            Self::AzureDeveloperCli => "Azure Developer CLI",
        }
    }

    fn program(self) -> &'static str {
        match (self, cfg!(windows)) {
            (Self::AzureCli, true) => "az.cmd",
            (Self::AzureCli, false) => "az",
            (Self::AzureDeveloperCli, _) => "azd",
        }
    }

    fn args(self, resource: EntraResource, tenant_id: Option<&str>) -> Vec<String> {
        let mut args = match (self, resource) {
            (Self::AzureCli, EntraResource::AzurePostgres) => {
                vec![
                    "account".into(),
                    "get-access-token".into(),
                    "--resource-type".into(),
                    "oss-rdbms".into(),
                    "--output".into(),
                    "json".into(),
                ]
            }
            (Self::AzureCli, _) => {
                vec![
                    "account".into(),
                    "get-access-token".into(),
                    "--resource".into(),
                    resource.resource_uri().into(),
                    "--output".into(),
                    "json".into(),
                ]
            }
            (Self::AzureDeveloperCli, _) => {
                vec![
                    "auth".into(),
                    "token".into(),
                    "--scope".into(),
                    resource.default_scope().into(),
                    "--output".into(),
                    "json".into(),
                ]
            }
        };
        if let Some(tenant) = tenant_id {
            match self {
                Self::AzureCli => {
                    args.push("--tenant".into());
                    args.push(tenant.to_owned());
                }
                Self::AzureDeveloperCli => {
                    args.push("--tenant-id".into());
                    args.push(tenant.to_owned());
                }
            }
        }
        args
    }

    async fn fetch(
        self,
        resource: EntraResource,
        tenant_id: Option<&str>,
        timeout: Duration,
    ) -> Result<CachedToken, String> {
        let mut command = Command::new(self.program());
        command.args(self.args(resource, tenant_id)).kill_on_drop(true).stdin(std::process::Stdio::null());
        if let Some(path) = path_with_cli_dirs() {
            command.env("PATH", path);
        }
        #[cfg(windows)]
        {
            // CREATE_NO_WINDOW: keep a console from flashing up behind the desktop app.
            command.creation_flags(0x0800_0000);
        }
        let output = tokio::time::timeout(timeout, command.output())
            .await
            .map_err(|_| format!("timed out after {}s", timeout.as_secs()))?
            .map_err(|error| match error.kind() {
                std::io::ErrorKind::NotFound => format!("`{}` was not found", self.program()),
                _ => format!("could not run `{}`: {error}", self.program()),
            })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let message = stderr.trim();
            return Err(if message.is_empty() { format!("exited with {}", output.status) } else { message.to_owned() });
        }
        match self {
            Self::AzureCli => parse_azure_cli_token(&output.stdout),
            Self::AzureDeveloperCli => parse_azure_developer_cli_token(&output.stdout),
        }
    }
}

fn path_with_cli_dirs() -> Option<std::ffi::OsString> {
    let mut dirs: Vec<PathBuf> =
        std::env::var_os("PATH").map(|path| std::env::split_paths(&path).collect()).unwrap_or_default();
    let mut extra =
        vec![PathBuf::from("/opt/homebrew/bin"), PathBuf::from("/usr/local/bin"), PathBuf::from("/usr/bin")];
    if let Some(home) = std::env::var_os("HOME") {
        extra.push(PathBuf::from(&home).join(".azd/bin"));
        extra.push(PathBuf::from(home).join(".local/bin"));
    }
    if cfg!(windows) {
        extra = ["ProgramFiles", "ProgramFiles(x86)"]
            .into_iter()
            .filter_map(std::env::var_os)
            .map(|dir| PathBuf::from(dir).join("Microsoft SDKs").join("Azure").join("CLI2").join("wbin"))
            .collect();
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            extra.push(PathBuf::from(local).join("Programs").join("Azure Dev CLI"));
        }
    }
    for dir in extra {
        if !dirs.contains(&dir) {
            dirs.push(dir);
        }
    }
    std::env::join_paths(dirs).ok()
}

fn check_account(session: &TokenSession, user: &str) -> Result<(), String> {
    match session.account.as_deref() {
        Some(account) if account.eq_ignore_ascii_case(user) => Ok(()),
        Some(account) => Err(format!(
            "Signed in to Microsoft Entra as {account}, but this connection's user is {user}. Sign in as {user}, or change the connection's user name."
        )),
        None => Err("The Microsoft Entra token response did not say which account signed in.".to_owned()),
    }
}

async fn browser_sign_in(
    tenant: &str,
    client_id: &str,
    scope: &str,
    login_hint: &str,
    timeout: Duration,
    opener: Option<&EntraBrowserOpener>,
) -> Result<TokenSession, String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| format!("could not listen for the Microsoft Entra sign-in redirect: {error}"))?;
    let port = listener.local_addr().map_err(|error| error.to_string())?.port();
    let redirect_uri = format!("http://localhost:{port}");
    let verifier = format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple());
    let state = uuid::Uuid::new_v4().simple().to_string();
    let url = authorize_url(tenant, client_id, scope, &redirect_uri, &pkce_challenge(&verifier), &state, login_hint)?;
    open_system_browser(url.as_str(), opener)?;
    let code = tokio::time::timeout(SIGN_IN_WAIT, receive_code(&listener, &state))
        .await
        .map_err(|_| format!("Microsoft Entra sign-in was not completed within {}s", SIGN_IN_WAIT.as_secs()))??;
    redeem_token(
        tenant,
        client_id,
        scope,
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", &redirect_uri),
            ("code_verifier", &verifier),
        ],
        timeout,
    )
    .await
}

fn authorize_url(
    tenant: &str,
    client_id: &str,
    scope: &str,
    redirect_uri: &str,
    challenge: &str,
    state: &str,
    login_hint: &str,
) -> Result<reqwest::Url, String> {
    let mut params = vec![
        ("client_id", client_id),
        ("response_type", "code"),
        ("redirect_uri", redirect_uri),
        ("scope", scope),
        ("code_challenge", challenge),
        ("code_challenge_method", "S256"),
        ("state", state),
    ];
    if login_hint.trim().is_empty() {
        params.push(("prompt", "select_account"));
    } else {
        params.push(("login_hint", login_hint.trim()));
    }
    reqwest::Url::parse_with_params(&format!("{}/authorize", authority_base(tenant)), &params)
        .map_err(|error| error.to_string())
}

fn pkce_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

async fn receive_code(listener: &TcpListener, state: &str) -> Result<String, String> {
    loop {
        let (mut stream, _) =
            listener.accept().await.map_err(|error| format!("Microsoft Entra sign-in redirect failed: {error}"))?;
        let mut buffer = vec![0; 16 * 1024];
        let read = stream.read(&mut buffer).await.unwrap_or(0);
        let request = String::from_utf8_lossy(&buffer[..read]);
        let target =
            request.lines().next().and_then(|line| line.strip_prefix("GET ")).and_then(|rest| rest.split(' ').next());
        let Some(outcome) = target.and_then(|target| parse_redirect(target, state)) else {
            let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
            continue;
        };
        let (title, detail) = match &outcome {
            Ok(_) => ("Signed in to DBX", "Microsoft Entra authentication succeeded. You can close this tab and return to DBX."),
            Err(error) => ("Sign-in failed", error.as_str()),
        };
        let body = format!(
            "<!doctype html><html><head><meta charset=\"utf-8\"><title>{title}</title></head><body style=\"font-family:system-ui,sans-serif;max-width:520px;margin:64px auto;padding:0 16px\"><h2>{title}</h2><p>{}</p></body></html>",
            html_escape(detail)
        );
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(response.as_bytes()).await;
        return outcome;
    }
}

fn html_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn parse_redirect(target: &str, state: &str) -> Option<Result<String, String>> {
    let url = reqwest::Url::parse(&format!("http://localhost{target}")).ok()?;
    let params: BTreeMap<_, _> = url.query_pairs().collect();
    if params.get("state").map(|value| value.as_ref()) != Some(state) {
        return None;
    }
    if let Some(code) = params.get("code").filter(|code| !code.is_empty()) {
        return Some(Ok(code.to_string()));
    }
    let error = params.get("error_description").or_else(|| params.get("error"));
    Some(Err(error.map_or_else(|| "the redirect carried no authorization code".to_owned(), |error| error.to_string())))
}

async fn redeem_token(
    tenant: &str,
    client_id: &str,
    scope: &str,
    grant: &[(&str, &str)],
    timeout: Duration,
) -> Result<TokenSession, String> {
    let mut form = vec![("client_id", client_id), ("scope", scope)];
    form.extend_from_slice(grant);
    let body: serde_json::Value = reqwest::Client::new()
        .post(format!("{}/token", authority_base(tenant)))
        .form(&form)
        .timeout(timeout)
        .send()
        .await
        .map_err(|error| format!("Microsoft Entra token request failed: {error}"))?
        .json()
        .await
        .map_err(|error| format!("unexpected Microsoft Entra token response: {error}"))?;
    parse_token_response(&body, SystemTime::now())
}

async fn redeem_client_credentials(
    tenant: &str,
    client_id: &str,
    client_secret: &str,
    scope: &str,
    timeout: Duration,
) -> Result<CachedToken, String> {
    let form = [
        ("grant_type", "client_credentials"),
        ("client_id", client_id),
        ("client_secret", client_secret),
        ("scope", scope),
    ];
    let body: serde_json::Value = reqwest::Client::new()
        .post(format!("{}/token", authority_base(tenant)))
        .form(&form)
        .timeout(timeout)
        .send()
        .await
        .map_err(|error| format!("Microsoft Entra Service Principal token request failed: {error}"))?
        .json()
        .await
        .map_err(|error| format!("unexpected Microsoft Entra Service Principal token response: {error}"))?;
    Ok(parse_token_response(&body, SystemTime::now())?.access)
}

async fn fetch_tenants_with_token(arm_access_token: &str, timeout: Duration) -> Result<Vec<EntraTenant>, String> {
    let response = reqwest::Client::new()
        .get(ARM_TENANTS_URL)
        .bearer_auth(arm_access_token)
        .timeout(timeout)
        .send()
        .await
        .map_err(|error| format!("Failed to query Azure tenants: {error}"))?;
    if !response.status().is_success() {
        return Err(format!("Azure Resource Manager returned HTTP {}", response.status()));
    }
    let body: serde_json::Value = response
        .json()
        .await
        .map_err(|error| format!("Unexpected Azure tenants response: {error}"))?;
    let items = body.get("value").and_then(serde_json::Value::as_array).cloned().unwrap_or_default();
    let mut tenants = Vec::new();
    for item in items {
        let Some(tenant_id) = item.get("tenantId").and_then(serde_json::Value::as_str).filter(|s| !s.is_empty()) else {
            continue;
        };
        let display_name = item
            .get("displayName")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(tenant_id)
            .to_owned();
        let default_domain = item
            .get("defaultDomain")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        tenants.push(EntraTenant { tenant_id: tenant_id.to_owned(), display_name, default_domain });
    }
    Ok(tenants)
}

fn fallback_home_tenant(tenant_id: Option<&str>) -> Vec<EntraTenant> {
    tenant_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|id| vec![EntraTenant { tenant_id: id.to_owned(), display_name: id.to_owned(), default_domain: None }])
        .unwrap_or_default()
}

fn parse_token_response(body: &serde_json::Value, now: SystemTime) -> Result<TokenSession, String> {
    if let Some(error) = body.get("error_description").or_else(|| body.get("error")).and_then(|value| value.as_str()) {
        return Err(format!("Microsoft Entra sign-in failed: {}", error.lines().next().unwrap_or(error)));
    }
    let token = json_str(body, "access_token")?;
    let expires_in = body
        .get("expires_in")
        .and_then(|value| value.as_u64().or_else(|| value.as_str()?.parse().ok()))
        .ok_or("`expires_in` missing from the Microsoft Entra token response")?;
    let refresh_token = body.get("refresh_token").and_then(|value| value.as_str()).map(str::to_owned);
    let id_claims = body.get("id_token").and_then(|value| value.as_str()).and_then(decode_jwt_claims);
    let access_claims = decode_jwt_claims(&token);
    let account = id_claims.as_ref().and_then(account_from_claims);
    let display_name = id_claims
        .as_ref()
        .and_then(|claims| claims.get("name")?.as_str().filter(|v| !v.is_empty()).map(str::to_owned));
    let tenant_id = id_claims
        .as_ref()
        .or(access_claims.as_ref())
        .and_then(|claims| claims.get("tid")?.as_str().filter(|v| !v.is_empty()).map(str::to_owned));
    Ok(TokenSession {
        access: CachedToken { token, expires_at: now + Duration::from_secs(expires_in) },
        refresh_token,
        account,
        display_name,
        tenant_id,
    })
}

fn decode_jwt_claims(jwt: &str) -> Option<serde_json::Value> {
    let payload = URL_SAFE_NO_PAD.decode(jwt.split('.').nth(1)?.trim_end_matches('=')).ok()?;
    serde_json::from_slice(&payload).ok()
}

fn account_from_claims(claims: &serde_json::Value) -> Option<String> {
    // Not `email`: it is a mutable profile attribute, not proof of which account signed in.
    ["preferred_username", "upn"]
        .into_iter()
        .find_map(|claim| claims.get(claim)?.as_str().filter(|value| !value.is_empty()))
        .map(str::to_owned)
}

fn parse_azure_cli_token(stdout: &[u8]) -> Result<CachedToken, String> {
    let value: serde_json::Value =
        serde_json::from_slice(stdout).map_err(|error| format!("unexpected `az` output: {error}"))?;
    let token = json_str(&value, "accessToken")?;
    let expires_at = match value.get("expires_on") {
        Some(expires_on) => {
            let seconds = expires_on
                .as_u64()
                .or_else(|| expires_on.as_str().and_then(|s| s.parse().ok()))
                .ok_or("unexpected `expires_on` in `az` output")?;
            UNIX_EPOCH + Duration::from_secs(seconds)
        }
        None => SystemTime::now() + REFRESH_MARGIN + Duration::from_secs(60),
    };
    Ok(CachedToken { token, expires_at })
}

fn parse_azure_developer_cli_token(stdout: &[u8]) -> Result<CachedToken, String> {
    let value: serde_json::Value =
        serde_json::from_slice(stdout).map_err(|error| format!("unexpected `azd` output: {error}"))?;
    let token = json_str(&value, "token")?;
    let expires_on = json_str(&value, "expiresOn")?;
    let expires_at = chrono::DateTime::parse_from_rfc3339(&expires_on)
        .map_err(|error| format!("unexpected `expiresOn` in `azd` output: {error}"))?;
    let seconds = u64::try_from(expires_at.timestamp()).map_err(|_| "`expiresOn` in `azd` output is before 1970")?;
    Ok(CachedToken { token, expires_at: UNIX_EPOCH + Duration::from_secs(seconds) })
}

pub fn json_str(value: &serde_json::Value, key: &str) -> Result<String, String> {
    value
        .get(key)
        .and_then(serde_json::Value::as_str)
        .filter(|text| !text.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| format!("`{key}` missing from response"))
}

fn non_empty_str(value: &str) -> Option<&str> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then_some(trimmed)
}

fn non_empty_owned(value: &str) -> Option<String> {
    non_empty_str(value).map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_supported_entra_modes() {
        assert_eq!(EntraAuthMode::parse_param("ActiveDirectoryDefault").unwrap(), Some(EntraAuthMode::Default));
        assert_eq!(EntraAuthMode::parse_param("Active Directory Interactive").unwrap(), Some(EntraAuthMode::Interactive));
        assert_eq!(EntraAuthMode::parse_param("ActiveDirectoryDeviceCode").unwrap(), Some(EntraAuthMode::DeviceCode));
        assert_eq!(
            EntraAuthMode::parse_param("ActiveDirectoryServicePrincipal").unwrap(),
            Some(EntraAuthMode::ServicePrincipal)
        );
        assert_eq!(EntraAuthMode::parse_param("SqlPassword").unwrap(), None);
        assert!(EntraAuthMode::parse_param("ActiveDirectoryPassword").is_err());
    }

    #[test]
    fn pkce_challenge_matches_rfc_7636_example() {
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn authorize_url_supports_custom_tenant_and_client() {
        let url = authorize_url(
            "contoso-tenant-id",
            AZURE_CLI_PUBLIC_CLIENT_ID,
            &EntraResource::AzurePostgres.interactive_scope(),
            "http://localhost:5000",
            "challenge",
            "state1",
            "me@example.com",
        )
        .unwrap();
        assert!(url.as_str().starts_with("https://login.microsoftonline.com/contoso-tenant-id/oauth2/v2.0/authorize"));
        let params: BTreeMap<_, _> = url.query_pairs().collect();
        assert_eq!(params["client_id"], AZURE_CLI_PUBLIC_CLIENT_ID);
        assert_eq!(params["scope"], "https://ossrdbms-aad.database.windows.net/.default offline_access openid profile");
        assert_eq!(params["login_hint"], "me@example.com");
    }

    #[test]
    fn cli_args_include_tenant_and_postgres_resource_type() {
        let pg_args = CliTokenSource::AzureCli.args(EntraResource::AzurePostgres, Some("tenant-1"));
        assert!(pg_args.windows(2).any(|w| w == ["--resource-type", "oss-rdbms"]));
        assert!(pg_args.windows(2).any(|w| w == ["--tenant", "tenant-1"]));

        let sql_args = CliTokenSource::AzureCli.args(EntraResource::AzureSql, None);
        assert!(sql_args.windows(2).any(|w| w == ["--resource", "https://database.windows.net/"]));
    }
}
