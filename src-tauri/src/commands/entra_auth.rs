use std::sync::Arc;
use std::time::Duration;
use tauri::State;

use dbx_core::connection::AppState;
use dbx_core::entra::{
    add_service_principal_account, poll_device_code_sign_in, refresh_account_tenants, sign_in_account_interactive,
    start_device_code_sign_in, EntraAccountPublic, EntraDeviceCodePollResult, EntraDeviceCodeStart,
};

const ENTRA_COMMAND_TIMEOUT: Duration = Duration::from_secs(30);

#[tauri::command]
pub async fn entra_list_accounts(state: State<'_, Arc<AppState>>) -> Result<Vec<EntraAccountPublic>, String> {
    let vault = state.entra_vault().await;
    Ok(vault.list_accounts().await)
}

#[tauri::command]
pub async fn entra_sign_in_interactive(
    state: State<'_, Arc<AppState>>,
    tenant_id: Option<String>,
    client_id: Option<String>,
    login_hint: Option<String>,
) -> Result<EntraAccountPublic, String> {
    let vault = state.entra_vault().await;
    let opener = state.entra_browser_opener();
    sign_in_account_interactive(
        &vault,
        opener.as_ref(),
        tenant_id.as_deref(),
        client_id.as_deref(),
        login_hint.as_deref(),
        ENTRA_COMMAND_TIMEOUT,
    )
    .await
}

#[tauri::command]
pub async fn entra_device_code_start(
    tenant_id: Option<String>,
    client_id: Option<String>,
) -> Result<EntraDeviceCodeStart, String> {
    start_device_code_sign_in(tenant_id.as_deref(), client_id.as_deref(), ENTRA_COMMAND_TIMEOUT).await
}

#[tauri::command]
pub async fn entra_device_code_poll(
    state: State<'_, Arc<AppState>>,
    tenant_id: String,
    client_id: String,
    device_code: String,
) -> Result<EntraDeviceCodePollResult, String> {
    let vault = state.entra_vault().await;
    poll_device_code_sign_in(&vault, &tenant_id, &client_id, &device_code, ENTRA_COMMAND_TIMEOUT).await
}

#[tauri::command]
pub async fn entra_add_service_principal(
    state: State<'_, Arc<AppState>>,
    tenant_id: String,
    client_id: String,
    client_secret: String,
    display_name: Option<String>,
) -> Result<EntraAccountPublic, String> {
    let vault = state.entra_vault().await;
    add_service_principal_account(
        &vault,
        &tenant_id,
        &client_id,
        &client_secret,
        display_name.as_deref(),
        ENTRA_COMMAND_TIMEOUT,
    )
    .await
}

#[tauri::command]
pub async fn entra_refresh_account_tenants(
    state: State<'_, Arc<AppState>>,
    account_id: String,
) -> Result<EntraAccountPublic, String> {
    let vault = state.entra_vault().await;
    refresh_account_tenants(&vault, &account_id, ENTRA_COMMAND_TIMEOUT).await
}

#[tauri::command]
pub async fn entra_remove_account(state: State<'_, Arc<AppState>>, account_id: String) -> Result<bool, String> {
    let vault = state.entra_vault().await;
    vault.remove_account(&account_id).await
}
