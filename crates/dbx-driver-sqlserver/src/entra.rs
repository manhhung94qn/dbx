//! SQL Server Microsoft Entra ID parameter parsing, delegating token acquisition to
//! [`dbx_driver_support::entra`].

use std::time::Duration;

use dbx_driver_support::entra::{
    acquire_access_token, EntraAuthMode, EntraConnectionOptions, EntraResource, EntraRuntimeContext,
};

pub(crate) fn entra_options(url_params: Option<&str>) -> Result<Option<EntraConnectionOptions>, String> {
    let Some(raw_auth) = dbx_types::models::connection::sqlserver_url_param(url_params, "authentication")? else {
        return Ok(None);
    };
    let Some(mode) = EntraAuthMode::parse_param(&raw_auth)? else {
        return Ok(None);
    };
    let tenant_id = non_empty(dbx_types::models::connection::sqlserver_url_param(url_params, "tenantId")?)
        .or_else(|| non_empty(dbx_types::models::connection::sqlserver_url_param(url_params, "entraTenantId").ok().flatten()));
    let account_id = non_empty(dbx_types::models::connection::sqlserver_url_param(url_params, "entraAccountId")?);
    let client_id = non_empty(dbx_types::models::connection::sqlserver_url_param(url_params, "entraClientId")?)
        .or_else(|| non_empty(dbx_types::models::connection::sqlserver_url_param(url_params, "clientId").ok().flatten()));
    Ok(Some(EntraConnectionOptions { mode, tenant_id, account_id, client_id }))
}

pub(crate) async fn entra_sql_token(
    options: &EntraConnectionOptions,
    user: &str,
    pass: &str,
    timeout: Duration,
    ctx: &EntraRuntimeContext,
) -> Result<String, String> {
    acquire_access_token(EntraResource::AzureSql, options, user, pass, timeout, ctx)
        .await
        .map(|acquired| acquired.access_token)
}

fn non_empty(value: Option<String>) -> Option<String> {
    value.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authentication_param_selects_entra_method_and_options() {
        assert_eq!(entra_options(None).unwrap(), None);
        assert_eq!(entra_options(Some("encrypt=true")).unwrap(), None);
        assert_eq!(entra_options(Some("authentication=SqlPassword")).unwrap(), None);
        assert_eq!(
            entra_options(Some("authentication=ActiveDirectoryDefault;tenantId=contoso-tid")).unwrap(),
            Some(EntraConnectionOptions {
                mode: EntraAuthMode::Default,
                tenant_id: Some("contoso-tid".into()),
                account_id: None,
                client_id: None,
            })
        );
        assert_eq!(
            entra_options(Some(
                "Authentication=Active Directory Interactive&entraAccountId=acc-1&entraClientId=cli-1"
            ))
            .unwrap(),
            Some(EntraConnectionOptions {
                mode: EntraAuthMode::Interactive,
                tenant_id: None,
                account_id: Some("acc-1".into()),
                client_id: Some("cli-1".into()),
            })
        );
        assert!(entra_options(Some("authentication=ActiveDirectoryPassword")).is_err());
    }
}
