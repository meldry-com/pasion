use pasion_data::SiteConfig;
use salvo::prelude::*;
use salvo_oapi::{ToSchema, endpoint};
use serde::Serialize;

use super::{DepotExt, RouteError};

#[derive(Serialize, ToSchema)]
pub struct SiteConfigResponse {
    pub id: Option<String>,
    pub email_change_allowed: bool,
    pub password_login_enabled: bool,
    pub account_deactivation_allowed: bool,
    pub display_name_change_allowed: bool,
    pub password_registration_enabled: bool,
    pub registration_mode: Option<String>,
    pub bootstrap_admin_token_enabled: bool,
    pub minimum_password_complexity: u8,
    pub imprint: Option<String>,
    pub tos_uri: Option<String>,
    pub policy_uri: Option<String>,
    pub admin_portal_url: Option<String>,
}

/// Build a [`SiteConfigResponse`] from the domain [`SiteConfig`].
pub fn from_site_config(config: &SiteConfig) -> SiteConfigResponse {
    SiteConfigResponse {
        id: Some("site_config".to_owned()),
        email_change_allowed: config.email_change_allowed,
        password_login_enabled: config.password_login_enabled,
        account_deactivation_allowed: config.account_deactivation_allowed,
        display_name_change_allowed: config.displayname_change_allowed,
        password_registration_enabled: config.password_registration_enabled,
        registration_mode: config.registration_mode(),
        bootstrap_admin_token_enabled: config.bootstrap_admin_token.is_some(),
        minimum_password_complexity: config.minimum_password_complexity,
        imprint: config.imprint.clone(),
        tos_uri: config.tos_uri.as_ref().map(|u| u.to_string()),
        policy_uri: config.policy_uri.as_ref().map(|u| u.to_string()),
        admin_portal_url: config.admin_portal_url.as_ref().map(|u| u.to_string()),
    }
}

/// GET /api/v1/site-config
#[endpoint]
pub async fn get(depot: &Depot) -> Result<Json<SiteConfigResponse>, RouteError> {
    let config = depot.site_config()?;

    Ok(Json(from_site_config(&config)))
}

#[cfg(test)]
mod tests {
    use super::from_site_config;
    use crate::handlers::test_utils::test_site_config;

    #[test]
    fn includes_admin_portal_url() {
        let mut config = test_site_config();
        config.admin_portal_url = Some("https://admin.example.com/".parse().unwrap());

        let response = from_site_config(&config);

        assert_eq!(
            response.admin_portal_url.as_deref(),
            Some("https://admin.example.com/")
        );
    }
}
