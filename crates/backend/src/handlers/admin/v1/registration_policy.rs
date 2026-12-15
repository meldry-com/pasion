//! Overrides are read from PostgreSQL for each signup-sensitive request.
//! A failed read must never silently reopen a restricted site.
use pasion_data::{RepositoryAccess, SiteConfig, audit::AdminOperation};
use salvo::prelude::*;
use salvo_oapi::{ToSchema, endpoint};
use serde::{Deserialize, Serialize};

use crate::{
    AppError, JsonResult,
    handlers::{admin::call_context::extract_call_context, common::DepotExt},
};

fn apply(site: &mut SiteConfig, mode: Option<&str>) {
    let Some(mode) = mode else { return };
    site.invite_only = mode == "invite_only";
    let open = matches!(mode, "open" | "invite_only");
    site.self_registration = Some(open);
    site.password_registration_enabled = open && site.password_login_enabled;
    site.registration_token_required = site.invite_only;
}

#[handler]
pub async fn effective(depot: &mut Depot, res: &mut Response, ctrl: &mut FlowCtrl) {
    match load(depot).await {
        Ok((site, overridden)) => {
            depot.insert("registration_overridden", overridden);
            depot.insert("site_config", site);
        }
        Err(error) => {
            tracing::error!(%error, "Could not read registration policy");
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            ctrl.skip_rest();
        }
    }
}

async fn load(depot: &Depot) -> anyhow::Result<(SiteConfig, bool)> {
    let mut site = depot.site_config()?;
    let mut repo = depot.repo().await?;
    let (mode, _) = repo.policy_data().registration_policy().await?;
    repo.cancel().await?;
    apply(&mut site, mode.as_deref());
    Ok((site, mode.is_some()))
}

// Keep issuer metadata available during a store outage, without advertising
// signup.
#[handler]
pub async fn discovery(depot: &mut Depot) {
    match load(depot).await {
        Ok((site, _)) => {
            depot.insert("site_config", site);
        }
        Err(error) => {
            tracing::warn!(%error, "Omitting registration from discovery");
            if let Ok(mut site) = depot.site_config() {
                apply(&mut site, Some("closed"));
                depot.insert("site_config", site);
            }
        }
    }
}

#[derive(Serialize, ToSchema)]
pub struct Policy {
    registration_mode: Option<String>,
    override_mode: Option<String>,
    revision: i64,
    password_login_enabled: bool,
    password_registration_enabled: bool,
    registration_token_required: bool,
}

fn snapshot(mut site: SiteConfig, mode: Option<String>, revision: i64) -> Policy {
    apply(&mut site, mode.as_deref());
    Policy {
        registration_mode: site.registration_mode(),
        override_mode: mode,
        revision,
        password_login_enabled: site.password_login_enabled,
        password_registration_enabled: site.password_registration_enabled,
        registration_token_required: site.registration_token_required,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Update {
    registration_mode: String,
    revision: i64,
}

#[endpoint]
pub async fn get(req: &mut Request, depot: &Depot) -> JsonResult<Policy> {
    let mut ctx = extract_call_context(req, depot).await?;
    let (mode, revision) = ctx.repo.policy_data().registration_policy().await?;
    Ok(Json(snapshot(depot.site_config()?, mode, revision)))
}

#[endpoint]
pub async fn patch(req: &mut Request, depot: &Depot) -> JsonResult<Policy> {
    let mut ctx = extract_call_context(req, depot).await?;
    let input: Update = req
        .parse_json()
        .await
        .map_err(|_| AppError::bad_request("Expected registration_mode and revision"))?;
    let site = depot.site_config()?;
    let mode = match input.registration_mode.as_str() {
        "inherit" => None,
        "invite_only" if !site.password_login_enabled => {
            return Err(AppError::bad_request("Invitations require password login"));
        }
        "open" | "invite_only" | "closed" => Some(input.registration_mode),
        _ => return Err(AppError::bad_request("Invalid registration mode")),
    };
    let (previous, revision) = ctx.repo.policy_data().registration_policy().await?;
    if input.revision != revision
        || !ctx
            .repo
            .policy_data()
            .update_registration_policy(mode.clone(), revision)
            .await?
    {
        return Err(AppError::conflict(
            "Registration policy changed. Reload before saving.",
        ));
    }
    let mut rng = crate::handlers::account::make_rng();
    crate::handlers::admin::audit_helper::record_admin_operation(
        &mut ctx.repo,
        &mut rng,
        &*ctx.clock,
        ctx.user.as_ref(),
        AdminOperation::PolicyDataUpdated,
        "registration_policy",
        None,
        serde_json::json!({"previous":previous,"mode":mode,"revision":revision+1}),
    )
    .await?;
    ctx.repo.save().await?;
    Ok(Json(snapshot(site, mode, revision + 1)))
}

#[cfg(test)]
mod tests {
    use hyper::{Request, StatusCode};
    use serde_json::{Value, json};

    use crate::handlers::test_utils::{
        RequestBuilderExt, ResponseExt, TestState, setup, test_site_config,
    };

    #[tokio::test]
    async fn changes_are_live_persistent_and_versioned() {
        setup();
        let pool = pasion_data::test_utils::setup_test_pool().await;
        let mut state = TestState::from_pool(pool.clone()).await.unwrap();
        let peer = TestState::from_pool(pool).await.unwrap();
        let token = state.token_with_scope("urn:pasion:admin").await;
        let path = "/api/admin/v1/registration-policy";
        let set = |mode: &str, revision: i64| {
            Request::patch(path)
                .bearer(&token)
                .json(json!({"registration_mode":mode,"revision":revision}))
        };
        let read = || {
            Request::get(path)
                .bearer(&token)
                .body(String::new())
                .unwrap()
        };
        state
            .request(Request::patch(path).json(json!({"registration_mode":"open","revision":0})))
            .await
            .assert_status(StatusCode::BAD_REQUEST);
        let original: Value = state.request(read()).await.json();
        assert_eq!(original["revision"], 0);
        assert!(original["override_mode"].is_null());
        state
            .request(set("invalid", 0))
            .await
            .assert_status(StatusCode::BAD_REQUEST);
        let closed: Value = state.request(set("closed", 0)).await.json();
        assert_eq!(closed["registration_mode"], "closed");
        assert_eq!(closed["password_registration_enabled"], false);
        state
            .request(set("open", 0))
            .await
            .assert_status(StatusCode::CONFLICT);
        for endpoint in [
            "/api/v1/site-config",
            "/api/v1/auth/providers",
            "/api/v1/bootstrap-admin-status",
        ] {
            let live: Value = peer
                .request(Request::get(endpoint).body(String::new()).unwrap())
                .await
                .json();
            assert_eq!(live["registration_mode"], "closed", "{endpoint}: {live}");
            if endpoint.ends_with("bootstrap-admin-status") {
                assert_eq!(live["registration_policy_source"], "override");
            }
        }
        let signup = || {
            Request::post("/api/v1/auth/register").json(json!({
            "username":"testmember","password":"strong-Password123!","password_confirm":"strong-Password123!"
        }))
        };
        peer.request(signup())
            .await
            .assert_status(StatusCode::FORBIDDEN);
        let invite: Value = state.request(set("invite_only", 1)).await.json();
        assert_eq!(invite["registration_token_required"], true);
        assert_eq!(invite["password_registration_enabled"], true);
        let rejected: Value = peer.request(signup()).await.json();
        assert_eq!(rejected["error"], "registration_token_invalid");
        let open: Value = state.request(set("open", 2)).await.json();
        assert_eq!(open["registration_token_required"], false);
        assert_eq!(open["password_registration_enabled"], true);
        let reset: Value = state.request(set("inherit", 3)).await.json();
        assert_eq!(reset["registration_mode"], original["registration_mode"]);
        assert_eq!(reset["revision"], 4);
        let status: Value = peer
            .request(
                Request::get("/api/v1/bootstrap-admin-status")
                    .body(String::new())
                    .unwrap(),
            )
            .await
            .json();
        assert_eq!(status["registration_policy_source"], "configuration");
    }

    #[test]
    fn inherit_keeps_legacy_flags_and_open_cannot_enable_password_login() {
        let mut site = test_site_config();
        site.password_registration_enabled = false;
        site.registration_token_required = true;
        super::apply(&mut site, None);
        assert!(!site.password_registration_enabled && site.registration_token_required);
        site.password_login_enabled = false;
        super::apply(&mut site, Some("open"));
        assert!(!site.password_registration_enabled);
    }
}
