use pasion_data::{
    BoxRepository, RepositoryAccess, RepositoryError, SiteConfig,
    queue::QueueJobRepositoryExt as _, user::UserFilter,
};
use salvo::prelude::*;
use salvo_oapi::{ToSchema, endpoint};
use serde::{Deserialize, Serialize};

use super::{
    DepotExt, RouteError, extract_bound_activity_tracker, extract_session_info, get_requester,
    make_clock,
};
use crate::handlers::account::service::registration::{
    ClaimBootstrapAdminError, ClaimBootstrapAdminOutcome, claim_bootstrap_admin,
};

#[derive(Debug, Serialize, ToSchema)]
pub struct BootstrapAdminStatusResponse {
    pub registration_mode: Option<String>,
    /// Indicates live policy support without exposing the admin revision or
    /// credentials.
    pub registration_policy_source: Option<String>,
    pub supports_invite_only: bool,
    pub can_initialize_admin: bool,
    pub has_admin: bool,
    pub token_configured: bool,
    pub setup_required: bool,
}

fn bootstrap_token_configured(config: &SiteConfig) -> bool {
    config
        .bootstrap_admin_token
        .as_deref()
        .map(str::trim)
        .is_some_and(|token| !token.is_empty())
}

// A trusted bootstrap credential may initialize an empty, restricted site.
// Existing users must sign in and use the authenticated claim endpoint.
fn initialization_token(config: &SiteConfig) -> Option<&str> {
    if !config.bootstrap_empty_site
        || !(config.invite_only || config.self_registration == Some(false))
        || !config.password_login_enabled
    {
        return None;
    }
    config
        .bootstrap_admin_token
        .as_deref()
        .map(str::trim)
        .filter(|value| value.len() >= 32)
}

async fn load_bootstrap_admin_status_from(
    config: &SiteConfig,
    repo: &mut BoxRepository,
) -> Result<BootstrapAdminStatusResponse, RepositoryError> {
    let has_admin = repo
        .user()
        .count(UserFilter::new().can_request_admin_only())
        .await?
        > 0;
    let token_configured = bootstrap_token_configured(config);

    Ok(BootstrapAdminStatusResponse {
        registration_mode: config.registration_mode(),
        registration_policy_source: None,
        supports_invite_only: true,
        can_initialize_admin: !has_admin
            && initialization_token(config).is_some()
            && repo.user().count(UserFilter::new()).await? == 0,
        has_admin,
        token_configured,
        setup_required: token_configured && !has_admin,
    })
}

#[endpoint]
pub async fn get(depot: &Depot) -> Result<Json<BootstrapAdminStatusResponse>, RouteError> {
    let config = depot.site_config()?;
    let mut repo = depot.repo().await?;
    let mut status = load_bootstrap_admin_status_from(&config, &mut repo).await?;
    status.registration_policy_source =
        depot
            .get::<bool>("registration_overridden")
            .ok()
            .map(|overridden| {
                if *overridden {
                    "override"
                } else {
                    "configuration"
                }
                .to_owned()
            });
    Ok(Json(status))
}

#[derive(Deserialize, ToSchema)]
pub struct ClaimBootstrapAdminInput {
    pub token: String,
}

#[derive(Serialize, ToSchema)]
pub struct ClaimBootstrapAdminResponse {
    pub status: &'static str,
}

#[endpoint]
pub async fn post_claim(
    req: &mut Request,
    depot: &Depot,
) -> Result<Json<ClaimBootstrapAdminResponse>, RouteError> {
    let input: ClaimBootstrapAdminInput = req
        .parse_json()
        .await
        .map_err(|_| RouteError::BadRequest("invalid json body".into()))?;
    let config = depot.site_config()?;
    let limiter = depot.limiter()?;
    let clock = make_clock();
    let activity_tracker = extract_bound_activity_tracker(req, depot);
    let session_info = extract_session_info(req, depot);
    let repo = depot.repo_factory()?.create().await?;
    let (requester, mut repo) =
        get_requester(&clock, &activity_tracker, repo, &session_info).await?;
    let user = requester
        .browser_session()
        .map(|session| &session.user)
        .ok_or(RouteError::Unauthorized)?;

    limiter
        .check_password(requester.fingerprint(), user)
        .await
        .map_err(|_| RouteError::RateLimited)?;

    let outcome = claim_bootstrap_admin(
        &mut repo,
        user.id,
        config.bootstrap_admin_token.as_deref(),
        &input.token,
    )
    .await
    .map_err(|error| match error {
        ClaimBootstrapAdminError::NotFound => RouteError::NotFound,
        ClaimBootstrapAdminError::Repository(error) => error.into(),
    })?;

    if outcome == ClaimBootstrapAdminOutcome::Claimed {
        // Mirror the new admin flag onto the homeserver.
        let mut rng = crate::handlers::account::make_rng();
        repo.queue_job()
            .schedule_job(
                &mut rng,
                &clock,
                pasion_data::queue::ProvisionUserJob::new_for_id(user.id),
            )
            .await?;
        repo.save().await?;
    }

    let status = match outcome {
        ClaimBootstrapAdminOutcome::Claimed => "claimed",
        ClaimBootstrapAdminOutcome::Unavailable => "unavailable",
        ClaimBootstrapAdminOutcome::InvalidToken => "invalid_token",
    };
    Ok(Json(ClaimBootstrapAdminResponse { status }))
}

#[derive(Deserialize, ToSchema)]
pub struct InitializeAdminInput {
    token: String,
    username: String,
    password: String,
}

#[endpoint]
pub async fn initialize(
    req: &mut Request,
    depot: &Depot,
) -> Result<Json<ClaimBootstrapAdminResponse>, RouteError> {
    let config = depot.site_config()?;
    let expected = initialization_token(&config).ok_or(RouteError::NotFound)?;
    let fingerprint = extract_bound_activity_tracker(req, depot)
        .ip()
        .map(crate::handlers::RequesterFingerprint::new)
        .unwrap_or(crate::handlers::RequesterFingerprint::EMPTY);
    depot
        .limiter()?
        .check_registration(fingerprint)
        .await
        .map_err(|_| RouteError::RateLimited)?;
    let input: InitializeAdminInput = req
        .parse_json()
        .await
        .map_err(|_| RouteError::BadRequest("invalid request body".into()))?;
    if !crate::handlers::matrix::constant_time_eq(
        input.token.trim().as_bytes(),
        expected.as_bytes(),
    ) {
        return Err(RouteError::Unauthorized);
    }
    let manager = depot.password_manager()?;
    let password = zeroize::Zeroizing::new(input.password);
    if !crate::util::username_valid(&input.username)
        || password.is_empty()
        || !manager
            .is_password_complex_enough(&password)
            .unwrap_or(false)
    {
        return Err(RouteError::BadRequest(
            "Check the username and password strength".into(),
        ));
    }
    let mut rng = crate::handlers::account::make_rng();
    let clock = make_clock();
    let (version, hash) = manager
        .hash(&mut rng, password)
        .await
        .map_err(|e| RouteError::Internal(e.into()))?;
    let available = depot
        .homeserver()?
        .is_localpart_available(&input.username)
        .await
        .map_err(|e| RouteError::Internal(e.into()))?;
    if !available {
        return Err(RouteError::BadRequest("Username unavailable".into()));
    }
    let mut repo = depot.repo_factory()?.create().await?;
    repo.user().acquire_bootstrap_admin_lock().await?;
    if repo.user().count(UserFilter::new()).await? != 0 {
        return Err(RouteError::NotFound);
    }
    let user = repo.user().add(&mut rng, &clock, input.username).await?;
    let user = repo.user().set_can_request_admin(user, true).await?;
    repo.user_password()
        .add(&mut rng, &clock, &user, version, hash, None)
        .await?;
    repo.queue_job()
        .schedule_job(
            &mut rng,
            &clock,
            pasion_data::queue::ProvisionUserJob::new(&user),
        )
        .await?;
    repo.save().await?;
    Ok(Json(ClaimBootstrapAdminResponse { status: "created" }))
}

#[cfg(test)]
mod tests {
    use super::load_bootstrap_admin_status_from;
    use crate::handlers::test_utils::{TestState, setup, test_site_config};

    #[tokio::test]
    async fn closed_bootstrap_is_exclusive_and_does_not_open_signup() {
        use hyper::{Request, StatusCode};

        use crate::handlers::test_utils::{RequestBuilderExt, ResponseExt};
        setup();
        let pool = pasion_data::test_utils::setup_test_pool().await;
        let secret = "test-only-bootstrap-key-of-32-bytes";
        let mut config = test_site_config();
        config.password_registration_enabled = false;
        config.bootstrap_admin_token = Some(secret.to_owned());
        assert!(super::initialization_token(&config).is_none());
        config.self_registration = Some(false);
        assert!(super::initialization_token(&config).is_none());
        config.bootstrap_empty_site = true;
        let state = TestState::from_pool_with_site_config(pool, config)
            .await
            .unwrap();
        let create = |name: &str, token: &str| {
            Request::post("/api/v1/bootstrap-admin-status/initialize")
            .json(serde_json::json!({"username":name,"password":"a-Strong-passphrase-57!","token":token}))
        };
        state
            .request(create("owner", "wrong"))
            .await
            .assert_status(StatusCode::FORBIDDEN);
        let (a, b) = tokio::join!(
            state.request(create("owner", secret)),
            state.request(create("second", secret))
        );
        let mut statuses = [a.status(), b.status()];
        statuses.sort();
        assert_eq!(statuses, [StatusCode::OK, StatusCode::NOT_FOUND]);
        let mut repo = state.repository().await.unwrap();
        let status = load_bootstrap_admin_status_from(&state.site_config, &mut repo)
            .await
            .unwrap();
        assert!(status.has_admin);
        assert!(!status.can_initialize_admin);
        state
            .request(Request::post("/api/v1/auth/register").json(
                serde_json::json!({"username":"another","password":"x","password_confirm":"x"}),
            ))
            .await
            .assert_status(StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn setup_required_when_token_exists_and_no_admin_exists() {
        setup();
        let pool = pasion_data::test_utils::setup_test_pool().await;
        let state = TestState::from_pool_with_site_config(
            pool,
            pasion_data::SiteConfig {
                bootstrap_admin_token: Some("bootstrap-secret".to_owned()),
                ..test_site_config()
            },
        )
        .await
        .unwrap();

        let mut repo = state.repository().await.unwrap();
        let payload = load_bootstrap_admin_status_from(&state.site_config, &mut repo)
            .await
            .unwrap();
        repo.cancel().await.unwrap();

        assert!(!payload.has_admin);
        assert!(payload.token_configured);
        assert!(payload.setup_required);
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn setup_not_required_after_first_admin_exists() {
        setup();
        let pool = pasion_data::test_utils::setup_test_pool().await;
        let state = TestState::from_pool_with_site_config(
            pool,
            pasion_data::SiteConfig {
                bootstrap_admin_token: Some("bootstrap-secret".to_owned()),
                ..test_site_config()
            },
        )
        .await
        .unwrap();

        let mut repo = state.repository().await.unwrap();
        let mut rng = state.rng.lock().unwrap();
        let user = repo
            .user()
            .add(&mut *rng, state.clock.as_ref(), "admin".to_owned())
            .await
            .unwrap();
        repo.user().set_can_request_admin(user, true).await.unwrap();
        repo.save().await.unwrap();

        let mut repo = state.repository().await.unwrap();
        let payload = load_bootstrap_admin_status_from(&state.site_config, &mut repo)
            .await
            .unwrap();
        repo.cancel().await.unwrap();

        assert!(payload.supports_invite_only);
        assert!(payload.has_admin);
        assert!(payload.token_configured);
        assert!(!payload.setup_required);
    }
}
