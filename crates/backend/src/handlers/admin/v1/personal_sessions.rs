// Copyright 2025, 2026 Taidge Ltd.
//
// SPDX-License-Identifier: AGPL-3.0-only

use std::str::FromStr as _;

use anyhow::Context;
use oauth2_types::scope::{Scope, ScopeToken};
use pasion_data::{
    TokenType,
    personal::{PersonalSessionFilter, session::PersonalSessionOwner},
    queue::{QueueJobRepositoryExt as _, SyncDevicesJob},
};
use pasion_matrix::HomeserverAdmin;
use salvo::prelude::*;
use salvo_oapi::endpoint;
use schemars::JsonSchema;
use serde::Deserialize;
use time::Duration as SignedDuration;
use tracing::error;
use ulid::Ulid;

use crate::{
    AppError, CreatedJsonResult, JsonResult,
    handlers::{
        admin::{
            call_context::{CallerSession, extract_call_context},
            model::{PersonalSession, Resource},
            params::{IncludeCount, extract_pagination, extract_ulid_param},
            response::{PaginatedResponse, SingleResponse},
        },
        common::DepotExt,
    },
};

/// Derives the [`PersonalSessionOwner`] from the caller's active session,
/// so that newly created personal sessions are attributed correctly.
pub(crate) fn personal_session_owner_from_caller(caller: &CallerSession) -> PersonalSessionOwner {
    match caller {
        CallerSession::OAuth2Session(entry) => {
            if let Some(uid) = entry.user_id {
                PersonalSessionOwner::User(uid)
            } else {
                PersonalSessionOwner::OAuth2Client(entry.client_id)
            }
        }
        CallerSession::PersonalSession(entry) => PersonalSessionOwner::User(entry.actor_user_id),
    }
}

/// Request body accepted by `POST /api/admin/v1/personal-sessions`.
#[derive(Deserialize, JsonSchema, salvo_oapi::ToSchema)]
#[serde(rename = "CreatePersonalSessionRequest")]
pub struct AddRequest {
    /// The user this session acts on behalf of
    #[schemars(with = "crate::handlers::admin::schema::Ulid")]
    actor_user_id: Ulid,

    /// A human-friendly label for the session
    human_name: String,

    /// Space-separated OAuth2 scopes
    scope: String,

    /// How long (in seconds) before the access token expires.
    /// Omit for a non-expiring token.
    expires_in: Option<u32>,
}

/// Create a new personal session and its initial access token.
#[endpoint(request_body = AddRequest)]
#[tracing::instrument(name = "handler.admin.v1.personal_sessions.add", skip_all)]
pub async fn add_session(
    req: &mut Request,
    depot: &Depot,
) -> CreatedJsonResult<SingleResponse<PersonalSession>> {
    let ctx = extract_call_context(req, depot).await?;
    let crate::handlers::admin::call_context::CallContext {
        mut repo,
        clock,
        session: caller_session,
        ..
    } = ctx;
    let mut rng = crate::handlers::account::make_rng();
    let homeserver = depot.homeserver()?;
    let body: AddRequest = req
        .parse_json()
        .await
        .map_err(|error| AppError::bad_request(error.to_string()))?;
    let owner = personal_session_owner_from_caller(&caller_session);

    // Look up the target user
    let target_user = repo
        .user()
        .lookup(body.actor_user_id)
        .await?
        .ok_or_else(|| AppError::not_found("Specified user does not exist"))?;

    if !target_user.is_valid_actor() {
        return Err(AppError::gone("Target user account is not active"));
    }

    let parsed_scope: Scope = body
        .scope
        .parse()
        .map_err(|_| AppError::bad_request("Provided scope string is malformed"))?;

    if crate::handlers::admin::requires_admin(&parsed_scope)
        && !crate::handlers::admin::may_hold_admin_scope(Some(&target_user))
    {
        return Err(AppError::forbidden(
            "Administrative scopes can only be granted to administrator users",
        ));
    }

    // Persist the personal session
    let new_session = repo
        .personal_session()
        .add(
            &mut rng,
            &clock,
            owner,
            &target_user,
            body.human_name,
            parsed_scope,
        )
        .await?;

    // Issue the initial access token
    let raw_token = TokenType::PersonalAccessToken.generate(&mut rng);
    let token_record = repo
        .personal_access_token()
        .add(
            &mut rng,
            &clock,
            &new_session,
            &raw_token,
            body.expires_in
                .map(|secs| SignedDuration::seconds(i64::from(secs))),
        )
        .await?;

    // Provision any matrix devices declared through scope entries
    if new_session.has_device() {
        repo.user().acquire_lock_for_sync(&target_user).await?;

        for scope_token in &*new_session.scope {
            let raw = scope_token.as_str();
            let device = raw
                .strip_prefix("urn:matrix:client:device:")
                .or_else(|| raw.strip_prefix("urn:matrix:org.matrix.msc2967.client:device:"));
            if let Some(device_id) = device {
                homeserver
                    .upsert_device(&target_user.username, device_id, None)
                    .await
                    .context("Device provisioning failed")
                    .map_err(|e| AppError::internal(std::io::Error::other(e.to_string())))?;
            }
        }
    }

    repo.save().await?;

    Ok(crate::handlers::admin::CreatedJson(
        SingleResponse::new_canonical(
            PersonalSession::try_from((new_session, Some(token_record)))?.with_token(raw_token),
        ),
    ))
}

/// Retrieve a single personal session by its identifier.
#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.personal_sessions.get", skip_all)]
pub async fn get_session(
    req: &mut Request,
    depot: &Depot,
) -> JsonResult<SingleResponse<PersonalSession>> {
    let ctx = extract_call_context(req, depot).await?;
    let crate::handlers::admin::call_context::CallContext { mut repo, .. } = ctx;
    let target_id = extract_ulid_param(req)?;

    let entry = repo
        .personal_session()
        .lookup(target_id)
        .await?
        .ok_or_else(|| AppError::not_found("No personal session matches the given ID"))?;

    let active_token = if entry.is_revoked() {
        None
    } else {
        repo.personal_access_token()
            .find_active_for_session(&entry)
            .await?
    };

    Ok(Json(SingleResponse::new_canonical(
        PersonalSession::try_from((entry, active_token))?,
    )))
}

/// Whether a personal session is currently active or has been revoked.
#[derive(Deserialize, JsonSchema, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum PersonalSessionStatus {
    Active,
    Revoked,
}

impl std::fmt::Display for PersonalSessionStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Active => f.write_str("active"),
            Self::Revoked => f.write_str("revoked"),
        }
    }
}

/// Query-string parameters that control filtering on the list endpoint.
#[derive(Deserialize, JsonSchema, Default)]
#[serde(rename = "PersonalSessionFilter")]
pub struct FilterParams {
    /// Narrow results to sessions owned by this user
    #[serde(rename = "filter[owner_user]")]
    #[schemars(with = "Option<crate::handlers::admin::schema::Ulid>")]
    owner_user: Option<Ulid>,

    /// Narrow results to sessions owned by this OAuth2 client
    #[serde(rename = "filter[owner_client]")]
    #[schemars(with = "Option<crate::handlers::admin::schema::Ulid>")]
    owner_client: Option<Ulid>,

    /// Narrow results to sessions where the acting user matches
    #[serde(rename = "filter[actor_user]")]
    #[schemars(with = "Option<crate::handlers::admin::schema::Ulid>")]
    actor_user: Option<Ulid>,

    /// Only return sessions whose scope contains every listed token
    #[serde(default, rename = "filter[scope]")]
    scope: Vec<String>,

    /// Restrict by lifecycle status
    #[serde(rename = "filter[status]")]
    status: Option<PersonalSessionStatus>,

    /// Upper bound on the access-token expiry timestamp
    #[serde(rename = "filter[expires_before]")]
    #[serde(with = "time::serde::rfc3339::option", default)]
    #[schemars(with = "Option<crate::handlers::admin::schema::Timestamp>")]
    expires_before: Option<time::OffsetDateTime>,

    /// Lower bound on the access-token expiry timestamp
    #[serde(rename = "filter[expires_after]")]
    #[serde(with = "time::serde::rfc3339::option", default)]
    #[schemars(with = "Option<crate::handlers::admin::schema::Timestamp>")]
    expires_after: Option<time::OffsetDateTime>,

    /// Whether the access token carries an expiry at all
    #[serde(rename = "filter[expires]")]
    expires: Option<bool>,
}

impl std::fmt::Display for FilterParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut delim = '?';

        if let Some(val) = self.owner_user {
            write!(f, "{delim}filter[owner_user]={val}")?;
            delim = '&';
        }
        if let Some(val) = self.owner_client {
            write!(f, "{delim}filter[owner_client]={val}")?;
            delim = '&';
        }
        if let Some(val) = self.actor_user {
            write!(f, "{delim}filter[actor_user]={val}")?;
            delim = '&';
        }
        for tok in &self.scope {
            write!(f, "{delim}filter[scope]={tok}")?;
            delim = '&';
        }
        if let Some(val) = self.status {
            write!(f, "{delim}filter[status]={val}")?;
            delim = '&';
        }
        if let Some(ts) = self.expires_before {
            write!(
                f,
                "{delim}filter[expires_before]={}",
                ts.format(time::macros::format_description!(
                    "[year]-[month]-[day]T[hour]:[minute]:[second]Z"
                ))
                .expect("valid timestamp format")
            )?;
            delim = '&';
        }
        if let Some(ts) = self.expires_after {
            write!(
                f,
                "{delim}filter[expires_after]={}",
                ts.format(time::macros::format_description!(
                    "[year]-[month]-[day]T[hour]:[minute]:[second]Z"
                ))
                .expect("valid timestamp format")
            )?;
            delim = '&';
        }
        if let Some(val) = self.expires {
            write!(f, "{delim}filter[expires]={val}")?;
            delim = '&';
        }

        let _ = delim;
        Ok(())
    }
}

/// List personal sessions, with optional filtering and cursor-based pagination.
#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.personal_sessions.list", skip_all)]
pub async fn list_sessions(
    req: &mut Request,
    depot: &Depot,
) -> JsonResult<PaginatedResponse<PersonalSession>> {
    let ctx = extract_call_context(req, depot).await?;
    let crate::handlers::admin::call_context::CallContext { mut repo, .. } = ctx;
    let (pagination, include_count) = extract_pagination(req)?;
    let params: FilterParams = req
        .parse_queries()
        .map_err(|_| AppError::bad_request("Invalid list filters"))?;

    let base_url = format!("{path}{params}", path = PersonalSession::PATH);
    let base_url = include_count.add_to_base(&base_url);

    let mut filter = PersonalSessionFilter::new();

    // Resolve and apply the owner-user filter
    let resolved_owner = if let Some(uid) = params.owner_user {
        let u = repo
            .user()
            .lookup(uid)
            .await?
            .ok_or_else(|| AppError::not_found(format!("User {uid} does not exist")))?;
        Some(u)
    } else {
        None
    };

    filter = match &resolved_owner {
        Some(u) => filter.for_owner_user(u),
        None => filter,
    };

    // Resolve and apply the owner-client filter
    let resolved_client = if let Some(cid) = params.owner_client {
        let c = repo
            .oauth2_client()
            .lookup(cid)
            .await?
            .ok_or_else(|| AppError::not_found(format!("Client {cid} does not exist")))?;
        Some(c)
    } else {
        None
    };

    filter = match &resolved_client {
        Some(c) => filter.for_owner_oauth2_client(c),
        None => filter,
    };

    // Resolve and apply the actor-user filter
    let resolved_actor = if let Some(uid) = params.actor_user {
        let u = repo
            .user()
            .lookup(uid)
            .await?
            .ok_or_else(|| AppError::not_found(format!("User {uid} does not exist")))?;
        Some(u)
    } else {
        None
    };

    filter = match &resolved_actor {
        Some(u) => filter.for_actor_user(u),
        None => filter,
    };

    // Parse and apply scope tokens
    let requested_scope: Scope = params
        .scope
        .into_iter()
        .map(|raw| {
            ScopeToken::from_str(&raw)
                .map_err(|_| AppError::bad_request(format!("Scope token {raw:?} is not valid")))
        })
        .collect::<Result<_, _>>()?;

    if !requested_scope.is_empty() {
        filter = filter.with_scope(&requested_scope);
    }

    // Apply status filter
    filter = match params.status {
        Some(PersonalSessionStatus::Active) => filter.active_only(),
        Some(PersonalSessionStatus::Revoked) => filter.finished_only(),
        None => filter,
    };

    // Apply expiry-window filters
    if let Some(after) = params.expires_after {
        filter = filter.with_expires_after(after);
    }
    if let Some(before) = params.expires_before {
        filter = filter.with_expires_before(before);
    }
    if let Some(has_expiry) = params.expires {
        filter = filter.with_expires(has_expiry);
    }

    let result = match include_count {
        IncludeCount::True => {
            let page = repo.personal_session().list(filter, pagination).await?;
            let total = repo.personal_session().count(filter).await?;
            PaginatedResponse::for_page(
                page.try_map(PersonalSession::try_from)?,
                pagination,
                Some(total),
                &base_url,
            )
        }
        IncludeCount::False => {
            let page = repo.personal_session().list(filter, pagination).await?;
            PaginatedResponse::for_page(
                page.try_map(PersonalSession::try_from)?,
                pagination,
                None,
                &base_url,
            )
        }
        IncludeCount::Only => {
            let total = repo.personal_session().count(filter).await?;
            PaginatedResponse::for_count_only(total, &base_url)
        }
    };

    Ok(Json(result))
}

/// Optional payload for the regenerate endpoint.
#[derive(Deserialize, JsonSchema, salvo_oapi::ToSchema)]
#[serde(rename = "RegeneratePersonalSessionRequest")]
pub struct RegenerateRequest {
    /// Lifetime of the new token in seconds; omit for a non-expiring token.
    expires_in: Option<u32>,
}

/// Rotate the access token for an existing personal session.
#[endpoint(request_body = Option<RegenerateRequest>)]
#[tracing::instrument(name = "handler.admin.v1.personal_sessions.add", skip_all)]
pub async fn regenerate_session(
    req: &mut Request,
    depot: &Depot,
) -> CreatedJsonResult<SingleResponse<PersonalSession>> {
    let ctx = extract_call_context(req, depot).await?;
    let crate::handlers::admin::call_context::CallContext {
        mut repo,
        clock,
        session: caller_session,
        ..
    } = ctx;
    let target_id = extract_ulid_param(req)?;
    let mut rng = crate::handlers::account::make_rng();
    let body = if req
        .payload()
        .await
        .map_err(|error| AppError::bad_request(error.to_string()))?
        .is_empty()
    {
        RegenerateRequest { expires_in: None }
    } else {
        req.parse_json::<Option<RegenerateRequest>>()
            .await
            .map_err(|error| AppError::bad_request(error.to_string()))?
            .unwrap_or(RegenerateRequest { expires_in: None })
    };

    let entry = repo
        .personal_session()
        .lookup(target_id)
        .await?
        .ok_or_else(|| AppError::not_found("Requested session does not exist"))?;

    if !entry.is_valid() {
        return Err(AppError::unprocessable_entity("Session not valid"));
    }

    // Only the session owner may regenerate the token
    let caller_owner = personal_session_owner_from_caller(&caller_session);
    if entry.owner != caller_owner {
        return Err(AppError::forbidden("Session does not belong to you"));
    }

    // Revoke the currently-active token
    let previous_token = repo
        .personal_access_token()
        .find_active_for_session(&entry)
        .await?;
    let Some(prev) = previous_token else {
        error!("session appears valid but has no active access token");
        return Err(AppError::unprocessable_entity("Session not valid"));
    };

    repo.personal_access_token().revoke(&clock, prev).await?;

    // Mint the replacement token
    let new_token_str = TokenType::PersonalAccessToken.generate(&mut rng);
    let new_token_record = repo
        .personal_access_token()
        .add(
            &mut rng,
            &clock,
            &entry,
            &new_token_str,
            body.expires_in
                .map(|secs| SignedDuration::seconds(i64::from(secs))),
        )
        .await?;

    repo.save().await?;

    Ok(crate::handlers::admin::CreatedJson(
        SingleResponse::new_canonical(
            PersonalSession::try_from((entry, Some(new_token_record)))?.with_token(new_token_str),
        ),
    ))
}

/// Revoke a personal session, invalidating its access token.
#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.personal_sessions.revoke", skip_all)]
pub async fn revoke_session(
    req: &mut Request,
    depot: &Depot,
) -> JsonResult<SingleResponse<PersonalSession>> {
    let ctx = extract_call_context(req, depot).await?;
    let crate::handlers::admin::call_context::CallContext {
        mut repo,
        clock,
        user: admin_user,
        ..
    } = ctx;
    let target_id = extract_ulid_param(req)?;
    let mut rng = crate::handlers::account::make_rng();

    let entry = repo
        .personal_session()
        .lookup(target_id)
        .await?
        .ok_or_else(|| {
            AppError::not_found(format!("Personal session with ID {target_id} not found"))
        })?;

    if entry.is_revoked() {
        return Err(AppError::conflict(format!(
            "Personal session with ID {target_id} is already revoked"
        )));
    }

    let revoked = repo.personal_session().revoke(&clock, entry).await?;

    // Schedule a device-sync job when the session carried device scopes
    if revoked.has_device() {
        repo.queue_job()
            .schedule_job(
                &mut rng,
                &clock,
                SyncDevicesJob::new_for_id(revoked.actor_user_id),
            )
            .await?;
    }

    crate::handlers::admin::audit_helper::record_admin_operation(
        &mut repo,
        &mut rng,
        &*clock,
        admin_user.as_ref(),
        pasion_data::audit::AdminOperation::SessionTerminated,
        "personal_session",
        Some(target_id),
        serde_json::json!({}),
    )
    .await?;

    repo.save().await?;

    Ok(Json(SingleResponse::new_canonical(
        PersonalSession::try_from((revoked, None))?,
    )))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use hyper::{Request, StatusCode};
    use insta::assert_json_snapshot;
    use oauth2_types::scope::{OPENID, Scope};
    use pasion_data::{Clock, personal::session::PersonalSessionOwner};
    use serde_json::{Value, json};
    use time::Duration as SignedDuration;
    use ulid::Ulid;

    use crate::handlers::test_utils::{RequestBuilderExt, ResponseExt, TestState, setup};

    #[tokio::test]
    async fn test_create_personal_session_with_token() {
        setup();
        let pool = pasion_data::test_utils::setup_test_pool().await;
        let mut state = TestState::from_pool(pool.clone()).await.unwrap();
        let token = state.token_with_scope("urn:pasion:admin").await;

        // Provision a user first
        let mut repo = state.repository().await.unwrap();
        let mut rng = state.rng();
        let user = repo
            .user()
            .add(&mut rng, &state.clock, "alice".to_owned())
            .await
            .unwrap();
        // Administrative scopes can only be granted to administrators.
        let user = repo
            .user()
            .patch(
                &state.clock,
                user,
                pasion_data::UserPatch {
                    can_request_admin: Some(true),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        repo.save().await.unwrap();

        let payload = serde_json::json!({
            "actor_user_id": user.id,
            "human_name": "Test Session",
            "scope": "openid urn:pasion:admin",
            "expires_in": 3600
        });

        let request = Request::post("/api/admin/v1/personal-sessions")
            .bearer(&token)
            .json(&payload);

        let response = state.request(request).await;
        response.assert_status(StatusCode::CREATED);

        let body: Value = response.json();

        assert_json_snapshot!(body, @r#"
        {
          "data": {
            "type": "personal-session",
            "id": "01FSHN9AG0EJKVNRAEHJPXJYCA",
            "attributes": {
              "created_at": "2022-01-16T14:40:00Z",
              "revoked_at": null,
              "owner_user_id": "01FSHN9AG0E7D8TD7WYMBZJCS3",
              "owner_client_id": null,
              "actor_user_id": "01FSHN9AG0E6J8AS3YVE0HPDQ1",
              "human_name": "Test Session",
              "scope": "openid urn:pasion:admin",
              "last_active_at": null,
              "last_active_ip": null,
              "expires_at": "2022-01-16T15:40:00Z",
              "access_token": "mpt_QWWCKkSPR3WqrP2uJnVmDU3HxftMl2_9abmP1"
            },
            "links": {
              "self": "/api/admin/v1/personal-sessions/01FSHN9AG0EJKVNRAEHJPXJYCA"
            }
          },
          "links": {
            "self": "/api/admin/v1/personal-sessions/01FSHN9AG0EJKVNRAEHJPXJYCA"
          }
        }
        "#);
    }

    #[tokio::test]
    async fn test_create_personal_session_admin_scope_for_non_admin() {
        setup();
        let pool = pasion_data::test_utils::setup_test_pool().await;
        let mut state = TestState::from_pool(pool.clone()).await.unwrap();
        let token = state.token_with_scope("urn:pasion:admin").await;

        let mut repo = state.repository().await.unwrap();
        let mut rng = state.rng();
        let user = repo
            .user()
            .add(&mut rng, &state.clock, "alice".to_owned())
            .await
            .unwrap();
        repo.save().await.unwrap();

        for scope in ["openid urn:pasion:admin", "urn:palpo:admin:users"] {
            let request = Request::post("/api/admin/v1/personal-sessions")
                .bearer(&token)
                .json(json!({
                    "actor_user_id": user.id,
                    "human_name": "Test Session",
                    "scope": scope,
                }));
            state
                .request(request)
                .await
                .assert_status(StatusCode::FORBIDDEN);
        }
    }

    #[tokio::test]
    async fn test_create_personal_session_invalid_user() {
        setup();
        let pool = pasion_data::test_utils::setup_test_pool().await;
        let mut state = TestState::from_pool(pool.clone()).await.unwrap();
        let token = state.token_with_scope("urn:pasion:admin").await;

        let payload = serde_json::json!({
            "actor_user_id": "01FSHN9AG0MZAA6S4AF7CTV32E",
            "scope": "openid",
            "human_name": "Test Session",
            "expires_in": 3600
        });

        let request = Request::post("/api/admin/v1/personal-sessions")
            .bearer(&token)
            .json(&payload);

        let response = state.request(request).await;
        response.assert_status(StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_create_personal_session_invalid_scope() {
        setup();
        let pool = pasion_data::test_utils::setup_test_pool().await;
        let mut state = TestState::from_pool(pool.clone()).await.unwrap();
        let token = state.token_with_scope("urn:pasion:admin").await;

        // Provision a user first
        let mut repo = state.repository().await.unwrap();
        let mut rng = state.rng();
        let user = repo
            .user()
            .add(&mut rng, &state.clock, "alice".to_owned())
            .await
            .unwrap();

        repo.save().await.unwrap();

        let payload = serde_json::json!({
            "actor_user_id": user.id,
            "human_name": "Test Session",
            "scope": "invalid\nscope",
            "expires_in": 3600
        });

        let request = Request::post("/api/admin/v1/personal-sessions")
            .bearer(&token)
            .json(&payload);

        let response = state.request(request).await;
        response.assert_status(StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn test_get() {
        setup();
        let pool = pasion_data::test_utils::setup_test_pool().await;
        let mut state = TestState::from_pool(pool.clone()).await.unwrap();
        let token = state.token_with_scope("urn:pasion:admin").await;

        // Create a user and personal session for testing
        let mut repo = state.repository().await.unwrap();
        let mut rng = state.rng();
        let user = repo
            .user()
            .add(&mut rng, &state.clock, "alice".to_owned())
            .await
            .unwrap();

        let personal_session = repo
            .personal_session()
            .add(
                &mut rng,
                &state.clock,
                PersonalSessionOwner::from(&user),
                &user,
                "Test session".to_owned(),
                Scope::from_iter([OPENID]),
            )
            .await
            .unwrap();
        repo.personal_access_token()
            .add(&mut rng, &state.clock, &personal_session, "mpt_hiss", None)
            .await
            .unwrap();

        repo.save().await.unwrap();

        let request = Request::get(format!(
            "/api/admin/v1/personal-sessions/{}",
            personal_session.id
        ))
        .bearer(&token)
        .empty();
        let response = state.request(request).await;
        response.assert_status(StatusCode::OK);
        let body: serde_json::Value = response.json();
        assert_eq!(body["data"]["id"], personal_session.id.to_string());
        assert_json_snapshot!(body, @r#"
        {
          "data": {
            "type": "personal-session",
            "id": "01FSHN9AG0ENBAKZ975MGMHW1B",
            "attributes": {
              "created_at": "2022-01-16T14:40:00Z",
              "revoked_at": null,
              "owner_user_id": "01FSHN9AG0E6J8AS3YVE0HPDQ1",
              "owner_client_id": null,
              "actor_user_id": "01FSHN9AG0E6J8AS3YVE0HPDQ1",
              "human_name": "Test session",
              "scope": "openid",
              "last_active_at": null,
              "last_active_ip": null,
              "expires_at": null
            },
            "links": {
              "self": "/api/admin/v1/personal-sessions/01FSHN9AG0ENBAKZ975MGMHW1B"
            }
          },
          "links": {
            "self": "/api/admin/v1/personal-sessions/01FSHN9AG0ENBAKZ975MGMHW1B"
          }
        }
        "#);
    }

    #[tokio::test]
    async fn test_not_found() {
        setup();
        let pool = pasion_data::test_utils::setup_test_pool().await;
        let mut state = TestState::from_pool(pool.clone()).await.unwrap();
        let token = state.token_with_scope("urn:pasion:admin").await;

        let missing_id = Ulid::nil();
        let request = Request::get(format!("/api/admin/v1/personal-sessions/{missing_id}"))
            .bearer(&token)
            .empty();
        let response = state.request(request).await;
        response.assert_status(StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_list() {
        setup();
        let pool = pasion_data::test_utils::setup_test_pool().await;
        let mut state = TestState::from_pool(pool.clone()).await.unwrap();

        // Provision a user and several personal sessions for testing
        let mut repo = state.repository().await.unwrap();
        let mut rng = state.rng();
        let user = repo
            .user()
            .add(&mut rng, &state.clock, "alice".to_owned())
            .await
            .unwrap();

        let sess_a = repo
            .personal_session()
            .add(
                &mut rng,
                &state.clock,
                PersonalSessionOwner::from(&user),
                &user,
                "Test session".to_owned(),
                Scope::from_iter([OPENID]),
            )
            .await
            .unwrap();
        let sess_a_id = sess_a.id.to_string();
        repo.personal_access_token()
            .add(
                &mut rng,
                &state.clock,
                &sess_a,
                "mpt_hiss",
                Some(SignedDuration::hours(24 * 42)),
            )
            .await
            .unwrap();

        state.clock.advance(SignedDuration::hours(24));

        let sess_b = repo
            .personal_session()
            .add(
                &mut rng,
                &state.clock,
                PersonalSessionOwner::from(&user),
                &user,
                "Another test session".to_owned(),
                Scope::from_iter([OPENID]),
            )
            .await
            .unwrap();
        let sess_b_id = sess_b.id.to_string();
        repo.personal_access_token()
            .add(
                &mut rng,
                &state.clock,
                &sess_b,
                "mpt_scratch",
                Some(SignedDuration::hours(24 * 21)),
            )
            .await
            .unwrap();
        repo.personal_session()
            .revoke(&state.clock, sess_b)
            .await
            .unwrap();

        state.clock.advance(SignedDuration::hours(24));

        let sess_c = repo
            .personal_session()
            .add(
                &mut rng,
                &state.clock,
                PersonalSessionOwner::from(&user),
                &user,
                "Another test session".to_owned(),
                Scope::from_iter([OPENID, "urn:pasion:admin".parse().unwrap()]),
            )
            .await
            .unwrap();
        let sess_c_id = sess_c.id.to_string();
        repo.personal_access_token()
            .add(
                &mut rng,
                &state.clock,
                &sess_c,
                "mpt_meow",
                Some(SignedDuration::hours(24 * 14)),
            )
            .await
            .unwrap();

        repo.save().await.unwrap();

        let token = state.token_with_scope("urn:pasion:admin").await;
        let mut repo = state.repository().await.unwrap();
        let admin_session_id = repo
            .personal_access_token()
            .find_by_token(&token)
            .await
            .unwrap()
            .unwrap()
            .session_id
            .to_string();
        repo.cancel().await.unwrap();
        let request = Request::get("/api/admin/v1/personal-sessions")
            .bearer(&token)
            .empty();
        let response = state.request(request).await;
        response.assert_status(StatusCode::OK);
        let body: serde_json::Value = response.json();
        assert_json_snapshot!(body, @r#"
        {
          "meta": {
            "count": 4
          },
          "data": [
            {
              "type": "personal-session",
              "id": "01FSHN9AG0FKTSFY9K4CCVASWV",
              "attributes": {
                "created_at": "2022-01-16T14:40:00Z",
                "revoked_at": null,
                "owner_user_id": "01FSHN9AG0FH5TJ4F8G4T9XCET",
                "owner_client_id": null,
                "actor_user_id": "01FSHN9AG0FH5TJ4F8G4T9XCET",
                "human_name": "Test session",
                "scope": "openid",
                "last_active_at": null,
                "last_active_ip": null,
                "expires_at": "2022-02-27T14:40:00Z"
              },
              "links": {
                "self": "/api/admin/v1/personal-sessions/01FSHN9AG0FKTSFY9K4CCVASWV"
              },
              "meta": {
                "page": {
                  "cursor": "01FSHN9AG0FKTSFY9K4CCVASWV"
                }
              }
            },
            {
              "type": "personal-session",
              "id": "01FSM7P1G0E3D81FMYJR5YJK9D",
              "attributes": {
                "created_at": "2022-01-17T14:40:00Z",
                "revoked_at": "2022-01-17T14:40:00Z",
                "owner_user_id": "01FSHN9AG0FH5TJ4F8G4T9XCET",
                "owner_client_id": null,
                "actor_user_id": "01FSHN9AG0FH5TJ4F8G4T9XCET",
                "human_name": "Another test session",
                "scope": "openid",
                "last_active_at": null,
                "last_active_ip": null,
                "expires_at": null
              },
              "links": {
                "self": "/api/admin/v1/personal-sessions/01FSM7P1G0E3D81FMYJR5YJK9D"
              },
              "meta": {
                "page": {
                  "cursor": "01FSM7P1G0E3D81FMYJR5YJK9D"
                }
              }
            },
            {
              "type": "personal-session",
              "id": "01FSPT2RG0E0NSKF8W64SP1K7S",
              "attributes": {
                "created_at": "2022-01-18T14:40:00Z",
                "revoked_at": null,
                "owner_user_id": "01FSPT2RG0EVGSF9B5ATMZT9SD",
                "owner_client_id": null,
                "actor_user_id": "01FSPT2RG0EVGSF9B5ATMZT9SD",
                "human_name": "Admin test token",
                "scope": "urn:pasion:admin",
                "last_active_at": null,
                "last_active_ip": null,
                "expires_at": "2022-01-18T14:45:00Z"
              },
              "links": {
                "self": "/api/admin/v1/personal-sessions/01FSPT2RG0E0NSKF8W64SP1K7S"
              },
              "meta": {
                "page": {
                  "cursor": "01FSPT2RG0E0NSKF8W64SP1K7S"
                }
              }
            },
            {
              "type": "personal-session",
              "id": "01FSPT2RG0E93SC6GKAN3FW9KM",
              "attributes": {
                "created_at": "2022-01-18T14:40:00Z",
                "revoked_at": null,
                "owner_user_id": "01FSHN9AG0FH5TJ4F8G4T9XCET",
                "owner_client_id": null,
                "actor_user_id": "01FSHN9AG0FH5TJ4F8G4T9XCET",
                "human_name": "Another test session",
                "scope": "openid urn:pasion:admin",
                "last_active_at": null,
                "last_active_ip": null,
                "expires_at": "2022-02-01T14:40:00Z"
              },
              "links": {
                "self": "/api/admin/v1/personal-sessions/01FSPT2RG0E93SC6GKAN3FW9KM"
              },
              "meta": {
                "page": {
                  "cursor": "01FSPT2RG0E93SC6GKAN3FW9KM"
                }
              }
            }
          ],
          "links": {
            "self": "/api/admin/v1/personal-sessions?page[first]=10",
            "first": "/api/admin/v1/personal-sessions?page[first]=10",
            "last": "/api/admin/v1/personal-sessions?page[last]=10"
          }
        }
        "#);

        // Validate individual filters against expected ID sets
        let cases: Vec<(&str, Vec<&str>)> = vec![
            (
                "filter[expires_before]=2022-02-15T00:00:00Z",
                vec![&admin_session_id, &sess_c_id],
            ),
            (
                "filter[expires_after]=2022-02-15T00:00:00Z",
                vec![&sess_a_id],
            ),
            (
                "filter[status]=active",
                vec![&admin_session_id, &sess_a_id, &sess_c_id],
            ),
            ("filter[status]=revoked", vec![&sess_b_id]),
            (
                "filter[expires]=true",
                vec![&admin_session_id, &sess_a_id, &sess_c_id],
            ),
            ("filter[expires]=false", vec![&sess_b_id]),
            (
                "filter[scope]=urn:pasion:admin",
                vec![&admin_session_id, &sess_c_id],
            ),
        ];

        for (qs, want_ids) in &cases {
            let request = Request::get(format!("/api/admin/v1/personal-sessions?{qs}"))
                .bearer(&token)
                .empty();
            let response = state.request(request).await;
            response.assert_status(StatusCode::OK);
            let body: serde_json::Value = response.json();
            let got: BTreeSet<&str> = body["data"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v["id"].as_str().unwrap())
                .collect();
            let want: BTreeSet<&str> = want_ids.iter().copied().collect();

            assert_eq!(got, want, "filter {qs} returned unexpected results");
        }
    }

    #[tokio::test]
    async fn test_regenerate_personal_session() {
        setup();
        let pool = pasion_data::test_utils::setup_test_pool().await;
        let mut state = TestState::from_pool(pool.clone()).await.unwrap();
        let token = state.token_with_scope("urn:pasion:admin").await;

        // Provision a user first
        let mut repo = state.repository().await.unwrap();
        let mut rng = state.rng();
        let user = repo
            .user()
            .add(&mut rng, &state.clock, "alice".to_owned())
            .await
            .unwrap();
        // Administrative scopes can only be granted to administrators.
        let user = repo
            .user()
            .patch(
                &state.clock,
                user,
                pasion_data::UserPatch {
                    can_request_admin: Some(true),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        repo.save().await.unwrap();

        let request = Request::post("/api/admin/v1/personal-sessions")
            .bearer(&token)
            .json(json!({
                "actor_user_id": user.id,
                "human_name": "SuperDuperAdminCLITool Token",
                "scope": "openid urn:pasion:admin",
                "expires_in": 3600
            }));

        let response = state.request(request).await;
        response.assert_status(StatusCode::CREATED);
        let created_body: Value = response.json();

        let sess_id = created_body["data"]["id"].as_str().unwrap();

        state.clock.advance(SignedDuration::minutes(3));

        let request = Request::post(format!(
            "/api/admin/v1/personal-sessions/{sess_id}/regenerate"
        ))
        .bearer(&token)
        .json(json!({
            "expires_in": 86400
        }));

        let response = state.request(request).await;
        response.assert_status(StatusCode::CREATED);

        let body: Value = response.json();

        assert_json_snapshot!(body, @r#"
        {
          "data": {
            "type": "personal-session",
            "id": "01FSHN9AG0EJKVNRAEHJPXJYCA",
            "attributes": {
              "created_at": "2022-01-16T14:40:00Z",
              "revoked_at": null,
              "owner_user_id": "01FSHN9AG0E7D8TD7WYMBZJCS3",
              "owner_client_id": null,
              "actor_user_id": "01FSHN9AG0E6J8AS3YVE0HPDQ1",
              "human_name": "SuperDuperAdminCLITool Token",
              "scope": "openid urn:pasion:admin",
              "last_active_at": null,
              "last_active_ip": null,
              "expires_at": "2022-01-17T14:43:00Z",
              "access_token": "mpt_s8WlsbXrk781G44UjEAwyvEnGuEmVV_FHKIb1"
            },
            "links": {
              "self": "/api/admin/v1/personal-sessions/01FSHN9AG0EJKVNRAEHJPXJYCA"
            }
          },
          "links": {
            "self": "/api/admin/v1/personal-sessions/01FSHN9AG0EJKVNRAEHJPXJYCA"
          }
        }
        "#);
    }

    #[tokio::test]
    async fn malformed_rotation_never_revokes_the_active_token() {
        setup();
        let pool = pasion_data::test_utils::setup_test_pool().await;
        let mut state = TestState::from_pool(pool).await.unwrap();
        let token = state.token_with_scope("urn:pasion:admin").await;
        let mut repo = state.repository().await.unwrap();
        let mut rng = state.rng();
        let user = repo
            .user()
            .add(&mut rng, &state.clock, "rotation_actor".to_owned())
            .await
            .unwrap();
        repo.save().await.unwrap();
        let response = state.request(Request::post("/api/admin/v1/personal-sessions").bearer(&token).json(json!({
            "actor_user_id": user.id, "human_name":"Automation", "scope":"openid", "expires_in":3600,
        }))).await;
        response.assert_status(StatusCode::CREATED);
        let created: Value = response.json();
        let id: Ulid = created["data"]["id"].as_str().unwrap().parse().unwrap();
        let mut repo = state.repository().await.unwrap();
        let session = repo.personal_session().lookup(id).await.unwrap().unwrap();
        let before = repo
            .personal_access_token()
            .find_active_for_session(&session)
            .await
            .unwrap()
            .unwrap();
        repo.cancel().await.unwrap();
        let url = format!("/api/admin/v1/personal-sessions/{id}/regenerate");
        for payload in [r#"{"expires_in":-1}"#, r#"{"expires_in":"3600"}"#, "{"] {
            let response = state
                .request(
                    Request::post(&url)
                        .bearer(&token)
                        .header("content-type", "application/json")
                        .body(payload.to_owned())
                        .unwrap(),
                )
                .await;
            response.assert_status(StatusCode::BAD_REQUEST);
        }
        let mut repo = state.repository().await.unwrap();
        let after = repo
            .personal_access_token()
            .find_active_for_session(&session)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(before.id, after.id);
        assert_eq!(before.expires_at, after.expires_at);
        repo.cancel().await.unwrap();
        for payload in ["", "null"] {
            let response = state
                .request(
                    Request::post(&url)
                        .bearer(&token)
                        .header("content-type", "application/json")
                        .body(payload.to_owned())
                        .unwrap(),
                )
                .await;
            response.assert_status(StatusCode::CREATED);
            let response: Value = response.json();
            assert!(response["data"]["attributes"]["expires_at"].is_null());
            assert!(
                !response["data"]["attributes"]["access_token"]
                    .as_str()
                    .unwrap()
                    .is_empty()
            );
        }
    }

    #[tokio::test]
    async fn test_revoke_session() {
        setup();
        let pool = pasion_data::test_utils::setup_test_pool().await;
        let mut state = TestState::from_pool(pool.clone()).await.unwrap();
        let token = state.token_with_scope("urn:pasion:admin").await;

        // Provision a user and a personal session
        let mut repo = state.repository().await.unwrap();
        let mut rng = state.rng();
        let user = repo
            .user()
            .add(&mut rng, &state.clock, "alice".to_owned())
            .await
            .unwrap();

        let sess = repo
            .personal_session()
            .add(
                &mut rng,
                &state.clock,
                PersonalSessionOwner::from(&user),
                &user,
                "Test session".to_owned(),
                Scope::from_iter([]),
            )
            .await
            .unwrap();

        repo.save().await.unwrap();

        let request = Request::post(format!(
            "/api/admin/v1/personal-sessions/{}/revoke",
            sess.id
        ))
        .bearer(&token)
        .empty();
        let response = state.request(request).await;
        response.assert_status(StatusCode::OK);
        let body: serde_json::Value = response.json();

        assert_eq!(
            body["data"]["attributes"]["revoked_at"],
            Clock::now(&state.clock)
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap()
        );
    }

    #[tokio::test]
    async fn test_revoke_already_revoked_session() {
        setup();
        let pool = pasion_data::test_utils::setup_test_pool().await;
        let mut state = TestState::from_pool(pool.clone()).await.unwrap();
        let token = state.token_with_scope("urn:pasion:admin").await;

        // Provision a user and a personal session, then revoke it
        let mut repo = state.repository().await.unwrap();
        let mut rng = state.rng();
        let user = repo
            .user()
            .add(&mut rng, &state.clock, "alice".to_owned())
            .await
            .unwrap();

        let sess = repo
            .personal_session()
            .add(
                &mut rng,
                &state.clock,
                PersonalSessionOwner::from(&user),
                &user,
                "Test session".to_owned(),
                Scope::from_iter([]),
            )
            .await
            .unwrap();

        let revoked_sess = repo
            .personal_session()
            .revoke(&state.clock, sess)
            .await
            .unwrap();

        repo.save().await.unwrap();

        state.clock.advance(SignedDuration::minutes(1));

        let request = Request::post(format!(
            "/api/admin/v1/personal-sessions/{}/revoke",
            revoked_sess.id
        ))
        .bearer(&token)
        .empty();
        let response = state.request(request).await;
        response.assert_status(StatusCode::CONFLICT);
        let body: serde_json::Value = response.json();
        assert_eq!(
            body["errors"][0]["title"],
            format!(
                "Personal session with ID {} is already revoked",
                revoked_sess.id
            )
        );
    }

    #[tokio::test]
    async fn test_revoke_unknown_session() {
        setup();
        let pool = pasion_data::test_utils::setup_test_pool().await;
        let mut state = TestState::from_pool(pool.clone()).await.unwrap();
        let token = state.token_with_scope("urn:pasion:admin").await;

        let request =
            Request::post("/api/admin/v1/personal-sessions/01040G2081040G2081040G2081/revoke")
                .bearer(&token)
                .empty();
        let response = state.request(request).await;
        response.assert_status(StatusCode::NOT_FOUND);
        let body: serde_json::Value = response.json();
        assert_eq!(
            body["errors"][0]["title"],
            "Personal session with ID 01040G2081040G2081040G2081 not found"
        );
    }
}
