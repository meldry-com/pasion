// Copyright 2025, 2026 Taidge Ltd.
//
// SPDX-License-Identifier: AGPL-3.0-only

use std::str::FromStr;

use oauth2_types::scope::{Scope, ScopeToken};
use pasion_data::{
    RepositoryAccess,
    audit::AdminOperation,
    oauth2::OAuth2SessionFilter,
    queue::{QueueJobRepositoryExt as _, SyncDevicesJob},
};
use salvo::prelude::*;
use salvo_oapi::endpoint;
use schemars::JsonSchema;
use serde::Deserialize;
use ulid::Ulid;

use crate::{
    AppError, JsonResult,
    handlers::admin::{
        call_context::extract_call_context,
        model::{OAuth2Session, Resource},
        params::{IncludeCount, extract_pagination, extract_ulid_param},
        response::{PaginatedResponse, SingleResponse},
    },
};

/// Terminate an active OAuth 2.0 session. If the session is associated with a
/// user, a device-sync job is enqueued so that downstream homeservers learn
/// about the revocation promptly.
#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.oauth2_sessions.finish", skip_all)]
pub async fn finish_session(
    req: &mut Request,
    depot: &Depot,
) -> JsonResult<SingleResponse<OAuth2Session>> {
    let ctx = extract_call_context(req, depot).await?;
    let crate::handlers::admin::call_context::CallContext {
        mut repo,
        clock,
        user: admin_user,
        ..
    } = ctx;
    let session_id = extract_ulid_param(req)?;
    let mut rng = crate::handlers::account::make_rng();

    let oauth_session = repo
        .oauth2_session()
        .lookup(session_id)
        .await?
        .ok_or_else(|| {
            AppError::not_found(format!("OAuth 2.0 session with ID {session_id} not found"))
        })?;

    if oauth_session.finished_at().is_some() {
        return Err(AppError::bad_request(format!(
            "OAuth 2.0 session with ID {session_id} is already finished"
        )));
    }

    // When the session belongs to a user, schedule a device list sync so that
    // the homeserver is notified of the change.
    if let Some(uid) = oauth_session.user_id {
        tracing::info!(user.id = %uid, "Scheduling device sync job for user");
        let sync_job = SyncDevicesJob::new_for_id(uid);
        repo.queue_job()
            .schedule_job(&mut rng, &clock, sync_job)
            .await?;
    }

    let ended = repo.oauth2_session().finish(&clock, oauth_session).await?;

    crate::handlers::admin::audit_helper::record_admin_operation(
        &mut repo,
        &mut rng,
        &*clock,
        admin_user.as_ref(),
        AdminOperation::SessionTerminated,
        "oauth2_session",
        Some(session_id),
        serde_json::json!({}),
    )
    .await?;

    repo.save().await?;

    Ok(Json(SingleResponse::new(
        OAuth2Session::from(ended),
        format!("/api/admin/v1/oauth2-sessions/{session_id}/finish"),
    )))
}

#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.oauth2_session.get", skip_all)]
pub async fn get_session(
    req: &mut Request,
    depot: &Depot,
) -> JsonResult<SingleResponse<OAuth2Session>> {
    let call_context = extract_call_context(req, depot).await?;
    let crate::handlers::admin::call_context::CallContext { mut repo, .. } = call_context;
    let id = extract_ulid_param(req)?;

    let session = repo
        .oauth2_session()
        .lookup(id)
        .await?
        .ok_or_else(|| AppError::not_found(format!("OAuth 2.0 session ID {id} not found")))?;

    Ok(Json(SingleResponse::new_canonical(OAuth2Session::from(
        session,
    ))))
}

#[derive(Deserialize, JsonSchema, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum OAuth2SessionStatus {
    Active,
    Finished,
}

impl std::fmt::Display for OAuth2SessionStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Active => write!(f, "active"),
            Self::Finished => write!(f, "finished"),
        }
    }
}

#[derive(Deserialize, JsonSchema, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum OAuth2ClientKind {
    Dynamic,
    Static,
}

impl std::fmt::Display for OAuth2ClientKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Dynamic => write!(f, "dynamic"),
            Self::Static => write!(f, "static"),
        }
    }
}

#[derive(Deserialize, JsonSchema, Default)]
#[serde(rename = "OAuth2SessionFilter")]
pub struct FilterParams {
    /// Retrieve the items for the given user
    #[serde(rename = "filter[user]")]
    #[schemars(with = "Option<crate::handlers::admin::schema::Ulid>")]
    user: Option<Ulid>,

    /// Retrieve the items for the given client
    #[serde(rename = "filter[client]")]
    #[schemars(with = "Option<crate::handlers::admin::schema::Ulid>")]
    client: Option<Ulid>,

    /// Retrieve the items only for a specific client kind
    #[serde(rename = "filter[client-kind]")]
    client_kind: Option<OAuth2ClientKind>,

    /// Retrieve the items started from the given browser session
    #[serde(rename = "filter[user-session]")]
    #[schemars(with = "Option<crate::handlers::admin::schema::Ulid>")]
    user_session: Option<Ulid>,

    /// Retrieve the items with the given scope
    #[serde(default, rename = "filter[scope]")]
    scope: Vec<String>,

    /// Retrieve the items with the given status
    ///
    /// Defaults to retrieve all sessions, including finished ones.
    ///
    /// * `active`: Only retrieve active sessions
    ///
    /// * `finished`: Only retrieve finished sessions
    #[serde(rename = "filter[status]")]
    status: Option<OAuth2SessionStatus>,
}

impl std::fmt::Display for FilterParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut sep = '?';

        if let Some(user) = self.user {
            write!(f, "{sep}filter[user]={user}")?;
            sep = '&';
        }

        if let Some(client) = self.client {
            write!(f, "{sep}filter[client]={client}")?;
            sep = '&';
        }

        if let Some(client_kind) = self.client_kind {
            write!(f, "{sep}filter[client-kind]={client_kind}")?;
            sep = '&';
        }

        if let Some(user_session) = self.user_session {
            write!(f, "{sep}filter[user-session]={user_session}")?;
            sep = '&';
        }

        for scope in &self.scope {
            write!(f, "{sep}filter[scope]={scope}")?;
            sep = '&';
        }

        if let Some(status) = self.status {
            write!(f, "{sep}filter[status]={status}")?;
            sep = '&';
        }

        let _ = sep;
        Ok(())
    }
}

#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.oauth2_sessions.list", skip_all)]
pub async fn list_sessions(
    req: &mut Request,
    depot: &Depot,
) -> JsonResult<PaginatedResponse<OAuth2Session>> {
    let call_context = extract_call_context(req, depot).await?;
    let crate::handlers::admin::call_context::CallContext { mut repo, .. } = call_context;
    let (pagination, include_count) = extract_pagination(req)?;
    // Reject malformed filter parameters explicitly. Returning
    // `FilterParams::default()` on parse failure would silently strip a
    // typo'd `user_id=…` from an admin's request and quietly list every
    // session — easy to miss in audit-log review.
    let params: FilterParams = req
        .parse_queries()
        .map_err(|e| AppError::bad_request(format!("invalid filter parameters: {e}")))?;

    let base = format!("{path}{params}", path = OAuth2Session::PATH);
    let base = include_count.add_to_base(&base);
    let filter = OAuth2SessionFilter::default();

    // Load the user from the filter
    let user = if let Some(user_id) = params.user {
        let user = repo
            .user()
            .lookup(user_id)
            .await?
            .ok_or_else(|| AppError::not_found(format!("User ID {user_id} not found")))?;

        Some(user)
    } else {
        None
    };

    let filter = match &user {
        Some(user) => filter.for_user(user),
        None => filter,
    };

    let client = if let Some(client_id) = params.client {
        let client = repo
            .oauth2_client()
            .lookup(client_id)
            .await?
            .ok_or_else(|| AppError::not_found(format!("Client ID {client_id} not found")))?;

        Some(client)
    } else {
        None
    };

    let filter = match &client {
        Some(client) => filter.for_client(client),
        None => filter,
    };

    let filter = match params.client_kind {
        Some(OAuth2ClientKind::Dynamic) => filter.only_dynamic_clients(),
        Some(OAuth2ClientKind::Static) => filter.only_static_clients(),
        None => filter,
    };

    let user_session = if let Some(user_session_id) = params.user_session {
        let user_session = repo
            .browser_session()
            .lookup(user_session_id)
            .await?
            .ok_or_else(|| {
                AppError::not_found(format!("User session ID {user_session_id} not found"))
            })?;

        Some(user_session)
    } else {
        None
    };

    let filter = match &user_session {
        Some(user_session) => filter.for_browser_session(user_session),
        None => filter,
    };

    let scope: Scope = params
        .scope
        .into_iter()
        .map(|s| {
            ScopeToken::from_str(&s).map_err(|_| {
                AppError::bad_request(format!("Invalid scope {s:?} in filter parameters"))
            })
        })
        .collect::<Result<_, _>>()?;

    let filter = if scope.is_empty() {
        filter
    } else {
        filter.with_scope(&scope)
    };

    let filter = match params.status {
        Some(OAuth2SessionStatus::Active) => filter.active_only(),
        Some(OAuth2SessionStatus::Finished) => filter.finished_only(),
        None => filter,
    };

    let response = match include_count {
        IncludeCount::True => {
            let page = repo
                .oauth2_session()
                .list(filter, pagination)
                .await?
                .map(OAuth2Session::from);
            let count = repo.oauth2_session().count(filter).await?;
            PaginatedResponse::for_page(page, pagination, Some(count), &base)
        }
        IncludeCount::False => {
            let page = repo
                .oauth2_session()
                .list(filter, pagination)
                .await?
                .map(OAuth2Session::from);
            PaginatedResponse::for_page(page, pagination, None, &base)
        }
        IncludeCount::Only => {
            let count = repo.oauth2_session().count(filter).await?;
            PaginatedResponse::for_count_only(count, &base)
        }
    };

    Ok(Json(response))
}

#[cfg(test)]
mod tests {
    use hyper::{Request, StatusCode};
    use oauth2_types::requests::GrantType;
    use pasion_data::{Clock as _, RepositoryAccess as _};
    use time::Duration as SignedDuration;
    use ulid::Ulid;

    use crate::handlers::test_utils::{RequestBuilderExt, ResponseExt, TestState, setup};

    async fn create_oauth2_session(state: &TestState) -> Ulid {
        let mut repo = state.repository().await.unwrap();
        let mut rng = state.rng();
        let client = repo
            .oauth2_client()
            .add(
                &mut rng,
                &state.clock,
                vec![],
                None,
                None,
                None,
                vec![GrantType::AuthorizationCode],
                Some("Test client".to_owned()),
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap();
        let user = repo
            .user()
            .add(&mut rng, &state.clock, "oauth-session-user".to_owned())
            .await
            .unwrap();
        let browser_session = repo
            .browser_session()
            .add(&mut rng, &state.clock, &user, None)
            .await
            .unwrap();
        let session = repo
            .oauth2_session()
            .add_from_browser_session(
                &mut rng,
                &state.clock,
                &client,
                &browser_session,
                "urn:pasion:admin".parse().unwrap(),
            )
            .await
            .unwrap();
        repo.save().await.unwrap();
        session.id
    }

    #[tokio::test]
    async fn test_finish_session() {
        setup();
        let pool = pasion_data::test_utils::setup_test_pool().await;
        let mut state = TestState::from_pool(pool.clone()).await.unwrap();
        let token = state.token_with_scope("urn:pasion:admin").await;

        let session_id = create_oauth2_session(&state).await;

        let request = Request::post(format!("/api/admin/v1/oauth2-sessions/{session_id}/finish"))
            .bearer(&token)
            .empty();
        let response = state.request(request).await;
        response.assert_status(StatusCode::OK);
        let body: serde_json::Value = response.json();

        // The finished_at timestamp should be the same as the current time
        assert_eq!(
            body["data"]["attributes"]["finished_at"],
            state
                .clock
                .now()
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap()
        );
    }

    #[tokio::test]
    async fn test_finish_already_finished_session() {
        setup();
        let pool = pasion_data::test_utils::setup_test_pool().await;
        let mut state = TestState::from_pool(pool.clone()).await.unwrap();

        // Create first admin token for the API call
        let admin_token = state.token_with_scope("urn:pasion:admin").await;

        // Create an OAuth 2.0 session that we'll finish
        let session_id = create_oauth2_session(&state).await;
        let mut repo = state.repository().await.unwrap();
        let session = repo
            .oauth2_session()
            .lookup(session_id)
            .await
            .unwrap()
            .unwrap();

        // Finish the session first
        let session = repo
            .oauth2_session()
            .finish(&state.clock, session)
            .await
            .unwrap();

        repo.save().await.unwrap();

        // Move the clock forward
        state.clock.advance(SignedDuration::minutes(1));

        let request = Request::post(format!(
            "/api/admin/v1/oauth2-sessions/{}/finish",
            session.id
        ))
        .bearer(&admin_token)
        .empty();
        let response = state.request(request).await;
        response.assert_status(StatusCode::BAD_REQUEST);
        let body: serde_json::Value = response.json();
        assert_eq!(
            body["errors"][0]["title"],
            format!(
                "OAuth 2.0 session with ID {} is already finished",
                session.id
            )
        );
    }

    #[tokio::test]
    async fn test_finish_unknown_session() {
        setup();
        let pool = pasion_data::test_utils::setup_test_pool().await;
        let mut state = TestState::from_pool(pool.clone()).await.unwrap();
        let token = state.token_with_scope("urn:pasion:admin").await;

        let request =
            Request::post("/api/admin/v1/oauth2-sessions/01040G2081040G2081040G2081/finish")
                .bearer(&token)
                .empty();
        let response = state.request(request).await;
        response.assert_status(StatusCode::NOT_FOUND);
        let body: serde_json::Value = response.json();
        assert_eq!(
            body["errors"][0]["title"],
            "OAuth 2.0 session with ID 01040G2081040G2081040G2081 not found"
        );
    }

    #[tokio::test]
    async fn test_get() {
        setup();
        let pool = pasion_data::test_utils::setup_test_pool().await;
        let mut state = TestState::from_pool(pool.clone()).await.unwrap();
        let token = state.token_with_scope("urn:pasion:admin").await;

        let session_id = create_oauth2_session(&state).await;

        let request = Request::get(format!("/api/admin/v1/oauth2-sessions/{session_id}"))
            .bearer(&token)
            .empty();
        let response = state.request(request).await;
        response.assert_status(StatusCode::OK);
        let body: serde_json::Value = response.json();
        assert_eq!(body["data"]["type"], "oauth2-session");
        insta::assert_json_snapshot!(body, @r#"
        {
          "data": {
            "type": "oauth2-session",
            "id": "01FSHN9AG0F6VTN5NGKKTTP33J",
            "attributes": {
              "created_at": "2022-01-16T14:40:00Z",
              "finished_at": null,
              "user_id": "01FSHN9AG0ENBAKZ975MGMHW1B",
              "user_session_id": "01FSHN9AG0FGRV6R6CZ6P45NRB",
              "client_id": "01FSHN9AG0E6J8AS3YVE0HPDQ1",
              "scope": "urn:pasion:admin",
              "user_agent": null,
              "last_active_at": null,
              "last_active_ip": null,
              "human_name": null
            },
            "links": {
              "self": "/api/admin/v1/oauth2-sessions/01FSHN9AG0F6VTN5NGKKTTP33J"
            }
          },
          "links": {
            "self": "/api/admin/v1/oauth2-sessions/01FSHN9AG0F6VTN5NGKKTTP33J"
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

        let session_id = Ulid::nil();
        let request = Request::get(format!("/api/admin/v1/oauth2-sessions/{session_id}"))
            .bearer(&token)
            .empty();
        let response = state.request(request).await;
        response.assert_status(StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_oauth2_simple_session_list() {
        setup();
        let pool = pasion_data::test_utils::setup_test_pool().await;
        let mut state = TestState::from_pool(pool.clone()).await.unwrap();
        let token = state.token_with_scope("urn:pasion:admin").await;

        create_oauth2_session(&state).await;
        let request = Request::get("/api/admin/v1/oauth2-sessions")
            .bearer(&token)
            .empty();
        let response = state.request(request).await;
        response.assert_status(StatusCode::OK);
        let body: serde_json::Value = response.json();
        insta::assert_json_snapshot!(body, @r#"
        {
          "meta": {
            "count": 1
          },
          "data": [
            {
              "type": "oauth2-session",
              "id": "01FSHN9AG0F6VTN5NGKKTTP33J",
              "attributes": {
                "created_at": "2022-01-16T14:40:00Z",
                "finished_at": null,
                "user_id": "01FSHN9AG0ENBAKZ975MGMHW1B",
                "user_session_id": "01FSHN9AG0FGRV6R6CZ6P45NRB",
                "client_id": "01FSHN9AG0E6J8AS3YVE0HPDQ1",
                "scope": "urn:pasion:admin",
                "user_agent": null,
                "last_active_at": null,
                "last_active_ip": null,
                "human_name": null
              },
              "links": {
                "self": "/api/admin/v1/oauth2-sessions/01FSHN9AG0F6VTN5NGKKTTP33J"
              },
              "meta": {
                "page": {
                  "cursor": "01FSHN9AG0F6VTN5NGKKTTP33J"
                }
              }
            }
          ],
          "links": {
            "self": "/api/admin/v1/oauth2-sessions?page[first]=10",
            "first": "/api/admin/v1/oauth2-sessions?page[first]=10",
            "last": "/api/admin/v1/oauth2-sessions?page[last]=10"
          }
        }
        "#);

        // Test count=false
        let request = Request::get("/api/admin/v1/oauth2-sessions?count=false")
            .bearer(&token)
            .empty();
        let response = state.request(request).await;
        response.assert_status(StatusCode::OK);
        let body: serde_json::Value = response.json();
        insta::assert_json_snapshot!(body, @r#"
        {
          "data": [
            {
              "type": "oauth2-session",
              "id": "01FSHN9AG0F6VTN5NGKKTTP33J",
              "attributes": {
                "created_at": "2022-01-16T14:40:00Z",
                "finished_at": null,
                "user_id": "01FSHN9AG0ENBAKZ975MGMHW1B",
                "user_session_id": "01FSHN9AG0FGRV6R6CZ6P45NRB",
                "client_id": "01FSHN9AG0E6J8AS3YVE0HPDQ1",
                "scope": "urn:pasion:admin",
                "user_agent": null,
                "last_active_at": null,
                "last_active_ip": null,
                "human_name": null
              },
              "links": {
                "self": "/api/admin/v1/oauth2-sessions/01FSHN9AG0F6VTN5NGKKTTP33J"
              },
              "meta": {
                "page": {
                  "cursor": "01FSHN9AG0F6VTN5NGKKTTP33J"
                }
              }
            }
          ],
          "links": {
            "self": "/api/admin/v1/oauth2-sessions?count=false&page[first]=10",
            "first": "/api/admin/v1/oauth2-sessions?count=false&page[first]=10",
            "last": "/api/admin/v1/oauth2-sessions?count=false&page[last]=10"
          }
        }
        "#);

        // Test count=only
        let request = Request::get("/api/admin/v1/oauth2-sessions?count=only")
            .bearer(&token)
            .empty();
        let response = state.request(request).await;
        response.assert_status(StatusCode::OK);
        let body: serde_json::Value = response.json();
        insta::assert_json_snapshot!(body, @r#"
        {
          "meta": {
            "count": 1
          },
          "links": {
            "self": "/api/admin/v1/oauth2-sessions?count=only"
          }
        }
        "#);
    }
}
