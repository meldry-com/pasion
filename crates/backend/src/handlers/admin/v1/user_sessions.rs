// Copyright 2025, 2026 Taidge Ltd.
//
// SPDX-License-Identifier: AGPL-3.0-only

use pasion_data::{RepositoryAccess, audit::AdminOperation, user::BrowserSessionFilter};
use salvo::prelude::*;
use salvo_oapi::endpoint;
use schemars::JsonSchema;
use serde::Deserialize;
use ulid::Ulid;

use crate::{
    AppError, JsonResult,
    handlers::admin::{
        call_context::extract_call_context,
        model::{Resource, UserSession},
        params::{IncludeCount, extract_pagination, extract_ulid_param},
        response::{PaginatedResponse, SingleResponse},
    },
};

/// End an active browser session. Returns an error when the session does not
/// exist or has already been finished.
#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.user_sessions.finish", skip_all)]
pub async fn finish_session(
    req: &mut Request,
    depot: &Depot,
) -> JsonResult<SingleResponse<UserSession>> {
    let ctx = extract_call_context(req, depot).await?;
    let crate::handlers::admin::call_context::CallContext {
        mut repo,
        clock,
        user: admin_user,
        ..
    } = ctx;
    let session_id = extract_ulid_param(req)?;
    let mut rng = crate::handlers::account::make_rng();

    let browser_session = repo
        .browser_session()
        .lookup(session_id)
        .await?
        .ok_or_else(|| {
            AppError::not_found(format!("User session with ID {session_id} not found"))
        })?;

    if browser_session.finished_at.is_some() {
        return Err(AppError::bad_request(format!(
            "User session with ID {session_id} is already finished"
        )));
    }

    let ended = repo
        .browser_session()
        .finish(&clock, browser_session)
        .await?;

    crate::handlers::admin::audit_helper::record_admin_operation(
        &mut repo,
        &mut rng,
        &*clock,
        admin_user.as_ref(),
        AdminOperation::SessionTerminated,
        "user_session",
        Some(session_id),
        serde_json::json!({}),
    )
    .await?;

    repo.save().await?;

    Ok(Json(SingleResponse::new(
        UserSession::from(ended),
        format!("/api/admin/v1/user-sessions/{session_id}/finish"),
    )))
}

/// Look up a single browser session by its ULID.
#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.user_sessions.get", skip_all)]
pub async fn get_session(
    req: &mut Request,
    depot: &Depot,
) -> JsonResult<SingleResponse<UserSession>> {
    let ctx = extract_call_context(req, depot).await?;
    let crate::handlers::admin::call_context::CallContext { mut repo, .. } = ctx;
    let session_id = extract_ulid_param(req)?;

    let browser_session = repo
        .browser_session()
        .lookup(session_id)
        .await?
        .ok_or_else(|| AppError::not_found(format!("User session ID {session_id} not found")))?;

    Ok(Json(SingleResponse::new_canonical(UserSession::from(
        browser_session,
    ))))
}

#[derive(Deserialize, JsonSchema, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum UserSessionStatus {
    Active,
    Finished,
}

impl std::fmt::Display for UserSessionStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Active => f.write_str("active"),
            Self::Finished => f.write_str("finished"),
        }
    }
}

/// Query-string filters accepted by the list endpoint.
#[derive(Deserialize, JsonSchema, Default)]
#[serde(rename = "UserSessionFilter")]
pub struct FilterParams {
    /// Only return sessions belonging to this user
    #[serde(rename = "filter[user]")]
    #[schemars(with = "Option<crate::handlers::admin::schema::Ulid>")]
    user: Option<Ulid>,

    /// Restrict results by lifecycle state.
    ///
    /// * `active` -- sessions that have not been ended
    /// * `finished` -- sessions that have been ended
    ///
    /// When omitted, both active and finished sessions are returned.
    #[serde(rename = "filter[status]")]
    status: Option<UserSessionStatus>,
}

impl std::fmt::Display for FilterParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut delimiter = '?';

        if let Some(uid) = self.user {
            write!(f, "{delimiter}filter[user]={uid}")?;
            delimiter = '&';
        }

        if let Some(st) = self.status {
            write!(f, "{delimiter}filter[status]={st}")?;
            delimiter = '&';
        }

        let _ = delimiter;
        Ok(())
    }
}

/// List browser sessions with optional filtering and pagination.
#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.user_sessions.list", skip_all)]
pub async fn list_sessions(
    req: &mut Request,
    depot: &Depot,
) -> JsonResult<PaginatedResponse<UserSession>> {
    let ctx = extract_call_context(req, depot).await?;
    let crate::handlers::admin::call_context::CallContext { mut repo, .. } = ctx;
    let (pagination, include_count) = extract_pagination(req)?;
    let params: FilterParams = req
        .parse_queries()
        .map_err(|_| AppError::bad_request("Invalid list filters"))?;

    let base_url = format!("{path}{params}", path = UserSession::PATH);
    let base_url = include_count.add_to_base(&base_url);

    let mut filter = BrowserSessionFilter::default();

    // Optionally restrict to a specific user
    let resolved_user = match params.user {
        Some(uid) => {
            let u = repo
                .user()
                .lookup(uid)
                .await?
                .ok_or_else(|| AppError::not_found(format!("User ID {uid} not found")))?;
            Some(u)
        }
        None => None,
    };

    filter = match &resolved_user {
        Some(u) => filter.for_user(u),
        None => filter,
    };

    // Optionally restrict by session status
    filter = match params.status {
        Some(UserSessionStatus::Active) => filter.active_only(),
        Some(UserSessionStatus::Finished) => filter.finished_only(),
        None => filter,
    };

    let result = match include_count {
        IncludeCount::True => {
            let page = repo
                .browser_session()
                .list(filter, pagination)
                .await?
                .map(UserSession::from);
            let total = repo.browser_session().count(filter).await?;
            PaginatedResponse::for_page(page, pagination, Some(total), &base_url)
        }
        IncludeCount::False => {
            let page = repo
                .browser_session()
                .list(filter, pagination)
                .await?
                .map(UserSession::from);
            PaginatedResponse::for_page(page, pagination, None, &base_url)
        }
        IncludeCount::Only => {
            let total = repo.browser_session().count(filter).await?;
            PaginatedResponse::for_count_only(total, &base_url)
        }
    };

    Ok(Json(result))
}

#[cfg(test)]
mod tests {
    use hyper::{Request, StatusCode};
    use insta::assert_json_snapshot;
    use pasion_data::Clock as _;
    use time::Duration as SignedDuration;

    use crate::handlers::test_utils::{RequestBuilderExt, ResponseExt, TestState, setup};

    #[tokio::test]
    async fn list_sessions_rejects_invalid_filters_and_pagination() {
        setup();
        let pool = pasion_data::test_utils::setup_test_pool().await;
        let mut state = TestState::from_pool(pool).await.unwrap();
        let token = state.token_with_scope("urn:pasion:admin").await;
        for query in [
            "page[after]=bad",
            "page[before]=bad",
            "page[first]=0",
            "page[last]=101",
            "page[first]=101",
            "page[first]=1&page[last]=2",
            "count=unknown",
            "filter[user]=bad&filter[status]=active",
            "filter[status]=unknown",
        ] {
            let request = Request::get(format!("/api/admin/v1/user-sessions?{query}"))
                .bearer(&token)
                .empty();
            state
                .request(request)
                .await
                .assert_status(StatusCode::BAD_REQUEST);
        }

        for query in [
            "",
            "?page[first]=100&filter[status]=active",
            "?page[last]=1&count=false",
        ] {
            let request = Request::get(format!("/api/admin/v1/user-sessions{query}"))
                .bearer(&token)
                .empty();
            state.request(request).await.assert_status(StatusCode::OK);
        }
    }

    #[tokio::test]
    async fn test_finish_session() {
        setup();
        let pool = pasion_data::test_utils::setup_test_pool().await;
        let mut state = TestState::from_pool(pool.clone()).await.unwrap();
        let token = state.token_with_scope("urn:pasion:admin").await;
        let mut rng = state.rng();

        // Provision a user and a user session
        let mut repo = state.repository().await.unwrap();
        let user = repo
            .user()
            .add(&mut rng, &state.clock, "alice".to_owned())
            .await
            .unwrap();
        let session = repo
            .browser_session()
            .add(&mut rng, &state.clock, &user, None)
            .await
            .unwrap();
        repo.save().await.unwrap();

        let request = Request::post(format!("/api/admin/v1/user-sessions/{}/finish", session.id))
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
        let token = state.token_with_scope("urn:pasion:admin").await;
        let mut rng = state.rng();

        // Provision a user and a user session
        let mut repo = state.repository().await.unwrap();
        let user = repo
            .user()
            .add(&mut rng, &state.clock, "alice".to_owned())
            .await
            .unwrap();
        let session = repo
            .browser_session()
            .add(&mut rng, &state.clock, &user, None)
            .await
            .unwrap();

        // Finish the session first
        let session = repo
            .browser_session()
            .finish(&state.clock, session)
            .await
            .unwrap();

        repo.save().await.unwrap();

        // Move the clock forward
        state.clock.advance(SignedDuration::minutes(1));

        let request = Request::post(format!("/api/admin/v1/user-sessions/{}/finish", session.id))
            .bearer(&token)
            .empty();
        let response = state.request(request).await;
        response.assert_status(StatusCode::BAD_REQUEST);
        let body: serde_json::Value = response.json();
        assert_eq!(
            body["errors"][0]["title"],
            format!("User session with ID {} is already finished", session.id)
        );
    }

    #[tokio::test]
    async fn test_finish_unknown_session() {
        setup();
        let pool = pasion_data::test_utils::setup_test_pool().await;
        let mut state = TestState::from_pool(pool.clone()).await.unwrap();
        let token = state.token_with_scope("urn:pasion:admin").await;

        let request =
            Request::post("/api/admin/v1/user-sessions/01040G2081040G2081040G2081/finish")
                .bearer(&token)
                .empty();
        let response = state.request(request).await;
        response.assert_status(StatusCode::NOT_FOUND);
        let body: serde_json::Value = response.json();
        assert_eq!(
            body["errors"][0]["title"],
            "User session with ID 01040G2081040G2081040G2081 not found"
        );
    }

    #[tokio::test]
    async fn test_get() {
        setup();
        let pool = pasion_data::test_utils::setup_test_pool().await;
        let mut state = TestState::from_pool(pool.clone()).await.unwrap();
        let token = state.token_with_scope("urn:pasion:admin").await;
        let mut rng = state.rng();

        // Provision a user and a user session
        let mut repo = state.repository().await.unwrap();
        let user = repo
            .user()
            .add(&mut rng, &state.clock, "alice".to_owned())
            .await
            .unwrap();
        let session = repo
            .browser_session()
            .add(&mut rng, &state.clock, &user, None)
            .await
            .unwrap();
        repo.save().await.unwrap();

        let session_id = session.id;
        let request = Request::get(format!("/api/admin/v1/user-sessions/{session_id}"))
            .bearer(&token)
            .empty();
        let response = state.request(request).await;
        response.assert_status(StatusCode::OK);
        let body: serde_json::Value = response.json();
        assert_json_snapshot!(body, @r#"
        {
          "data": {
            "type": "user-session",
            "id": "01FSHN9AG0ENBAKZ975MGMHW1B",
            "attributes": {
              "created_at": "2022-01-16T14:40:00Z",
              "finished_at": null,
              "user_id": "01FSHN9AG0E6J8AS3YVE0HPDQ1",
              "user_agent": null,
              "last_active_at": null,
              "last_active_ip": null
            },
            "links": {
              "self": "/api/admin/v1/user-sessions/01FSHN9AG0ENBAKZ975MGMHW1B"
            }
          },
          "links": {
            "self": "/api/admin/v1/user-sessions/01FSHN9AG0ENBAKZ975MGMHW1B"
          }
        }
        "#);
    }

    #[tokio::test]
    async fn test_user_session_list() {
        setup();
        let pool = pasion_data::test_utils::setup_test_pool().await;
        let mut state = TestState::from_pool(pool.clone()).await.unwrap();
        let token = state.token_with_scope("urn:pasion:admin").await;
        let mut rng = state.rng();

        // Provision two users, one user session for each, and finish one of
        // them
        let mut repo = state.repository().await.unwrap();
        let alice = repo
            .user()
            .add(&mut rng, &state.clock, "alice".to_owned())
            .await
            .unwrap();
        state.clock.advance(SignedDuration::minutes(1));

        let bob = repo
            .user()
            .add(&mut rng, &state.clock, "bob".to_owned())
            .await
            .unwrap();

        repo.browser_session()
            .add(&mut rng, &state.clock, &alice, None)
            .await
            .unwrap();

        let session = repo
            .browser_session()
            .add(&mut rng, &state.clock, &bob, None)
            .await
            .unwrap();
        state.clock.advance(SignedDuration::minutes(1));
        repo.browser_session()
            .finish(&state.clock, session)
            .await
            .unwrap();

        repo.save().await.unwrap();

        let request = Request::get("/api/admin/v1/user-sessions")
            .bearer(&token)
            .empty();
        let response = state.request(request).await;
        response.assert_status(StatusCode::OK);
        let body: serde_json::Value = response.json();
        assert_json_snapshot!(body, @r#"
        {
          "meta": {
            "count": 2
          },
          "data": [
            {
              "type": "user-session",
              "id": "01FSHNB530F6VTN5NGKKTTP33J",
              "attributes": {
                "created_at": "2022-01-16T14:41:00Z",
                "finished_at": "2022-01-16T14:42:00Z",
                "user_id": "01FSHNB530ENBAKZ975MGMHW1B",
                "user_agent": null,
                "last_active_at": null,
                "last_active_ip": null
              },
              "links": {
                "self": "/api/admin/v1/user-sessions/01FSHNB530F6VTN5NGKKTTP33J"
              },
              "meta": {
                "page": {
                  "cursor": "01FSHNB530F6VTN5NGKKTTP33J"
                }
              }
            },
            {
              "type": "user-session",
              "id": "01FSHNB530FGRV6R6CZ6P45NRB",
              "attributes": {
                "created_at": "2022-01-16T14:41:00Z",
                "finished_at": null,
                "user_id": "01FSHN9AG0E6J8AS3YVE0HPDQ1",
                "user_agent": null,
                "last_active_at": null,
                "last_active_ip": null
              },
              "links": {
                "self": "/api/admin/v1/user-sessions/01FSHNB530FGRV6R6CZ6P45NRB"
              },
              "meta": {
                "page": {
                  "cursor": "01FSHNB530FGRV6R6CZ6P45NRB"
                }
              }
            }
          ],
          "links": {
            "self": "/api/admin/v1/user-sessions?page[first]=10",
            "first": "/api/admin/v1/user-sessions?page[first]=10",
            "last": "/api/admin/v1/user-sessions?page[last]=10"
          }
        }
        "#);

        // Filter by user
        let request = Request::get(format!(
            "/api/admin/v1/user-sessions?filter[user]={}",
            alice.id
        ))
        .bearer(&token)
        .empty();
        let response = state.request(request).await;
        response.assert_status(StatusCode::OK);
        let body: serde_json::Value = response.json();
        assert_json_snapshot!(body, @r#"
        {
          "meta": {
            "count": 1
          },
          "data": [
            {
              "type": "user-session",
              "id": "01FSHNB530FGRV6R6CZ6P45NRB",
              "attributes": {
                "created_at": "2022-01-16T14:41:00Z",
                "finished_at": null,
                "user_id": "01FSHN9AG0E6J8AS3YVE0HPDQ1",
                "user_agent": null,
                "last_active_at": null,
                "last_active_ip": null
              },
              "links": {
                "self": "/api/admin/v1/user-sessions/01FSHNB530FGRV6R6CZ6P45NRB"
              },
              "meta": {
                "page": {
                  "cursor": "01FSHNB530FGRV6R6CZ6P45NRB"
                }
              }
            }
          ],
          "links": {
            "self": "/api/admin/v1/user-sessions?filter[user]=01FSHN9AG0E6J8AS3YVE0HPDQ1&page[first]=10",
            "first": "/api/admin/v1/user-sessions?filter[user]=01FSHN9AG0E6J8AS3YVE0HPDQ1&page[first]=10",
            "last": "/api/admin/v1/user-sessions?filter[user]=01FSHN9AG0E6J8AS3YVE0HPDQ1&page[last]=10"
          }
        }
        "#);

        // Filter by status (active)
        let request = Request::get("/api/admin/v1/user-sessions?filter[status]=active")
            .bearer(&token)
            .empty();
        let response = state.request(request).await;
        response.assert_status(StatusCode::OK);
        let body: serde_json::Value = response.json();
        assert_json_snapshot!(body, @r#"
        {
          "meta": {
            "count": 1
          },
          "data": [
            {
              "type": "user-session",
              "id": "01FSHNB530FGRV6R6CZ6P45NRB",
              "attributes": {
                "created_at": "2022-01-16T14:41:00Z",
                "finished_at": null,
                "user_id": "01FSHN9AG0E6J8AS3YVE0HPDQ1",
                "user_agent": null,
                "last_active_at": null,
                "last_active_ip": null
              },
              "links": {
                "self": "/api/admin/v1/user-sessions/01FSHNB530FGRV6R6CZ6P45NRB"
              },
              "meta": {
                "page": {
                  "cursor": "01FSHNB530FGRV6R6CZ6P45NRB"
                }
              }
            }
          ],
          "links": {
            "self": "/api/admin/v1/user-sessions?filter[status]=active&page[first]=10",
            "first": "/api/admin/v1/user-sessions?filter[status]=active&page[first]=10",
            "last": "/api/admin/v1/user-sessions?filter[status]=active&page[last]=10"
          }
        }
        "#);

        // Filter by status (finished)
        let request = Request::get("/api/admin/v1/user-sessions?filter[status]=finished")
            .bearer(&token)
            .empty();
        let response = state.request(request).await;
        response.assert_status(StatusCode::OK);
        let body: serde_json::Value = response.json();
        assert_json_snapshot!(body, @r#"
        {
          "meta": {
            "count": 1
          },
          "data": [
            {
              "type": "user-session",
              "id": "01FSHNB530F6VTN5NGKKTTP33J",
              "attributes": {
                "created_at": "2022-01-16T14:41:00Z",
                "finished_at": "2022-01-16T14:42:00Z",
                "user_id": "01FSHNB530ENBAKZ975MGMHW1B",
                "user_agent": null,
                "last_active_at": null,
                "last_active_ip": null
              },
              "links": {
                "self": "/api/admin/v1/user-sessions/01FSHNB530F6VTN5NGKKTTP33J"
              },
              "meta": {
                "page": {
                  "cursor": "01FSHNB530F6VTN5NGKKTTP33J"
                }
              }
            }
          ],
          "links": {
            "self": "/api/admin/v1/user-sessions?filter[status]=finished&page[first]=10",
            "first": "/api/admin/v1/user-sessions?filter[status]=finished&page[first]=10",
            "last": "/api/admin/v1/user-sessions?filter[status]=finished&page[last]=10"
          }
        }
        "#);

        // Test count=false
        let request = Request::get("/api/admin/v1/user-sessions?count=false")
            .bearer(&token)
            .empty();
        let response = state.request(request).await;
        response.assert_status(StatusCode::OK);
        let body: serde_json::Value = response.json();
        assert_json_snapshot!(body, @r#"
        {
          "data": [
            {
              "type": "user-session",
              "id": "01FSHNB530F6VTN5NGKKTTP33J",
              "attributes": {
                "created_at": "2022-01-16T14:41:00Z",
                "finished_at": "2022-01-16T14:42:00Z",
                "user_id": "01FSHNB530ENBAKZ975MGMHW1B",
                "user_agent": null,
                "last_active_at": null,
                "last_active_ip": null
              },
              "links": {
                "self": "/api/admin/v1/user-sessions/01FSHNB530F6VTN5NGKKTTP33J"
              },
              "meta": {
                "page": {
                  "cursor": "01FSHNB530F6VTN5NGKKTTP33J"
                }
              }
            },
            {
              "type": "user-session",
              "id": "01FSHNB530FGRV6R6CZ6P45NRB",
              "attributes": {
                "created_at": "2022-01-16T14:41:00Z",
                "finished_at": null,
                "user_id": "01FSHN9AG0E6J8AS3YVE0HPDQ1",
                "user_agent": null,
                "last_active_at": null,
                "last_active_ip": null
              },
              "links": {
                "self": "/api/admin/v1/user-sessions/01FSHNB530FGRV6R6CZ6P45NRB"
              },
              "meta": {
                "page": {
                  "cursor": "01FSHNB530FGRV6R6CZ6P45NRB"
                }
              }
            }
          ],
          "links": {
            "self": "/api/admin/v1/user-sessions?count=false&page[first]=10",
            "first": "/api/admin/v1/user-sessions?count=false&page[first]=10",
            "last": "/api/admin/v1/user-sessions?count=false&page[last]=10"
          }
        }
        "#);

        // Test count=only
        let request = Request::get("/api/admin/v1/user-sessions?count=only")
            .bearer(&token)
            .empty();
        let response = state.request(request).await;
        response.assert_status(StatusCode::OK);
        let body: serde_json::Value = response.json();
        assert_json_snapshot!(body, @r###"
        {
          "meta": {
            "count": 2
          },
          "links": {
            "self": "/api/admin/v1/user-sessions?count=only"
          }
        }
        "###);

        // Test count=false with filtering
        let request = Request::get(format!(
            "/api/admin/v1/user-sessions?count=false&filter[user]={}",
            alice.id
        ))
        .bearer(&token)
        .empty();
        let response = state.request(request).await;
        response.assert_status(StatusCode::OK);
        let body: serde_json::Value = response.json();
        assert_json_snapshot!(body, @r#"
        {
          "data": [
            {
              "type": "user-session",
              "id": "01FSHNB530FGRV6R6CZ6P45NRB",
              "attributes": {
                "created_at": "2022-01-16T14:41:00Z",
                "finished_at": null,
                "user_id": "01FSHN9AG0E6J8AS3YVE0HPDQ1",
                "user_agent": null,
                "last_active_at": null,
                "last_active_ip": null
              },
              "links": {
                "self": "/api/admin/v1/user-sessions/01FSHNB530FGRV6R6CZ6P45NRB"
              },
              "meta": {
                "page": {
                  "cursor": "01FSHNB530FGRV6R6CZ6P45NRB"
                }
              }
            }
          ],
          "links": {
            "self": "/api/admin/v1/user-sessions?filter[user]=01FSHN9AG0E6J8AS3YVE0HPDQ1&count=false&page[first]=10",
            "first": "/api/admin/v1/user-sessions?filter[user]=01FSHN9AG0E6J8AS3YVE0HPDQ1&count=false&page[first]=10",
            "last": "/api/admin/v1/user-sessions?filter[user]=01FSHN9AG0E6J8AS3YVE0HPDQ1&count=false&page[last]=10"
          }
        }
        "#);

        // Test count=only with filtering
        let request = Request::get("/api/admin/v1/user-sessions?count=only&filter[status]=active")
            .bearer(&token)
            .empty();
        let response = state.request(request).await;
        response.assert_status(StatusCode::OK);
        let body: serde_json::Value = response.json();
        assert_json_snapshot!(body, @r#"
        {
          "meta": {
            "count": 1
          },
          "links": {
            "self": "/api/admin/v1/user-sessions?filter[status]=active&count=only"
          }
        }
        "#);
    }
}
