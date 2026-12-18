// Copyright 2025, 2026 Taidge Ltd.
//
// SPDX-License-Identifier: AGPL-3.0-only

//! Integration tests for the admin users endpoints.
//!
//! Was the larger half of the original `admin/v1/users.rs`. The parent module
//! includes this file as its `tests` module.
use hyper::{Request, StatusCode};
use jiff::SignedDuration;
use pasion_data::{
    RepositoryAccess,
    user::{UserPasswordRepository, UserRepository},
};
use pasion_matrix::{HomeserverAdmin, ProvisionRequest};
use rand_chacha::ChaChaRng;
use rand_core::SeedableRng;
use ulid::Ulid;
use zeroize::Zeroizing;

use crate::handlers::{
    passwords::{PasswordManager, PasswordVerificationResult},
    test_utils::{RequestBuilderExt, ResponseExt, TestState, setup, unique_test_nonce},
};

#[tokio::test]
async fn registration_closed_denies_self_service_but_allows_admin_provisioning() {
    setup();
    let pool = pasion_data::test_utils::setup_test_pool().await;
    let mut config = crate::handlers::test_utils::test_site_config();
    config.self_registration = Some(false);
    config.password_registration_enabled = false;
    let mut state = TestState::from_pool_with_site_config(pool, config)
        .await
        .unwrap();
    let token = state.token_with_scope("urn:pasion:admin").await;
    let pending = Ulid::generate();
    for path in [
        "/api/v1/auth/register".to_owned(),
        format!("/api/v1/auth/register/{pending}/finish"),
        format!("/api/v1/auth/register/{pending}/resend-verification"),
        "/api/v1/flow/default-registration/start".to_owned(),
        "/api/v1/flow/default-enrollment/start".to_owned(),
    ] {
        let response = state
            .request(Request::post(path).json(serde_json::json!({
                "username":"alice", "password":"example", "password_confirm":"example"
            })))
            .await;
        response.assert_status(StatusCode::FORBIDDEN);
        let body: serde_json::Value = response.json();
        assert_eq!(body["error"], "registration_disabled");
    }
    let response = state
        .request(
            Request::post("/api/admin/v1/users")
                .bearer(&token)
                .json(serde_json::json!({"username":"alice"})),
        )
        .await;
    response.assert_status(StatusCode::CREATED);
    assert!(state.homeserver_admin.query_user("alice").await.is_ok());
}

#[tokio::test]
async fn invitation_registration_binds_token_and_consumes_only_at_finish() {
    setup();
    let pool = pasion_data::test_utils::setup_test_pool().await;
    let mut config = crate::handlers::test_utils::test_site_config();
    config.invite_only = true;
    config.registration_token_required = true;
    config.password_registration_contact_required = false;
    let state = TestState::from_pool_with_site_config(pool, config)
        .await
        .unwrap();
    let mut repo = state.repository().await.unwrap();
    let mut rng = ChaChaRng::seed_from_u64(51);
    let invitation = repo
        .user_registration_token()
        .add(&mut rng, &state.clock, "invite".to_owned(), Some(1), None)
        .await
        .unwrap();
    repo.save().await.unwrap();
    let register = |token: Option<&str>| {
        Request::post("/api/v1/auth/register").json(serde_json::json!({
        "username":"invitee", "password":"test-A9_long-password", "password_confirm":"test-A9_long-password", "registration_token":token
    }))
    };
    let rejected: serde_json::Value = state.request(register(None)).await.json();
    assert_eq!(
        rejected["error"], "registration_token_invalid",
        "{rejected}"
    );
    let started: serde_json::Value = state.request(register(Some("invite"))).await.json();
    assert_eq!(started["status"], "success", "{started}");
    let id = started["id"].as_str().unwrap();
    let mut repo = state.repository().await.unwrap();
    let pending = repo
        .user_registration()
        .lookup(id.parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pending.user_registration_token_id, Some(invitation.id));
    assert_eq!(
        repo.user_registration_token()
            .lookup(invitation.id)
            .await
            .unwrap()
            .unwrap()
            .times_used,
        0
    );
    repo.cancel().await.unwrap();
    let named: serde_json::Value = state
        .request(
            Request::post(format!("/api/v1/auth/register/{id}/display-name"))
                .json(serde_json::json!({"display_name":"Invitee"})),
        )
        .await
        .json();
    assert_eq!(named["status"], "success", "{named}");
    let finished: serde_json::Value = state
        .request(
            Request::post(format!("/api/v1/auth/register/{id}/finish")).json(serde_json::json!({})),
        )
        .await
        .json();
    assert_eq!(finished["status"], "success", "{finished}");
    let mut repo = state.repository().await.unwrap();
    assert_eq!(
        repo.user_registration_token()
            .lookup(invitation.id)
            .await
            .unwrap()
            .unwrap()
            .times_used,
        1
    );
}

#[tokio::test]
async fn test_add_user() {
    setup();
    let pool = pasion_data::test_utils::setup_test_pool().await;
    let mut state = TestState::from_pool(pool.clone()).await.unwrap();
    let token = state.token_with_scope("urn:pasion:admin").await;

    let request = Request::post("/api/admin/v1/users")
        .bearer(&token)
        .json(serde_json::json!({
            "username": "alice",
        }));

    let response = state.request(request).await;
    response.assert_status(StatusCode::CREATED);

    let body: serde_json::Value = response.json();
    assert_eq!(body["data"]["type"], "user");
    let id = body["data"]["id"].as_str().unwrap();
    assert_eq!(body["data"]["attributes"]["username"], "alice");

    // Check that the user was created in the database
    let mut repo = state.repository().await.unwrap();
    let user = repo
        .user()
        .lookup(id.parse().unwrap())
        .await
        .unwrap()
        .unwrap();

    assert_eq!(user.username, "alice");

    // Check that the user was created on the homeserver
    let result = state.homeserver_admin.query_user("alice").await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn test_link_existing_matrix_user() {
    setup();
    let pool = pasion_data::test_utils::setup_test_pool().await;
    let mut config = crate::handlers::test_utils::test_site_config();
    config.password_registration_enabled = false;
    config.self_registration = Some(false);
    let mut state = TestState::from_pool_with_site_config(pool, config)
        .await
        .unwrap();
    let token = state.token_with_scope("urn:pasion:admin").await;
    let anonymous = Request::post("/api/admin/v1/users/link-existing")
        .json(serde_json::json!({"username":"louise"}));
    state
        .request(anonymous)
        .await
        .assert_status(StatusCode::BAD_REQUEST);
    let link = |name: &str| {
        Request::post("/api/admin/v1/users/link-existing")
            .bearer(&token)
            .json(serde_json::json!({"username": name}))
    };
    state
        .request(link("louise"))
        .await
        .assert_status(StatusCode::NOT_FOUND);
    assert!(
        state
            .homeserver_admin
            .is_localpart_available("louise")
            .await
            .unwrap()
    );
    for name in ["louise", "inactive"] {
        state
            .homeserver_admin
            .provision_user(&ProvisionRequest::new(name, name).set_displayname("Original".into()))
            .await
            .unwrap();
    }
    state
        .homeserver_admin
        .delete_user("inactive", false)
        .await
        .unwrap();
    state
        .request(link("inactive"))
        .await
        .assert_status(StatusCode::CONFLICT);
    state
        .request(link("@louise:example.org"))
        .await
        .assert_status(StatusCode::BAD_REQUEST);
    let bypass = Request::post("/api/admin/v1/users/link-existing")
        .bearer(&token)
        .json(serde_json::json!({"username":"louise","skip_homeserver_check":true}));
    state
        .request(bypass)
        .await
        .assert_status(StatusCode::BAD_REQUEST);
    let create = Request::post("/api/admin/v1/users")
        .bearer(&token)
        .json(serde_json::json!({"username":"louise"}));
    state
        .request(create)
        .await
        .assert_status(StatusCode::CONFLICT);
    let response = state.request(link("louise")).await;
    response.assert_status(StatusCode::CREATED);
    let body: serde_json::Value = response.json();
    assert_eq!(body["data"]["attributes"]["username"], "louise");
    state
        .request(link("louise"))
        .await
        .assert_status(StatusCode::CONFLICT);
    let id = body["data"]["id"].as_str().unwrap();
    let password = Request::post(format!("/api/admin/v1/users/{id}/set-password"))
        .bearer(&token)
        .json(serde_json::json!({"password":"this is a good enough password"}));
    state
        .request(password)
        .await
        .assert_status(StatusCode::NO_CONTENT);
    let login = Request::post("/api/v1/auth/login").json(serde_json::json!({
        "username": "louise", "password": "this is a good enough password"
    }));
    let signed_in = state.request(login).await;
    signed_in.assert_status(StatusCode::OK);
    let result: serde_json::Value = signed_in.json();
    assert_eq!(result["status"], "success");
    assert_eq!(
        result["viewer"]["id"],
        crate::handlers::account::NodeType::User.serialize(id.parse().unwrap())
    );
    assert_eq!(result["viewer"]["mxid"], "@louise:example.com");
    let original = state.homeserver_admin.query_user("louise").await.unwrap();
    assert_eq!(original.displayname.as_deref(), Some("Original"));
    let mut repo = state.repository().await.unwrap();
    assert!(!repo.user().exists("inactive").await.unwrap());
}

#[tokio::test]
async fn test_add_user_invalid_username() {
    setup();
    let pool = pasion_data::test_utils::setup_test_pool().await;
    let mut state = TestState::from_pool(pool.clone()).await.unwrap();
    let token = state.token_with_scope("urn:pasion:admin").await;

    let request = Request::post("/api/admin/v1/users")
        .bearer(&token)
        .json(serde_json::json!({
            "username": "this is invalid",
        }));

    let response = state.request(request).await;
    response.assert_status(StatusCode::BAD_REQUEST);

    let body: serde_json::Value = response.json();
    assert_eq!(body["errors"][0]["title"], "Username is not valid");
}

#[tokio::test]
async fn test_add_user_exists() {
    setup();
    let pool = pasion_data::test_utils::setup_test_pool().await;
    let mut state = TestState::from_pool(pool.clone()).await.unwrap();
    let token = state.token_with_scope("urn:pasion:admin").await;

    let request = Request::post("/api/admin/v1/users")
        .bearer(&token)
        .json(serde_json::json!({
            "username": "alice",
        }));

    let response = state.request(request).await;
    response.assert_status(StatusCode::CREATED);

    let body: serde_json::Value = response.json();
    assert_eq!(body["data"]["type"], "user");
    assert_eq!(body["data"]["attributes"]["username"], "alice");

    let request = Request::post("/api/admin/v1/users")
        .bearer(&token)
        .json(serde_json::json!({
            "username": "alice",
        }));

    let response = state.request(request).await;
    response.assert_status(StatusCode::CONFLICT);

    let body: serde_json::Value = response.json();
    assert_eq!(body["errors"][0]["title"], "User already exists");
}

#[tokio::test]
async fn test_add_user_reserved() {
    setup();
    let pool = pasion_data::test_utils::setup_test_pool().await;
    let mut state = TestState::from_pool(pool.clone()).await.unwrap();
    let token = state.token_with_scope("urn:pasion:admin").await;

    // Reserve a username on the homeserver and try to add it
    state.homeserver_admin.reserve_localpart("bob").await;

    let request = Request::post("/api/admin/v1/users")
        .bearer(&token)
        .json(serde_json::json!({
            "username": "bob",
        }));

    let response = state.request(request).await;

    let body: serde_json::Value = response.json();
    assert_eq!(
        body["errors"][0]["title"],
        "Username is reserved by the homeserver"
    );

    // But we can force it with the skip_homeserver_check flag
    let request = Request::post("/api/admin/v1/users")
        .bearer(&token)
        .json(serde_json::json!({
            "username": "bob",
            "skip_homeserver_check": true,
        }));

    let response = state.request(request).await;
    response.assert_status(StatusCode::CREATED);

    let body: serde_json::Value = response.json();
    let id = body["data"]["id"].as_str().unwrap();
    assert_eq!(body["data"]["attributes"]["username"], "bob");

    // Check that the user was created in the database
    let mut repo = state.repository().await.unwrap();
    let user = repo
        .user()
        .lookup(id.parse().unwrap())
        .await
        .unwrap()
        .unwrap();

    assert_eq!(user.username, "bob");
}

#[tokio::test]
async fn test_list_users() {
    setup();
    let pool = pasion_data::test_utils::setup_test_pool().await;
    let mut state = TestState::from_pool(pool.clone()).await.unwrap();
    let token = state.token_with_scope("urn:pasion:admin").await;
    let mut rng = state.rng();

    // Provision two users
    let mut repo = state.repository().await.unwrap();
    repo.user()
        .add(&mut rng, &state.clock, "alice".to_owned())
        .await
        .unwrap();
    repo.user()
        .add(&mut rng, &state.clock, "bob".to_owned())
        .await
        .unwrap();
    repo.save().await.unwrap();

    // Test default behavior (count=true)
    let request = Request::get("/api/admin/v1/users").bearer(&token).empty();
    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let body: serde_json::Value = response.json();
    insta::assert_json_snapshot!(body, @r#"
    {
      "meta": {
        "count": 3
      },
      "data": [
        {
          "type": "user",
          "id": "01FSHN9AG0E6J8AS3YVE0HPDQ1",
          "attributes": {
            "username": "alice",
            "created_at": "2022-01-16T14:40:00Z",
            "updated_at": "2022-01-16T14:40:00Z",
            "locked_at": null,
            "deactivated_at": null,
            "admin": false,
            "legacy_guest": false,
            "display_name": null,
            "avatar_url": null,
            "preferred_locale": null
          },
          "links": {
            "self": "/api/admin/v1/users/01FSHN9AG0E6J8AS3YVE0HPDQ1"
          },
          "meta": {
            "page": {
              "cursor": "01FSHN9AG0E6J8AS3YVE0HPDQ1"
            }
          }
        },
        {
          "type": "user",
          "id": "01FSHN9AG0E7D8TD7WYMBZJCS3",
          "attributes": {
            "username": "admin11399879390506077148",
            "created_at": "2022-01-16T14:40:00Z",
            "updated_at": "2022-01-16T14:40:00Z",
            "locked_at": null,
            "deactivated_at": null,
            "admin": true,
            "legacy_guest": false,
            "display_name": null,
            "avatar_url": null,
            "preferred_locale": null
          },
          "links": {
            "self": "/api/admin/v1/users/01FSHN9AG0E7D8TD7WYMBZJCS3"
          },
          "meta": {
            "page": {
              "cursor": "01FSHN9AG0E7D8TD7WYMBZJCS3"
            }
          }
        },
        {
          "type": "user",
          "id": "01FSHN9AG0ENBAKZ975MGMHW1B",
          "attributes": {
            "username": "bob",
            "created_at": "2022-01-16T14:40:00Z",
            "updated_at": "2022-01-16T14:40:00Z",
            "locked_at": null,
            "deactivated_at": null,
            "admin": false,
            "legacy_guest": false,
            "display_name": null,
            "avatar_url": null,
            "preferred_locale": null
          },
          "links": {
            "self": "/api/admin/v1/users/01FSHN9AG0ENBAKZ975MGMHW1B"
          },
          "meta": {
            "page": {
              "cursor": "01FSHN9AG0ENBAKZ975MGMHW1B"
            }
          }
        }
      ],
      "links": {
        "self": "/api/admin/v1/users?page[first]=10",
        "first": "/api/admin/v1/users?page[first]=10",
        "last": "/api/admin/v1/users?page[last]=10"
      }
    }
    "#);

    // Test count=false
    let request = Request::get("/api/admin/v1/users?count=false")
        .bearer(&token)
        .empty();
    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let body: serde_json::Value = response.json();
    insta::assert_json_snapshot!(body, @r#"
    {
      "data": [
        {
          "type": "user",
          "id": "01FSHN9AG0E6J8AS3YVE0HPDQ1",
          "attributes": {
            "username": "alice",
            "created_at": "2022-01-16T14:40:00Z",
            "updated_at": "2022-01-16T14:40:00Z",
            "locked_at": null,
            "deactivated_at": null,
            "admin": false,
            "legacy_guest": false,
            "display_name": null,
            "avatar_url": null,
            "preferred_locale": null
          },
          "links": {
            "self": "/api/admin/v1/users/01FSHN9AG0E6J8AS3YVE0HPDQ1"
          },
          "meta": {
            "page": {
              "cursor": "01FSHN9AG0E6J8AS3YVE0HPDQ1"
            }
          }
        },
        {
          "type": "user",
          "id": "01FSHN9AG0E7D8TD7WYMBZJCS3",
          "attributes": {
            "username": "admin11399879390506077148",
            "created_at": "2022-01-16T14:40:00Z",
            "updated_at": "2022-01-16T14:40:00Z",
            "locked_at": null,
            "deactivated_at": null,
            "admin": true,
            "legacy_guest": false,
            "display_name": null,
            "avatar_url": null,
            "preferred_locale": null
          },
          "links": {
            "self": "/api/admin/v1/users/01FSHN9AG0E7D8TD7WYMBZJCS3"
          },
          "meta": {
            "page": {
              "cursor": "01FSHN9AG0E7D8TD7WYMBZJCS3"
            }
          }
        },
        {
          "type": "user",
          "id": "01FSHN9AG0ENBAKZ975MGMHW1B",
          "attributes": {
            "username": "bob",
            "created_at": "2022-01-16T14:40:00Z",
            "updated_at": "2022-01-16T14:40:00Z",
            "locked_at": null,
            "deactivated_at": null,
            "admin": false,
            "legacy_guest": false,
            "display_name": null,
            "avatar_url": null,
            "preferred_locale": null
          },
          "links": {
            "self": "/api/admin/v1/users/01FSHN9AG0ENBAKZ975MGMHW1B"
          },
          "meta": {
            "page": {
              "cursor": "01FSHN9AG0ENBAKZ975MGMHW1B"
            }
          }
        }
      ],
      "links": {
        "self": "/api/admin/v1/users?count=false&page[first]=10",
        "first": "/api/admin/v1/users?count=false&page[first]=10",
        "last": "/api/admin/v1/users?count=false&page[last]=10"
      }
    }
    "#);

    // Test count=only
    let request = Request::get("/api/admin/v1/users?count=only")
        .bearer(&token)
        .empty();
    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let body: serde_json::Value = response.json();
    insta::assert_json_snapshot!(body, @r#"
    {
      "meta": {
        "count": 3
      },
      "links": {
        "self": "/api/admin/v1/users?count=only"
      }
    }
    "#);

    // Test count=false with filtering
    let request = Request::get("/api/admin/v1/users?count=false&filter[search]=alice")
        .bearer(&token)
        .empty();
    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let body: serde_json::Value = response.json();
    insta::assert_json_snapshot!(body, @r#"
    {
      "data": [
        {
          "type": "user",
          "id": "01FSHN9AG0E6J8AS3YVE0HPDQ1",
          "attributes": {
            "username": "alice",
            "created_at": "2022-01-16T14:40:00Z",
            "updated_at": "2022-01-16T14:40:00Z",
            "locked_at": null,
            "deactivated_at": null,
            "admin": false,
            "legacy_guest": false,
            "display_name": null,
            "avatar_url": null,
            "preferred_locale": null
          },
          "links": {
            "self": "/api/admin/v1/users/01FSHN9AG0E6J8AS3YVE0HPDQ1"
          },
          "meta": {
            "page": {
              "cursor": "01FSHN9AG0E6J8AS3YVE0HPDQ1"
            }
          }
        }
      ],
      "links": {
        "self": "/api/admin/v1/users?filter[search]=alice&count=false&page[first]=10",
        "first": "/api/admin/v1/users?filter[search]=alice&count=false&page[first]=10",
        "last": "/api/admin/v1/users?filter[search]=alice&count=false&page[last]=10"
      }
    }
    "#);

    // Test count=only with filtering
    let request = Request::get("/api/admin/v1/users?count=only&filter[search]=alice")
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
            "self": "/api/admin/v1/users?filter[search]=alice&count=only"
          }
        }
        "#);
}

#[tokio::test]
async fn test_set_password() {
    setup();
    let pool = pasion_data::test_utils::setup_test_pool().await;
    let mut state = TestState::from_pool(pool.clone()).await.unwrap();
    let token = state.token_with_scope("urn:pasion:admin").await;

    // Create a user
    let mut repo = state.repository().await.unwrap();
    let user = repo
        .user()
        .add(&mut state.rng(), &state.clock, "alice".to_owned())
        .await
        .unwrap();

    // Double-check that the user doesn't have a password
    let user_password = repo.user_password().active(&user).await.unwrap();
    assert!(user_password.is_none());

    repo.save().await.unwrap();

    let user_id = user.id;

    // Set the password through the API
    let request = Request::post(format!("/api/admin/v1/users/{user_id}/set-password"))
        .bearer(&token)
        .json(serde_json::json!({
            "password": "this is a good enough password",
        }));

    let response = state.request(request).await;
    response.assert_status(StatusCode::NO_CONTENT);

    // Check that the user now has a password
    let mut repo = state.repository().await.unwrap();
    let user_password = repo.user_password().active(&user).await.unwrap().unwrap();
    let password = Zeroizing::new(String::from("this is a good enough password"));
    let res = state
        .password_manager
        .verify(
            user_password.version,
            password,
            user_password.hashed_password,
        )
        .await
        .unwrap();
    assert_eq!(res, PasswordVerificationResult::Matched(()));
}

#[tokio::test]
async fn removed_force_password_reset_action_does_not_lock_the_user() {
    setup();
    let pool = pasion_data::test_utils::setup_test_pool().await;
    let mut state = TestState::from_pool(pool).await.unwrap();
    let token = state.token_with_scope("urn:pasion:admin").await;
    let mut repo = state.repository().await.unwrap();
    let user = repo
        .user()
        .add(&mut state.rng(), &state.clock, "alice".to_owned())
        .await
        .unwrap();
    repo.save().await.unwrap();
    let request = Request::post(format!("/api/admin/v1/users/{}/risk-action", user.id))
        .bearer(&token)
        .json(serde_json::json!({ "action": "force_password_reset" }));
    state
        .request(request)
        .await
        .assert_status(StatusCode::BAD_REQUEST);
    let mut repo = state.repository().await.unwrap();
    assert!(
        repo.user()
            .lookup(user.id)
            .await
            .unwrap()
            .unwrap()
            .is_valid()
    );
}

#[tokio::test]
async fn reset_password_only_finishes_requested_browser_sessions() {
    setup();
    let pool = pasion_data::test_utils::setup_test_pool().await;
    let mut state = TestState::from_pool(pool).await.unwrap();
    let token = state.token_with_scope("urn:pasion:admin").await;
    let mut repo = state.repository().await.unwrap();
    let mut rng = state.rng();
    let user = repo
        .user()
        .add(&mut rng, &state.clock, "alice".to_owned())
        .await
        .unwrap();
    let other = repo
        .user()
        .add(&mut rng, &state.clock, "bob".to_owned())
        .await
        .unwrap();
    let session = repo
        .browser_session()
        .add(&mut rng, &state.clock, &user, None)
        .await
        .unwrap();
    let unrelated = repo
        .browser_session()
        .add(&mut rng, &state.clock, &other, None)
        .await
        .unwrap();
    repo.save().await.unwrap();

    let url = format!("/api/admin/v1/users/{}/reset-password", user.id);
    let weak = Request::post(url.as_str())
        .bearer(&token)
        .json(serde_json::json!({
            "password": "password",
            "end_browser_sessions": true,
        }));
    state
        .request(weak)
        .await
        .assert_status(StatusCode::BAD_REQUEST);

    for (end, expected) in [(false, 0), (true, 1), (true, 0)] {
        let request = Request::post(url.as_str())
            .bearer(&token)
            .json(serde_json::json!({
                "password": "this is a good enough password",
                "end_browser_sessions": end,
            }));
        let response = state.request(request).await;
        response.assert_status(StatusCode::OK);
        let body: serde_json::Value = response.json();
        assert_eq!(body, serde_json::json!({"sessions_terminated": expected}));
        let mut repo = state.repository().await.unwrap();
        assert!(repo.user_password().active(&user).await.unwrap().is_some());
        let current = repo
            .browser_session()
            .lookup(session.id)
            .await
            .unwrap()
            .unwrap();
        let preserved = repo
            .browser_session()
            .lookup(unrelated.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(current.finished_at.is_some(), end);
        assert!(preserved.finished_at.is_none());
        repo.cancel().await.unwrap();
    }
}

#[tokio::test]
async fn test_weak_password() {
    setup();
    let pool = pasion_data::test_utils::setup_test_pool().await;
    let mut state = TestState::from_pool(pool.clone()).await.unwrap();
    let token = state.token_with_scope("urn:pasion:admin").await;

    // Create a user
    let mut repo = state.repository().await.unwrap();
    let user = repo
        .user()
        .add(&mut state.rng(), &state.clock, "alice".to_owned())
        .await
        .unwrap();
    repo.save().await.unwrap();

    let user_id = user.id;

    // Set a weak password through the API
    let request = Request::post(format!("/api/admin/v1/users/{user_id}/set-password"))
        .bearer(&token)
        .json(serde_json::json!({
            "password": "password",
        }));

    let response = state.request(request).await;
    response.assert_status(StatusCode::BAD_REQUEST);

    // Check that the user still has a password
    let mut repo = state.repository().await.unwrap();
    let user_password = repo.user_password().active(&user).await.unwrap();
    assert!(user_password.is_none());
    repo.save().await.unwrap();

    // Now try with the skip_password_check flag
    let request = Request::post(format!("/api/admin/v1/users/{user_id}/set-password"))
        .bearer(&token)
        .json(serde_json::json!({
            "password": "password",
            "skip_password_check": true,
        }));

    let response = state.request(request).await;
    response.assert_status(StatusCode::NO_CONTENT);

    // Check that the user now has a password
    let mut repo = state.repository().await.unwrap();
    let user_password = repo.user_password().active(&user).await.unwrap().unwrap();
    let password = Zeroizing::new("password".to_owned());
    let res = state
        .password_manager
        .verify(
            user_password.version,
            password,
            user_password.hashed_password,
        )
        .await
        .unwrap();
    assert_eq!(res, PasswordVerificationResult::Matched(()));
}

#[tokio::test]
async fn test_unknown_user() {
    setup();
    let pool = pasion_data::test_utils::setup_test_pool().await;
    let mut state = TestState::from_pool(pool.clone()).await.unwrap();
    let token = state.token_with_scope("urn:pasion:admin").await;

    // Set the password through the API
    let request = Request::post("/api/admin/v1/users/01040G2081040G2081040G2081/set-password")
        .bearer(&token)
        .json(serde_json::json!({
            "password": "this is a good enough password",
        }));

    let response = state.request(request).await;
    response.assert_status(StatusCode::NOT_FOUND);

    let body: serde_json::Value = response.json();
    assert_eq!(
        body["errors"][0]["title"],
        "User ID 01040G2081040G2081040G2081 not found"
    );
}

#[tokio::test]
async fn test_disabled() {
    setup();
    let pool = pasion_data::test_utils::setup_test_pool().await;
    let mut state = TestState::from_pool(pool.clone()).await.unwrap();
    state.password_manager = PasswordManager::disabled();
    let token = state.token_with_scope("urn:pasion:admin").await;

    let request = Request::post("/api/admin/v1/users/01040G2081040G2081040G2081/set-password")
        .bearer(&token)
        .json(serde_json::json!({
            "password": "hunter2",
        }));

    let response = state.request(request).await;
    response.assert_status(StatusCode::FORBIDDEN);

    let body: serde_json::Value = response.json();
    assert_eq!(body["errors"][0]["title"], "Password auth is disabled");
}

#[tokio::test]
async fn test_patch_user_profile_and_state() {
    setup();
    let pool = pasion_data::test_utils::setup_test_pool().await;
    let mut state = TestState::from_pool(pool.clone()).await.unwrap();
    let unique = unique_test_nonce();
    state
        .clock
        .advance(SignedDuration::from_secs(unique as i64));
    let token = state.token_with_scope("urn:pasion:admin").await;
    let username = format!("alice{}", Ulid::generate().to_string().to_lowercase());
    let mut rng = ChaChaRng::seed_from_u64(unique);

    let mut repo = state.repository().await.unwrap();
    let user = repo
        .user()
        .add(&mut rng, &state.clock, username.clone())
        .await
        .unwrap();
    state
        .homeserver_admin
        .provision_user(&ProvisionRequest::new(&user.username, &user.sub))
        .await
        .unwrap();
    repo.save().await.unwrap();

    let request = Request::patch(format!("/api/admin/v1/users/{}", user.id))
        .bearer(&token)
        .json(serde_json::json!({
            "display_name": "Alice Admin",
            "preferred_locale": "zh-CN",
            "admin": true,
            "locked": true
        }));

    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let body: serde_json::Value = response.json();

    assert_eq!(body["data"]["attributes"]["display_name"], "Alice Admin");
    assert_eq!(body["data"]["attributes"]["preferred_locale"], "zh-CN");
    assert_eq!(body["data"]["attributes"]["admin"], true);
    assert!(body["data"]["attributes"]["locked_at"].is_string());

    let user = state.homeserver_admin.query_user(&username).await.unwrap();
    assert_eq!(user.displayname.as_deref(), Some("Alice Admin"));
}

#[tokio::test]
async fn test_patch_user_null_clears_field() {
    setup();
    let pool = pasion_data::test_utils::setup_test_pool().await;
    let mut state = TestState::from_pool(pool.clone()).await.unwrap();
    let unique = unique_test_nonce();
    state
        .clock
        .advance(SignedDuration::from_secs(unique as i64));
    let token = state.token_with_scope("urn:pasion:admin").await;
    let username = format!("alice{}", Ulid::generate().to_string().to_lowercase());
    let mut rng = ChaChaRng::seed_from_u64(unique);

    let mut repo = state.repository().await.unwrap();
    let user = repo
        .user()
        .add(&mut rng, &state.clock, username.clone())
        .await
        .unwrap();
    state
        .homeserver_admin
        .provision_user(&ProvisionRequest::new(&user.username, &user.sub))
        .await
        .unwrap();
    repo.save().await.unwrap();

    let request = Request::patch(format!("/api/admin/v1/users/{}", user.id))
        .bearer(&token)
        .json(serde_json::json!({
            "display_name": "Alice Admin",
            "preferred_locale": "zh-CN"
        }));
    state.request(request).await.assert_status(StatusCode::OK);

    // An explicit `null` clears the field, an omitted field is left alone.
    let request = Request::patch(format!("/api/admin/v1/users/{}", user.id))
        .bearer(&token)
        .json(serde_json::json!({ "display_name": null }));
    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let body: serde_json::Value = response.json();
    assert_eq!(
        body["data"]["attributes"]["display_name"],
        serde_json::Value::Null
    );
    assert_eq!(body["data"]["attributes"]["preferred_locale"], "zh-CN");

    let mut repo = state.repository().await.unwrap();
    let stored = repo.user().lookup(user.id).await.unwrap().unwrap();
    assert_eq!(stored.display_name, None);
    assert_eq!(stored.preferred_locale.as_deref(), Some("zh-CN"));
}

#[tokio::test]
async fn test_add_user_rejects_malformed_body() {
    setup();
    let pool = pasion_data::test_utils::setup_test_pool().await;
    let mut state = TestState::from_pool(pool).await.unwrap();
    let token = state.token_with_scope("urn:pasion:admin").await;

    let request = Request::post("/api/admin/v1/users")
        .bearer(&token)
        .json(serde_json::json!({ "username": 42 }));
    state
        .request(request)
        .await
        .assert_status(StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_patch_user_reactivate() {
    setup();
    let pool = pasion_data::test_utils::setup_test_pool().await;
    let mut state = TestState::from_pool(pool.clone()).await.unwrap();
    let unique = unique_test_nonce();
    state
        .clock
        .advance(SignedDuration::from_secs(unique as i64));
    let token = state.token_with_scope("urn:pasion:admin").await;
    let username = format!("alice{}", Ulid::generate().to_string().to_lowercase());
    let mut rng = ChaChaRng::seed_from_u64(unique);

    let mut repo = state.repository().await.unwrap();
    let user = repo
        .user()
        .add(&mut rng, &state.clock, username)
        .await
        .unwrap();
    let user = repo.user().deactivate(&state.clock, user).await.unwrap();
    repo.save().await.unwrap();

    state
        .homeserver_admin
        .provision_user(&ProvisionRequest::new(&user.username, &user.sub))
        .await
        .unwrap();
    state
        .homeserver_admin
        .delete_user(&user.username, true)
        .await
        .unwrap();

    let request = Request::patch(format!("/api/admin/v1/users/{}", user.id))
        .bearer(&token)
        .json(serde_json::json!({
            "deactivated": false
        }));

    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let body: serde_json::Value = response.json();
    assert_eq!(
        body["data"]["attributes"]["deactivated_at"],
        serde_json::Value::Null
    );

    let matrix_user = state
        .homeserver_admin
        .query_user(&user.username)
        .await
        .unwrap();
    assert!(!matrix_user.deactivated);
}

/// Create a user directly in the repository and provision it on the mock
/// homeserver, optionally as an administrator.
async fn add_provisioned_user(state: &mut TestState, admin: bool) -> pasion_data::User {
    let unique = unique_test_nonce();
    let username = format!("user{}", Ulid::generate().to_string().to_lowercase());
    let mut rng = ChaChaRng::seed_from_u64(unique);

    let mut repo = state.repository().await.unwrap();
    let mut user = repo
        .user()
        .add(&mut rng, &state.clock, username)
        .await
        .unwrap();
    if admin {
        user = repo.user().set_can_request_admin(user, true).await.unwrap();
    }
    repo.save().await.unwrap();

    state
        .homeserver_admin
        .provision_user(&ProvisionRequest::new(&user.username, &user.sub).set_admin(admin))
        .await
        .unwrap();
    user
}

#[tokio::test]
async fn test_admin_scope_requires_admin_user() {
    setup();
    let pool = pasion_data::test_utils::setup_test_pool().await;
    let mut state = TestState::from_pool(pool).await.unwrap();

    // A regular user holding a token with the admin scope is still refused.
    let user = add_provisioned_user(&mut state, false).await;
    let token = state.token_for_user(&user, "urn:pasion:admin").await;
    let request = Request::get("/api/admin/v1/users").bearer(&token).empty();
    state
        .request(request)
        .await
        .assert_status(StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn test_demoted_admin_loses_access_immediately() {
    setup();
    let pool = pasion_data::test_utils::setup_test_pool().await;
    let mut state = TestState::from_pool(pool).await.unwrap();

    // Keep a second administrator around so the demotion is allowed.
    let operator_token = state.token_with_scope("urn:pasion:admin").await;
    let user = add_provisioned_user(&mut state, true).await;
    let token = state.token_for_user(&user, "urn:pasion:admin").await;

    let request = Request::get("/api/admin/v1/users").bearer(&token).empty();
    state.request(request).await.assert_status(StatusCode::OK);

    let request = Request::patch(format!("/api/admin/v1/users/{}", user.id))
        .bearer(&operator_token)
        .json(serde_json::json!({ "admin": false }));
    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let body: serde_json::Value = response.json();
    assert_eq!(body["data"]["attributes"]["admin"], false);

    // The already-issued token stops working right away...
    let request = Request::get("/api/admin/v1/users").bearer(&token).empty();
    state
        .request(request)
        .await
        .assert_status(StatusCode::FORBIDDEN);

    // ...and the homeserver admin flag was revoked as well.
    assert_eq!(
        state.homeserver_admin.is_admin(&user.username).await,
        Some(false)
    );
}

#[tokio::test]
async fn test_patch_admin_syncs_homeserver() {
    setup();
    let pool = pasion_data::test_utils::setup_test_pool().await;
    let mut state = TestState::from_pool(pool).await.unwrap();
    let token = state.token_with_scope("urn:pasion:admin").await;
    let user = add_provisioned_user(&mut state, false).await;

    let request = Request::patch(format!("/api/admin/v1/users/{}", user.id))
        .bearer(&token)
        .json(serde_json::json!({ "admin": true }));
    state.request(request).await.assert_status(StatusCode::OK);
    assert_eq!(
        state.homeserver_admin.is_admin(&user.username).await,
        Some(true)
    );

    let request = Request::patch(format!("/api/admin/v1/users/{}", user.id))
        .bearer(&token)
        .json(serde_json::json!({ "admin": false }));
    state.request(request).await.assert_status(StatusCode::OK);
    assert_eq!(
        state.homeserver_admin.is_admin(&user.username).await,
        Some(false)
    );
}

#[tokio::test]
async fn test_cannot_remove_last_admin() {
    setup();
    let pool = pasion_data::test_utils::setup_test_pool().await;
    let mut state = TestState::from_pool(pool).await.unwrap();

    // The only administrator tries to demote, lock or deactivate itself.
    let user = add_provisioned_user(&mut state, true).await;
    let token = state.token_for_user(&user, "urn:pasion:admin").await;

    for patch in [
        serde_json::json!({ "admin": false }),
        serde_json::json!({ "locked": true }),
        serde_json::json!({ "deactivated": true }),
    ] {
        let request = Request::patch(format!("/api/admin/v1/users/{}", user.id))
            .bearer(&token)
            .json(patch);
        state
            .request(request)
            .await
            .assert_status(StatusCode::CONFLICT);
    }

    let mut repo = state.repository().await.unwrap();
    let stored = repo.user().lookup(user.id).await.unwrap().unwrap();
    assert!(stored.can_request_admin);
    assert!(stored.is_valid());
    assert_eq!(
        state.homeserver_admin.is_admin(&user.username).await,
        Some(true)
    );
}

#[tokio::test]
async fn test_locked_admin_cannot_use_admin_api() {
    setup();
    let pool = pasion_data::test_utils::setup_test_pool().await;
    let mut state = TestState::from_pool(pool).await.unwrap();

    // Another admin exists, so locking this one is allowed.
    let _other = add_provisioned_user(&mut state, true).await;
    let user = add_provisioned_user(&mut state, true).await;
    let token = state.token_for_user(&user, "urn:pasion:admin").await;

    let request = Request::get("/api/admin/v1/users").bearer(&token).empty();
    state.request(request).await.assert_status(StatusCode::OK);

    let mut repo = state.repository().await.unwrap();
    repo.user().lock(&state.clock, user).await.unwrap();
    repo.save().await.unwrap();

    let request = Request::get("/api/admin/v1/users").bearer(&token).empty();
    state
        .request(request)
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
}
