// Copyright 2024, 2025 Taidge Ltd.
// Copyright 2024 The Matrix.org Foundation C.I.C.
//
// SPDX-License-Identifier: Apache-2.0

use std::net::IpAddr;

use pasion_data::personal::{
    PersonalAccessToken as DataModelPersonalAccessToken,
    session::{PersonalSession as DataModelPersonalSession, PersonalSessionOwner},
};
use salvo_oapi::ToSchema;
use schemars::JsonSchema;
use serde::Serialize;
use thiserror::Error;
use time::OffsetDateTime;
use ulid::Ulid;

/// A resource, with a type and an ID
pub trait Resource {
    /// The type of the resource
    const KIND: &'static str;

    /// The canonical path prefix for this kind of resource
    const PATH: &'static str;

    /// The ID of the resource
    fn id(&self) -> Ulid;

    /// The canonical path for this resource
    ///
    /// This is the concatenation of the canonical path prefix and the ID
    fn path(&self) -> String {
        format!("{}/{}", Self::PATH, self.id())
    }
}

/// A user
#[derive(Serialize, JsonSchema, ToSchema)]
pub struct User {
    #[serde(skip)]
    id: Ulid,

    /// The username (localpart) of the user
    username: String,

    /// When the user was created
    #[salvo(schema(value_type = String, format = "date-time"))]
    #[serde(with = "time::serde::rfc3339")]
    #[schemars(with = "crate::handlers::admin::schema::Timestamp")]
    created_at: OffsetDateTime,

    /// When the user was last updated through the local account model.
    #[salvo(schema(value_type = String, format = "date-time"))]
    #[serde(with = "time::serde::rfc3339")]
    #[schemars(with = "crate::handlers::admin::schema::Timestamp")]
    updated_at: OffsetDateTime,

    /// When the user was locked. If null, the user is not locked.
    #[salvo(schema(value_type = Option<String>, format = "date-time"))]
    #[serde(with = "time::serde::rfc3339::option")]
    #[schemars(with = "Option<crate::handlers::admin::schema::Timestamp>")]
    locked_at: Option<OffsetDateTime>,

    /// When the user was deactivated. If null, the user is not deactivated.
    #[salvo(schema(value_type = Option<String>, format = "date-time"))]
    #[serde(with = "time::serde::rfc3339::option")]
    #[schemars(with = "Option<crate::handlers::admin::schema::Timestamp>")]
    deactivated_at: Option<OffsetDateTime>,

    /// Whether the user can request admin privileges.
    admin: bool,

    /// Whether the user was a guest before migrating to Pasion,
    legacy_guest: bool,

    /// Human-facing display name stored by Pasion.
    display_name: Option<String>,

    /// Optional avatar URL stored by Pasion.
    avatar_url: Option<String>,

    /// Preferred locale stored for this user.
    preferred_locale: Option<String>,
}

impl From<pasion_data::User> for User {
    fn from(user: pasion_data::User) -> Self {
        Self {
            id: user.id,
            username: user.username,
            created_at: user.created_at,
            updated_at: user.updated_at,
            locked_at: user.locked_at,
            deactivated_at: user.deactivated_at,
            admin: user.can_request_admin,
            legacy_guest: user.is_guest,
            display_name: user.display_name,
            avatar_url: user.avatar_url,
            preferred_locale: user.preferred_locale,
        }
    }
}

impl Resource for User {
    const KIND: &'static str = "user";
    const PATH: &'static str = "/api/admin/v1/users";

    fn id(&self) -> Ulid {
        self.id
    }
}

/// An email address for a user
#[derive(Serialize, JsonSchema, ToSchema)]
pub struct UserEmail {
    #[serde(skip)]
    id: Ulid,

    /// When the object was created
    #[salvo(schema(value_type = String, format = "date-time"))]
    #[serde(with = "time::serde::rfc3339")]
    #[schemars(with = "crate::handlers::admin::schema::Timestamp")]
    created_at: OffsetDateTime,

    /// When the object was last updated
    #[salvo(schema(value_type = String, format = "date-time"))]
    #[serde(with = "time::serde::rfc3339")]
    #[schemars(with = "crate::handlers::admin::schema::Timestamp")]
    updated_at: OffsetDateTime,

    /// The ID of the user who owns this email address
    #[schemars(with = "super::schema::Ulid")]
    user_id: Ulid,

    /// The email address
    email: String,

    /// When the email was confirmed, if ever.
    #[salvo(schema(value_type = Option<String>, format = "date-time"))]
    #[serde(with = "time::serde::rfc3339::option")]
    #[schemars(with = "Option<crate::handlers::admin::schema::Timestamp>")]
    confirmed_at: Option<OffsetDateTime>,

    /// Whether this email is the primary email for the account.
    is_primary: bool,
}

impl Resource for UserEmail {
    const KIND: &'static str = "user-email";
    const PATH: &'static str = "/api/admin/v1/user-emails";

    fn id(&self) -> Ulid {
        self.id
    }
}

impl From<pasion_data::UserEmail> for UserEmail {
    fn from(value: pasion_data::UserEmail) -> Self {
        Self {
            id: value.id,
            created_at: value.created_at,
            updated_at: value.updated_at,
            user_id: value.user_id,
            email: value.email,
            confirmed_at: value.confirmed_at,
            is_primary: value.is_primary,
        }
    }
}

/// A OAuth 2.0 session
#[derive(Serialize, JsonSchema, ToSchema)]
pub struct OAuth2Session {
    #[serde(skip)]
    id: Ulid,

    /// When the object was created
    #[salvo(schema(value_type = String, format = "date-time"))]
    #[serde(with = "time::serde::rfc3339")]
    #[schemars(with = "crate::handlers::admin::schema::Timestamp")]
    created_at: OffsetDateTime,

    /// When the session was finished
    #[salvo(schema(value_type = Option<String>, format = "date-time"))]
    #[serde(with = "time::serde::rfc3339::option")]
    #[schemars(with = "Option<crate::handlers::admin::schema::Timestamp>")]
    finished_at: Option<OffsetDateTime>,

    /// The ID of the user who owns the session
    #[schemars(with = "Option<super::schema::Ulid>")]
    user_id: Option<Ulid>,

    /// The ID of the browser session which started this session
    #[schemars(with = "Option<super::schema::Ulid>")]
    user_session_id: Option<Ulid>,

    /// The ID of the client which requested this session
    #[schemars(with = "super::schema::Ulid")]
    client_id: Ulid,

    /// The scope granted for this session
    scope: String,

    /// The user agent string of the client which started this session
    user_agent: Option<String>,

    /// The last time the session was active
    #[salvo(schema(value_type = Option<String>, format = "date-time"))]
    #[serde(with = "time::serde::rfc3339::option")]
    #[schemars(with = "Option<crate::handlers::admin::schema::Timestamp>")]
    last_active_at: Option<OffsetDateTime>,

    /// The last IP address used by the session
    last_active_ip: Option<IpAddr>,

    /// The user-provided name, if any
    human_name: Option<String>,
}

impl From<pasion_data::Session> for OAuth2Session {
    fn from(session: pasion_data::Session) -> Self {
        Self {
            id: session.id,
            created_at: session.created_at,
            finished_at: session.finished_at(),
            user_id: session.user_id,
            user_session_id: session.user_session_id,
            client_id: session.client_id,
            scope: session.scope.to_string(),
            user_agent: session.user_agent,
            last_active_at: session.last_active_at,
            last_active_ip: session.last_active_ip,
            human_name: session.human_name,
        }
    }
}

impl Resource for OAuth2Session {
    const KIND: &'static str = "oauth2-session";
    const PATH: &'static str = "/api/admin/v1/oauth2-sessions";

    fn id(&self) -> Ulid {
        self.id
    }
}

/// The browser (cookie) session for a user
#[derive(Serialize, JsonSchema, ToSchema)]
pub struct UserSession {
    #[serde(skip)]
    id: Ulid,

    /// When the object was created
    #[salvo(schema(value_type = String, format = "date-time"))]
    #[serde(with = "time::serde::rfc3339")]
    #[schemars(with = "crate::handlers::admin::schema::Timestamp")]
    created_at: OffsetDateTime,

    /// When the session was finished
    #[salvo(schema(value_type = Option<String>, format = "date-time"))]
    #[serde(with = "time::serde::rfc3339::option")]
    #[schemars(with = "Option<crate::handlers::admin::schema::Timestamp>")]
    finished_at: Option<OffsetDateTime>,

    /// The ID of the user who owns the session
    #[schemars(with = "super::schema::Ulid")]
    user_id: Ulid,

    /// The user agent string of the client which started this session
    user_agent: Option<String>,

    /// The last time the session was active
    #[salvo(schema(value_type = Option<String>, format = "date-time"))]
    #[serde(with = "time::serde::rfc3339::option")]
    #[schemars(with = "Option<crate::handlers::admin::schema::Timestamp>")]
    last_active_at: Option<OffsetDateTime>,

    /// The last IP address used by the session
    last_active_ip: Option<IpAddr>,
}

impl From<pasion_data::BrowserSession> for UserSession {
    fn from(value: pasion_data::BrowserSession) -> Self {
        Self {
            id: value.id,
            created_at: value.created_at,
            finished_at: value.finished_at,
            user_id: value.user.id,
            user_agent: value.user_agent,
            last_active_at: value.last_active_at,
            last_active_ip: value.last_active_ip,
        }
    }
}

impl Resource for UserSession {
    const KIND: &'static str = "user-session";
    const PATH: &'static str = "/api/admin/v1/user-sessions";

    fn id(&self) -> Ulid {
        self.id
    }
}

/// An upstream OAuth 2.0 link
#[derive(Serialize, JsonSchema, ToSchema)]
pub struct UpstreamOAuthLink {
    #[serde(skip)]
    id: Ulid,

    /// When the object was created
    #[salvo(schema(value_type = String, format = "date-time"))]
    #[serde(with = "time::serde::rfc3339")]
    #[schemars(with = "crate::handlers::admin::schema::Timestamp")]
    created_at: OffsetDateTime,

    /// When the object was last updated
    #[salvo(schema(value_type = String, format = "date-time"))]
    #[serde(with = "time::serde::rfc3339")]
    #[schemars(with = "crate::handlers::admin::schema::Timestamp")]
    updated_at: OffsetDateTime,

    /// The ID of the provider
    #[schemars(with = "super::schema::Ulid")]
    provider_id: Ulid,

    /// The subject of the upstream account, unique per provider
    subject: String,

    /// The ID of the user who owns this link, if any
    #[schemars(with = "Option<super::schema::Ulid>")]
    user_id: Option<Ulid>,

    /// A human-readable name of the upstream account
    human_account_name: Option<String>,
}

impl Resource for UpstreamOAuthLink {
    const KIND: &'static str = "upstream-oauth-link";
    const PATH: &'static str = "/api/admin/v1/upstream-oauth-links";

    fn id(&self) -> Ulid {
        self.id
    }
}

impl From<pasion_data::UpstreamOAuthLink> for UpstreamOAuthLink {
    fn from(value: pasion_data::UpstreamOAuthLink) -> Self {
        Self {
            id: value.id,
            created_at: value.created_at,
            updated_at: value.updated_at,
            provider_id: value.provider_id,
            subject: value.subject,
            user_id: value.user_id,
            human_account_name: value.human_account_name,
        }
    }
}

/// The policy data
#[derive(Serialize, JsonSchema, ToSchema)]
pub struct PolicyData {
    #[serde(skip)]
    id: Ulid,

    /// The creation date of the policy data
    #[salvo(schema(value_type = String, format = "date-time"))]
    #[serde(with = "time::serde::rfc3339")]
    #[schemars(with = "crate::handlers::admin::schema::Timestamp")]
    created_at: OffsetDateTime,

    /// The policy data content
    data: serde_json::Value,
}

impl From<pasion_data::PolicyData> for PolicyData {
    fn from(policy_data: pasion_data::PolicyData) -> Self {
        Self {
            id: policy_data.id,
            created_at: policy_data.created_at,
            data: policy_data.data,
        }
    }
}

impl Resource for PolicyData {
    const KIND: &'static str = "policy-data";
    const PATH: &'static str = "/api/admin/v1/policy-data";

    fn id(&self) -> Ulid {
        self.id
    }
}

/// A registration token
#[derive(Serialize, JsonSchema, ToSchema)]
pub struct UserRegistrationToken {
    #[serde(skip)]
    id: Ulid,

    /// The token string
    token: String,

    /// Whether the token is valid
    valid: bool,

    /// Maximum number of times this token can be used
    usage_limit: Option<u32>,

    /// Number of times this token has been used
    times_used: u32,

    /// When the token was created
    #[salvo(schema(value_type = String, format = "date-time"))]
    #[serde(with = "time::serde::rfc3339")]
    #[schemars(with = "crate::handlers::admin::schema::Timestamp")]
    created_at: OffsetDateTime,

    /// When the token was last used. If null, the token has never been used.
    #[salvo(schema(value_type = Option<String>, format = "date-time"))]
    #[serde(with = "time::serde::rfc3339::option")]
    #[schemars(with = "Option<crate::handlers::admin::schema::Timestamp>")]
    last_used_at: Option<OffsetDateTime>,

    /// When the token expires. If null, the token never expires.
    #[salvo(schema(value_type = Option<String>, format = "date-time"))]
    #[serde(with = "time::serde::rfc3339::option")]
    #[schemars(with = "Option<crate::handlers::admin::schema::Timestamp>")]
    expires_at: Option<OffsetDateTime>,

    /// When the token was revoked. If null, the token is not revoked.
    #[salvo(schema(value_type = Option<String>, format = "date-time"))]
    #[serde(with = "time::serde::rfc3339::option")]
    #[schemars(with = "Option<crate::handlers::admin::schema::Timestamp>")]
    revoked_at: Option<OffsetDateTime>,
}

impl UserRegistrationToken {
    pub fn new(token: pasion_data::UserRegistrationToken, now: OffsetDateTime) -> Self {
        Self {
            id: token.id,
            valid: token.is_valid(now),
            token: token.token,
            usage_limit: token.usage_limit,
            times_used: token.times_used,
            created_at: token.created_at,
            last_used_at: token.last_used_at,
            expires_at: token.expires_at,
            revoked_at: token.revoked_at,
        }
    }
}

impl Resource for UserRegistrationToken {
    const KIND: &'static str = "user-registration_token";
    const PATH: &'static str = "/api/admin/v1/user-registration-tokens";

    fn id(&self) -> Ulid {
        self.id
    }
}

/// An upstream OAuth 2.0 provider
///
/// Exposes the full provider configuration except the client secret, which is
/// write-only (see `has_client_secret`).
#[derive(Serialize, JsonSchema, ToSchema)]
pub struct UpstreamOAuthProvider {
    #[serde(skip)]
    id: Ulid,

    /// The OIDC issuer of the provider
    issuer: Option<String>,

    /// A human-readable name for the provider
    human_name: Option<String>,

    /// A brand identifier, e.g. "apple" or "google"
    brand_name: Option<String>,

    /// When the provider was created
    #[salvo(schema(value_type = String, format = "date-time"))]
    #[serde(with = "time::serde::rfc3339")]
    #[schemars(with = "crate::handlers::admin::schema::Timestamp")]
    created_at: OffsetDateTime,

    /// When the provider was disabled. If null, the provider is enabled.
    #[salvo(schema(value_type = Option<String>, format = "date-time"))]
    #[serde(with = "time::serde::rfc3339::option")]
    #[schemars(with = "Option<crate::handlers::admin::schema::Timestamp>")]
    disabled_at: Option<OffsetDateTime>,

    /// Origin of this provider row.
    ///
    /// `"config"` rows are managed by `pasion config sync` (the configuration
    /// file is the source of truth) and the admin API will refuse to edit
    /// or hard-delete them. `"manual"` rows were created via the admin API
    /// and are fully mutable from there.
    source: String,

    /// The OAuth client ID registered with the provider
    client_id: String,

    /// Whether a client secret is stored. The secret itself is never returned.
    has_client_secret: bool,

    /// Space-separated scope requested from the provider
    scope: String,

    /// How the client authenticates at the token endpoint
    token_endpoint_auth_method: String,

    /// JWS algorithm used for `private_key_jwt` / `client_secret_jwt`
    token_endpoint_signing_alg: Option<String>,

    /// Expected JWS algorithm of ID tokens
    id_token_signed_response_alg: String,

    /// Whether to fetch the userinfo endpoint after the token exchange
    fetch_userinfo: bool,

    /// Expected JWS algorithm of signed userinfo responses
    userinfo_signed_response_alg: Option<String>,

    /// Claims-import configuration
    #[schemars(with = "serde_json::Value")]
    claims_imports: serde_json::Value,

    /// Authorization endpoint override
    authorization_endpoint_override: Option<String>,

    /// Token endpoint override
    token_endpoint_override: Option<String>,

    /// Userinfo endpoint override
    userinfo_endpoint_override: Option<String>,

    /// JWKS URI override
    jwks_uri_override: Option<String>,

    /// One of: oidc, insecure, disabled
    discovery_mode: String,

    /// One of: auto, s256, disabled
    pkce_mode: String,

    /// One of: query, form_post
    response_mode: Option<String>,

    /// Extra parameters appended to the authorization request
    additional_authorization_parameters: Vec<(String, String)>,

    /// Whether to forward the `login_hint` parameter to the provider
    forward_login_hint: bool,

    /// Display order on the login page (ascending)
    ui_order: i32,

    /// One of: do_nothing, logout_browser_only, logout_all
    on_backchannel_logout: String,
}

impl From<pasion_data::UpstreamOAuthProvider> for UpstreamOAuthProvider {
    fn from(provider: pasion_data::UpstreamOAuthProvider) -> Self {
        Self {
            id: provider.id,
            issuer: provider.issuer,
            human_name: provider.human_name,
            brand_name: provider.brand_name,
            created_at: provider.created_at,
            disabled_at: provider.disabled_at,
            source: provider.source.as_str().to_owned(),
            client_id: provider.client_id,
            has_client_secret: provider.encrypted_client_secret.is_some(),
            scope: provider.scope.to_string(),
            token_endpoint_auth_method: provider.token_endpoint_auth_method.as_str().to_owned(),
            token_endpoint_signing_alg: provider
                .token_endpoint_signing_alg
                .map(|alg| alg.to_string()),
            id_token_signed_response_alg: provider.id_token_signed_response_alg.to_string(),
            fetch_userinfo: provider.fetch_userinfo,
            userinfo_signed_response_alg: provider
                .userinfo_signed_response_alg
                .map(|alg| alg.to_string()),
            claims_imports: serde_json::to_value(&provider.claims_imports)
                .unwrap_or(serde_json::Value::Null),
            authorization_endpoint_override: provider
                .authorization_endpoint_override
                .map(String::from),
            token_endpoint_override: provider.token_endpoint_override.map(String::from),
            userinfo_endpoint_override: provider.userinfo_endpoint_override.map(String::from),
            jwks_uri_override: provider.jwks_uri_override.map(String::from),
            discovery_mode: provider.discovery_mode.as_str().to_owned(),
            pkce_mode: provider.pkce_mode.as_str().to_owned(),
            response_mode: provider.response_mode.map(|mode| mode.as_str().to_owned()),
            additional_authorization_parameters: provider.additional_authorization_parameters,
            forward_login_hint: provider.forward_login_hint,
            ui_order: provider.ui_order,
            on_backchannel_logout: provider.on_backchannel_logout.as_str().to_owned(),
        }
    }
}

impl Resource for UpstreamOAuthProvider {
    const KIND: &'static str = "upstream-oauth-provider";
    const PATH: &'static str = "/api/admin/v1/upstream-oauth-providers";

    fn id(&self) -> Ulid {
        self.id
    }
}

/// An error that shouldn't happen in practice, but suggests database
/// inconsistency.
#[derive(Debug, Error)]
#[error(
    "personal session {session_id} in inconsistent state: not revoked but no valid access token"
)]
pub struct InconsistentPersonalSession {
    pub session_id: Ulid,
}

// Note: we don't expose a separate concept of personal access tokens to the
// admin API; we merge the relevant attributes into the personal session.
/// A personal session (session using personal access tokens)
#[derive(Serialize, JsonSchema, ToSchema)]
pub struct PersonalSession {
    #[serde(skip)]
    id: Ulid,

    /// When the session was created
    #[salvo(schema(value_type = String, format = "date-time"))]
    #[serde(with = "time::serde::rfc3339")]
    #[schemars(with = "crate::handlers::admin::schema::Timestamp")]
    created_at: OffsetDateTime,

    /// When the session was revoked, if applicable
    #[salvo(schema(value_type = Option<String>, format = "date-time"))]
    #[serde(with = "time::serde::rfc3339::option")]
    #[schemars(with = "Option<crate::handlers::admin::schema::Timestamp>")]
    revoked_at: Option<OffsetDateTime>,

    /// The ID of the user who owns this session (if user-owned)
    #[schemars(with = "Option<super::schema::Ulid>")]
    owner_user_id: Option<Ulid>,

    /// The ID of the `OAuth2` client that owns this session (if client-owned)
    #[schemars(with = "Option<super::schema::Ulid>")]
    owner_client_id: Option<Ulid>,

    /// The ID of the user that the session acts on behalf of
    #[schemars(with = "super::schema::Ulid")]
    actor_user_id: Ulid,

    /// Human-readable name for the session
    human_name: String,

    /// `OAuth2` scopes for this session
    scope: String,

    /// When the session was last active
    #[salvo(schema(value_type = Option<String>, format = "date-time"))]
    #[serde(with = "time::serde::rfc3339::option")]
    #[schemars(with = "Option<crate::handlers::admin::schema::Timestamp>")]
    last_active_at: Option<OffsetDateTime>,

    /// IP address of last activity
    last_active_ip: Option<IpAddr>,

    /// When the current token for this session expires.
    /// The session will need to be regenerated, producing a new access token,
    /// after this time.
    /// None if the current token won't expire or if the session is revoked.
    #[salvo(schema(value_type = Option<String>, format = "date-time"))]
    #[serde(with = "time::serde::rfc3339::option")]
    #[schemars(with = "Option<crate::handlers::admin::schema::Timestamp>")]
    expires_at: Option<OffsetDateTime>,

    /// The actual access token (only returned on creation or regeneration)
    #[serde(skip_serializing_if = "Option::is_none")]
    access_token: Option<String>,
}

impl
    TryFrom<(
        DataModelPersonalSession,
        Option<DataModelPersonalAccessToken>,
    )> for PersonalSession
{
    type Error = InconsistentPersonalSession;

    fn try_from(
        (session, token): (
            DataModelPersonalSession,
            Option<DataModelPersonalAccessToken>,
        ),
    ) -> Result<Self, InconsistentPersonalSession> {
        let expires_at = if let Some(token) = token {
            token.expires_at
        } else {
            if !session.is_revoked() {
                // No active token, but the session is not revoked.
                return Err(InconsistentPersonalSession {
                    session_id: session.id,
                });
            }
            None
        };

        let (owner_user_id, owner_client_id) = match session.owner {
            PersonalSessionOwner::User(id) => (Some(id), None),
            PersonalSessionOwner::OAuth2Client(id) => (None, Some(id)),
        };

        Ok(Self {
            id: session.id,
            created_at: session.created_at,
            revoked_at: session.revoked_at(),
            owner_user_id,
            owner_client_id,
            actor_user_id: session.actor_user_id,
            human_name: session.human_name,
            scope: session.scope.to_string(),
            last_active_at: session.last_active_at,
            last_active_ip: session.last_active_ip,
            expires_at,
            // If relevant, the caller will populate using `with_token` afterwards.
            access_token: None,
        })
    }
}

impl Resource for PersonalSession {
    const KIND: &'static str = "personal-session";
    const PATH: &'static str = "/api/admin/v1/personal-sessions";

    fn id(&self) -> Ulid {
        self.id
    }
}

impl PersonalSession {
    /// Add the actual token value (for use in creation responses)
    pub fn with_token(mut self, access_token: String) -> Self {
        self.access_token = Some(access_token);
        self
    }
}

#[cfg(test)]
mod personal_session_contract_tests {
    use super::*;

    #[test]
    fn read_models_keep_owner_actor_distinct_and_never_invent_a_secret() {
        let owner = "01ARZ3NDEKTSV4RRFFQ69G5FAV".parse().unwrap();
        let actor = "01ARZ3NDEKTSV4RRFFQ69G5FAW".parse().unwrap();
        let session = PersonalSession {
            id: owner,
            created_at: OffsetDateTime::UNIX_EPOCH,
            revoked_at: None,
            owner_user_id: Some(owner),
            owner_client_id: None,
            actor_user_id: actor,
            human_name: "Automation".to_owned(),
            scope: "openid".to_owned(),
            last_active_at: None,
            last_active_ip: None,
            expires_at: None,
            access_token: None,
        };
        let read = serde_json::to_value(&session).unwrap();
        assert_ne!(read["owner_user_id"], read["actor_user_id"]);
        assert!(read.get("access_token").is_none());
        let issued = serde_json::to_value(session.with_token("issued-once".to_owned())).unwrap();
        assert_eq!(issued["access_token"], "issued-once");
    }
}
