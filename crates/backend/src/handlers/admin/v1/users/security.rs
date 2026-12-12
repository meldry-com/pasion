// Copyright 2025, 2026 Taidge Ltd.
//
// SPDX-License-Identifier: AGPL-3.0-only

//! Security endpoints: `POST /users/{id}/risk-action`,
//! `POST /users/{id}/set-password` and `POST /users/{id}/reset-password`.
//!
//! All endpoints require admin auth and write to the audit log. They are
//! grouped here to keep the security-sensitive code paths together.

use pasion_data::{
    audit::{AdminOperation, NewAdminOperationLog},
    user::BrowserSessionFilter,
};
use salvo::{http::StatusCode, prelude::*};
use salvo_oapi::{ToSchema, endpoint};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    AppError, AppResult, JsonResult,
    handlers::{
        admin::{
            call_context::extract_call_context, model::User, params::extract_ulid_param,
            response::SingleResponse,
        },
        common::DepotExt,
    },
};

/// # JSON payload for the `POST /api/admin/v1/users/:id/risk-action` endpoint
#[derive(Deserialize, JsonSchema)]
#[serde(rename = "RiskActionRequest")]
pub struct RiskActionRequest {
    /// The risk action to perform: "lock" or "terminate_sessions"
    action: String,

    /// The reason for the risk action
    reason: Option<String>,
}

/// Response indicating which risk action was taken
#[derive(Serialize, JsonSchema, ToSchema)]
pub struct RiskActionResponse {
    /// The action that was performed
    action: String,

    /// The reason provided for the action
    reason: Option<String>,

    /// The user the action was performed on
    user: SingleResponse<User>,

    /// Number of sessions terminated (only for terminate_sessions action)
    #[serde(skip_serializing_if = "Option::is_none")]
    sessions_terminated: Option<usize>,
}

#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.users.risk_action", skip_all)]
pub async fn risk_action(req: &mut Request, depot: &Depot) -> JsonResult<RiskActionResponse> {
    let call_context = extract_call_context(req, depot).await?;
    let crate::handlers::admin::call_context::CallContext {
        mut repo,
        clock,
        user: admin_user,
        ..
    } = call_context;
    let id = extract_ulid_param(req)?;
    let mut rng = crate::handlers::account::make_rng();
    let params: RiskActionRequest = req
        .parse_json()
        .await
        .map_err(|error| AppError::bad_request(error.to_string()))?;

    let user = repo
        .user()
        .lookup(id)
        .await?
        .ok_or_else(|| AppError::not_found(format!("User ID {id} not found")))?;

    // Locking the last active administrator would lock everybody out of the
    // admin dashboard.
    if params.action == "lock" && user.can_request_admin && user.is_valid() {
        repo.user().acquire_bootstrap_admin_lock().await?;
        let active_admins = repo
            .user()
            .count(
                pasion_data::user::UserFilter::new()
                    .can_request_admin_only()
                    .active_only(),
            )
            .await?;
        if active_admins <= 1 {
            return Err(AppError::conflict(
                "Cannot remove the last active administrator",
            ));
        }
    }

    let mut sessions_terminated = None;

    let user = match params.action.as_str() {
        "lock" => repo.user().lock(&clock, user).await?,

        "terminate_sessions" => {
            let filter = BrowserSessionFilter::new().for_user(&user).active_only();
            let count = repo.browser_session().finish_bulk(&clock, filter).await?;
            sessions_terminated = Some(count);
            user
        }

        other => {
            return Err(AppError::bad_request(format!(
                "Unknown risk action: {other}"
            )));
        }
    };

    // Record audit log for the risk action
    if let Some(admin_user) = &admin_user {
        let operation = match params.action.as_str() {
            "lock" => AdminOperation::UserLocked,
            "terminate_sessions" => AdminOperation::Other("terminate_sessions".into()),
            _ => AdminOperation::Other(params.action.clone()),
        };
        repo.audit()
            .add_admin_operation(
                &mut rng,
                &clock,
                NewAdminOperationLog::new(
                    admin_user.id,
                    operation,
                    "user",
                    serde_json::json!({
                        "action": params.action,
                        "reason": params.reason,
                    }),
                )
                .with_resource_id(user.id),
            )
            .await?;
    }

    repo.save().await?;

    let user_response = SingleResponse::new(
        User::from(user),
        format!("/api/admin/v1/users/{id}/risk-action"),
    );

    Ok(Json(RiskActionResponse {
        action: params.action,
        reason: params.reason,
        user: user_response,
        sessions_terminated,
    }))
}

/// # JSON payload for the `POST /api/admin/v1/users/:id/set-password` endpoint
#[derive(Deserialize, JsonSchema)]
#[schemars(rename = "SetUserPasswordRequest")]
pub struct SetPasswordRequest {
    /// The password to set for the user
    #[schemars(example = &"hunter2")]
    password: String,

    /// Skip the password complexity check
    skip_password_check: Option<bool>,
}

#[derive(Deserialize, JsonSchema)]
pub struct ResetPasswordRequest {
    #[serde(flatten)]
    password: SetPasswordRequest,
    end_browser_sessions: bool,
}

#[derive(Serialize, JsonSchema, ToSchema)]
pub struct ResetPasswordResponse {
    sessions_terminated: usize,
}

#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.users.set_password", skip_all)]
pub async fn set_password(req: &mut Request, depot: &Depot) -> AppResult<StatusCode> {
    let context = extract_call_context(req, depot).await?;
    let password: SetPasswordRequest = req
        .parse_json()
        .await
        .map_err(|error| AppError::bad_request(error.to_string()))?;
    update_password(req, depot, context, password, false).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Change a password and optionally finish active browser sessions in one
/// transaction.
#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.users.reset_password", skip_all)]
pub async fn reset_password(req: &mut Request, depot: &Depot) -> JsonResult<ResetPasswordResponse> {
    let context = extract_call_context(req, depot).await?;
    let params: ResetPasswordRequest = req
        .parse_json()
        .await
        .map_err(|error| AppError::bad_request(error.to_string()))?;
    let sessions_terminated = update_password(
        req,
        depot,
        context,
        params.password,
        params.end_browser_sessions,
    )
    .await?;
    Ok(Json(ResetPasswordResponse {
        sessions_terminated,
    }))
}

async fn update_password(
    req: &Request,
    depot: &Depot,
    call_context: crate::handlers::admin::call_context::CallContext,
    params: SetPasswordRequest,
    end_browser_sessions: bool,
) -> AppResult<usize> {
    let crate::handlers::admin::call_context::CallContext {
        mut repo,
        clock,
        user: admin_user,
        ..
    } = call_context;
    let id = extract_ulid_param(req)?;
    let mut rng = crate::handlers::account::make_rng();
    let password_manager = depot.password_manager()?;

    if !password_manager.is_enabled() {
        return Err(AppError::forbidden("Password auth is disabled"));
    }

    let user = repo
        .user()
        .lookup(id)
        .await?
        .ok_or_else(|| AppError::not_found(format!("User ID {id} not found")))?;

    let skip_password_check = params.skip_password_check.unwrap_or(false);
    tracing::info!(skip_password_check, "skip_password_check");
    if !skip_password_check
        && !password_manager
            .is_password_complex_enough(&params.password)
            .unwrap_or(false)
    {
        return Err(AppError::bad_request("Password is too weak"));
    }

    let password = Zeroizing::new(params.password);
    let (version, hashed_password) =
        password_manager
            .hash(&mut rng, password)
            .await
            .map_err(|error| {
                AppError::with_source(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Password hashing failed",
                    Box::new(std::io::Error::other(error.to_string())),
                    true,
                )
            })?;

    repo.user_password()
        .add(&mut rng, &clock, &user, version, hashed_password, None)
        .await?;

    let sessions_terminated = if end_browser_sessions {
        let filter = BrowserSessionFilter::new().for_user(&user).active_only();
        repo.browser_session().finish_bulk(&clock, filter).await?
    } else {
        0
    };

    crate::handlers::admin::audit_helper::record_admin_operation(
        &mut repo,
        &mut rng,
        &*clock,
        admin_user.as_ref(),
        AdminOperation::UserPasswordSet,
        "user",
        Some(user.id),
        serde_json::json!({
            "end_browser_sessions": end_browser_sessions,
            "sessions_terminated": sessions_terminated,
        }),
    )
    .await?;

    repo.save().await?;

    Ok(sessions_terminated)
}
