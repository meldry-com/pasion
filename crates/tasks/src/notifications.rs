use std::{collections::BTreeMap, error::Error as StdError};

use anyhow::Context;
use async_trait::async_trait;
use pasion_data::{
    BoxRepository, NotificationChannel, NotificationDelivery, NotificationDeliveryFailure,
    NotificationDeliveryStatus, NotificationDestination, NotificationEventActor,
    NotificationEventKind, NotificationRequest as PersistedNotificationRequest,
    NotificationRequestSource, NotificationRequestStatus, Pagination, RepositoryAccess,
    notification::{NewNotificationDelivery, NewNotificationEventLog, NewNotificationRequest},
    queue::{
        ContactVerificationTarget, DispatchNotificationJob, ProcessNotificationDeliveriesJob,
        QueueJobRepositoryExt as _,
    },
    user::UserEmailFilter,
};
use pasion_i18n::DataLocale;
use pasion_messaging::{
    Address, Mailbox, NotificationCenter, NotificationError, NotificationRequest,
    email::{DELIVERY_ID_TAG, REQUEST_ID_TAG},
};
use pasion_templates::{
    EmailRecoveryContext, EmailVerificationContext, PublishedNotificationTemplate,
    TemplateContext as _, notification_locale, notification_locale_fallbacks,
};
use rand_core::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::Duration as SignedDuration;
use tracing::{error, info, warn};
use ulid::Ulid;

use crate::{
    State,
    new_queue::{JobContext, JobError, RunnableJob},
};

const TEMPLATE_EMAIL_VERIFICATION: &str = "email_verification";
const TEMPLATE_SMS_VERIFICATION: &str = "sms_verification_code";
const TEMPLATE_EMAIL_RECOVERY: &str = "email_recovery";
const EMAIL_VERIFICATION_LANGUAGE: &str = "en";

fn verification_code(notifications: &NotificationCenter, rng: &mut impl RngCore) -> String {
    notifications.fixed_verification_code().map_or_else(
        || format!("{:06}", rng.next_u32() % 1_000_000),
        str::to_owned,
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EmailVerificationPayload {
    code: String,
    language: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SmsVerificationPayload {
    code: String,
    language: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EmailRecoveryPayload {
    user_id: Ulid,
    ticket: String,
}

enum PreparedDelivery {
    Ready(NotificationRequest),
    Cancelled {
        summary: &'static str,
        metadata: Value,
    },
}

fn delivery_tracking_tags(
    request: &PersistedNotificationRequest,
    delivery: &NotificationDelivery,
) -> BTreeMap<String, String> {
    BTreeMap::from([
        (DELIVERY_ID_TAG.to_owned(), delivery.id.to_string()),
        (REQUEST_ID_TAG.to_owned(), request.id.to_string()),
    ])
}

async fn append_event(
    repo: &mut BoxRepository,
    rng: &mut (dyn rand_core::RngCore + Send),
    clock: &dyn pasion_data::Clock,
    notification_request: &PersistedNotificationRequest,
    notification_delivery: Option<&NotificationDelivery>,
    kind: NotificationEventKind,
    summary: Option<&str>,
    metadata: Value,
) -> Result<(), JobError> {
    let params = summary.map_or_else(
        || NewNotificationEventLog::new(kind, NotificationEventActor::System, metadata.clone()),
        |summary| {
            NewNotificationEventLog::new(kind, NotificationEventActor::System, metadata.clone())
                .with_summary(summary)
        },
    );

    repo.notification()
        .append_event(
            rng,
            clock,
            notification_request,
            notification_delivery,
            params,
        )
        .await
        .map_err(JobError::retry)?;

    Ok(())
}

async fn enqueue_notification_request(
    repo: &mut BoxRepository,
    rng: &mut (dyn rand_core::RngCore + Send),
    clock: &dyn pasion_data::Clock,
    template_key: &str,
    locale: &str,
    source: NotificationRequestSource,
    payload: Value,
    destination: NotificationDestination,
    channel: NotificationChannel,
    provider_binding_key: Option<&str>,
) -> Result<(), JobError> {
    let request = repo
        .notification()
        .add_request(
            rng,
            clock,
            NewNotificationRequest::new(template_key, locale, source, payload.clone()),
        )
        .await
        .map_err(JobError::retry)?;

    append_event(
        repo,
        rng,
        clock,
        &request,
        None,
        NotificationEventKind::RequestCreated,
        Some("Notification request created"),
        json!({
            "template_key": template_key,
            "payload": payload,
            "locale": locale,
        }),
    )
    .await?;

    let mut delivery = NewNotificationDelivery::new(channel, destination.clone());
    if let Some(provider_binding_key) = provider_binding_key {
        delivery = delivery.with_provider_binding_key(provider_binding_key);
    }

    let delivery = repo
        .notification()
        .add_delivery(rng, clock, &request, delivery)
        .await
        .map_err(JobError::retry)?;

    append_event(
        repo,
        rng,
        clock,
        &request,
        Some(&delivery),
        NotificationEventKind::DeliveryQueued,
        Some("Notification delivery queued"),
        json!({
            "channel": delivery.channel,
            "destination": destination,
            "provider_binding_key": delivery.provider_binding_key,
        }),
    )
    .await?;

    Ok(())
}

async fn schedule_processing_job(
    repo: &mut BoxRepository,
    rng: &mut (dyn rand_core::RngCore + Send),
    clock: &dyn pasion_data::Clock,
) -> Result<(), JobError> {
    repo.queue_job()
        .schedule_job(rng, clock, ProcessNotificationDeliveriesJob::default())
        .await
        .map_err(JobError::retry)
}

pub(crate) async fn send_email_authentication_code(
    state: &State,
    user_email_authentication_id: Ulid,
    language: &str,
) -> Result<(), JobError> {
    let clock = state.clock();
    let notifications = state.notifications();
    let mut rng = state.rng();
    let mut repo = state.repository().await.map_err(JobError::retry)?;

    let user_email_authentication = repo
        .user_email()
        .lookup_authentication(user_email_authentication_id)
        .await
        .map_err(JobError::retry)?
        .ok_or(JobError::fail(anyhow::anyhow!(
            "User email authentication not found"
        )))?;

    if user_email_authentication.completed_at.is_some() {
        info!("Email authentication already completed, skipping notification request");
        repo.cancel().await.map_err(JobError::retry)?;
        return Ok(());
    }

    let code = verification_code(notifications, &mut rng);
    let code = repo
        .user_email()
        .add_authentication_code(
            &mut rng,
            clock,
            SignedDuration::minutes(5),
            &user_email_authentication,
            code,
        )
        .await
        .map_err(JobError::retry)?;

    info!(
        email = %user_email_authentication.email,
        "Email verification code generated"
    );

    if notifications.fixed_verification_code().is_some() {
        // Keep normal stored-code verification, expiration metadata and rate limits.
        // Test environments never enqueue an outbound contact notification.
        repo.save().await.map_err(JobError::fail)?;
        return Ok(());
    }

    // Preserve the requested locale for published overrides, while keeping
    // the configured verification-template fallback's existing English policy.
    let requested_locale = language.parse::<DataLocale>().map_or_else(
        |_| EMAIL_VERIFICATION_LANGUAGE.to_owned(),
        |locale| locale.to_string(),
    );
    enqueue_notification_request(
        &mut repo,
        &mut rng,
        clock,
        TEMPLATE_EMAIL_VERIFICATION,
        &requested_locale,
        NotificationRequestSource::UserEmailAuthentication {
            user_email_authentication_id,
        },
        serde_json::to_value(EmailVerificationPayload {
            code: code.code.clone(),
            language: EMAIL_VERIFICATION_LANGUAGE.to_owned(),
        })
        .map_err(JobError::fail)?,
        NotificationDestination::Email {
            email: user_email_authentication.email.clone(),
        },
        NotificationChannel::Email,
        notifications.email_provider_binding_key(),
    )
    .await?;

    schedule_processing_job(&mut repo, &mut rng, clock).await?;

    repo.save().await.map_err(JobError::fail)?;

    Ok(())
}

pub(crate) async fn send_sms_authentication_code(
    state: &State,
    user_phone_authentication_id: Ulid,
    language: &str,
) -> Result<(), JobError> {
    let clock = state.clock();
    let notifications = state.notifications();
    let mut rng = state.rng();
    let mut repo = state.repository().await.map_err(JobError::retry)?;

    let user_phone_authentication = repo
        .user_phone()
        .lookup_authentication(user_phone_authentication_id)
        .await
        .map_err(JobError::retry)?
        .ok_or(JobError::fail(anyhow::anyhow!(
            "User phone authentication not found"
        )))?;

    if user_phone_authentication.completed_at.is_some() {
        info!("Phone authentication already completed, skipping notification request");
        repo.cancel().await.map_err(JobError::retry)?;
        return Ok(());
    }

    let code = verification_code(notifications, &mut rng);
    let code = repo
        .user_phone()
        .add_authentication_code(
            &mut rng,
            clock,
            SignedDuration::minutes(5),
            &user_phone_authentication,
            code,
        )
        .await
        .map_err(JobError::retry)?;

    info!(
        phone = %user_phone_authentication.phone,
        "SMS verification code generated"
    );

    if notifications.fixed_verification_code().is_some() {
        repo.save().await.map_err(JobError::fail)?;
        return Ok(());
    }
    let language = notification_locale(language);

    enqueue_notification_request(
        &mut repo,
        &mut rng,
        clock,
        TEMPLATE_SMS_VERIFICATION,
        &language,
        NotificationRequestSource::UserPhoneAuthentication {
            user_phone_authentication_id,
        },
        serde_json::to_value(SmsVerificationPayload {
            code: code.code.clone(),
            language: language.clone(),
        })
        .map_err(JobError::fail)?,
        NotificationDestination::Sms {
            phone_number: user_phone_authentication.phone.clone(),
        },
        NotificationChannel::Sms,
        state.notifications().sms_provider_binding_key(),
    )
    .await?;

    schedule_processing_job(&mut repo, &mut rng, clock).await?;

    repo.save().await.map_err(JobError::fail)?;

    Ok(())
}

pub(crate) async fn send_account_recovery(
    state: &State,
    user_recovery_session_id: Ulid,
) -> Result<(), JobError> {
    let clock = state.clock();
    let mut rng = state.rng();
    let mut repo = state.repository().await.map_err(JobError::retry)?;

    let session = repo
        .user_recovery()
        .lookup_session(user_recovery_session_id)
        .await
        .map_err(JobError::retry)?
        .context("User recovery session not found")
        .map_err(JobError::fail)?;

    tracing::Span::current().record("user_recovery_session.email", &session.email);

    if session.consumed_at.is_some() {
        info!("Recovery session already consumed, skipping notification request");
        repo.cancel().await.map_err(JobError::retry)?;
        return Ok(());
    }

    let mut cursor = Pagination::first(50);
    let mut queued_any = false;

    loop {
        let page = repo
            .user_email()
            .list(UserEmailFilter::new().for_email(&session.email), cursor)
            .await
            .map_err(JobError::retry)?;

        for edge in &page.edges {
            let ticket = {
                const CHARSET: &[u8] =
                    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
                let mut bytes = [0u8; 32];
                rng.fill_bytes(&mut bytes);
                bytes
                    .iter()
                    .map(|b| CHARSET[*b as usize % CHARSET.len()] as char)
                    .collect::<String>()
            };
            let ticket = repo
                .user_recovery()
                .add_ticket(&mut rng, clock, &session, &edge.node, ticket)
                .await
                .map_err(JobError::retry)?;

            enqueue_notification_request(
                &mut repo,
                &mut rng,
                clock,
                TEMPLATE_EMAIL_RECOVERY,
                &session.locale,
                NotificationRequestSource::UserRecoverySession {
                    user_recovery_session_id,
                },
                serde_json::to_value(EmailRecoveryPayload {
                    user_id: edge.node.user_id,
                    ticket: ticket.ticket,
                })
                .map_err(JobError::fail)?,
                NotificationDestination::Email {
                    email: edge.node.email.clone(),
                },
                NotificationChannel::Email,
                state.notifications().email_provider_binding_key(),
            )
            .await?;

            queued_any = true;
        }

        if !page.has_next_page {
            break;
        }

        if let Some(last_edge) = page.edges.last() {
            cursor = cursor.after(last_edge.cursor);
        } else {
            break;
        }
    }

    if queued_any {
        schedule_processing_job(&mut repo, &mut rng, clock).await?;
    }

    repo.save().await.map_err(JobError::fail)?;

    Ok(())
}

fn error_chain_contains_any(error: &(dyn StdError + 'static), needles: &[&str]) -> bool {
    let mut current = Some(error);

    while let Some(err) = current {
        let message = err.to_string().to_ascii_lowercase();
        if needles.iter().any(|needle| message.contains(needle)) {
            return true;
        }
        current = err.source();
    }

    false
}

fn is_permanent_tls_validation_error(error: &(dyn StdError + 'static)) -> bool {
    error_chain_contains_any(
        error,
        &[
            "invalid peer certificate",
            "unknownissuer",
            "certificate verify failed",
            "self-signed certificate",
            "certificate has expired",
            "not valid for name",
            "hostname mismatch",
        ],
    )
}

fn notification_failure_from_error(error: &NotificationError) -> NotificationDeliveryFailure {
    let (code, message, retryable) = match error {
        NotificationError::Template(error) => (
            Some("notification_template".to_owned()),
            Some(error.to_string()),
            false,
        ),
        NotificationError::EmailNotConfigured => (
            Some("email_not_configured".to_owned()),
            Some("email notifications are not configured".to_owned()),
            false,
        ),
        NotificationError::SmsNotConfigured => (
            Some("sms_not_configured".to_owned()),
            Some("sms notifications are not configured".to_owned()),
            false,
        ),
        NotificationError::Email(error) => match error {
            pasion_messaging::email::MailerError::Transport(error) => (
                match error {
                    pasion_messaging::email::EmailTransportError::Message(_) => {
                        Some("email_message".to_owned())
                    }
                    pasion_messaging::email::EmailTransportError::Smtp(_) => {
                        Some("email_smtp".to_owned())
                    }
                    pasion_messaging::email::EmailTransportError::Sendmail(_) => {
                        Some("email_sendmail".to_owned())
                    }
                    pasion_messaging::email::EmailTransportError::Json(_) => {
                        Some("email_json".to_owned())
                    }
                    pasion_messaging::email::EmailTransportError::Http(error) => {
                        if is_permanent_tls_validation_error(error) {
                            Some("email_tls_certificate".to_owned())
                        } else {
                            Some("email_http".to_owned())
                        }
                    }
                    pasion_messaging::email::EmailTransportError::ProviderError {
                        status, ..
                    } => Some(format!("email_provider_{status}")),
                },
                Some(error.to_string()),
                match error {
                    pasion_messaging::email::EmailTransportError::ProviderError {
                        retryable,
                        ..
                    } => *retryable,
                    pasion_messaging::email::EmailTransportError::Message(_)
                    | pasion_messaging::email::EmailTransportError::Json(_) => false,
                    pasion_messaging::email::EmailTransportError::Smtp(_)
                    | pasion_messaging::email::EmailTransportError::Sendmail(_) => true,
                    pasion_messaging::email::EmailTransportError::Http(error) => {
                        !is_permanent_tls_validation_error(error)
                    }
                },
            ),
            pasion_messaging::email::MailerError::Templates(error) => (
                Some("email_template".to_owned()),
                Some(error.to_string()),
                false,
            ),
        },
        NotificationError::Sms(error) => match error {
            pasion_messaging::SmsTransportError::Http(error) => {
                let is_permanent_tls = is_permanent_tls_validation_error(error);
                let code = if is_permanent_tls {
                    Some("sms_tls_certificate".to_owned())
                } else {
                    Some("sms_http".to_owned())
                };
                (code, Some(error.to_string()), !is_permanent_tls)
            }
            pasion_messaging::SmsTransportError::ProviderError { status, body } => (
                Some(format!("sms_provider_{status}")),
                Some(body.clone()),
                *status >= 500 || *status == 429,
            ),
        },
    };

    NotificationDeliveryFailure {
        code,
        message,
        retryable,
    }
}

fn terminal_failure(code: &str, message: impl Into<String>) -> NotificationDeliveryFailure {
    NotificationDeliveryFailure {
        code: Some(code.to_owned()),
        message: Some(message.into()),
        retryable: false,
    }
}

fn next_retry_delay(
    request: &PersistedNotificationRequest,
    delivery: &NotificationDelivery,
    failure: &NotificationDeliveryFailure,
) -> Option<SignedDuration> {
    if !failure.retryable {
        return None;
    }

    let delay = match delivery.attempt_count {
        1 => SignedDuration::seconds(30),
        2 => SignedDuration::minutes(2),
        3 if request.template_key == TEMPLATE_EMAIL_RECOVERY => SignedDuration::minutes(10),
        _ => return None,
    };

    if matches!(
        request.template_key.as_str(),
        TEMPLATE_EMAIL_VERIFICATION | TEMPLATE_SMS_VERIFICATION
    ) && request.created_at + SignedDuration::minutes(5)
        <= time::OffsetDateTime::now_utc() + delay
    {
        return None;
    }

    Some(delay)
}

fn parse_payload<T: for<'de> Deserialize<'de>>(
    request: &PersistedNotificationRequest,
) -> Result<T, anyhow::Error> {
    serde_json::from_value(request.payload.clone()).with_context(|| {
        format!(
            "Failed to deserialize payload for notification request {}",
            request.id
        )
    })
}

async fn published_template(
    repo: &mut BoxRepository,
    key: &str,
    channel: &str,
    locale: &str,
) -> Result<Option<PublishedNotificationTemplate>, anyhow::Error> {
    for locale in notification_locale_fallbacks(locale) {
        if let Some(template) = repo
            .notification_template()
            .get_latest(key, channel, &locale)
            .await?
        {
            return Ok(Some(PublishedNotificationTemplate {
                subject_template: template.subject_template,
                body_template: template.body_template,
            }));
        }
    }
    Ok(None)
}

async fn prepare_delivery(
    repo: &mut BoxRepository,
    url_builder: &pasion_data::UrlBuilder,
    request: &PersistedNotificationRequest,
    delivery: &NotificationDelivery,
) -> Result<PreparedDelivery, anyhow::Error> {
    match request.template_key.as_str() {
        TEMPLATE_EMAIL_VERIFICATION => {
            let payload: EmailVerificationPayload = parse_payload(request)?;
            let NotificationRequestSource::UserEmailAuthentication {
                user_email_authentication_id,
            } = &request.source
            else {
                anyhow::bail!("Notification source does not match email verification payload");
            };

            let auth = repo
                .user_email()
                .lookup_authentication(*user_email_authentication_id)
                .await?
                .context("User email authentication not found")?;

            if auth.completed_at.is_some() {
                return Ok(PreparedDelivery::Cancelled {
                    summary: "Email authentication already completed",
                    metadata: json!({
                        "user_email_authentication_id": user_email_authentication_id,
                    }),
                });
            }

            let browser_session = if let Some(browser_session_id) = auth.user_session_id {
                Some(
                    repo.browser_session()
                        .lookup(browser_session_id)
                        .await?
                        .context("Failed to load browser session")?,
                )
            } else {
                None
            };

            let registration = if let Some(registration_id) = auth.user_registration_id {
                Some(
                    repo.user_registration()
                        .lookup(registration_id)
                        .await?
                        .context("Failed to load registration")?,
                )
            } else {
                None
            };

            let username_from_session = browser_session.as_ref().map(|s| s.user.username.clone());
            let username_from_registration = registration.as_ref().map(|r| r.username.clone());
            let username = username_from_registration.or(username_from_session);
            let authentication_code = repo
                .user_email()
                .find_authentication_code(&auth, &payload.code)
                .await?
                .context("User email authentication code not found")?;

            let NotificationDestination::Email { email } = &delivery.destination else {
                anyhow::bail!("Email verification delivery is not an email destination");
            };
            let address: Address = email.parse()?;
            let mailbox = Mailbox::new(username, address);

            let template =
                published_template(repo, "verification", "email", &request.locale).await?;
            let language: DataLocale = if template.is_some() {
                request.locale.parse()?
            } else {
                payload.language.parse()?
            };
            let context =
                EmailVerificationContext::new(authentication_code, browser_session, registration)
                    .with_language(language);
            let tags = delivery_tracking_tags(request, delivery);

            Ok(PreparedDelivery::Ready(
                NotificationRequest::EmailVerification {
                    to: mailbox,
                    context,
                    tags,
                    template,
                },
            ))
        }
        TEMPLATE_SMS_VERIFICATION => {
            let payload: SmsVerificationPayload = parse_payload(request)?;
            let NotificationRequestSource::UserPhoneAuthentication {
                user_phone_authentication_id,
            } = &request.source
            else {
                anyhow::bail!("Notification source does not match SMS verification payload");
            };

            let auth = repo
                .user_phone()
                .lookup_authentication(*user_phone_authentication_id)
                .await?
                .context("User phone authentication not found")?;

            if auth.completed_at.is_some() {
                return Ok(PreparedDelivery::Cancelled {
                    summary: "Phone authentication already completed",
                    metadata: json!({
                        "user_phone_authentication_id": user_phone_authentication_id,
                    }),
                });
            }

            let NotificationDestination::Sms { phone_number } = &delivery.destination else {
                anyhow::bail!("SMS verification delivery is not an SMS destination");
            };

            if phone_number != &auth.phone {
                warn!(
                    notification_request.id = %request.id,
                    notification_delivery.id = %delivery.id,
                    stored_phone = phone_number,
                    current_phone = auth.phone,
                    "Notification delivery phone differs from latest authentication phone"
                );
            }

            let language = notification_locale(&payload.language);
            let template = published_template(repo, "verification", "sms", &language).await?;
            Ok(PreparedDelivery::Ready(
                NotificationRequest::SmsVerificationCode {
                    to: phone_number.clone(),
                    code: payload.code,
                    language,
                    template,
                },
            ))
        }
        TEMPLATE_EMAIL_RECOVERY => {
            let payload: EmailRecoveryPayload = parse_payload(request)?;
            let NotificationRequestSource::UserRecoverySession {
                user_recovery_session_id,
            } = &request.source
            else {
                anyhow::bail!("Notification source does not match recovery payload");
            };

            let session = repo
                .user_recovery()
                .lookup_session(*user_recovery_session_id)
                .await?
                .context("User recovery session not found")?;

            if session.consumed_at.is_some() {
                return Ok(PreparedDelivery::Cancelled {
                    summary: "Recovery session already consumed",
                    metadata: json!({
                        "user_recovery_session_id": user_recovery_session_id,
                    }),
                });
            }

            let user = repo
                .user()
                .lookup(payload.user_id)
                .await?
                .context("Recovery email user not found")?;

            let language: DataLocale = session.locale.parse()?;
            let url = url_builder.account_recovery_link(&payload.ticket);

            let NotificationDestination::Email { email } = &delivery.destination else {
                anyhow::bail!("Recovery delivery is not an email destination");
            };
            let address: Address = email.parse()?;
            let mailbox = Mailbox::new(Some(user.username.clone()), address);
            let context = EmailRecoveryContext::new(user, session, url).with_language(language);
            let tags = delivery_tracking_tags(request, delivery);
            let template =
                published_template(repo, "recovery", "email", context.language()).await?;

            Ok(PreparedDelivery::Ready(
                NotificationRequest::EmailRecovery {
                    to: mailbox,
                    context,
                    tags,
                    template,
                },
            ))
        }
        other => anyhow::bail!("Unsupported notification template key: {other}"),
    }
}

async fn complete_delivery_with_failure(
    repo: &mut BoxRepository,
    rng: &mut (dyn rand_core::RngCore + Send),
    clock: &dyn pasion_data::Clock,
    mut request: PersistedNotificationRequest,
    delivery: NotificationDelivery,
    failure: NotificationDeliveryFailure,
) -> Result<(), JobError> {
    let now = clock.now();
    let next_retry_at = next_retry_delay(&request, &delivery, &failure).map(|delay| now + delay);
    let delivery = repo
        .notification()
        .mark_delivery_failed(clock, delivery, failure.clone(), None, next_retry_at)
        .await
        .map_err(JobError::retry)?;

    append_event(
        repo,
        rng,
        clock,
        &request,
        Some(&delivery),
        NotificationEventKind::DeliveryFailed,
        Some("Notification delivery failed"),
        json!({
            "failure": failure,
            "next_retry_at": next_retry_at,
            "attempt_count": delivery.attempt_count,
        }),
    )
    .await?;

    if let Some(next_retry_at) = next_retry_at {
        append_event(
            repo,
            rng,
            clock,
            &request,
            Some(&delivery),
            NotificationEventKind::DeliveryRetried,
            Some("Notification delivery scheduled for retry"),
            json!({
                "next_retry_at": next_retry_at,
                "attempt_count": delivery.attempt_count,
            }),
        )
        .await?;

        repo.queue_job()
            .schedule_job_later(
                rng,
                clock,
                ProcessNotificationDeliveriesJob::default(),
                next_retry_at,
            )
            .await
            .map_err(JobError::retry)?;

        request = repo
            .notification()
            .set_request_status(clock, request, NotificationRequestStatus::Processing)
            .await
            .map_err(JobError::retry)?;

        let _ = request;
    } else {
        request = repo
            .notification()
            .set_request_status(clock, request, NotificationRequestStatus::Failed)
            .await
            .map_err(JobError::retry)?;

        append_event(
            repo,
            rng,
            clock,
            &request,
            Some(&delivery),
            NotificationEventKind::RequestFailed,
            Some("Notification request reached terminal failure"),
            json!({
                "failure": failure,
            }),
        )
        .await?;
    }

    Ok(())
}

// Explicit provider rejection can be retried. Transport failures, server errors
// and malformed success responses cannot prove that a message was not accepted.
fn failure_after_dispatch(error: &NotificationError) -> NotificationDeliveryFailure {
    let failure = notification_failure_from_error(error);
    let known_rejection = matches!(
        failure.code.as_deref(),
        Some("email_provider_429" | "sms_provider_429")
    );
    // Aliyun/Tencent encode malformed successful HTTP responses using the
    // ProviderError variant with a 2xx status. That is not proof of rejection.
    let ambiguous_success_response = matches!(error,
        NotificationError::Sms(pasion_messaging::SmsTransportError::ProviderError { status, .. })
            if (200..300).contains(status)
    );
    if (failure.retryable && !known_rejection)
        || failure.code.as_deref() == Some("email_json")
        || ambiguous_success_response
    {
        NotificationDeliveryFailure::outcome_unknown(error.to_string())
    } else {
        failure
    }
}

async fn dispatch_with_deadline<T>(
    future: impl std::future::Future<Output = Result<T, NotificationError>>,
    deadline: std::time::Duration,
) -> Result<T, NotificationDeliveryFailure> {
    match tokio::time::timeout(deadline, future).await {
        Ok(Ok(result)) => Ok(result),
        Ok(Err(error)) => Err(failure_after_dispatch(&error)),
        Err(_) => Err(NotificationDeliveryFailure::outcome_unknown(
            "Provider send timed out; reconcile before retrying",
        )),
    }
}

async fn process_single_delivery(state: &State) -> Result<bool, JobError> {
    let clock = state.clock();
    let notifications = state.notifications();
    let url_builder = state.url_builder();
    let mut rng = state.rng();
    let mut repo = state.repository().await.map_err(JobError::retry)?;

    let Some(delivery) = repo
        .notification()
        .reserve_deliveries(clock, 1)
        .await
        .map_err(JobError::retry)?
        .into_iter()
        .next()
    else {
        // reserve_deliveries also reconciles expired sending leases, even
        // when there is no new outbound work to claim.
        repo.save().await.map_err(JobError::retry)?;
        return Ok(false);
    };

    let mut request = repo
        .notification()
        .lookup_request(delivery.notification_request_id)
        .await
        .map_err(JobError::retry)?
        .ok_or(JobError::fail(anyhow::anyhow!(
            "Notification request not found for delivery {}",
            delivery.id
        )))?;

    append_event(
        &mut repo,
        &mut rng,
        clock,
        &request,
        Some(&delivery),
        NotificationEventKind::DeliveryReserved,
        Some("Notification delivery reserved"),
        json!({
            "attempt_count": delivery.attempt_count,
            "provider_binding_key": delivery.provider_binding_key,
        }),
    )
    .await?;

    request = repo
        .notification()
        .set_request_status(clock, request, NotificationRequestStatus::Processing)
        .await
        .map_err(JobError::retry)?;

    match prepare_delivery(&mut repo, url_builder, &request, &delivery).await {
        Ok(PreparedDelivery::Cancelled { summary, metadata }) => {
            let delivery = repo
                .notification()
                .cancel_delivery(clock, delivery)
                .await
                .map_err(JobError::retry)?;
            request = repo
                .notification()
                .set_request_status(clock, request, NotificationRequestStatus::Cancelled)
                .await
                .map_err(JobError::retry)?;

            append_event(
                &mut repo,
                &mut rng,
                clock,
                &request,
                Some(&delivery),
                NotificationEventKind::RequestCancelled,
                Some(summary),
                metadata,
            )
            .await?;

            repo.save().await.map_err(JobError::fail)?;
            return Ok(true);
        }
        Err(error) => {
            // Repository failures occur before sending, while the reservation
            // is still transactional. Roll it back and retry; never silently
            // fall back to another template or permanently fail on a DB outage.
            if error.is::<pasion_data::DatabaseError>()
                || error.is::<pasion_data::RepositoryError>()
            {
                return Err(JobError::retry(error));
            }
            complete_delivery_with_failure(
                &mut repo,
                &mut rng,
                clock,
                request,
                delivery,
                terminal_failure("notification_prepare_failed", error.to_string()),
            )
            .await?;

            repo.save().await.map_err(JobError::fail)?;
            return Ok(true);
        }
        Ok(PreparedDelivery::Ready(outbound_request)) => {
            let delivery = repo
                .notification()
                .mark_delivery_sending(clock, delivery, None)
                .await
                .map_err(JobError::retry)?;

            append_event(
                &mut repo,
                &mut rng,
                clock,
                &request,
                Some(&delivery),
                NotificationEventKind::DeliverySendStarted,
                Some("Notification delivery send started"),
                json!({
                    "attempt_count": delivery.attempt_count,
                }),
            )
            .await?;

            // Durable intent precedes the external side effect. Release all
            // database resources while waiting for the provider.
            repo.save().await.map_err(JobError::fail)?;
            let outcome = dispatch_with_deadline(
                notifications.dispatch(outbound_request),
                std::time::Duration::from_secs(60),
            )
            .await;
            repo = state.repository().await.map_err(JobError::retry)?;
            let Some(current) = repo
                .notification()
                .lookup_delivery(delivery.id)
                .await
                .map_err(JobError::retry)?
            else {
                return Err(JobError::fail(anyhow::anyhow!(
                    "Sending delivery disappeared"
                )));
            };
            if current.status != NotificationDeliveryStatus::Sending
                || current.attempt_count != delivery.attempt_count
            {
                // A callback or lease sweep has already resolved this attempt.
                repo.cancel().await.map_err(JobError::retry)?;
                return Ok(true);
            }
            let delivery = current;
            request = repo
                .notification()
                .lookup_request(delivery.notification_request_id)
                .await
                .map_err(JobError::retry)?
                .ok_or_else(|| JobError::fail(anyhow::anyhow!("Sending request disappeared")))?;
            match outcome {
                Ok(result) => {
                    let delivery = repo
                        .notification()
                        .mark_delivery_delivered(
                            clock,
                            delivery,
                            result.provider_message_id.clone(),
                        )
                        .await
                        .map_err(JobError::retry)?;
                    request = repo
                        .notification()
                        .set_request_status(clock, request, NotificationRequestStatus::Succeeded)
                        .await
                        .map_err(JobError::retry)?;

                    append_event(
                        &mut repo,
                        &mut rng,
                        clock,
                        &request,
                        Some(&delivery),
                        NotificationEventKind::DeliveryAccepted,
                        Some("Notification delivery accepted by provider"),
                        json!({
                            "attempt_count": delivery.attempt_count,
                            "provider_message_id": delivery.provider_message_id,
                        }),
                    )
                    .await?;

                    append_event(
                        &mut repo,
                        &mut rng,
                        clock,
                        &request,
                        Some(&delivery),
                        NotificationEventKind::RequestCompleted,
                        Some("Notification request completed"),
                        json!({
                            "delivery_id": delivery.id,
                        }),
                    )
                    .await?;
                }
                Err(failure) => {
                    error!(
                        failure = ?failure,
                        notification_request.id = %request.id,
                        notification_delivery.id = %delivery.id,
                        "Failed to deliver notification"
                    );

                    complete_delivery_with_failure(
                        &mut repo, &mut rng, clock, request, delivery, failure,
                    )
                    .await?;
                }
            }
        }
    }

    repo.save().await.map_err(JobError::fail)?;

    Ok(true)
}

pub(crate) async fn process_notification_deliveries(
    state: &State,
    limit: usize,
) -> Result<(), JobError> {
    let clock = state.clock();
    let mut rng = state.rng();
    let mut processed = 0usize;

    while processed < limit {
        if !process_single_delivery(state).await? {
            break;
        }
        processed += 1;
    }

    if processed == limit {
        let mut repo = state.repository().await.map_err(JobError::retry)?;
        repo.queue_job()
            .schedule_job(&mut rng, clock, ProcessNotificationDeliveriesJob::default())
            .await
            .map_err(JobError::retry)?;
        repo.save().await.map_err(JobError::fail)?;
    }

    Ok(())
}

#[async_trait]
impl RunnableJob for DispatchNotificationJob {
    #[tracing::instrument(name = "job.dispatch_notification", skip_all)]
    async fn run(&self, state: &State, _context: JobContext) -> Result<(), JobError> {
        match self {
            Self::ContactVerification { target, language } => match target {
                ContactVerificationTarget::Email {
                    user_email_authentication_id,
                } => {
                    send_email_authentication_code(state, *user_email_authentication_id, language)
                        .await
                }
                ContactVerificationTarget::Phone {
                    user_phone_authentication_id,
                } => {
                    send_sms_authentication_code(state, *user_phone_authentication_id, language)
                        .await
                }
            },
            Self::EmailAuthenticationCode {
                user_email_authentication_id,
                language,
            } => {
                send_email_authentication_code(state, *user_email_authentication_id, language).await
            }
            Self::SmsAuthenticationCode {
                user_phone_authentication_id,
                language,
            } => send_sms_authentication_code(state, *user_phone_authentication_id, language).await,
            Self::AccountRecovery {
                user_recovery_session_id,
            } => send_account_recovery(state, *user_recovery_session_id).await,
        }
    }
}

#[async_trait]
impl RunnableJob for ProcessNotificationDeliveriesJob {
    #[tracing::instrument(name = "job.process_notification_deliveries", skip_all)]
    async fn run(&self, state: &State, _context: JobContext) -> Result<(), JobError> {
        process_notification_deliveries(state, self.limit()).await
    }
}

#[cfg(test)]
mod tests {
    use pasion_messaging::NotificationCenter;

    #[tokio::test]
    async fn published_selection_uses_exact_locale_parent_english_and_configured_fallback() {
        use pasion_data::{PgRepositoryFactory, RepositoryFactory, clock::MockClock};
        use rand_core::SeedableRng as _;

        let pool = pasion_data::test_utils::setup_test_pool().await;
        let factory = PgRepositoryFactory::new(pool);
        let mut repo = factory.create().await.unwrap();
        let mut rng = rand_chacha::ChaChaRng::seed_from_u64(72);
        for (channel, locale, body) in [
            ("email", "en", "English"),
            ("email", "zh", "Chinese"),
            ("email", "zh-CN", "Exact"),
            ("sms", "zh-CN", "SMS"),
        ] {
            repo.notification_template()
                .publish(
                    &mut rng,
                    &MockClock::default(),
                    "verification".to_owned(),
                    channel.to_owned(),
                    locale.to_owned(),
                    None,
                    body.to_owned(),
                )
                .await
                .unwrap();
        }
        repo.save().await.unwrap();
        let mut repo = factory.create().await.unwrap();
        assert_eq!(
            super::published_template(&mut repo, "verification", "email", "zh-CN")
                .await
                .unwrap()
                .unwrap()
                .body_template,
            "Exact"
        );
        assert_eq!(
            super::published_template(&mut repo, "verification", "email", "zh-TW")
                .await
                .unwrap()
                .unwrap()
                .body_template,
            "Chinese"
        );
        assert_eq!(
            super::published_template(&mut repo, "verification", "email", "fr")
                .await
                .unwrap()
                .unwrap()
                .body_template,
            "English"
        );
        assert_eq!(
            super::published_template(&mut repo, "verification", "sms", "zh-cn")
                .await
                .unwrap()
                .unwrap()
                .body_template,
            "SMS"
        );
        assert!(
            super::published_template(&mut repo, "recovery", "email", "en")
                .await
                .unwrap()
                .is_none()
        );
    }
    use rand_core::SeedableRng;
    use thiserror::Error;

    use super::{EMAIL_VERIFICATION_LANGUAGE, is_permanent_tls_validation_error};

    #[tokio::test]
    async fn ambiguous_dispatch_is_not_automatically_retried() {
        let failure = super::dispatch_with_deadline::<()>(
            std::future::pending(),
            std::time::Duration::from_millis(10),
        )
        .await
        .unwrap_err();
        assert!(failure.is_outcome_unknown());
        assert!(!failure.retryable);
        for (status, retryable, unknown) in
            [(200, false, true), (429, true, false), (500, false, true)]
        {
            let error = pasion_messaging::NotificationError::Sms(
                pasion_messaging::SmsTransportError::ProviderError {
                    status,
                    body: "test".to_owned(),
                },
            );
            let failure = super::failure_after_dispatch(&error);
            assert_eq!(failure.retryable, retryable);
            assert_eq!(failure.is_outcome_unknown(), unknown);
        }
        let invalid_json = serde_json::from_str::<serde_json::Value>("{").unwrap_err();
        let error = pasion_messaging::NotificationError::Email(
            pasion_messaging::email::MailerError::Transport(
                pasion_messaging::email::EmailTransportError::Json(invalid_json),
            ),
        );
        let failure = super::failure_after_dispatch(&error);
        assert!(failure.is_outcome_unknown());
        assert!(!failure.retryable);
    }

    #[test]
    fn fixed_code_only_applies_when_explicitly_enabled() {
        let mut rng = rand_chacha::ChaChaRng::from_seed([7; 32]);
        let normal = NotificationCenter::default();
        let codes: std::collections::BTreeSet<_> = (0..32)
            .map(|_| super::verification_code(&normal, &mut rng))
            .collect();
        assert!(codes.len() > 1);
        assert!(
            codes
                .iter()
                .all(|code| code.len() == 6 && code.bytes().all(|c| c.is_ascii_digit()))
        );
        let fixed = normal.with_fixed_verification_code(Some("123456".to_owned()));
        for _ in 0..32 {
            assert_eq!(super::verification_code(&fixed, &mut rng), "123456");
        }
        assert!(
            fixed
                .with_fixed_verification_code(None)
                .fixed_verification_code()
                .is_none()
        );
    }

    #[derive(Debug, Error)]
    #[error("{message}")]
    struct LeafError {
        message: &'static str,
    }

    #[derive(Debug, Error)]
    #[error("transport failed")]
    struct WrapperError {
        #[source]
        source: LeafError,
    }

    #[test]
    fn detects_tls_validation_errors_from_nested_sources() {
        let error = WrapperError {
            source: LeafError {
                message: "invalid peer certificate: UnknownIssuer",
            },
        };

        assert!(is_permanent_tls_validation_error(&error));
    }

    #[test]
    fn ignores_non_certificate_transport_errors() {
        let error = WrapperError {
            source: LeafError {
                message: "connection reset by peer",
            },
        };

        assert!(!is_permanent_tls_validation_error(&error));
    }

    #[test]
    fn email_verification_language_is_fixed_to_english() {
        assert_eq!(EMAIL_VERIFICATION_LANGUAGE, "en");
    }
}
