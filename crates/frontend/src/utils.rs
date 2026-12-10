use dioxus::prelude::*;

/// Declarative redirect hook.
///
/// Must be called unconditionally at the top level of a component to keep
/// hook ordering stable. When `when` becomes `true`, the navigator pushes
/// `to` from inside an effect (i.e. after render), avoiding the
/// render-phase `nav.push()` anti-pattern.
pub fn use_redirect(when: bool, to: crate::pages::Route) {
    use_effect(use_reactive!(|(when, to)| {
        if when {
            navigator().push(to);
        }
    }));
}

/// Like [`use_redirect`] but for a redirect URL returned by the backend.
pub fn use_redirect_url(when: bool, to: String) {
    use_effect(use_reactive!(|(when, to)| {
        if when {
            navigate_to_backend_url(&to);
        }
    }));
}

/// Open a redirect URL returned by the backend.
///
/// The backend builds it with its URL prefix (e.g. `/auth/register/...` when
/// Pasion is served under `/auth/`). Pushing it onto the router would add the
/// router's base path a second time (`/auth/auth/...`), so load it as a page.
pub fn navigate_to_backend_url(url: &str) {
    #[cfg(target_arch = "wasm32")]
    if let Some(window) = web_sys::window() {
        let _ = window.location().assign(url);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = url;
}

/// Format a relative time string from a datetime string.
#[allow(
    clippy::disallowed_methods,
    reason = "relative browser display must compare with the viewer's current wall clock"
)]
pub fn format_last_active(datetime: &str) -> String {
    if let Ok(dt) =
        time::OffsetDateTime::parse(datetime, &time::format_description::well_known::Rfc3339)
    {
        let now = time::OffsetDateTime::now_utc();
        let duration = now - dt;

        if duration.whole_minutes() < 3 {
            return "Active now".to_owned();
        }
        if duration.whole_hours() < 1 {
            let mins = duration.whole_minutes();
            return format!("{mins} minutes ago");
        }
        if duration.whole_hours() < 24 {
            let hours = duration.whole_hours();
            return format!("{hours} hours ago");
        }
        if (duration.whole_days()) < 90 {
            let days = duration.whole_days();
            return format!("{days} days ago");
        }
        return "Inactive for 90+ days".to_owned();
    }
    datetime.to_owned()
}

/// Format a datetime string to a readable date.
pub fn format_date(datetime: &str) -> String {
    let Ok(timestamp) =
        time::OffsetDateTime::parse(datetime, &time::format_description::well_known::Rfc3339)
    else {
        return datetime.to_owned();
    };
    timestamp
        .format(time::macros::format_description!(
            "[month repr:short] [day], [year] [hour]:[minute]"
        ))
        .unwrap_or_else(|_| datetime.to_owned())
}
