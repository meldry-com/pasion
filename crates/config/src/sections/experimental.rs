use std::num::NonZeroU64;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize, de::Error as _};
use serde_with::serde_as;
use time::Duration as SignedDuration;

use crate::ConfigurationSection;

/// Five minutes expressed in microseconds -- the default token lifetime
const ACCESS_TOKEN_TTL_MICROS: i64 = 5 * 60 * 1_000_000;

fn default_access_token_ttl() -> SignedDuration {
    SignedDuration::microseconds(ACCESS_TOKEN_TTL_MICROS)
}

fn access_token_ttl_is_default(ttl: &SignedDuration) -> bool {
    *ttl == default_access_token_ttl()
}

fn default_bool_true() -> bool {
    true
}

/// Tuning options for automatic expiration of idle sessions
#[serde_as]
#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
pub struct InactiveSessionExpirationConfig {
    /// Duration (in seconds) after which an idle session is terminated
    #[schemars(with = "u64", range(min = 600, max = 7_776_000))]
    #[serde_as(as = "serde_with::DurationSeconds<i64>")]
    pub ttl: SignedDuration,

    /// Apply the inactivity timeout to OAuth 2.0 sessions
    #[serde(default = "default_bool_true")]
    pub expire_oauth_sessions: bool,

    /// Apply the inactivity timeout to browser (user) sessions
    #[serde(default = "default_bool_true")]
    pub expire_user_sessions: bool,
}

/// Hard and soft caps on the number of active sessions per user
#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
pub struct SessionLimitConfig {
    pub soft_limit: NonZeroU64,
    pub hard_limit: NonZeroU64,
}

/// Experimental feature flags -- change at your own risk
#[serde_as]
#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
pub struct ExperimentalConfig {
    /// Development-only fixed six-digit email/SMS verification code.
    /// When set, contact verification notifications are not delivered.
    /// Leave unset outside test environments; other OTP types are unaffected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(regex(pattern = "^[0-9]{6}$"))]
    pub fixed_verification_code: Option<String>,

    /// Lifetime of access tokens (seconds). Default: 300 (5 min).
    #[schemars(with = "u64", range(min = 60, max = 86400))]
    #[serde(
        default = "default_access_token_ttl",
        skip_serializing_if = "access_token_ttl_is_default"
    )]
    #[serde_as(as = "serde_with::DurationSeconds<i64>")]
    pub access_token_ttl: SignedDuration,

    /// Opt-in automatic expiration of sessions that have been idle
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inactive_session_expiration: Option<InactiveSessionExpirationConfig>,

    /// Limit the total number of concurrent application sessions per user
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_limit: Option<SessionLimitConfig>,
}

impl Default for ExperimentalConfig {
    fn default() -> Self {
        Self {
            fixed_verification_code: None,
            access_token_ttl: default_access_token_ttl(),
            inactive_session_expiration: None,
            session_limit: None,
        }
    }
}

impl ExperimentalConfig {
    pub(crate) fn is_default(&self) -> bool {
        access_token_ttl_is_default(&self.access_token_ttl)
            && self.fixed_verification_code.is_none()
            && self.inactive_session_expiration.is_none()
            && self.session_limit.is_none()
    }
}

impl ConfigurationSection for ExperimentalConfig {
    const PATH: &'static str = "experimental";

    fn validate(
        &self,
        figment: &figment::Figment,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync + 'static>> {
        if let Some(code) = &self.fixed_verification_code
            && (code.len() != 6 || !code.bytes().all(|byte| byte.is_ascii_digit()))
        {
            let mut error = figment::error::Error::custom("must contain exactly six ASCII digits");
            error.metadata = figment.find_metadata(Self::PATH).cloned();
            error.path = vec![Self::PATH.to_owned(), "fixed_verification_code".to_owned()];
            return Err(error.into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use figment::{Figment, providers::Serialized};

    use super::*;

    #[test]
    fn fixed_code_is_opt_in_and_validated() {
        let defaults = ExperimentalConfig::default();
        assert!(defaults.fixed_verification_code.is_none());
        assert!(defaults.is_default());
        for code in ["123456", "000001"] {
            let config = ExperimentalConfig {
                fixed_verification_code: Some(code.to_owned()),
                ..defaults.clone()
            };
            let figment = Figment::new().merge(Serialized::default("experimental", config));
            let loaded = ExperimentalConfig::extract(&figment).unwrap();
            assert_eq!(loaded.fixed_verification_code.as_deref(), Some(code));
            assert!(!loaded.is_default());
        }
        for code in ["", "12345", "1234567", "12a456", "１２３４５６"] {
            let config = ExperimentalConfig {
                fixed_verification_code: Some(code.to_owned()),
                ..defaults.clone()
            };
            let figment = Figment::new().merge(Serialized::default("experimental", config));
            assert!(ExperimentalConfig::extract(&figment).is_err());
        }
    }
}
