use crate::{AccountErrorCode, AccountResult, account_err, into_account_err};
use serde::Deserialize;
use sfo_http::http::header::{COOKIE, ORIGIN};
use sfo_http::http::{HeaderValue, Method, Uri};
use sfo_http::http_server::Request;
use sfo_http::token_helper::{dangerous::insecure_decode_claims, get_current_timestamp};

// Chromium measures the Cookie name and value, excluding attributes.
const MAX_COOKIE_NAME_VALUE_BYTES: usize = 4096;

#[derive(Clone, Copy)]
pub(crate) enum CookieToken {
    Access,
    Refresh,
}

impl CookieToken {
    fn name(self) -> &'static str {
        match self {
            Self::Access => "__Host-sfo_session",
            Self::Refresh => "__Host-sfo_refresh_session",
        }
    }

    pub(crate) fn header(self, jwt: &str) -> AccountResult<HeaderValue> {
        if !is_cookie_jwt(jwt) {
            return Err(account_err!(
                AccountErrorCode::Failed,
                "invalid JWT for Cookie"
            ));
        }
        #[derive(Deserialize)]
        struct Expiration {
            exp: u64,
        }
        // Only read expiration from a token already issued or validated by
        // AccountManager. Authentication always uses the manager's verifier.
        let expiration = insecure_decode_claims::<Expiration>(jwt)
            .map_err(into_account_err!(
                AccountErrorCode::Failed,
                "JWT expiration missing or invalid"
            ))?
            .exp;
        let max_age = expiration.saturating_sub(get_current_timestamp());
        let name = self.name();
        let name_value_bytes = name.len() + jwt.len();
        if name_value_bytes > MAX_COOKIE_NAME_VALUE_BYTES {
            log::warn!(
                "Session Cookie {name} has {name_value_bytes} bytes in its name and value, exceeding the {MAX_COOKIE_NAME_VALUE_BYTES}-byte limit; browsers may discard it"
            );
        }
        let mut cookie = HeaderValue::from_str(&format!(
            "{name}={jwt}; Path=/; Max-Age={max_age}; Secure; HttpOnly; SameSite=Strict"
        ))
        .map_err(into_account_err!(
            AccountErrorCode::Failed,
            "could not build session Cookie"
        ))?;
        cookie.set_sensitive(true);
        Ok(cookie)
    }
}

/// Configuration for sending and accepting JWTs in same-origin browser cookies.
pub struct CookieSessions {
    origin: HeaderValue,
}

impl CookieSessions {
    /// `origin` is the public HTTPS origin as serialized by the browser,
    /// including a non-default port where applicable, with no trailing slash.
    pub fn new(origin: &str) -> AccountResult<Self> {
        let uri: Uri = origin.parse().map_err(|_| invalid_origin_config())?;
        let authority = uri.authority().ok_or_else(invalid_origin_config)?;
        if uri.scheme_str() != Some("https")
            || !origin
                .strip_prefix("https://")
                .is_some_and(|origin_authority| origin_authority == authority.as_str())
            || authority.host().is_empty()
            || authority.as_str().contains('@')
        {
            return Err(invalid_origin_config());
        }
        let origin = HeaderValue::from_str(origin).map_err(|_| invalid_origin_config())?;
        Ok(Self { origin })
    }

    pub(crate) fn verify_origin(&self, req: &impl Request) -> AccountResult<()> {
        match req.header_all(ORIGIN).as_slice() {
            [origin] if origin == &self.origin => Ok(()),
            _ => Err(account_err!(
                AccountErrorCode::InvalidParam,
                "invalid request origin"
            )),
        }
    }

    pub(crate) fn find_token(
        &self,
        req: &impl Request,
        token: CookieToken,
    ) -> AccountResult<Option<String>> {
        let mut jwt = None;
        for header in req.header_all(COOKIE) {
            let header = header.to_str().map_err(|_| invalid_session())?;
            for cookie in header.split(';') {
                let Some((name, value)) = cookie.trim().split_once('=') else {
                    continue;
                };
                if name != token.name() {
                    continue;
                }
                if jwt.is_some() || !is_cookie_jwt(value) {
                    return Err(invalid_session());
                }
                jwt = Some(value.to_owned());
            }
        }
        if jwt.is_some() && !matches!(req.method(), Method::GET | Method::HEAD) {
            self.verify_origin(req)?;
        }
        Ok(jwt)
    }
}

fn is_cookie_jwt(value: &str) -> bool {
    let mut parts = value.split('.');
    (0..3).all(|_| {
        parts.next().is_some_and(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
    }) && parts.next().is_none()
}

fn invalid_origin_config() -> crate::AccountError {
    account_err!(
        AccountErrorCode::InvalidParam,
        "expected a public HTTPS origin"
    )
}

fn invalid_session() -> crate::AccountError {
    account_err!(AccountErrorCode::SessionInvalid, "invalid JWT Cookie")
}

#[cfg(test)]
mod tests {
    use super::*;
    use sfo_http::token_helper::{Algorithm, EncodingKey, JWTBuilder, chrono::Utc};
    use std::sync::Mutex;

    struct WarningLogger(Mutex<Vec<String>>);

    impl log::Log for WarningLogger {
        fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
            metadata.level() == log::Level::Warn
                && metadata.target() == "sfo_account::cookie_session"
        }

        fn log(&self, record: &log::Record<'_>) {
            if self.enabled(record.metadata()) {
                self.0.lock().unwrap().push(record.args().to_string());
            }
        }

        fn flush(&self) {}
    }

    #[test]
    fn oversized_cookie_logs_without_exposing_or_rejecting_the_jwt() {
        static LOGGER: WarningLogger = WarningLogger(Mutex::new(Vec::new()));
        log::set_logger(&LOGGER).unwrap();
        log::set_max_level(log::LevelFilter::Warn);

        let key = EncodingKey::from_secret(&[42; 32]).unwrap();
        let issue = |data| {
            JWTBuilder::new(data)
                .exp(Utc::now() + std::time::Duration::from_secs(3600))
                .build(Algorithm::HS256, &key)
                .unwrap()
        };
        let small = issue(String::new());
        let oversized = issue("a".repeat(MAX_COOKIE_NAME_VALUE_BYTES));

        for token in [CookieToken::Access, CookieToken::Refresh] {
            assert!(token.header(&small).unwrap().is_sensitive());
            let header = token.header(&oversized).unwrap();
            assert!(header.is_sensitive());
            assert!(header.to_str().unwrap().contains(&oversized));
        }

        let warnings = LOGGER.0.lock().unwrap();
        assert_eq!(warnings.len(), 2);
        for (warning, token) in warnings
            .iter()
            .zip([CookieToken::Access, CookieToken::Refresh])
        {
            assert!(warning.contains(token.name()));
            assert!(warning.contains(&(token.name().len() + oversized.len()).to_string()));
            assert!(warning.contains("4096-byte limit"));
            assert!(!warning.contains(&oversized));
        }
    }
}
