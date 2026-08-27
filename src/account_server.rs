use crate::errors::{account_err, into_account_err};
use crate::{Account, AccountErrorCode, AccountManager, AccountResult};
use http_body_util::BodyExt;
use serde::{Deserialize, Serialize};
use sfo_http::http::header::{AUTHORIZATION, CONTENT_LENGTH, HeaderName};
use sfo_http::http_server::{HttpMethod, HttpServer, Request, Response};
use std::sync::Arc;

/// Maximum size of an unauthenticated JSON request body: 64 KiB. Shared by the
/// login and session-info endpoints.
const JSON_BODY_MAX_BYTES: u64 = 64 * 1024;

/// Reads an unauthenticated JSON request body with a fixed upper bound. It first
/// checks Content-Length, then accumulates streamed chunks and rejects the body
/// immediately when the limit is exceeded, including chunked requests without
/// Content-Length. `route` is used only in error messages so the existing login
/// wording remains unchanged.
async fn read_bounded_json_body<Req: Request>(
    req: &mut Req,
    route: &str,
) -> AccountResult<Vec<u8>> {
    if let Some(value) = req.header(CONTENT_LENGTH) {
        if let Ok(text) = value.to_str() {
            if let Ok(len) = text.trim().parse::<u64>() {
                if len > JSON_BODY_MAX_BYTES {
                    return Err(account_err!(
                        AccountErrorCode::InvalidParam,
                        "{} request body exceeds {} bytes",
                        route,
                        JSON_BODY_MAX_BYTES
                    ));
                }
            }
        }
    }

    let mut body = req
        .take_http_body()
        .map_err(into_account_err!(AccountErrorCode::InvalidParam))?;
    let mut buffer = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(into_account_err!(AccountErrorCode::InvalidParam))?;
        if !frame.is_data() {
            return Err(account_err!(
                AccountErrorCode::InvalidParam,
                "{} request body contains unsupported trailers",
                route
            ));
        }
        // is_data() guarantees that into_data() succeeds; only trailer frames
        // return the original frame.
        let chunk = frame.into_data().unwrap_or_default();
        if buffer.len().saturating_add(chunk.len()) > JSON_BODY_MAX_BYTES as usize {
            return Err(account_err!(
                AccountErrorCode::InvalidParam,
                "{} request body exceeds {} bytes",
                route,
                JSON_BODY_MAX_BYTES
            ));
        }
        buffer.extend_from_slice(&chunk);
    }
    Ok(buffer)
}

/// Reads a login request body through the shared bounded reader, preserving the
/// existing "login request body ..." error wording.
async fn read_login_body<Req: Request>(req: &mut Req) -> AccountResult<Vec<u8>> {
    read_bounded_json_body(req, "login").await
}

/// Login rate-limiting seam. filehub-server injects a fixed-window limiter keyed
/// by source IP. When this returns false, the login handler rejects the request
/// with `TooManyRequests` before reading its body.
pub trait LoginRateLimiter: Send + Sync {
    fn allow(&self, key: &str) -> bool;
}

/// Builds the rate-limit key. Prefer `X-Real-IP`, which nginx overwrites (the
/// server listens only on 127.0.0.1 inside the container, so peer_addr is always
/// loopback), then fall back to peer_addr or remote.
#[cfg(feature = "login")]
fn login_rate_key<Req: Request>(req: &Req) -> String {
    const X_REAL_IP: HeaderName = HeaderName::from_static("x-real-ip");
    if let Some(value) = req.header(X_REAL_IP) {
        if let Ok(text) = value.to_str() {
            let key = ip_only(text);
            if !key.is_empty() {
                return key;
            }
        }
    }
    if let Some(peer) = req.peer_addr().map(|p| ip_only(&p)).filter(|p| !p.is_empty()) {
        return peer;
    }
    if let Some(remote) = req.remote().map(|r| ip_only(&r)).filter(|r| !r.is_empty()) {
        return remote;
    }
    "unknown".to_string()
}

/// Normalizes a `SocketAddr` or bare IP to an IP without a port so connections
/// from the same client share one rate-limit key despite ephemeral ports.
#[cfg(feature = "login")]
fn ip_only(addr: &str) -> String {
    let trimmed = addr.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Ok(socket) = trimmed.parse::<std::net::SocketAddr>() {
        return socket.ip().to_string();
    }
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        return ip.to_string();
    }
    trimmed.to_string()
}

/// Reads the session-info request body with the same 64 KiB limit as login.
async fn read_session_info_body<Req: Request>(req: &mut Req) -> AccountResult<Vec<u8>> {
    read_bounded_json_body(req, "get_account_info_of_session").await
}

#[derive(Serialize, Deserialize)]
pub struct LoginReq {
    pub user_name: String,
    pub password: String,
    pub timestamp: u64,
}

#[derive(Serialize, Deserialize)]
pub struct LoginResp {
    session: String,
    refresh_session: String,
}

#[derive(Serialize, Deserialize)]
pub struct Session {
    /// Login session.
    pub session: String,
}

pub struct AccountServer;

impl AccountServer {
    pub fn register_server<
        A: Account,
        AM: AccountManager<A>,
        Req: Request,
        Resp: Response,
        S: HttpServer<Req, Resp>,
    >(
        server: &mut S,
        account_manager: Arc<AM>,
    ) {
        Self::register_server_with_login_rate_limiter(server, account_manager, None);
    }

    /// Registers the active sfo-account endpoints with an optional login rate
    /// limiter. The limiter applies only to `/account/login` and runs before the
    /// request body is read.
    pub fn register_server_with_login_rate_limiter<
        A: Account,
        AM: AccountManager<A>,
        Req: Request,
        Resp: Response,
        S: HttpServer<Req, Resp>,
    >(
        server: &mut S,
        account_manager: Arc<AM>,
        login_rate_limiter: Option<Arc<dyn LoginRateLimiter>>,
    ) {
        #[cfg(feature = "login")]
        {
            let manager = account_manager.clone();
            let login_rate_limiter = login_rate_limiter.clone();
            server.serve("/account/login", HttpMethod::POST, move |mut req: Req| {
                let account_manager = manager.clone();
                let login_rate_limiter = login_rate_limiter.clone();
                async move {
                    let ret: AccountResult<LoginResp> = async move {
                        if let Some(limiter) = &login_rate_limiter {
                            if !limiter.allow(&login_rate_key(&req)) {
                                return Err(account_err!(
                                    AccountErrorCode::TooManyRequests,
                                    "Too many login attempts; please try again later"
                                ));
                            }
                        }
                        let body = read_login_body(&mut req).await?;
                        let req: LoginReq = serde_json::from_slice(&body)
                            .map_err(into_account_err!(AccountErrorCode::InvalidParam))?;
                        let (session, refresh_session) = account_manager
                            .login(
                                req.user_name.as_str(),
                                req.password.as_str(),
                                req.timestamp,
                                None,
                            )
                            .await?;
                        Ok(LoginResp {
                            session,
                            refresh_session,
                        })
                    }
                    .await;
                    Ok(Resp::from_result(ret))
                }
            });
        }

        let _ = login_rate_limiter;

        let manager = account_manager.clone();
        server
            .serve("/account/get_account_info_of_session", HttpMethod::POST, move |mut req: Req| {
                let account_manager = manager.clone();
                async move {
                    let ret = async move {
                        let body = read_session_info_body(&mut req).await?;
                        let session: Session = serde_json::from_slice(&body)
                            .map_err(into_account_err!(AccountErrorCode::InvalidParam))?;
                        account_manager.decode_session(&session.session).await
                    }.await;
                    Ok(Resp::from_result(ret))
                }
            });

        let manager = account_manager.clone();
        server.serve("/account/get_account_info", HttpMethod::GET, move |req: Req| {
            let account_manager = manager.clone();
            async move {
                let ret: AccountResult<A> = async move {
                    let session = req
                        .header(AUTHORIZATION)
                        .ok_or_else(|| account_err!(AccountErrorCode::InvalidParam))?
                        .to_str().map_err(|_| account_err!(AccountErrorCode::InvalidParam))?.to_string();
                    if !session.to_lowercase().starts_with("bearer ") {
                        return Err(account_err!(AccountErrorCode::InvalidParam));
                    }
                    let session = session.split_at("Bearer ".len()).1;
                    account_manager.decode_session(session).await
                }.await;
                Ok(Resp::from_result(ret))
            }
        });

        let manager = account_manager.clone();
        server.serve("/account/refresh_session", HttpMethod::POST, move |req: Req| {
            let account_manager = manager.clone();
            async move {
                let ret: AccountResult<LoginResp> = async move {
                    let session = req
                        .header(AUTHORIZATION)
                        .ok_or_else(|| account_err!(AccountErrorCode::InvalidParam))?
                        .to_str().map_err(|_| account_err!(AccountErrorCode::InvalidParam))?.to_string();
                    if !session.to_lowercase().starts_with("bearer ") {
                        return Err(account_err!(AccountErrorCode::InvalidParam));
                    }
                    let session = session.split_at("Bearer ".len()).1;
                    let (session, refresh_session) = account_manager.refresh_session(session).await?;
                    Ok(LoginResp {
                        session,
                        refresh_session,
                    })
                }.await;
                Ok(Resp::from_result(ret))
            }
        });
    }
}
