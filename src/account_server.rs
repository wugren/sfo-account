use crate::cookie_session::CookieToken;
use crate::errors::{account_err, into_account_err};
use crate::{Account, AccountErrorCode, AccountManager, AccountResult, CookieSessions};
use http_body_util::BodyExt;
use serde::{Deserialize, Serialize};
use sfo_http::http::HeaderValue;
#[cfg(feature = "login")]
use sfo_http::http::header::HeaderName;
use sfo_http::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_LENGTH, SET_COOKIE};
use sfo_http::http_server::{HttpMethod, HttpServer, Request, Response};
use std::future::Future;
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
#[cfg(feature = "login")]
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
    if let Some(peer) = req
        .peer_addr()
        .map(|p| ip_only(&p))
        .filter(|p| !p.is_empty())
    {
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

enum RequestCredential {
    Bearer(String),
    Cookie(String),
}

fn request_credential(
    req: &impl Request,
    cookie_sessions: Option<&CookieSessions>,
    cookie_token: CookieToken,
) -> AccountResult<Option<RequestCredential>> {
    let invalid_authorization = || account_err!(AccountErrorCode::InvalidParam);
    match req.header_all(AUTHORIZATION).as_slice() {
        [header] => {
            let (scheme, token) = header
                .to_str()
                .map_err(|_| invalid_authorization())?
                .split_once(' ')
                .ok_or_else(invalid_authorization)?;
            if !scheme.eq_ignore_ascii_case("Bearer") || token.is_empty() {
                return Err(invalid_authorization());
            }
            Ok(Some(RequestCredential::Bearer(token.to_owned())))
        }
        [] => {
            let Some(sessions) = cookie_sessions else {
                return Ok(None);
            };
            Ok(sessions
                .find_token(req, cookie_token)?
                .map(RequestCredential::Cookie))
        }
        _ => Err(invalid_authorization()),
    }
}

/// Authenticates requests to application routes using the same credentials as
/// the account endpoints.
#[derive(Clone)]
pub struct RequestAuthenticator<A: Account> {
    account_manager: Arc<dyn AccountManager<A>>,
    cookie_sessions: Option<Arc<CookieSessions>>,
}

impl<A: Account> RequestAuthenticator<A> {
    /// Pass the Cookie sessions used by the login server, or None to accept
    /// only Bearer access tokens.
    pub fn new(
        account_manager: Arc<dyn AccountManager<A>>,
        cookie_sessions: Option<Arc<CookieSessions>>,
    ) -> Self {
        Self {
            account_manager,
            cookie_sessions,
        }
    }

    /// Returns the authenticated account without reading the request body.
    /// If Authorization is present, it must contain a valid Bearer access token.
    /// Otherwise a session Cookie is accepted when enabled. Cookie authentication
    /// requires the configured Origin on methods other than GET and HEAD.
    pub fn authenticate<'a, Req: Request>(
        &'a self,
        req: &Req,
    ) -> impl Future<Output = AccountResult<A>> + Send + use<'a, A, Req> {
        let authentication = self.authenticate_if_present(req);
        async move {
            authentication.await?.ok_or_else(|| {
                account_err!(
                    AccountErrorCode::SessionInvalid,
                    "missing request credentials"
                )
            })
        }
    }

    fn authenticate_if_present<'a, Req: Request>(
        &'a self,
        req: &Req,
    ) -> impl Future<Output = AccountResult<Option<A>>> + Send + use<'a, A, Req> {
        let credential =
            request_credential(req, self.cookie_sessions.as_deref(), CookieToken::Access);
        async move {
            match credential? {
                Some(RequestCredential::Bearer(token) | RequestCredential::Cookie(token)) => {
                    self.account_manager.decode_session(&token).await.map(Some)
                }
                None => Ok(None),
            }
        }
    }
}

fn cookie_response<Resp: Response>(tokens: AccountResult<LoginResp>) -> Resp {
    let cookies = tokens.and_then(|tokens| {
        Ok([
            CookieToken::Access.header(&tokens.session)?,
            CookieToken::Refresh.header(&tokens.refresh_session)?,
        ])
    });
    let mut response = match cookies {
        Ok(cookies) => {
            let mut response = Resp::from_result(Ok::<(), crate::AccountError>(()));
            for cookie in cookies {
                response.append_header(SET_COOKIE, cookie);
            }
            response
        }
        Err(error) => Resp::from_result(Err::<(), _>(error)),
    };
    response.insert_header(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[cfg(feature = "login")]
async fn login<A: Account, AM: AccountManager<A>, Req: Request>(
    req: &mut Req,
    account_manager: &AM,
    limiter: Option<&dyn LoginRateLimiter>,
) -> AccountResult<LoginResp> {
    if let Some(limiter) = limiter {
        if !limiter.allow(&login_rate_key(req)) {
            return Err(account_err!(
                AccountErrorCode::TooManyRequests,
                "Too many login attempts; please try again later"
            ));
        }
    }
    let body = read_login_body(req).await?;
    let req: LoginReq =
        serde_json::from_slice(&body).map_err(into_account_err!(AccountErrorCode::InvalidParam))?;
    let (session, refresh_session) = account_manager
        .login(&req.user_name, &req.password, req.timestamp, None)
        .await?;
    Ok(LoginResp {
        session,
        refresh_session,
    })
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

    /// Registers the Bearer endpoints with an optional login rate limiter.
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
        Self::register_endpoints(server, account_manager, login_rate_limiter, None);
    }

    /// Enables browser Cookie sessions alongside Bearer authentication.
    /// With the login feature enabled, also registers POST /account/login_web.
    /// Both login routes share the supplied rate limiter, if present.
    pub fn register_server_with_cookie_sessions<
        A: Account,
        AM: AccountManager<A>,
        Req: Request,
        Resp: Response,
        S: HttpServer<Req, Resp>,
    >(
        server: &mut S,
        account_manager: Arc<AM>,
        login_rate_limiter: Option<Arc<dyn LoginRateLimiter>>,
        cookie_sessions: Arc<CookieSessions>,
    ) {
        Self::register_endpoints(
            server,
            account_manager,
            login_rate_limiter,
            Some(cookie_sessions),
        );
    }

    fn register_endpoints<
        A: Account,
        AM: AccountManager<A>,
        Req: Request,
        Resp: Response,
        S: HttpServer<Req, Resp>,
    >(
        server: &mut S,
        account_manager: Arc<AM>,
        login_rate_limiter: Option<Arc<dyn LoginRateLimiter>>,
        cookie_sessions: Option<Arc<CookieSessions>>,
    ) {
        #[cfg(feature = "login")]
        {
            let manager = account_manager.clone();
            let limiter = login_rate_limiter.clone();
            server.serve("/account/login", HttpMethod::POST, move |mut req: Req| {
                let account_manager = manager.clone();
                let limiter = limiter.clone();
                async move {
                    Ok(Resp::from_result(
                        login(&mut req, account_manager.as_ref(), limiter.as_deref()).await,
                    ))
                }
            });

            if let Some(sessions) = cookie_sessions.clone() {
                let manager = account_manager.clone();
                let limiter = login_rate_limiter.clone();
                server.serve(
                    "/account/login_web",
                    HttpMethod::POST,
                    move |mut req: Req| {
                        let account_manager = manager.clone();
                        let sessions = sessions.clone();
                        let limiter = limiter.clone();
                        async move {
                            let tokens = async {
                                sessions.verify_origin(&req)?;
                                login(&mut req, account_manager.as_ref(), limiter.as_deref()).await
                            }
                            .await;
                            Ok(cookie_response(tokens))
                        }
                    },
                );
            }
        }

        let _ = login_rate_limiter;
        let authenticator =
            RequestAuthenticator::new(account_manager.clone(), cookie_sessions.clone());

        for (path, method, allow_session_body) in [
            ("/account/get_account_info", HttpMethod::GET, false),
            (
                "/account/get_account_info_of_session",
                HttpMethod::POST,
                true,
            ),
        ] {
            let authenticator = authenticator.clone();
            server.serve(path, method, move |mut req: Req| {
                let authenticator = authenticator.clone();
                async move {
                    let result = async {
                        match authenticator.authenticate_if_present(&req).await? {
                            Some(account) => Ok(account),
                            None if allow_session_body => {
                                let body = read_session_info_body(&mut req).await?;
                                let session: Session = serde_json::from_slice(&body)
                                    .map_err(into_account_err!(AccountErrorCode::InvalidParam))?;
                                authenticator
                                    .account_manager
                                    .decode_session(&session.session)
                                    .await
                            }
                            None => Err(account_err!(AccountErrorCode::InvalidParam)),
                        }
                    }
                    .await;
                    let mut response = Resp::from_result(result);
                    if authenticator.cookie_sessions.is_some() {
                        response.insert_header(CACHE_CONTROL, HeaderValue::from_static("no-store"));
                    }
                    Ok(response)
                }
            });
        }

        let manager = account_manager.clone();
        server.serve(
            "/account/refresh_session",
            HttpMethod::POST,
            move |req: Req| {
                let account_manager = manager.clone();
                let cookie_sessions = cookie_sessions.clone();
                async move {
                    let result = match request_credential(
                        &req,
                        cookie_sessions.as_deref(),
                        CookieToken::Refresh,
                    ) {
                        Ok(Some(credential)) => {
                            let (token, use_cookie) = match credential {
                                RequestCredential::Bearer(token) => (token, false),
                                RequestCredential::Cookie(token) => (token, true),
                            };
                            let result = account_manager.refresh_session(&token).await.map(
                                |(session, refresh_session)| LoginResp {
                                    session,
                                    refresh_session,
                                },
                            );
                            if use_cookie {
                                return Ok(cookie_response(result));
                            }
                            result
                        }
                        Ok(None) => Err(account_err!(AccountErrorCode::InvalidParam)),
                        Err(error) => Err(error),
                    };
                    let mut response = Resp::from_result(result);
                    if cookie_sessions.is_some() {
                        response.insert_header(CACHE_CONTROL, HeaderValue::from_static("no-store"));
                    }
                    Ok(response)
                }
            },
        );
    }
}
