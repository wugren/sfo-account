#![cfg(feature = "login")]

use http_body_util::{BodyExt, Full};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sfo_account::{
    Account, AccountErrorCode, AccountManager, AccountResult, AccountServer, CookieSessions,
    LoginRateLimiter, RequestAuthenticator, account_err,
};
use sfo_http::errors::HttpResult;
use sfo_http::http::header::{AUTHORIZATION, CACHE_CONTROL, COOKIE, ORIGIN, SET_COOKIE};
use sfo_http::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use sfo_http::http_server::{Endpoint, HttpBody, HttpServer, Request, Response};
use sfo_http::token_helper::{Algorithm, EncodingKey, JWTBuilder, chrono::Utc};
use std::collections::HashMap;
use std::fmt::Debug;
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

const ORIGIN_VALUE: &str = "https://files.example.com";
const LOGIN_BODY: &[u8] = br#"{"user_name":"alice","password":"pass","timestamp":0}"#;

#[derive(Clone, Serialize, Deserialize)]
struct User {
    name: String,
}

impl Account for User {
    type Id = String;
    fn account_id(&self) -> &Self::Id {
        &self.name
    }
    fn account_name(&self) -> &str {
        &self.name
    }
    fn verify_password(&self, _: &str, _: &[u8]) -> bool {
        unreachable!()
    }
}

struct Manager;

struct TestTokens {
    access: String,
    bob: String,
    refresh: String,
    renewed_access: String,
    renewed_refresh: String,
}

static TOKENS: LazyLock<TestTokens> = LazyLock::new(|| {
    let key = EncodingKey::from_secret(&[42; 32]).unwrap();
    let issue = |name: &str, seconds, refresh| {
        let mut builder = JWTBuilder::new(User { name: name.into() })
            .exp(Utc::now() + Duration::from_secs(seconds));
        if refresh {
            builder = builder.sub("refresh".into());
        }
        builder.build(Algorithm::HS256, &key).unwrap()
    };
    TestTokens {
        access: issue("alice", 3600, false),
        bob: issue("bob", 3600, false),
        refresh: issue("alice", 86400, true),
        renewed_access: issue("alice", 3601, false),
        renewed_refresh: issue("alice", 86401, true),
    }
});

#[async_trait::async_trait]
impl AccountManager<User> for Manager {
    async fn login(
        &self,
        name: &str,
        password: &str,
        _: u64,
        _: Option<String>,
    ) -> AccountResult<(String, String)> {
        if name == "alice" && password == "pass" {
            Ok((TOKENS.access.clone(), TOKENS.refresh.clone()))
        } else {
            Err(account_err!(AccountErrorCode::InvalidPassword))
        }
    }

    async fn refresh_session(&self, token: &str) -> AccountResult<(String, String)> {
        if token == TOKENS.refresh {
            Ok((
                TOKENS.renewed_access.clone(),
                TOKENS.renewed_refresh.clone(),
            ))
        } else {
            Err(account_err!(AccountErrorCode::SessionInvalid))
        }
    }

    async fn decode_session(&self, token: &str) -> AccountResult<User> {
        let name = if token == TOKENS.access || token == TOKENS.renewed_access {
            "alice"
        } else if token == TOKENS.bob {
            "bob"
        } else {
            return Err(account_err!(AccountErrorCode::SessionInvalid));
        };
        Ok(User { name: name.into() })
    }
}

struct TestRequest {
    method: Method,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl TestRequest {
    fn new(method: Method) -> Self {
        Self {
            method,
            headers: HeaderMap::new(),
            body: Vec::new(),
        }
    }

    fn with_header(mut self, name: HeaderName, value: &str) -> Self {
        self.headers
            .append(name, HeaderValue::from_str(value).unwrap());
        self
    }

    fn login() -> Self {
        let mut req = Self::new(Method::POST);
        req.body = LOGIN_BODY.into();
        req
    }
}

#[async_trait::async_trait]
impl Request for TestRequest {
    fn peer_addr(&self) -> Option<String> {
        Some("127.0.0.1:1234".into())
    }
    fn local_addr(&self) -> Option<String> {
        unreachable!()
    }
    fn remote(&self) -> Option<String> {
        unreachable!()
    }
    fn host(&self) -> Option<String> {
        unreachable!()
    }
    fn path(&self) -> &str {
        unreachable!()
    }
    fn method(&self) -> Method {
        self.method.clone()
    }
    fn content_type(&self) -> Option<String> {
        unreachable!()
    }
    fn header(&self, key: impl Into<HeaderName>) -> Option<HeaderValue> {
        self.headers.get(key.into()).cloned()
    }
    fn header_all(&self, key: impl Into<HeaderName>) -> Vec<HeaderValue> {
        self.headers.get_all(key.into()).iter().cloned().collect()
    }
    fn param(&self, _: &str) -> HttpResult<&str> {
        unreachable!()
    }
    fn query<T: DeserializeOwned>(&self) -> HttpResult<T> {
        unreachable!()
    }
    async fn body_string(&mut self) -> HttpResult<String> {
        unreachable!()
    }
    async fn body_bytes(&mut self) -> HttpResult<Vec<u8>> {
        unreachable!()
    }
    fn take_http_body(&mut self) -> HttpResult<HttpBody> {
        Ok(Full::new(std::mem::take(&mut self.body).into())
            .map_err(|error| match error {})
            .boxed_unsync())
    }
    async fn body_json<T: DeserializeOwned>(&mut self) -> HttpResult<T> {
        unreachable!()
    }
    async fn body_form<T: DeserializeOwned>(&mut self) -> HttpResult<T> {
        unreachable!()
    }
}

#[derive(Default)]
struct TestResponse {
    headers: HeaderMap,
    body: Value,
}

impl Response for TestResponse {
    fn from_result<T: Serialize, C: Debug + Copy + Sync + Send + 'static + Into<u16>>(
        ret: sfo_result::Result<T, C>,
    ) -> Self {
        let body = match ret {
            Ok(result) => json!({"err": 0, "result": result}),
            Err(error) => json!({"err": error.code().into(), "result": null}),
        };
        Self {
            body,
            ..Self::default()
        }
    }
    fn new(_: StatusCode) -> Self {
        unreachable!()
    }
    fn insert_header(&mut self, name: HeaderName, value: HeaderValue) {
        self.headers.insert(name, value);
    }
    fn append_header(&mut self, name: HeaderName, value: HeaderValue) {
        self.headers.append(name, value);
    }
    fn set_content_type(&mut self, _: &str) -> HttpResult<()> {
        unreachable!()
    }
    fn set_body(&mut self, _: Vec<u8>) {
        unreachable!()
    }
    fn set_body_read<R: tokio::io::AsyncRead + Send + Unpin + 'static>(&mut self, _: R) {
        unreachable!()
    }
    fn set_http_body(&mut self, _: HttpBody) {
        unreachable!()
    }
}

type TestEndpoint = Box<dyn Endpoint<TestRequest, TestResponse>>;

#[derive(Default)]
struct Server {
    routes: HashMap<(String, Method), TestEndpoint>,
}

impl HttpServer<TestRequest, TestResponse> for Server {
    fn serve(&mut self, path: &str, method: Method, ep: impl Endpoint<TestRequest, TestResponse>) {
        self.routes.insert((path.into(), method), Box::new(ep));
    }
    fn serve_dir(&mut self, _: &str, _: impl AsRef<Path>) -> HttpResult<()> {
        unreachable!()
    }
    fn serve_file(&mut self, _: &str, _: impl AsRef<Path>) -> HttpResult<()> {
        unreachable!()
    }
}

impl Server {
    async fn call(&self, path: &str, req: TestRequest) -> TestResponse {
        self.routes[&(path.into(), req.method())]
            .call(req)
            .await
            .unwrap()
    }
}

fn setup(limiter: Option<Arc<dyn LoginRateLimiter>>) -> (Server, Arc<CookieSessions>) {
    let sessions = Arc::new(CookieSessions::new(ORIGIN_VALUE).unwrap());
    let mut server = Server::default();
    AccountServer::register_server_with_cookie_sessions(
        &mut server,
        Arc::new(Manager),
        limiter,
        sessions.clone(),
    );
    (server, sessions)
}

fn set_cookie<'a>(response: &'a TestResponse, name: &str) -> (&'a str, &'a str) {
    response
        .headers
        .get_all(SET_COOKIE)
        .iter()
        .map(|value| value.to_str().unwrap().split_once(';').unwrap())
        .find(|(credential, _)| credential.split_once('=').unwrap().0 == name)
        .unwrap()
}

#[tokio::test]
async fn cookie_login_and_bearer_login_keep_credentials_in_separate_transports() {
    let (server, _) = setup(None);
    let bearer = server.call("/account/login", TestRequest::login()).await;
    assert_eq!(
        bearer.body["result"],
        json!({"session":TOKENS.access, "refresh_session":TOKENS.refresh})
    );
    assert!(!bearer.headers.contains_key(SET_COOKIE));

    let response = server
        .call(
            "/account/login_web",
            TestRequest::login().with_header(ORIGIN, ORIGIN_VALUE),
        )
        .await;
    assert_eq!(response.body, json!({"err":0, "result":null}));
    assert_eq!(response.headers[CACHE_CONTROL], "no-store");
    assert_eq!(response.headers.get_all(SET_COOKIE).iter().count(), 2);
    let (credential, attributes) = set_cookie(&response, "__Host-sfo_session");
    assert_eq!(credential.split_once('=').unwrap().1, TOKENS.access);
    assert!(attributes.starts_with(" Path=/; Max-Age="));
    assert!(attributes.ends_with("; Secure; HttpOnly; SameSite=Strict"));
    let (refresh, attributes) = set_cookie(&response, "__Host-sfo_refresh_session");
    assert_eq!(refresh.split_once('=').unwrap().1, TOKENS.refresh);
    assert!(attributes.ends_with("; Secure; HttpOnly; SameSite=Strict"));

    let browser = || TestRequest::new(Method::GET).with_header(COOKIE, credential);
    let info = server.call("/account/get_account_info", browser()).await;
    assert_eq!(info.body["result"], json!({"name":"alice"}));
    assert_eq!(info.headers[CACHE_CONTROL], "no-store");
    let explicit = server
        .call(
            "/account/get_account_info",
            browser().with_header(AUTHORIZATION, &format!("Bearer {}", TOKENS.bob)),
        )
        .await;
    assert_eq!(explicit.body["result"], json!({"name":"bob"}));
    let invalid = server
        .call(
            "/account/get_account_info",
            browser().with_header(AUTHORIZATION, "Bearer invalid"),
        )
        .await;
    assert_eq!(invalid.body["err"], AccountErrorCode::SessionInvalid as u16);

    let refresh_only = server
        .call(
            "/account/get_account_info",
            TestRequest::new(Method::GET).with_header(COOKIE, refresh),
        )
        .await;
    assert_ne!(refresh_only.body["err"], 0);
}

struct OneLogin(Mutex<bool>);

impl LoginRateLimiter for OneLogin {
    fn allow(&self, _: &str) -> bool {
        !std::mem::replace(&mut *self.0.lock().unwrap(), true)
    }
}

#[tokio::test]
async fn cookie_login_checks_origin_and_uses_the_shared_limiter() {
    let (server, _) = setup(Some(Arc::new(OneLogin(Mutex::new(false)))));
    let wrong_origin = server
        .call(
            "/account/login_web",
            TestRequest::login().with_header(ORIGIN, "https://other.example.com"),
        )
        .await;
    assert_eq!(
        wrong_origin.body["err"],
        AccountErrorCode::InvalidParam as u16
    );
    assert!(!wrong_origin.headers.contains_key(SET_COOKIE));

    let first = server.call("/account/login", TestRequest::login()).await;
    assert_eq!(first.body["err"], 0);
    let limited = server
        .call(
            "/account/login_web",
            TestRequest::login().with_header(ORIGIN, ORIGIN_VALUE),
        )
        .await;
    assert_eq!(
        limited.body["err"],
        AccountErrorCode::TooManyRequests as u16
    );
    assert!(!limited.headers.contains_key(SET_COOKIE));
}

#[tokio::test]
async fn session_info_accepts_bearer_cookie_and_legacy_body() {
    let (server, _) = setup(None);
    let login = server
        .call(
            "/account/login_web",
            TestRequest::login().with_header(ORIGIN, ORIGIN_VALUE),
        )
        .await;
    let credential = set_cookie(&login, "__Host-sfo_session").0;
    let path = "/account/get_account_info_of_session";

    let bearer = TestRequest::new(Method::POST)
        .with_header(AUTHORIZATION, &format!("bEaReR {}", TOKENS.bob))
        .with_header(COOKIE, credential);
    let info = server.call(path, bearer).await;
    assert_eq!(info.body["result"]["name"], "bob");

    let browser = TestRequest::new(Method::POST)
        .with_header(ORIGIN, ORIGIN_VALUE)
        .with_header(COOKIE, credential);
    let info = server.call(path, browser).await;
    assert_eq!(info.body["result"]["name"], "alice");

    let mut legacy = TestRequest::new(Method::POST).with_header(COOKIE, "theme=dark");
    legacy.body = serde_json::to_vec(&json!({"session":TOKENS.bob})).unwrap();
    let info = server.call(path, legacy).await;
    assert_eq!(info.body["result"]["name"], "bob");
}

#[tokio::test]
async fn application_authenticator_validates_request_credentials() {
    let (server, sessions) = setup(None);
    let login = server
        .call(
            "/account/login_web",
            TestRequest::login().with_header(ORIGIN, ORIGIN_VALUE),
        )
        .await;
    let credential = set_cookie(&login, "__Host-sfo_session").0;
    let auth = RequestAuthenticator::new(Arc::new(Manager), Some(sessions));

    let browser = || TestRequest::new(Method::POST).with_header(COOKIE, credential);
    let cookie_req = browser().with_header(ORIGIN, ORIGIN_VALUE);
    assert_eq!(auth.authenticate(&cookie_req).await.unwrap().name, "alice");
    assert_eq!(
        auth.authenticate(&browser()).await.err().unwrap().code(),
        AccountErrorCode::InvalidParam
    );

    let bearer = browser().with_header(AUTHORIZATION, &format!("Bearer {}", TOKENS.bob));
    assert_eq!(auth.authenticate(&bearer).await.unwrap().name, "bob");
    let invalid = cookie_req.with_header(AUTHORIZATION, "Bearer invalid");
    assert_eq!(
        auth.authenticate(&invalid).await.err().unwrap().code(),
        AccountErrorCode::SessionInvalid
    );

    let bearer_only = RequestAuthenticator::new(Arc::new(Manager), None);
    let cookie_req = TestRequest::new(Method::GET).with_header(COOKIE, credential);
    assert_eq!(
        bearer_only
            .authenticate(&cookie_req)
            .await
            .err()
            .unwrap()
            .code(),
        AccountErrorCode::SessionInvalid
    );
}

#[tokio::test]
async fn refresh_wraps_the_existing_jwt_result_in_two_cookies_for_web() {
    let (server, _) = setup(None);
    let login = server
        .call(
            "/account/login_web",
            TestRequest::login().with_header(ORIGIN, ORIGIN_VALUE),
        )
        .await;
    let access = set_cookie(&login, "__Host-sfo_session").0;
    let refresh = set_cookie(&login, "__Host-sfo_refresh_session").0;
    let path = "/account/refresh_session";
    let browser = || TestRequest::new(Method::POST).with_header(COOKIE, refresh);

    let denied = server.call(path, browser()).await;
    assert_eq!(denied.body["err"], AccountErrorCode::InvalidParam as u16);
    assert!(!denied.headers.contains_key(SET_COOKIE));

    let invalid = server
        .call(
            path,
            browser()
                .with_header(ORIGIN, ORIGIN_VALUE)
                .with_header(AUTHORIZATION, &format!("Bearer {}", TOKENS.access)),
        )
        .await;
    assert_eq!(invalid.body["err"], AccountErrorCode::SessionInvalid as u16);
    assert!(!invalid.headers.contains_key(SET_COOKIE));

    let bearer = server
        .call(
            path,
            browser().with_header(AUTHORIZATION, &format!("Bearer {}", TOKENS.refresh)),
        )
        .await;
    assert_eq!(
        bearer.body["result"],
        json!({"session":TOKENS.renewed_access, "refresh_session":TOKENS.renewed_refresh})
    );
    assert!(!bearer.headers.contains_key(SET_COOKIE));

    let access_only = server
        .call(
            path,
            TestRequest::new(Method::POST)
                .with_header(COOKIE, access)
                .with_header(ORIGIN, ORIGIN_VALUE),
        )
        .await;
    assert_ne!(access_only.body["err"], 0);
    assert!(!access_only.headers.contains_key(SET_COOKIE));

    let refreshed = server
        .call(path, browser().with_header(ORIGIN, ORIGIN_VALUE))
        .await;
    assert_eq!(refreshed.body, json!({"err":0,"result":null}));
    let new_credential = set_cookie(&refreshed, "__Host-sfo_session").0;
    assert_eq!(
        new_credential.split_once('=').unwrap().1,
        TOKENS.renewed_access
    );
    let new_refresh = set_cookie(&refreshed, "__Host-sfo_refresh_session").0;
    assert_eq!(
        new_refresh.split_once('=').unwrap().1,
        TOKENS.renewed_refresh
    );
    let new = server
        .call(
            "/account/get_account_info",
            TestRequest::new(Method::GET).with_header(COOKIE, new_credential),
        )
        .await;
    assert_eq!(new.body["result"]["name"], "alice");
}
