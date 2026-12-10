# sfo-account

This crate uses `sfo-http` 0.9 for the `jsonwebtoken` 12 upgrade. Applications
that also depend directly on `sfo-http` should use the same 0.9 series so their
HTTP server implements the traits expected by `AccountServer`.

Before `sfo-http` 0.9 is published, you can test against a patched local checkout
with `cargo --config PATH_TO_PATCH_CONFIG test --all-features`. Set the path in
that Cargo config file to the checkout you want to test:

```toml
[patch.crates-io.sfo-http]
path = "/absolute/path/to/sfo-http"
```

## Refresh token lifetime and rotation

Set the lifetime and rotation threshold in the `SessionConfig` you pass to
`DefaultAccountManager::new_with_session_config` (or the corresponding EdDSA
constructor).

```rust
use sfo_account::SessionConfig;
use std::time::Duration;

let config = SessionConfig::default()
    .refresh_expires_in(Duration::from_secs(30 * 24 * 60 * 60))
    .refresh_threshold(Duration::from_secs(3 * 24 * 60 * 60));
```

`refresh_session` always issues an access token for a valid refresh token. It
returns the supplied refresh token unchanged unless its remaining lifetime is
strictly below the threshold. A rotated refresh token gets the full configured
lifetime. Expired refresh tokens are rejected.

The refresh token lifetime defaults to 30 days. If no threshold is set, the
threshold is the smaller of seven days and half the configured lifetime. Set
the threshold to `Duration::ZERO` to disable rotation.

## Browser Cookie login

Register both login routes with the public HTTPS origin, without a trailing
slash. Browser login uses the same JWTs as Bearer login, so it does not require
a separate session store.

```rust
let browser_sessions = Arc::new(CookieSessions::new("https://files.example.com")?);
AccountServer::register_server_with_cookie_sessions(
    &mut server,
    account_manager.clone(),
    login_rate_limiter,
    browser_sessions.clone(),
);
```

- `POST /account/login` keeps returning the access and refresh tokens in JSON.
- `POST /account/login_web` accepts the same login JSON and requires the
  configured `Origin`. It returns the usual success envelope with a null
  result and sends the original access JWT in `__Host-sfo_session` and the
  original refresh JWT in `__Host-sfo_refresh_session`, through two separate
  `Set-Cookie` headers. Both cookies use `Secure`, `HttpOnly`, and
  `SameSite=Strict`. Their maximum age follows each JWT's expiration.
  If a cookie's name and value together exceed 4096 bytes, the server logs a
  warning without logging the JWT. It still sends the cookie, but browsers may
  discard it.
  Use a version of `sfo-http` with `Response::append_header`, and ensure any
  custom response adapter preserves repeated `Set-Cookie` fields.

`GET /account/get_account_info`, `POST /account/get_account_info_of_session`
and `POST /account/refresh_session` accept either the Cookie or an
`Authorization: Bearer` header. A supplied Authorization header always takes
precedence. The session-info POST still accepts its legacy JSON body when
neither credential is supplied. Requests authenticated by Cookie require the
configured Origin on methods other than GET and HEAD.

Use `RequestAuthenticator` to apply the same checks in application routes.
Configure it once with the account manager and the same browser sessions used
by the login server, then pass the request to `authenticate`. It returns the
account without reading the request body. Pass `None` for the browser sessions
to accept only Bearer access tokens.

```rust
let authenticator = RequestAuthenticator::new(
    account_manager.clone(),
    Some(browser_sessions.clone()),
);

// Inside an application request handler:
let account = authenticator.authenticate(&req).await?;
```

Account and application routes use the access Cookie and the existing JWT
validator. Refresh with either the refresh Cookie or a refresh token in the
Authorization header follows the same JWT lifetime and rotation rules. A
Cookie refresh returns the resulting tokens in cookies. A Bearer refresh
returns them in JSON.
