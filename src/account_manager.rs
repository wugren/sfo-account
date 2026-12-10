use std::fmt::Display;
use std::marker::PhantomData;
use std::ops::Add;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use ed25519_dalek::pkcs8::{DecodePrivateKey, EncodePublicKey};
use ed25519_dalek::pkcs8::spki::der::pem::LineEnding as PemLineEnding;
use ed25519_dalek::SigningKey as Ed25519SigningKey;
use serde::{Deserialize, Serialize};
use sfo_http::token_helper::chrono::{Utc};
use sfo_http::token_helper::{Algorithm, DecodingKey, EncodingKey, JWTBuilder, JsonWebToken, Payload};
use sha2::Digest;
use crate::{AccountErrorCode, AccountResult};
use crate::errors::{account_err, into_account_err};

const MIN_HMAC_SESSION_KEY_BYTES: usize = 32;
const DEFAULT_MAX_REFRESH_THRESHOLD: Duration = Duration::from_secs(7 * 24 * 60 * 60);

pub trait Account: for<'a> Deserialize<'a> + 'static + Send + Sync + Serialize + Clone {
    type Id: Display;
    fn account_id(&self) -> &Self::Id;
    fn account_name(&self) -> &str;
    fn verify_password(&self, password: &str, salt: &[u8]) -> bool;
}

/// Login password verification seam. filehub-server injects the production
/// implementation (bcrypt + spawn_blocking). The missing-account path must run
/// a dummy verification with the same cost as a real one to prevent timing-based
/// account enumeration.
#[async_trait::async_trait]
pub trait LoginPasswordVerifier<A: Account>: 'static + Send + Sync {
    /// Verifies the password for an existing account.
    async fn verify(&self, account: &A, password: &str, salt: &[u8]) -> bool;
    /// Runs an equal-cost dummy verification when the account does not exist.
    async fn verify_dummy(&self, password: &str, salt: &[u8]) -> bool;
}

/// Default inline verifier that calls `Account::verify_password` directly to
/// preserve the previous behavior. This is only the library default;
/// filehub-server injects its production verifier through
/// `new_with_login_verifier`.
#[derive(Default)]
pub struct InlinePasswordVerifier;

#[async_trait::async_trait]
impl<A: Account> LoginPasswordVerifier<A> for InlinePasswordVerifier {
    async fn verify(&self, account: &A, password: &str, salt: &[u8]) -> bool {
        account.verify_password(password, salt)
    }

    async fn verify_dummy(&self, _password: &str, _salt: &[u8]) -> bool {
        false
    }
}

/// Session token generation configuration.
///
/// Defaults:
/// - Access sessions are valid for one hour and do not contain `sub`.
/// - Refresh sessions are valid for 30 days and use `"refresh"` as `sub`.
/// - Refresh sessions are rotated when their remaining lifetime is below the
///   smaller of seven days and half their configured lifetime.
#[derive(Clone, Debug)]
pub struct SessionConfig {
    session_expires_in: Duration,
    session_sub: Option<String>,
    refresh_expires_in: Duration,
    refresh_threshold: Option<Duration>,
    refresh_sub: String,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            session_expires_in: Duration::from_secs(3600),
            session_sub: None,
            refresh_expires_in: Duration::from_secs(30 * 24 * 60 * 60),
            refresh_threshold: None,
            refresh_sub: "refresh".to_string(),
        }
    }
}

impl SessionConfig {
    /// Sets the access session lifetime.
    pub fn session_expires_in(mut self, expires_in: Duration) -> Self {
        self.session_expires_in = expires_in;
        self
    }

    /// Sets the access session `sub`. Tokens omit `sub` when this is not set.
    pub fn session_sub(mut self, sub: impl Into<String>) -> Self {
        self.session_sub = Some(sub.into());
        self
    }

    /// Sets the refresh session lifetime.
    pub fn refresh_expires_in(mut self, expires_in: Duration) -> Self {
        self.refresh_expires_in = expires_in;
        self
    }

    /// Rotates a refresh session only when its remaining lifetime is strictly
    /// below this threshold. Set it to zero to disable rotation.
    pub fn refresh_threshold(mut self, threshold: Duration) -> Self {
        self.refresh_threshold = Some(threshold);
        self
    }

    fn should_rotate_refresh_session(&self, remaining: Duration) -> bool {
        let threshold = self
            .refresh_threshold
            .unwrap_or_else(|| DEFAULT_MAX_REFRESH_THRESHOLD.min(self.refresh_expires_in / 2));
        remaining < threshold
    }

    /// Sets the refresh session `sub`.
    pub fn refresh_sub(mut self, sub: impl Into<String>) -> Self {
        self.refresh_sub = sub.into();
        self
    }

    /// Access and refresh sessions must use different `sub` values; otherwise,
    /// an access session could be accepted as a refresh session.
    fn validate(&self) -> AccountResult<()> {
        if self.session_sub.as_deref() == Some(self.refresh_sub.as_str()) {
            return Err(account_err!(
                AccountErrorCode::InvalidParam,
                "session sub must be different from refresh session sub"
            ));
        }
        Ok(())
    }
}

pub fn hash_data(data: &[&[u8]]) -> Vec<u8> {
    let mut sha256 = sha2::Sha256::new();
    for d in data {
        sha256.update(d);
    }
    sha256.finalize().to_vec()
}



#[async_trait::async_trait]
pub trait AccountStore<A: Account>: 'static + Send + Sync {
    async fn get_account(&self, account_id: &A::Id) -> AccountResult<Option<A>>;
    async fn get_account_by_name(&self, account_name: &str) -> AccountResult<Option<A>>;
    async fn remove_account(&self, account_id: &A::Id) -> AccountResult<()>;
    async fn add_account(&self, account: &A) -> AccountResult<A::Id>;
    async fn update_account(&self, account: &A) -> AccountResult<()>;
}

/// Session token signing method.
#[derive(Clone)]
enum SessionTokenSigner {
    /// HMAC-SHA256 shared-secret signing.
    Hmac {
        encoding_key: EncodingKey,
        decoding_key: DecodingKey,
    },
    /// EdDSA (Ed25519) asymmetric signing.
    EdDsa {
        encoding_key: EncodingKey,
        decoding_key: DecodingKey,
    },
}

impl SessionTokenSigner {
    fn hmac(secret: Vec<u8>) -> AccountResult<Self> {
        if secret.len() < MIN_HMAC_SESSION_KEY_BYTES {
            return Err(account_err!(
                AccountErrorCode::InvalidParam,
                "HMAC session key must be at least {} bytes",
                MIN_HMAC_SESSION_KEY_BYTES
            ));
        }
        Ok(Self::Hmac {
            encoding_key: EncodingKey::from_secret(&secret).map_err(|e| {
                account_err!(AccountErrorCode::InvalidParam, "invalid HMAC signing key: {}", e)
            })?,
            decoding_key: DecodingKey::from_secret(&secret).map_err(|e| {
                account_err!(AccountErrorCode::InvalidParam, "invalid HMAC verification key: {}", e)
            })?,
        })
    }

    /// The private key uses PKCS#8 PEM encoding; the public key is derived from it.
    fn eddsa(private_key_pem: &[u8]) -> AccountResult<Self> {
        let encoding_key = EncodingKey::from_ed_pem(private_key_pem).map_err(|e| {
            account_err!(AccountErrorCode::Failed, "invalid EdDSA private key: {}", e)
        })?;
        let private_key_pem = std::str::from_utf8(private_key_pem).map_err(|_| {
            account_err!(AccountErrorCode::Failed, "invalid EdDSA private key: not utf-8")
        })?;
        let keypair = ed25519_dalek::pkcs8::KeypairBytes::from_pkcs8_pem(private_key_pem)
            .map_err(|e| account_err!(AccountErrorCode::Failed, "parse EdDSA private key failed: {}", e))?;
        let signing_key = Ed25519SigningKey::try_from(&keypair)
            .map_err(|e| account_err!(AccountErrorCode::Failed, "invalid EdDSA private key: {}", e))?;
        let public_key_pem = signing_key
            .verifying_key()
            .to_public_key_pem(PemLineEnding::LF)
            .map_err(|e| account_err!(AccountErrorCode::Failed, "derive EdDSA public key failed: {}", e))?;
        let decoding_key = DecodingKey::from_ed_pem(public_key_pem.as_bytes()).map_err(|e| {
            account_err!(AccountErrorCode::Failed, "invalid derived EdDSA public key: {}", e)
        })?;
        Ok(Self::EdDsa {
            encoding_key,
            decoding_key,
        })
    }

    fn algorithm(&self) -> Algorithm {
        match self {
            Self::Hmac { .. } => Algorithm::HS256,
            Self::EdDsa { .. } => Algorithm::EdDSA,
        }
    }

    fn encoding_key(&self) -> &EncodingKey {
        match self {
            Self::Hmac { encoding_key, .. } | Self::EdDsa { encoding_key, .. } => encoding_key,
        }
    }

    fn decoding_key(&self) -> &DecodingKey {
        match self {
            Self::Hmac { decoding_key, .. } | Self::EdDsa { decoding_key, .. } => decoding_key,
        }
    }
}

pub trait SignerType {
    fn ty() -> u16;
}

#[async_trait::async_trait]
pub trait AccountSigner<A: Account, ST: SignerType>: 'static + Send + Sync {
    async fn create_key(&self, account: &A::Id) -> AccountResult<()>;
    async fn sign(&self, ty: ST, account: &A::Id, data: &[u8]) -> AccountResult<Vec<u8>>;
}

#[async_trait::async_trait]
pub trait Captcha: 'static + Send + Sync {
    async fn generate_captcha(&self) -> AccountResult<(String, Vec<u8>)>;
    async fn verify_captcha(&self, captcha: &str) -> bool;
}

#[async_trait::async_trait]
pub trait AccountManager<A: Account>: 'static + Send + Sync {
    #[cfg(feature = "login")]
    async fn login(&self, account_name: &str, password: &str, timestamp: u64, captcha: Option<String>) -> AccountResult<(String, String)>;
    /// Issues an access session. The returned refresh session may be unchanged.
    async fn refresh_session(&self, refresh_session: &str) -> AccountResult<(String, String)>;
    async fn decode_session(&self, session: &str) -> AccountResult<A>;
}

pub struct DefaultAccountManager<A: Account, Store: AccountStore<A>> {
    store: Store,
    signer: SessionTokenSigner,
    session_config: SessionConfig,
    password_verifier: Arc<dyn LoginPasswordVerifier<A>>,
    _phantom_data: PhantomData<Mutex<A>>,
}

impl<
    A: Account,
    Store: AccountStore<A>,
> DefaultAccountManager<A, Store> {
    /// Creates a manager with HMAC-SHA256 session signing.
    ///
    /// # Panics
    ///
    /// Panics when `token_key` is shorter than 32 bytes.
    pub fn new(store: Store, token_key: Vec<u8>) -> Arc<Self> {
        Self::new_with_session_config(store, token_key, SessionConfig::default())
            .expect("HMAC session key must be at least 32 bytes")
    }

    /// Creates a manager with a production password verifier. The verifier is
    /// responsible for equal-cost bcrypt checks, moving blocking work off the
    /// async worker, and dummy verification for missing accounts.
    ///
    /// # Panics
    ///
    /// Panics when `token_key` is shorter than 32 bytes.
    pub fn new_with_login_verifier(
        store: Store,
        token_key: Vec<u8>,
        password_verifier: Arc<dyn LoginPasswordVerifier<A>>,
    ) -> Arc<Self> {
        Self::new_with_login_verifier_and_session_config(
            store,
            token_key,
            password_verifier,
            SessionConfig::default(),
        )
        .expect("HMAC session key must be at least 32 bytes")
    }

    /// Creates a manager with custom session lifetimes and `sub` values.
    pub fn new_with_session_config(
        store: Store,
        token_key: Vec<u8>,
        session_config: SessionConfig,
    ) -> AccountResult<Arc<Self>> {
        session_config.validate()?;
        Ok(Arc::new(Self {
            store,
            signer: SessionTokenSigner::hmac(token_key)?,
            session_config,
            password_verifier: Arc::new(InlinePasswordVerifier::default()),
            _phantom_data: PhantomData,
        }))
    }

    /// Creates a manager with a production password verifier and custom session
    /// lifetime/`sub` configuration.
    pub fn new_with_login_verifier_and_session_config(
        store: Store,
        token_key: Vec<u8>,
        password_verifier: Arc<dyn LoginPasswordVerifier<A>>,
        session_config: SessionConfig,
    ) -> AccountResult<Arc<Self>> {
        session_config.validate()?;
        Ok(Arc::new(Self {
            store,
            signer: SessionTokenSigner::hmac(token_key)?,
            session_config,
            password_verifier,
            _phantom_data: PhantomData,
        }))
    }

    /// Creates a manager that signs session tokens with EdDSA (Ed25519).
    ///
    /// The private key must be a PKCS#8 PEM key. Its public key is derived
    /// automatically.
    pub fn new_eddsa(
        store: Store,
        private_key_pem: &[u8],
    ) -> AccountResult<Arc<Self>> {
        Self::new_eddsa_with_session_config(store, private_key_pem, SessionConfig::default())
    }

    /// Creates a manager that uses EdDSA (Ed25519) signing and a production
    /// password verifier.
    pub fn new_eddsa_with_login_verifier(
        store: Store,
        private_key_pem: &[u8],
        password_verifier: Arc<dyn LoginPasswordVerifier<A>>,
    ) -> AccountResult<Arc<Self>> {
        Self::new_eddsa_with_login_verifier_and_session_config(
            store,
            private_key_pem,
            password_verifier,
            SessionConfig::default(),
        )
    }

    /// Creates a manager that uses EdDSA (Ed25519) signing and custom session
    /// lifetime/`sub` configuration.
    pub fn new_eddsa_with_session_config(
        store: Store,
        private_key_pem: &[u8],
        session_config: SessionConfig,
    ) -> AccountResult<Arc<Self>> {
        Self::new_eddsa_with_login_verifier_and_session_config(
            store,
            private_key_pem,
            Arc::new(InlinePasswordVerifier::default()),
            session_config,
        )
    }

    /// Creates a manager that uses EdDSA (Ed25519) signing, a production
    /// password verifier, and custom session lifetime/`sub` configuration.
    pub fn new_eddsa_with_login_verifier_and_session_config(
        store: Store,
        private_key_pem: &[u8],
        password_verifier: Arc<dyn LoginPasswordVerifier<A>>,
        session_config: SessionConfig,
    ) -> AccountResult<Arc<Self>> {
        session_config.validate()?;
        Ok(Arc::new(Self {
            store,
            signer: SessionTokenSigner::eddsa(private_key_pem)?,
            session_config,
            password_verifier,
            _phantom_data: PhantomData,
        }))
    }

    pub async fn create_account(&self, account: &A) -> AccountResult<A::Id> {
        if self.store.get_account_by_name(account.account_name()).await
            .map_err(into_account_err!(AccountErrorCode::AccountStoreError, "account {}", account.account_name()))?.is_some() {
            return Err(account_err!(AccountErrorCode::HasExist, "account {} has exist", account.account_name()));
        }

        let account_id = self.store.add_account(account).await
            .map_err(into_account_err!(AccountErrorCode::AccountStoreError, "add account {} failed", account.account_name()))?;
        Ok(account_id)
    }

    pub async fn get_account(&self, id: &A::Id) -> AccountResult<Option<A>> {
        self.store.get_account(id).await
    }

    pub async fn update_account(&self, account: &A) -> AccountResult<()> {
        self.store.update_account(account).await
            .map_err(into_account_err!(AccountErrorCode::AccountStoreError, "update account {} failed", account.account_name()))
    }

    pub async fn remove_account(&self, id: &A::Id) -> AccountResult<()> {
        self.store.remove_account(id).await
            .map_err(into_account_err!(AccountErrorCode::AccountStoreError, "remove account {} failed", id))
    }

    fn generate_session(&self, account: A) -> AccountResult<(String, String)> {
        Ok((
            self.generate_access_session(&account)?,
            self.generate_refresh_session(&account)?,
        ))
    }

    fn generate_access_session(&self, account: &A) -> AccountResult<String> {
        let now = Utc::now();
        let mut session_builder = JWTBuilder::new(account)
            .exp(now.add(self.session_config.session_expires_in))
            .iat(now);
        if let Some(sub) = &self.session_config.session_sub {
            session_builder = session_builder.sub(sub.clone());
        }
        session_builder
            .build(self.signer.algorithm(), self.signer.encoding_key())
            .map_err(into_account_err!(
                AccountErrorCode::Failed,
                "build jwt failed"
            ))
    }

    fn generate_refresh_session(&self, account: &A) -> AccountResult<String> {
        let now = Utc::now();
        JWTBuilder::new(account)
            .exp(now.add(self.session_config.refresh_expires_in))
            .iat(now)
            .sub(self.session_config.refresh_sub.clone())
            .build(self.signer.algorithm(), self.signer.encoding_key())
            .map_err(into_account_err!(
                AccountErrorCode::Failed,
                "build jwt failed"
            ))
    }

}

#[async_trait::async_trait]
impl<
    A: Account,
    Store: AccountStore<A>,
> AccountManager<A> for DefaultAccountManager<A, Store> {
    #[cfg(feature = "login")]
    async fn login(&self, account_name: &str, password: &str, timestamp: u64, _captcha: Option<String>) -> AccountResult<(String, String)> {
        let account = self.store.get_account_by_name(account_name).await?;
        let salt = format!("{}", timestamp);
        let verified = match &account {
            Some(account) => {
                self.password_verifier
                    .verify(account, password, salt.as_bytes())
                    .await
            }
            None => {
                return Err(account_err!(AccountErrorCode::InvalidAccount, "account {} not found", account_name));
            }
        };
        if !verified {
            return Err(account_err!(
                AccountErrorCode::InvalidPassword,
                "Invalid username or password"
            ));
        }
        let account = account.unwrap();

        self.generate_session(account)
    }

    async fn refresh_session(&self, refresh_session: &str) -> AccountResult<(String, String)> {
        let token: Payload<A> =
            JsonWebToken::decode_payload(refresh_session, self.signer.decoding_key()).map_err(
                into_account_err!(AccountErrorCode::SessionInvalid, "decode jwt failed"),
            )?;
        if token.sub.as_deref() != Some(self.session_config.refresh_sub.as_str()) {
            return Err(account_err!(AccountErrorCode::SessionInvalid, "refresh token error"));
        }
        let expires_at = token.exp.ok_or_else(|| {
            account_err!(AccountErrorCode::SessionInvalid, "refresh token has no expiration")
        })?;
        let now = Utc::now().timestamp() as u64;
        let remaining = expires_at
            .checked_sub(now)
            .filter(|remaining| *remaining > 0)
            .ok_or_else(|| account_err!(AccountErrorCode::SessionExpired, "session expired"))?;

        if self
            .session_config
            .should_rotate_refresh_session(Duration::from_secs(remaining))
        {
            self.generate_session(token.data)
        } else {
            let session = self.generate_access_session(&token.data)?;
            Ok((session, refresh_session.to_owned()))
        }
    }

    async fn decode_session(&self, session: &str) -> AccountResult<A> {
        let token: Payload<A> = JsonWebToken::decode_payload(
            session,
            self.signer.decoding_key(),
        )
        .map_err(into_account_err!(
            AccountErrorCode::SessionInvalid,
            "decode jwt failed"
        ))?;

        if token.is_expire() {
            return Err(account_err!(AccountErrorCode::SessionExpired, "session expired"));
        }
        if token.sub.as_deref() != self.session_config.session_sub.as_deref() {
            return Err(account_err!(
                AccountErrorCode::SessionInvalid,
                "access session subject does not match the configured subject"
            ));
        }
        Ok(token.data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EDDSA_PRIVATE_KEY_PEM: &str = r#"-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIJZGFftvvepQyj/AsNe6SqiibTPyIkFMm6HI6yyKa3Mm
-----END PRIVATE KEY-----
"#;
    const HMAC_TEST_KEY: &[u8] = b"0123456789abcdef0123456789abcdef";

    #[derive(Serialize, Deserialize, Clone)]
    struct TestAccount {
        id: String,
        name: String,
    }

    impl Account for TestAccount {
        type Id = String;

        fn account_id(&self) -> &Self::Id {
            &self.id
        }

        fn account_name(&self) -> &str {
            &self.name
        }

        fn verify_password(&self, _password: &str, _salt: &[u8]) -> bool {
            true
        }
    }

    #[derive(Default)]
    struct TestStore;

    #[async_trait::async_trait]
    impl AccountStore<TestAccount> for TestStore {
        async fn get_account(&self, _account_id: &String) -> AccountResult<Option<TestAccount>> {
            Ok(None)
        }

        async fn get_account_by_name(
            &self,
            _account_name: &str,
        ) -> AccountResult<Option<TestAccount>> {
            Ok(None)
        }

        async fn remove_account(&self, _account_id: &String) -> AccountResult<()> {
            Ok(())
        }

        async fn add_account(&self, _account: &TestAccount) -> AccountResult<String> {
            Ok(String::new())
        }

        async fn update_account(&self, _account: &TestAccount) -> AccountResult<()> {
            Ok(())
        }
    }

    #[cfg(feature = "login")]
    struct ExistingTestStore;

    #[cfg(feature = "login")]
    #[async_trait::async_trait]
    impl AccountStore<TestAccount> for ExistingTestStore {
        async fn get_account(&self, _account_id: &String) -> AccountResult<Option<TestAccount>> {
            Ok(Some(test_account()))
        }

        async fn get_account_by_name(
            &self,
            _account_name: &str,
        ) -> AccountResult<Option<TestAccount>> {
            Ok(Some(test_account()))
        }

        async fn remove_account(&self, _account_id: &String) -> AccountResult<()> {
            Ok(())
        }

        async fn add_account(&self, _account: &TestAccount) -> AccountResult<String> {
            Ok(String::new())
        }

        async fn update_account(&self, _account: &TestAccount) -> AccountResult<()> {
            Ok(())
        }
    }

    #[cfg(feature = "login")]
    struct RejectingPasswordVerifier;

    #[cfg(feature = "login")]
    #[async_trait::async_trait]
    impl LoginPasswordVerifier<TestAccount> for RejectingPasswordVerifier {
        async fn verify(
            &self,
            _account: &TestAccount,
            _password: &str,
            _salt: &[u8],
        ) -> bool {
            false
        }

        async fn verify_dummy(&self, _password: &str, _salt: &[u8]) -> bool {
            false
        }
    }

    #[test]
    fn eddsa_session_round_trip() {
        let manager = DefaultAccountManager::<TestAccount, TestStore>::new_eddsa(
            TestStore,
            EDDSA_PRIVATE_KEY_PEM.as_bytes(),
        )
        .expect("eddsa key parse failed");

        let account = TestAccount {
            id: "u1".to_string(),
            name: "user1".to_string(),
        };
        let (session, refresh_session) = manager
            .generate_session(account)
            .expect("generate session failed");

        let payload: Payload<TestAccount> =
            JsonWebToken::decode_payload(&session, manager.signer.decoding_key())
                .expect("session decode failed");
        assert_eq!(payload.data.id, "u1");
        assert!(payload.sub.is_none());

        let refresh: Payload<TestAccount> =
            JsonWebToken::decode_payload(&refresh_session, manager.signer.decoding_key())
                .expect("refresh decode failed");
        assert_eq!(refresh.sub.as_deref(), Some("refresh"));
    }

    #[cfg(feature = "login")]
    #[tokio::test]
    async fn eddsa_supports_custom_login_verifier_and_session_config() {
        let config = SessionConfig::default().session_sub("access");
        let manager =
            DefaultAccountManager::<TestAccount, ExistingTestStore>::new_eddsa_with_login_verifier_and_session_config(
                ExistingTestStore,
                EDDSA_PRIVATE_KEY_PEM.as_bytes(),
                Arc::new(RejectingPasswordVerifier),
                config,
            )
            .expect("create EdDSA manager failed");

        let err = manager
            .login("user3", "password", 0, None)
            .await
            .expect_err("the injected verifier must reject the password");
        assert_eq!(err.code(), AccountErrorCode::InvalidPassword);

        let (session, _) = manager
            .generate_session(test_account())
            .expect("generate session failed");
        let payload: Payload<TestAccount> =
            JsonWebToken::decode_payload(&session, manager.signer.decoding_key())
                .expect("session decode failed");
        assert_eq!(payload.sub.as_deref(), Some("access"));
    }

    #[test]
    fn hmac_session_round_trip() {
        let manager = DefaultAccountManager::<TestAccount, TestStore>::new(
            TestStore,
            HMAC_TEST_KEY.to_vec(),
        );

        let account = TestAccount {
            id: "u2".to_string(),
            name: "user2".to_string(),
        };
        let (session, refresh_session) = manager
            .generate_session(account)
            .expect("generate session failed");

        let payload: Payload<TestAccount> =
            JsonWebToken::decode_payload(&session, manager.signer.decoding_key())
                .expect("session decode failed");
        assert_eq!(payload.data.id, "u2");

        let refresh: Payload<TestAccount> =
            JsonWebToken::decode_payload(&refresh_session, manager.signer.decoding_key())
                .expect("refresh decode failed");
        assert_eq!(refresh.sub.as_deref(), Some("refresh"));
    }

    #[test]
    fn session_config_defaults() {
        let manager = DefaultAccountManager::<TestAccount, TestStore>::new(
            TestStore,
            HMAC_TEST_KEY.to_vec(),
        );
        let (session, refresh_session) = manager
            .generate_session(test_account())
            .expect("generate session failed");
        let now = Utc::now().timestamp() as u64;

        let session_payload: Payload<TestAccount> =
            JsonWebToken::decode_payload(&session, manager.signer.decoding_key())
                .expect("session decode failed");
        assert_eq!(session_payload.sub, None);
        assert!(session_payload.iat.is_some());
        assert_exp_around(now, &session_payload, Duration::from_secs(3600));

        let refresh_payload: Payload<TestAccount> =
            JsonWebToken::decode_payload(&refresh_session, manager.signer.decoding_key())
                .expect("refresh decode failed");
        assert_eq!(refresh_payload.sub.as_deref(), Some("refresh"));
        assert!(refresh_payload.iat.is_some());
        assert_exp_around(now, &refresh_payload, Duration::from_secs(30 * 24 * 60 * 60));
    }

    #[test]
    fn session_config_custom_durations_and_subs() {
        let config = SessionConfig::default()
            .session_expires_in(Duration::from_secs(1800))
            .session_sub("access".to_string())
            .refresh_expires_in(Duration::from_secs(7 * 24 * 60 * 60))
            .refresh_sub("refresh-token".to_string());
        let manager = DefaultAccountManager::<TestAccount, TestStore>::new_with_session_config(
            TestStore,
            HMAC_TEST_KEY.to_vec(),
            config,
        )
        .expect("create manager failed");

        let (session, refresh_session) = manager
            .generate_session(test_account())
            .expect("generate session failed");
        let now = Utc::now().timestamp() as u64;

        let session_payload: Payload<TestAccount> =
            JsonWebToken::decode_payload(&session, manager.signer.decoding_key())
                .expect("session decode failed");
        assert_eq!(session_payload.sub.as_deref(), Some("access"));
        assert_exp_around(now, &session_payload, Duration::from_secs(1800));

        let refresh_payload: Payload<TestAccount> =
            JsonWebToken::decode_payload(&refresh_session, manager.signer.decoding_key())
                .expect("refresh decode failed");
        assert_eq!(refresh_payload.sub.as_deref(), Some("refresh-token"));
        assert_exp_around(now, &refresh_payload, Duration::from_secs(7 * 24 * 60 * 60));
    }

    #[tokio::test]
    async fn refresh_accepts_only_refresh_session() {
        let manager = DefaultAccountManager::<TestAccount, TestStore>::new(
            TestStore,
            HMAC_TEST_KEY.to_vec(),
        );
        let (session, refresh_session) = manager
            .generate_session(test_account())
            .expect("generate session failed");

        let err = manager
            .refresh_session(&session)
            .await
            .expect_err("normal session must not refresh");
        assert_eq!(err.code(), AccountErrorCode::SessionInvalid);

        let (new_session, new_refresh_session) = manager
            .refresh_session(&refresh_session)
            .await
            .expect("refresh with refresh session failed");
        assert_eq!(new_refresh_session, refresh_session);
        let session_payload: Payload<TestAccount> =
            JsonWebToken::decode_payload(&new_session, manager.signer.decoding_key())
                .expect("new session decode failed");
        assert_eq!(session_payload.sub, None);
        let refresh_payload: Payload<TestAccount> =
            JsonWebToken::decode_payload(&new_refresh_session, manager.signer.decoding_key())
                .expect("new refresh decode failed");
        assert_eq!(refresh_payload.sub.as_deref(), Some("refresh"));
    }

    #[test]
    fn refresh_threshold_is_strict_and_can_disable_rotation() {
        let config = SessionConfig::default().refresh_threshold(Duration::from_secs(120));
        assert!(config.should_rotate_refresh_session(Duration::from_secs(119)));
        assert!(!config.should_rotate_refresh_session(Duration::from_secs(120)));
        assert!(!config.should_rotate_refresh_session(Duration::from_secs(121)));
        assert!(
            !config
                .refresh_threshold(Duration::ZERO)
                .should_rotate_refresh_session(Duration::from_secs(1))
        );

        let short_lived = SessionConfig::default().refresh_expires_in(Duration::from_secs(60));
        assert!(short_lived.should_rotate_refresh_session(Duration::from_secs(29)));
        assert!(!short_lived.should_rotate_refresh_session(Duration::from_secs(30)));
    }

    #[tokio::test]
    async fn refresh_rotates_only_near_expiration_and_uses_configured_lifetime() {
        let config = SessionConfig::default()
            .refresh_expires_in(Duration::from_secs(600))
            .refresh_threshold(Duration::from_secs(120))
            .refresh_sub("custom-refresh");
        let manager = DefaultAccountManager::<TestAccount, TestStore>::new_with_session_config(
            TestStore,
            HMAC_TEST_KEY.to_vec(),
            config,
        )
        .expect("create manager failed");
        let now = Utc::now();
        let make_token = |expires_at| {
            JWTBuilder::new(test_account())
                .iat(expires_at - Duration::from_secs(600))
                .exp(expires_at)
                .sub("custom-refresh".to_string())
                .build(manager.signer.algorithm(), manager.signer.encoding_key())
                .expect("build refresh session failed")
        };

        let still_valid = make_token(now + Duration::from_secs(300));
        let (access_session, kept_refresh) = manager
            .refresh_session(&still_valid)
            .await
            .expect("refresh with a longer-lived session failed");
        assert_eq!(kept_refresh, still_valid);
        let access: Payload<TestAccount> =
            JsonWebToken::decode_payload(&access_session, manager.signer.decoding_key())
                .expect("access session decode failed");
        assert_eq!(access.data.id, test_account().id);
        assert_eq!(access.exp.unwrap() - access.iat.unwrap(), 3600);
        assert!(access.iat.unwrap() >= now.timestamp() as u64);

        let expiring = make_token(now + Duration::from_secs(60));
        let (_, rotated_refresh) = manager
            .refresh_session(&expiring)
            .await
            .expect("refresh with an expiring session failed");
        assert_ne!(rotated_refresh, expiring);
        let rotated: Payload<TestAccount> =
            JsonWebToken::decode_payload(&rotated_refresh, manager.signer.decoding_key())
                .expect("rotated refresh session decode failed");
        assert_eq!(rotated.sub.as_deref(), Some("custom-refresh"));
        assert_eq!(rotated.exp.unwrap() - rotated.iat.unwrap(), 600);

        let expired = make_token(now - Duration::from_secs(1));
        let err = manager
            .refresh_session(&expired)
            .await
            .expect_err("an expired refresh session must not be renewed");
        assert_eq!(err.code(), AccountErrorCode::SessionExpired);
    }

    #[tokio::test]
    async fn decode_session_requires_configured_access_sub() {
        let manager = DefaultAccountManager::<TestAccount, TestStore>::new_with_session_config(
            TestStore,
            HMAC_TEST_KEY.to_vec(),
            SessionConfig::default().session_sub("access"),
        )
        .expect("create manager failed");
        let (session, refresh_session) = manager
            .generate_session(test_account())
            .expect("generate session failed");

        manager
            .decode_session(&session)
            .await
            .expect("configured access session must be accepted");

        let err = match manager.decode_session(&refresh_session).await {
            Ok(_) => panic!("refresh session must not be accepted as an access session"),
            Err(err) => err,
        };
        assert_eq!(err.code(), AccountErrorCode::SessionInvalid);

        let foreign_session = JWTBuilder::new(test_account())
            .exp(Utc::now().add(Duration::from_secs(3600)))
            .sub("foreign".to_string())
            .build(manager.signer.algorithm(), manager.signer.encoding_key())
            .expect("build foreign session failed");
        let err = match manager.decode_session(&foreign_session).await {
            Ok(_) => panic!("a foreign subject must be rejected"),
            Err(err) => err,
        };
        assert_eq!(err.code(), AccountErrorCode::SessionInvalid);

        let missing_sub_session = JWTBuilder::new(test_account())
            .exp(Utc::now().add(Duration::from_secs(3600)))
            .build(manager.signer.algorithm(), manager.signer.encoding_key())
            .expect("build session without sub failed");
        let err = match manager.decode_session(&missing_sub_session).await {
            Ok(_) => panic!("a missing configured subject must be rejected"),
            Err(err) => err,
        };
        assert_eq!(err.code(), AccountErrorCode::SessionInvalid);
    }

    #[test]
    fn session_config_rejects_same_sub_as_refresh() {
        let result = DefaultAccountManager::<TestAccount, TestStore>::new_with_session_config(
            TestStore,
            HMAC_TEST_KEY.to_vec(),
            SessionConfig::default().session_sub("refresh".to_string()),
        );
        let err = match result {
            Ok(_) => panic!("session sub must differ from refresh session sub"),
            Err(err) => err,
        };
        assert_eq!(err.code(), AccountErrorCode::InvalidParam);
    }

    #[test]
    fn hmac_rejects_keys_shorter_than_32_bytes() {
        let result = DefaultAccountManager::<TestAccount, TestStore>::new_with_session_config(
            TestStore,
            vec![0; MIN_HMAC_SESSION_KEY_BYTES - 1],
            SessionConfig::default(),
        );
        let err = match result {
            Ok(_) => panic!("short HMAC session key must be rejected"),
            Err(err) => err,
        };
        assert_eq!(err.code(), AccountErrorCode::InvalidParam);
        assert_eq!(
            err.msg(),
            "HMAC session key must be at least 32 bytes"
        );
    }

    #[test]
    #[should_panic(expected = "HMAC session key must be at least 32 bytes")]
    fn hmac_compatibility_constructor_rejects_short_key() {
        let _ = DefaultAccountManager::<TestAccount, TestStore>::new(
            TestStore,
            vec![0; MIN_HMAC_SESSION_KEY_BYTES - 1],
        );
    }

    fn test_account() -> TestAccount {
        TestAccount {
            id: "u3".to_string(),
            name: "user3".to_string(),
        }
    }

    fn assert_exp_around(
        now: u64,
        payload: &Payload<TestAccount>,
        expected: Duration,
    ) {
        let remaining = payload.exp.unwrap().saturating_sub(now);
        assert!(
            remaining + 1 >= expected.as_secs(),
            "token exp remaining {}s, expected {}s",
            remaining,
            expected.as_secs()
        );
    }
}
