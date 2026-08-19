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

pub trait Account: for<'a> Deserialize<'a> + 'static + Send + Serialize + Clone {
    type Id: Display;
    fn account_id(&self) -> &Self::Id;
    fn account_name(&self) -> &str;
    fn verify_password(&self, password: &str, salt: &[u8]) -> bool;
}

/// 会话 token 的生成配置
///
/// 默认值：
/// - 普通 session 有效 1 小时，不带 `sub`
/// - refresh session 有效 1 个月（30 天），`sub` 为 `"refresh"`
#[derive(Clone, Debug)]
pub struct SessionConfig {
    session_expires_in: Duration,
    session_sub: Option<String>,
    refresh_expires_in: Duration,
    refresh_sub: String,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            session_expires_in: Duration::from_secs(3600),
            session_sub: None,
            refresh_expires_in: Duration::from_secs(30 * 24 * 60 * 60),
            refresh_sub: "refresh".to_string(),
        }
    }
}

impl SessionConfig {
    /// 设置普通 session 的有效时长
    pub fn session_expires_in(mut self, expires_in: Duration) -> Self {
        self.session_expires_in = expires_in;
        self
    }

    /// 设置普通 session 的 `sub`，不设置时 token 不带 `sub`
    pub fn session_sub(mut self, sub: impl Into<String>) -> Self {
        self.session_sub = Some(sub.into());
        self
    }

    /// 设置 refresh session 的有效时长
    pub fn refresh_expires_in(mut self, expires_in: Duration) -> Self {
        self.refresh_expires_in = expires_in;
        self
    }

    /// 设置 refresh session 的 `sub`
    pub fn refresh_sub(mut self, sub: impl Into<String>) -> Self {
        self.refresh_sub = sub.into();
        self
    }

    /// 普通 session 与 refresh session 必须使用不同的 `sub`，
    /// 否则普通 session 会被误当作 refresh session 使用。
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

/// 会话 token 的签名方式
#[derive(Clone)]
enum SessionTokenSigner {
    /// HMAC-SHA256 共享密钥签名
    Hmac {
        encoding_key: EncodingKey,
        decoding_key: DecodingKey,
    },
    /// EdDSA(Ed25519) 非对称签名
    EdDsa {
        encoding_key: EncodingKey,
        decoding_key: DecodingKey,
    },
}

impl SessionTokenSigner {
    fn hmac(secret: Vec<u8>) -> Self {
        Self::Hmac {
            encoding_key: EncodingKey::from_secret(&secret),
            decoding_key: DecodingKey::from_secret(&secret),
        }
    }

    /// 私钥为 PKCS#8 PEM 编码，公钥由私钥自动推导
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
    async fn refresh_session(&self, refresh_session: &str) -> AccountResult<(String, String)>;
    async fn decode_session(&self, session: &str) -> AccountResult<A>;
}

pub struct DefaultAccountManager<A: Account, Store: AccountStore<A>> {
    store: Store,
    signer: SessionTokenSigner,
    session_config: SessionConfig,
    _phantom_data: PhantomData<Mutex<A>>,
}

impl<
    A: Account,
    Store: AccountStore<A>,
> DefaultAccountManager<A, Store> {
    pub fn new(store: Store, token_key: Vec<u8>) -> Arc<Self> {
        Self::new_with_session_config(store, token_key, SessionConfig::default())
            .expect("default session config is valid")
    }

    /// 使用默认配置以外的会话时长/`sub` 创建 manager
    pub fn new_with_session_config(
        store: Store,
        token_key: Vec<u8>,
        session_config: SessionConfig,
    ) -> AccountResult<Arc<Self>> {
        session_config.validate()?;
        Ok(Arc::new(Self {
            store,
            signer: SessionTokenSigner::hmac(token_key),
            session_config,
            _phantom_data: PhantomData,
        }))
    }

    /// 使用 EdDSA(Ed25519) 非对称签名生成会话 token。
    ///
    /// 私钥为 PKCS#8 格式私钥 PEM，公钥由私钥自动推导。
    pub fn new_eddsa(
        store: Store,
        private_key_pem: &[u8],
    ) -> AccountResult<Arc<Self>> {
        Self::new_eddsa_with_session_config(store, private_key_pem, SessionConfig::default())
    }

    /// 使用 EdDSA(Ed25519) 非对称签名，并指定会话时长/`sub` 配置
    pub fn new_eddsa_with_session_config(
        store: Store,
        private_key_pem: &[u8],
        session_config: SessionConfig,
    ) -> AccountResult<Arc<Self>> {
        session_config.validate()?;
        Ok(Arc::new(Self {
            store,
            signer: SessionTokenSigner::eddsa(private_key_pem)?,
            session_config,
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
        let mut session_builder = JWTBuilder::new(account.clone())
            .exp(Utc::now().add(self.session_config.session_expires_in))
            .iat(Utc::now());
        if let Some(sub) = &self.session_config.session_sub {
            session_builder = session_builder.sub(sub.clone());
        }
        let session = session_builder
            .build(self.signer.algorithm(), self.signer.encoding_key())
            .map_err(into_account_err!(
                AccountErrorCode::Failed,
                "build jwt failed"
            ))?;
        let refresh_session = JWTBuilder::new(account)
            .exp(Utc::now().add(self.session_config.refresh_expires_in))
            .iat(Utc::now())
            .sub(self.session_config.refresh_sub.clone())
            .build(self.signer.algorithm(), self.signer.encoding_key())
            .map_err(into_account_err!(
                AccountErrorCode::Failed,
                "build jwt failed"
            ))?;
        Ok((session, refresh_session))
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
        if account.is_none() {
            return Err(account_err!(AccountErrorCode::InvalidAccount, "account {} not found", account_name));
        }
        let account = account.unwrap();
        if !account.verify_password(password, format!("{}", timestamp).as_bytes()) {
            return Err(account_err!(AccountErrorCode::InvalidPassword, "account {} password error", account_name));
        }

        let (session, refresh_session) = self.generate_session(account.clone())?;
        Ok((session, refresh_session))
    }

    async fn refresh_session(&self, refresh_session: &str) -> AccountResult<(String, String)> {
        let token: Payload<A> =
            JsonWebToken::decode_payload(refresh_session, self.signer.decoding_key()).map_err(
                into_account_err!(AccountErrorCode::SessionInvalid, "decode jwt failed"),
            )?;
        if token.sub.as_deref() != Some(self.session_config.refresh_sub.as_str()) {
            return Err(account_err!(AccountErrorCode::SessionInvalid, "refresh token error"));
        }
        if token.is_expire() {
            return Err(account_err!(AccountErrorCode::SessionExpired, "session expired"));
        }

        let (session, refresh_session) = self.generate_session(token.data.clone())?;
        Ok((session, refresh_session))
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

    #[test]
    fn hmac_session_round_trip() {
        let manager = DefaultAccountManager::<TestAccount, TestStore>::new(
            TestStore,
            b"test-secret".to_vec(),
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
            b"test-secret".to_vec(),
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
            b"test-secret".to_vec(),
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
            b"test-secret".to_vec(),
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
    fn session_config_rejects_same_sub_as_refresh() {
        let result = DefaultAccountManager::<TestAccount, TestStore>::new_with_session_config(
            TestStore,
            b"test-secret".to_vec(),
            SessionConfig::default().session_sub("refresh".to_string()),
        );
        let err = match result {
            Ok(_) => panic!("session sub must differ from refresh session sub"),
            Err(err) => err,
        };
        assert_eq!(err.code(), AccountErrorCode::InvalidParam);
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
