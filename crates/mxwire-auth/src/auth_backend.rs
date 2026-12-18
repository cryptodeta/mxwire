use std::collections::HashMap;
use std::fmt::Write;
use std::sync::Arc;

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use async_trait::async_trait;
use hmac::{Hmac, Mac};
use md5::Md5;
use sqlx::{PgPool, Row};
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::AuthError;

type HmacMd5 = Hmac<Md5>;

/// PostgreSQL schema for Mailcow-parity `mailboxes` and `app_passwords` authentication tables.
pub const MAILBOX_AUTH_SCHEMA_SQL: &str = r"
CREATE TABLE IF NOT EXISTS mailboxes (
    username TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    cram_md5_secret TEXT,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS app_passwords (
    id UUID PRIMARY KEY,
    mailbox_username TEXT NOT NULL REFERENCES mailboxes(username) ON DELETE CASCADE,
    label TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_app_passwords_mailbox_active
    ON app_passwords (mailbox_username)
    WHERE active = TRUE;
";

/// Hash a plaintext password using Argon2id (PHC string format).
pub fn hash_password_argon2id(password: &str) -> Result<String, AuthError> {
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    argon2
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| AuthError::PasswordHash(e.to_string()))
}

/// Verify a plaintext password against an Argon2id PHC hash string.
pub fn verify_password_argon2id(password: &str, phc_hash: &str) -> Result<bool, AuthError> {
    let parsed = PasswordHash::new(phc_hash)
        .map_err(|e| AuthError::PasswordHash(format!("invalid PHC hash: {e}")))?;
    Ok(Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok())
}

/// Generate an RFC 2195 CRAM-MD5 challenge token: `<uuid@hostname>`.
pub fn generate_cram_md5_challenge(hostname: &str) -> String {
    format!("<{}@{hostname}>", Uuid::new_v4())
}

/// Compute the lowercase hex HMAC-MD5 digest for a CRAM-MD5 challenge and shared secret.
pub fn compute_cram_md5_digest(challenge: &str, secret: &str) -> String {
    let Ok(mut mac) = HmacMd5::new_from_slice(secret.as_bytes()) else {
        return String::new();
    };
    mac.update(challenge.as_bytes());
    let bytes = mac.finalize().into_bytes();
    let mut hex = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

/// Verify an RFC 2195 CRAM-MD5 hex digest in constant time.
pub fn verify_cram_md5_response(challenge: &str, secret: &str, response_hex: &str) -> bool {
    let expected = compute_cram_md5_digest(challenge, secret);
    let got = response_hex.trim().to_ascii_lowercase();
    if expected.len() != got.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in expected.bytes().zip(got.bytes()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Pluggable async SMTP authentication backend.
#[async_trait]
pub trait AuthBackend: Send + Sync {
    /// Verify username + password (used by `AUTH PLAIN` and `AUTH LOGIN`).
    async fn verify_password(&self, username: &str, password: &str) -> Result<bool, AuthError>;

    /// Verify an RFC 2195 `AUTH CRAM-MD5` challenge-response exchange.
    async fn verify_cram_md5(
        &self,
        username: &str,
        challenge: &str,
        response_hex: &str,
    ) -> Result<bool, AuthError> {
        let Some(secret) = self.cram_md5_secret(username).await? else {
            return Ok(false);
        };
        Ok(verify_cram_md5_response(challenge, &secret, response_hex))
    }

    /// Optional shared secret lookup for CRAM-MD5 (returns `None` if CRAM-MD5 is not enabled for user).
    async fn cram_md5_secret(&self, _username: &str) -> Result<Option<String>, AuthError> {
        Ok(None)
    }
}

#[derive(Debug, Clone)]
struct MemoryAccount {
    password_hash: String,
    app_password_hashes: Vec<String>,
    cram_md5_secret: Option<String>,
    active: bool,
}

/// In-memory Argon2id-backed `AuthBackend` for tests, local development, and static configs.
#[derive(Debug, Clone, Default)]
pub struct InMemoryAuthBackend {
    accounts: Arc<RwLock<HashMap<String, MemoryAccount>>>,
}

impl InMemoryAuthBackend {
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert or replace a mailbox account, hashing `password` with Argon2id.
    pub async fn add_user(
        &self,
        username: &str,
        password: &str,
        enable_cram_md5: bool,
    ) -> Result<(), AuthError> {
        let hash = hash_password_argon2id(password)?;
        let acct = MemoryAccount {
            password_hash: hash,
            app_password_hashes: Vec::new(),
            cram_md5_secret: enable_cram_md5.then(|| password.to_string()),
            active: true,
        };
        self.accounts
            .write()
            .await
            .insert(username.to_ascii_lowercase(), acct);
        Ok(())
    }

    /// Add an app-specific password (Mailcow-parity) to an existing mailbox.
    pub async fn add_app_password(
        &self,
        username: &str,
        app_password: &str,
    ) -> Result<(), AuthError> {
        let hash = hash_password_argon2id(app_password)?;
        let mut guard = self.accounts.write().await;
        let acct = guard
            .get_mut(&username.to_ascii_lowercase())
            .ok_or_else(|| AuthError::Backend(format!("unknown mailbox '{username}'")))?;
        acct.app_password_hashes.push(hash);
        Ok(())
    }
}

#[async_trait]
impl AuthBackend for InMemoryAuthBackend {
    async fn verify_password(&self, username: &str, password: &str) -> Result<bool, AuthError> {
        let key = username.to_ascii_lowercase();
        let guard = self.accounts.read().await;
        let Some(acct) = guard.get(&key) else {
            return Ok(false);
        };
        if !acct.active {
            return Ok(false);
        }
        if verify_password_argon2id(password, &acct.password_hash)? {
            return Ok(true);
        }
        for app_hash in &acct.app_password_hashes {
            if verify_password_argon2id(password, app_hash)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn cram_md5_secret(&self, username: &str) -> Result<Option<String>, AuthError> {
        let key = username.to_ascii_lowercase();
        let guard = self.accounts.read().await;
        Ok(guard
            .get(&key)
            .filter(|a| a.active)
            .and_then(|a| a.cram_md5_secret.clone()))
    }
}

/// PostgreSQL `sqlx` `AuthBackend` implementing Mailcow-parity `mailboxes` + `app_passwords` lookup
/// with Argon2id verification.
#[derive(Debug, Clone)]
pub struct PgAuthBackend {
    pool: PgPool,
}

impl PgAuthBackend {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Ensure the `mailboxes` and `app_passwords` tables exist.
    pub async fn run_migrations(&self) -> Result<(), AuthError> {
        sqlx::raw_sql(MAILBOX_AUTH_SCHEMA_SQL)
            .execute(&self.pool)
            .await
            .map_err(|e| AuthError::Backend(format!("PostgreSQL migration failed: {e}")))?;
        Ok(())
    }
}

#[async_trait]
impl AuthBackend for PgAuthBackend {
    async fn verify_password(&self, username: &str, password: &str) -> Result<bool, AuthError> {
        let user_lc = username.to_ascii_lowercase();

        // 1. Check primary mailbox password
        let row = sqlx::query(
            "SELECT password_hash FROM mailboxes WHERE LOWER(username) = $1 AND active = TRUE",
        )
        .bind(&user_lc)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AuthError::Backend(format!("mailbox query failed: {e}")))?;

        let Some(row) = row else {
            return Ok(false);
        };

        let primary_hash: String = row
            .try_get("password_hash")
            .map_err(|e| AuthError::Backend(e.to_string()))?;

        if verify_password_argon2id(password, &primary_hash)? {
            return Ok(true);
        }

        // 2. Fallback to active app_passwords (Mailcow-parity)
        let app_rows = sqlx::query(
            "SELECT password_hash FROM app_passwords WHERE LOWER(mailbox_username) = $1 AND active = TRUE",
        )
        .bind(&user_lc)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| AuthError::Backend(format!("app_passwords query failed: {e}")))?;

        for app_row in app_rows {
            let hash: String = app_row
                .try_get("password_hash")
                .map_err(|e| AuthError::Backend(e.to_string()))?;
            if verify_password_argon2id(password, &hash)? {
                return Ok(true);
            }
        }

        Ok(false)
    }

    async fn cram_md5_secret(&self, username: &str) -> Result<Option<String>, AuthError> {
        let user_lc = username.to_ascii_lowercase();
        let row = sqlx::query(
            "SELECT cram_md5_secret FROM mailboxes WHERE LOWER(username) = $1 AND active = TRUE",
        )
        .bind(&user_lc)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AuthError::Backend(format!("cram_md5 query failed: {e}")))?;

        Ok(row.and_then(|r| {
            r.try_get::<Option<String>, _>("cram_md5_secret")
                .ok()
                .flatten()
        }))
    }
}
