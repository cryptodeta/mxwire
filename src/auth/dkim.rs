use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use rsa::pkcs1v15::{SigningKey as RsaSigningKey, VerifyingKey as RsaVerifyingKey};
use rsa::pkcs8::{
    DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey, LineEnding,
};
use rsa::signature::{RandomizedSigner, SignatureEncoding};
use rsa::{RsaPrivateKey, RsaPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::auth::{AuthError, DnsResolver};

/// RFC 6376 canonicalization mode for headers and body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Canonicalization {
    Simple,
    Relaxed,
}

impl Canonicalization {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Simple => "simple",
            Self::Relaxed => "relaxed",
        }
    }
}

/// Ed25519 DKIM key pair (RFC 8463 `ed25519-sha256`).
#[derive(Debug, Clone)]
pub struct DkimKeyPair {
    signing_key: SigningKey,
}

impl DkimKeyPair {
    /// Generate a fresh Ed25519 DKIM key pair.
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        Self { signing_key }
    }

    /// Load a key pair from a base64-encoded 32-byte Ed25519 secret seed.
    pub fn from_secret_base64(secret_b64: &str) -> Result<Self, AuthError> {
        let bytes = B64
            .decode(secret_b64.trim())
            .map_err(|e| AuthError::InvalidDkim(format!("invalid base64 secret: {e}")))?;
        let arr: [u8; 32] = bytes.try_into().map_err(|_| {
            AuthError::InvalidDkim("Ed25519 secret key must be exactly 32 bytes".to_string())
        })?;
        Ok(Self {
            signing_key: SigningKey::from_bytes(&arr),
        })
    }

    pub fn secret_base64(&self) -> String {
        B64.encode(self.signing_key.to_bytes())
    }

    pub fn public_base64(&self) -> String {
        B64.encode(self.signing_key.verifying_key().to_bytes())
    }

    /// Format the DNS TXT record value for `<selector>._domainkey.<domain>`.
    pub fn dns_txt_record(&self) -> String {
        format!("v=DKIM1; k=ed25519; p={}", self.public_base64())
    }
}

/// RSA-SHA256 DKIM key pair (RFC 6376 `rsa-sha256`).
#[derive(Debug, Clone)]
pub struct RsaDkimKeyPair {
    private_key: RsaPrivateKey,
}

impl RsaDkimKeyPair {
    /// Generate a fresh RSA DKIM key pair (recommended 2048 bits for production).
    pub fn generate(bits: usize) -> Result<Self, AuthError> {
        let private_key = RsaPrivateKey::new(&mut OsRng, bits)
            .map_err(|e| AuthError::InvalidDkim(format!("RSA keygen failed: {e}")))?;
        Ok(Self { private_key })
    }

    /// Load an RSA private key from PKCS#8 PEM.
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, AuthError> {
        let private_key = RsaPrivateKey::from_pkcs8_pem(pem)
            .map_err(|e| AuthError::InvalidDkim(format!("invalid RSA PKCS#8 PEM: {e}")))?;
        Ok(Self { private_key })
    }

    /// Export the private key as PKCS#8 PEM.
    pub fn to_pkcs8_pem(&self) -> Result<String, AuthError> {
        self.private_key
            .to_pkcs8_pem(LineEnding::LF)
            .map(|z| z.to_string())
            .map_err(|e| AuthError::InvalidDkim(format!("RSA PEM export failed: {e}")))
    }

    /// Base64-encoded SubjectPublicKeyInfo (DER) for the DNS `p=` tag.
    pub fn public_base64(&self) -> Result<String, AuthError> {
        let spki = self
            .private_key
            .to_public_key()
            .to_public_key_der()
            .map_err(|e| AuthError::InvalidDkim(format!("RSA SPKI export failed: {e}")))?;
        Ok(B64.encode(spki.as_bytes()))
    }

    /// Format the DNS TXT record value for `<selector>._domainkey.<domain>`.
    pub fn dns_txt_record(&self) -> Result<String, AuthError> {
        Ok(format!("v=DKIM1; k=rsa; p={}", self.public_base64()?))
    }
}

/// Unified DKIM signing key supporting both `ed25519-sha256` and `rsa-sha256`.
#[derive(Debug, Clone)]
pub enum DkimSigningKey {
    Ed25519(DkimKeyPair),
    Rsa(RsaDkimKeyPair),
}

impl From<DkimKeyPair> for DkimSigningKey {
    fn from(k: DkimKeyPair) -> Self {
        Self::Ed25519(k)
    }
}

impl From<RsaDkimKeyPair> for DkimSigningKey {
    fn from(k: RsaDkimKeyPair) -> Self {
        Self::Rsa(k)
    }
}

impl DkimSigningKey {
    pub fn algorithm_name(&self) -> &'static str {
        match self {
            Self::Ed25519(_) => "ed25519-sha256",
            Self::Rsa(_) => "rsa-sha256",
        }
    }
}

/// Outcome of DKIM signature verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DkimResult {
    Pass { domain: String, selector: String },
    Fail { reason: String },
    None,
    TempError,
    PermError(String),
}

/// RFC 6376 / RFC 8463 DKIM signer supporting `ed25519-sha256` and `rsa-sha256`
/// with `relaxed/relaxed` canonicalization.
#[derive(Debug, Clone)]
pub struct DkimSigner {
    pub domain: String,
    pub selector: String,
    pub headers: Vec<String>,
    pub key: DkimSigningKey,
}

impl DkimSigner {
    pub fn new(
        domain: impl Into<String>,
        selector: impl Into<String>,
        key: impl Into<DkimSigningKey>,
    ) -> Self {
        Self {
            domain: domain.into().to_ascii_lowercase(),
            selector: selector.into(),
            headers: vec![
                "from".to_string(),
                "to".to_string(),
                "subject".to_string(),
                "date".to_string(),
                "message-id".to_string(),
            ],
            key: key.into(),
        }
    }

    /// Sign an RFC 5322 raw email message and return the formatted `DKIM-Signature` header line.
    pub fn sign(&self, raw_message: &[u8]) -> Result<String, AuthError> {
        let (headers_raw, body_raw) = split_headers_and_body(raw_message);
        let parsed_headers = parse_headers(headers_raw);

        let canon_body = canonicalize_body_relaxed(body_raw);
        let body_hash = B64.encode(Sha256::digest(&canon_body));

        let mut signed_names = Vec::new();
        let mut signing_input = Vec::new();

        for wanted in &self.headers {
            let wanted_lc = wanted.to_ascii_lowercase();
            if let Some((name, val)) = parsed_headers
                .iter()
                .rev()
                .find(|(n, _)| n.eq_ignore_ascii_case(&wanted_lc))
            {
                signed_names.push(wanted_lc);
                signing_input.extend_from_slice(canonicalize_header_relaxed(name, val).as_bytes());
                signing_input.extend_from_slice(b"\r\n");
            }
        }

        if signed_names.is_empty() {
            return Err(AuthError::InvalidDkim(
                "no signable headers found in message".to_string(),
            ));
        }

        let header_list = signed_names.join(":");
        let alg = self.key.algorithm_name();
        let dkim_value_without_b = format!(
            "v=1; a={alg}; c=relaxed/relaxed; d={}; s={}; h={}; bh={}; b=",
            self.domain, self.selector, header_list, body_hash
        );

        signing_input.extend_from_slice(
            canonicalize_header_relaxed("dkim-signature", &dkim_value_without_b).as_bytes(),
        );

        let sig_b64 = match &self.key {
            DkimSigningKey::Ed25519(kp) => {
                // RFC 8463 §3.3: Ed25519 signs the SHA-256 hash of the canonicalized header input.
                let header_digest = Sha256::digest(&signing_input);
                let sig = kp.signing_key.sign(&header_digest);
                B64.encode(sig.to_bytes())
            }
            DkimSigningKey::Rsa(kp) => {
                // RFC 6376 §3.3.2: RSASSA-PKCS1-v1_5 with SHA-256 over the canonicalized header input.
                let signing_key = RsaSigningKey::<Sha256>::new(kp.private_key.clone());
                let sig = signing_key.sign_with_rng(&mut OsRng, &signing_input);
                B64.encode(sig.to_bytes())
            }
        };

        Ok(format!("DKIM-Signature: {dkim_value_without_b}{sig_b64}"))
    }

    /// Sign `raw_message` and return a new buffer with the `DKIM-Signature` header prepended.
    pub fn sign_message(&self, raw_message: &[u8]) -> Result<Vec<u8>, AuthError> {
        let sig_header = self.sign(raw_message)?;
        let mut out = Vec::with_capacity(sig_header.len() + 2 + raw_message.len());
        out.extend_from_slice(sig_header.as_bytes());
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(raw_message);
        Ok(out)
    }
}

/// Verify the `DKIM-Signature` header in an RFC 5322 message using `DnsResolver`.
/// Supports both `ed25519-sha256` and `rsa-sha256`.
pub async fn verify_dkim<R: DnsResolver>(resolver: &R, raw_message: &[u8]) -> DkimResult {
    let (headers_raw, body_raw) = split_headers_and_body(raw_message);
    let parsed_headers = parse_headers(headers_raw);

    let Some((_, sig_val)) = parsed_headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("dkim-signature"))
    else {
        return DkimResult::None;
    };

    let tags = parse_tag_list(sig_val);
    let alg = tags
        .get("a")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let Some(domain) = tags.get("d").map(|s| s.to_ascii_lowercase()) else {
        return DkimResult::PermError("missing d= tag".to_string());
    };
    let Some(selector) = tags.get("s").cloned() else {
        return DkimResult::PermError("missing s= tag".to_string());
    };
    let Some(bh_expected) = tags.get("bh") else {
        return DkimResult::PermError("missing bh= tag".to_string());
    };
    let Some(b_val) = tags.get("b") else {
        return DkimResult::PermError("missing b= tag".to_string());
    };
    let Some(h_val) = tags.get("h") else {
        return DkimResult::PermError("missing h= tag".to_string());
    };

    // Verify body hash
    let canon_body = canonicalize_body_relaxed(body_raw);
    let bh_actual = B64.encode(Sha256::digest(&canon_body));
    if bh_actual != bh_expected.replace(char::is_whitespace, "") {
        return DkimResult::Fail {
            reason: "body hash mismatch".to_string(),
        };
    }

    // Lookup public key from DNS: <selector>._domainkey.<domain>
    let query = format!("{selector}._domainkey.{domain}");
    let Ok(txt_records) = resolver.lookup_txt(&query).await else {
        return DkimResult::TempError;
    };
    let Some(pub_txt) = txt_records.first() else {
        return DkimResult::PermError(format!("no DKIM DNS record at {query}"));
    };
    let pub_tags = parse_tag_list(pub_txt);
    let Some(p_val) = pub_tags.get("p") else {
        return DkimResult::PermError("missing p= public key in DNS record".to_string());
    };

    let Ok(pk_bytes) = B64.decode(p_val.replace(char::is_whitespace, "")) else {
        return DkimResult::PermError("invalid base64 in p=".to_string());
    };

    // Reconstruct signing input
    let mut signing_input = Vec::new();
    for h_name in h_val.split(':').map(str::trim) {
        if let Some((name, val)) = parsed_headers
            .iter()
            .rev()
            .find(|(n, _)| n.eq_ignore_ascii_case(h_name))
        {
            signing_input.extend_from_slice(canonicalize_header_relaxed(name, val).as_bytes());
            signing_input.extend_from_slice(b"\r\n");
        }
    }

    let stripped_sig_header = strip_b_tag_value(sig_val);
    signing_input.extend_from_slice(
        canonicalize_header_relaxed("dkim-signature", &stripped_sig_header).as_bytes(),
    );

    let Ok(sig_bytes) = B64.decode(b_val.replace(char::is_whitespace, "")) else {
        return DkimResult::Fail {
            reason: "invalid base64 signature".to_string(),
        };
    };

    match alg.as_str() {
        "ed25519-sha256" => {
            let Ok(pk_arr): Result<[u8; 32], _> = pk_bytes.try_into() else {
                return DkimResult::PermError("invalid Ed25519 public key length".to_string());
            };
            let Ok(verifying_key) = VerifyingKey::from_bytes(&pk_arr) else {
                return DkimResult::PermError("malformed Ed25519 public key".to_string());
            };
            let Ok(sig_arr): Result<[u8; 64], _> = sig_bytes.try_into() else {
                return DkimResult::Fail {
                    reason: "invalid Ed25519 signature length".to_string(),
                };
            };
            let sig = Signature::from_bytes(&sig_arr);
            let digest = Sha256::digest(&signing_input);
            match verifying_key.verify(&digest, &sig) {
                Ok(()) => DkimResult::Pass { domain, selector },
                Err(_) => DkimResult::Fail {
                    reason: "cryptographic signature verification failed".to_string(),
                },
            }
        }
        "rsa-sha256" => {
            let Ok(pub_key) = RsaPublicKey::from_public_key_der(&pk_bytes) else {
                return DkimResult::PermError("malformed RSA SPKI public key".to_string());
            };
            let verifying_key = RsaVerifyingKey::<Sha256>::new(pub_key);
            let Ok(sig) = rsa::pkcs1v15::Signature::try_from(sig_bytes.as_slice()) else {
                return DkimResult::Fail {
                    reason: "invalid RSA signature length".to_string(),
                };
            };
            match verifying_key.verify(&signing_input, &sig) {
                Ok(()) => DkimResult::Pass { domain, selector },
                Err(_) => DkimResult::Fail {
                    reason: "RSA signature verification failed".to_string(),
                },
            }
        }
        other => DkimResult::PermError(format!("unsupported DKIM algorithm '{other}'")),
    }
}

fn split_headers_and_body(raw: &[u8]) -> (&[u8], &[u8]) {
    if let Some(pos) = find_subslice(raw, b"\r\n\r\n") {
        (&raw[..pos], &raw[pos + 4..])
    } else if let Some(pos) = find_subslice(raw, b"\n\n") {
        (&raw[..pos], &raw[pos + 2..])
    } else {
        (raw, b"")
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn parse_headers(raw: &[u8]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(raw);
    let mut headers: Vec<(String, String)> = Vec::new();

    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some((_, val)) = headers.last_mut() {
                val.push(' ');
                val.push_str(line.trim());
            }
        } else if let Some((name, val)) = line.split_once(':') {
            headers.push((name.trim().to_string(), val.trim().to_string()));
        }
    }
    headers
}

fn canonicalize_header_relaxed(name: &str, value: &str) -> String {
    let lc_name = name.trim().to_ascii_lowercase();
    let collapsed: String = value.split_whitespace().collect::<Vec<_>>().join(" ");
    format!("{lc_name}:{collapsed}")
}

fn canonicalize_body_relaxed(body: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(body);
    let mut lines: Vec<String> = text
        .lines()
        .map(|l| {
            let l = l.trim_end_matches('\r');
            let mut out = String::new();
            let mut prev_ws = false;
            for ch in l.chars() {
                if ch == ' ' || ch == '\t' {
                    if !prev_ws {
                        out.push(' ');
                        prev_ws = true;
                    }
                } else {
                    out.push(ch);
                    prev_ws = false;
                }
            }
            out.trim_end_matches(' ').to_string()
        })
        .collect();

    while lines.last().is_some_and(String::is_empty) {
        lines.pop();
    }

    if lines.is_empty() {
        return Vec::new();
    }

    let mut out = Vec::new();
    for line in lines {
        out.extend_from_slice(line.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out
}

fn parse_tag_list(input: &str) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    for part in input.split(';') {
        if let Some((k, v)) = part.split_once('=') {
            map.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    map
}

fn strip_b_tag_value(sig_val: &str) -> String {
    let mut parts = Vec::new();
    for part in sig_val.split(';') {
        if let Some((k, _)) = part.split_once('=') {
            if k.trim().eq_ignore_ascii_case("b") {
                parts.push(format!("{k}="));
                continue;
            }
        }
        parts.push(part.to_string());
    }
    parts.join(";")
}
