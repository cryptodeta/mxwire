//! TLS policy engine (`rustls`), MTA-STS (RFC 8461), and DANE TLSA (RFC 7672)
//! verification — the Rust replacement for Mailcow's `postfix-tlspol`.

mod config;
mod dane;
mod error;
mod fetcher;
mod mta_sts;
mod policy;

pub use config::{
    build_client_config, build_client_config_with_roots, build_dane_client_config,
    build_opportunistic_client_config, build_server_config_from_files,
    build_server_config_from_pem,
};
pub use dane::{
    extract_selected_bytes, verify_dane_chain, CertUsage, MatchingType, Selector, TlsaRecord,
};
pub use error::TlsError;
pub use fetcher::{HickoryTlsPolicyResolver, MtaStsFetcher};
pub use mta_sts::{CachedStsPolicy, MtaStsCache, MtaStsPolicy, StsDnsRecord, StsMode};
pub use policy::{
    EffectiveTlsPolicy, PolicyEngine, TlsPolicyResolver, TlsPolicySource, TlsSecurityLevel,
};

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use sha2::{Digest, Sha256};
    use std::fmt::Write;

    fn to_hex(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            let _ = write!(s, "{b:02x}");
        }
        s
    }

    struct StaticResolver {
        tlsa: Vec<TlsaRecord>,
        sts: Option<(String, MtaStsPolicy)>,
    }

    #[async_trait]
    impl TlsPolicyResolver for StaticResolver {
        async fn lookup_tlsa(
            &self,
            _mx_host: &str,
            _port: u16,
        ) -> Result<Vec<TlsaRecord>, TlsError> {
            Ok(self.tlsa.clone())
        }

        async fn lookup_mta_sts(
            &self,
            _domain: &str,
        ) -> Result<Option<(String, MtaStsPolicy)>, TlsError> {
            Ok(self.sts.clone())
        }
    }

    #[test]
    fn parse_mta_sts_policy_and_match_wildcards() {
        let raw = "version: STSv1
mode: enforce
mx: *.mail.example.com
mx: backup-mx.example.org
max_age: 86400
";
        let policy = MtaStsPolicy::parse(raw).unwrap();
        assert_eq!(policy.mode, StsMode::Enforce);
        assert_eq!(policy.max_age, 86400);
        assert!(policy.matches_mx("mx1.mail.example.com"));
        assert!(policy.matches_mx("MX2.MAIL.EXAMPLE.COM."));
        assert!(!policy.matches_mx("a.b.mail.example.com"));
        assert!(!policy.matches_mx("mail.example.com"));
        assert!(policy.matches_mx("backup-mx.example.org"));
        assert!(!policy.matches_mx("evil.example.net"));
    }

    #[test]
    fn parse_sts_dns_record() {
        let rec = StsDnsRecord::parse("v=STSv1; id=20261218T120000Z;").unwrap();
        assert_eq!(rec.version, "STSv1");
        assert_eq!(rec.id, "20261218T120000Z");
    }

    #[test]
    fn dane_tlsa_parse_and_verify_sha256() {
        let fake_der = b"synthetic-x509-der-certificate-bytes";
        let digest = Sha256::digest(fake_der);
        let hex = to_hex(&digest);
        let presentation = format!("3 0 1 {hex}");

        let rec = TlsaRecord::parse_presentation(&presentation).unwrap();
        assert_eq!(rec.usage, CertUsage::DaneEe);
        assert_eq!(rec.selector, Selector::FullCert);
        assert_eq!(rec.matching_type, MatchingType::Sha256);
        assert!(rec.matches_bytes(fake_der));
        assert!(!rec.matches_bytes(b"tampered-cert"));
        assert_eq!(
            TlsaRecord::query_name("MX1.Example.COM.", 25),
            "_25._tcp.mx1.example.com"
        );
    }

    #[tokio::test]
    async fn policy_engine_prefers_dane_over_mta_sts() {
        let policy = MtaStsPolicy::parse(
            "version: STSv1
mode: enforce
mx: mx.example.com
max_age: 3600
",
        )
        .unwrap();
        let digest = Sha256::digest(b"cert");
        let hex = to_hex(&digest);
        let tlsa = TlsaRecord::parse_presentation(&format!("3 1 1 {hex}")).unwrap();

        let resolver = StaticResolver {
            tlsa: vec![tlsa],
            sts: Some(("id1".to_string(), policy)),
        };

        let engine = PolicyEngine::new(TlsSecurityLevel::May);
        let effective = engine
            .resolve(&resolver, "example.com", "mx.example.com", 25)
            .await
            .unwrap();
        assert_eq!(effective.level, TlsSecurityLevel::DaneOnly);
        assert!(effective.require_tls);
        assert!(effective.verify_cert);
    }

    #[tokio::test]
    async fn policy_engine_rejects_mismatched_mta_sts_mx() {
        let policy = MtaStsPolicy::parse(
            "version: STSv1
mode: enforce
mx: mx.example.com
max_age: 3600
",
        )
        .unwrap();
        let resolver = StaticResolver {
            tlsa: vec![],
            sts: Some(("id2".to_string(), policy)),
        };

        let engine = PolicyEngine::new(TlsSecurityLevel::May);
        let err = engine
            .resolve(&resolver, "example.com", "rogue.attacker.tld", 25)
            .await
            .unwrap_err();
        assert!(matches!(err, TlsError::PolicyViolation { .. }));
    }

    #[test]
    fn build_rustls_client_and_server_configs() {
        let _client = build_client_config().unwrap();

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_pem = cert.cert.pem();
        let key_pem = cert.key_pair.serialize_pem();
        let _server =
            build_server_config_from_pem(cert_pem.as_bytes(), key_pem.as_bytes()).unwrap();
    }

    #[test]
    fn dane_tlsa_spki_3_1_1_and_3_1_2_and_2_1_1_against_real_x509() {
        let leaf = rcgen::generate_simple_self_signed(vec!["mx.example.com".to_string()]).unwrap();
        let leaf_der = leaf.cert.der();

        let rec_311 = TlsaRecord::from_cert_der(
            leaf_der.as_ref(),
            CertUsage::DaneEe,
            Selector::Spki,
            MatchingType::Sha256,
        )
        .unwrap();
        assert!(rec_311.matches_cert_der(leaf_der.as_ref()).unwrap());

        let rec_312 = TlsaRecord::from_cert_der(
            leaf_der.as_ref(),
            CertUsage::DaneEe,
            Selector::Spki,
            MatchingType::Sha512,
        )
        .unwrap();
        assert!(rec_312.matches_cert_der(leaf_der.as_ref()).unwrap());

        let ca = rcgen::generate_simple_self_signed(vec!["ca.example.com".to_string()]).unwrap();
        let ca_der = ca.cert.der();
        let rec_211 = TlsaRecord::from_cert_der(
            ca_der.as_ref(),
            CertUsage::DaneTa,
            Selector::Spki,
            MatchingType::Sha256,
        )
        .unwrap();

        let chain = vec![leaf_der.clone(), ca_der.clone()];
        assert!(verify_dane_chain(std::slice::from_ref(&rec_311), &chain).unwrap());
        assert!(verify_dane_chain(&[rec_312], &chain).unwrap());
        assert!(verify_dane_chain(&[rec_211], &chain).unwrap());

        // Different cert must not match 3 1 1 of leaf
        assert!(!verify_dane_chain(&[rec_311], std::slice::from_ref(ca_der)).unwrap());
    }

    #[test]
    fn build_dane_and_opportunistic_client_configs() {
        let leaf = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let rec = TlsaRecord::from_cert_der(
            leaf.cert.der().as_ref(),
            CertUsage::DaneEe,
            Selector::Spki,
            MatchingType::Sha256,
        )
        .unwrap();
        assert!(build_dane_client_config(vec![rec]).is_ok());
        assert!(build_opportunistic_client_config().is_ok());
    }
}
