//! SPF (RFC 7208), DKIM (RFC 6376 / RFC 8463), and DMARC (RFC 7489)
//! email authentication primitives with async resolver traits.

mod dkim;
mod dmarc;
mod dns;
mod error;
mod spf;

pub use dkim::{verify_dkim, Canonicalization, DkimKeyPair, DkimResult, DkimSigner};
pub use dmarc::{
    domains_aligned, evaluate_dmarc, AlignmentMode, DmarcEvaluation, DmarcPolicy, DmarcRecord,
};
pub use dns::{DnsResolver, MemoryDnsResolver};
pub use error::AuthError;
pub use spf::{evaluate_spf, SpfResult, MAX_SPF_DNS_LOOKUPS};

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;

    #[tokio::test]
    async fn spf_evaluates_cidr_include_and_fail() {
        let dns = MemoryDnsResolver::new();
        dns.add_txt(
            "example.com",
            "v=spf1 ip4:192.0.2.0/24 include:spf.partner.test -all",
        )
        .await;
        dns.add_txt("spf.partner.test", "v=spf1 ip4:198.51.100.10 -all")
            .await;

        assert_eq!(
            evaluate_spf(
                &dns,
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42)),
                "example.com"
            )
            .await,
            SpfResult::Pass
        );
        assert_eq!(
            evaluate_spf(
                &dns,
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
                "example.com"
            )
            .await,
            SpfResult::Pass
        );
        assert_eq!(
            evaluate_spf(
                &dns,
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
                "example.com"
            )
            .await,
            SpfResult::Fail
        );
    }

    #[tokio::test]
    async fn dkim_ed25519_sign_verify_and_tamper_detection() {
        let key = DkimKeyPair::generate();
        let dns = MemoryDnsResolver::new();
        dns.add_txt("mail._domainkey.example.com", key.dns_txt_record())
            .await;

        let raw = b"From: alice@example.com\r\nTo: bob@example.org\r\nSubject: Hello\r\n\r\nHello world!\r\n";
        let signer = DkimSigner::new("example.com", "mail", key);
        let sig_header = signer.sign(raw).unwrap();

        let mut signed_msg = format!("{sig_header}\r\n").into_bytes();
        signed_msg.extend_from_slice(raw);

        let verdict = verify_dkim(&dns, &signed_msg).await;
        assert_eq!(
            verdict,
            DkimResult::Pass {
                domain: "example.com".to_string(),
                selector: "mail".to_string()
            }
        );

        // Tamper with body -> must fail body hash check
        let mut tampered = signed_msg.clone();
        tampered.extend_from_slice(b"evil injected text\r\n");
        let tampered_verdict = verify_dkim(&dns, &tampered).await;
        assert!(matches!(tampered_verdict, DkimResult::Fail { .. }));
    }

    #[tokio::test]
    async fn dmarc_alignment_and_policy_evaluation() {
        let dns = MemoryDnsResolver::new();
        dns.add_txt("_dmarc.example.com", "v=DMARC1; p=reject; adkim=r; aspf=s;")
            .await;

        // Relaxed DKIM alignment passes for subdomain
        let eval = evaluate_dmarc(
            &dns,
            "example.com",
            Some("mail.example.com"),
            SpfResult::Pass,
            &DkimResult::Pass {
                domain: "sub.example.com".to_string(),
                selector: "s1".to_string(),
            },
        )
        .await
        .unwrap();
        assert!(eval.pass);
        assert!(!eval.spf_aligned); // strict SPF rejects subdomain
        assert!(eval.dkim_aligned); // relaxed DKIM accepts subdomain
        assert_eq!(eval.applied_policy, DmarcPolicy::None);

        // Unaligned SPF & failed DKIM triggers p=reject
        let fail_eval = evaluate_dmarc(
            &dns,
            "example.com",
            Some("other.net"),
            SpfResult::Fail,
            &DkimResult::None,
        )
        .await
        .unwrap();
        assert!(!fail_eval.pass);
        assert_eq!(fail_eval.applied_policy, DmarcPolicy::Reject);
    }
}
