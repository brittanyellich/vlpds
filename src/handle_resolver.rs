//! External handle resolution, as the reference's `HandleResolver`
//! (@atproto/identity): DNS TXT and `/.well-known/atproto-did` started
//! together, DNS's answer winning. The reference's backup nameservers are
//! not implemented. TXT names are fully qualified (no search domains); the
//! HTTPS fetch is the caller's (SSRF-guarded: `xrpc::identity`).

use futures::future::BoxFuture;
use hickory_resolver::proto::rr::RData;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

/// Per method (reference HandleResolver `timeout`).
pub const TIMEOUT: Duration = Duration::from_secs(3);
const MAX_TXT_RECORDS: usize = 32;
/// A longer TXT record (its strings joined) is ignored.
const MAX_TXT_BYTES: usize = 4096;

const SUBDOMAIN: &str = "_atproto";
const PREFIX: &str = "did=";

/// Each record's character-strings joined. An absent name or TXT RRset returns an empty list.
pub trait TxtResolver: Send + Sync {
    fn txt<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Vec<String>, String>>;
}

/// Debug for `server::Config`'s derive.
#[derive(Clone)]
pub struct TxtResolverRef(pub Arc<dyn TxtResolver>);

impl std::fmt::Debug for TxtResolverRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TxtResolver")
    }
}

struct HickoryTxt(Result<hickory_resolver::TokioResolver, String>);

/// Use the public Cloudflare DNS-over-HTTPS service for handle proofs.
pub fn cloudflare_https() -> Result<TxtResolverRef, hickory_resolver::net::NetError> {
    use hickory_resolver::config::{ResolverConfig, CLOUDFLARE};
    let resolver =
        hickory_resolver::TokioResolver::builder_with_config(ResolverConfig::https(&CLOUDFLARE), Default::default())
            .build()?;
    Ok(TxtResolverRef(Arc::new(HickoryTxt(Ok(resolver)))))
}

impl TxtResolver for HickoryTxt {
    fn txt<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Vec<String>, String>> {
        Box::pin(async move {
            let r = self.0.as_ref().map_err(Clone::clone)?;
            let lookup = match r.txt_lookup(name).await {
                Ok(lookup) => lookup,
                Err(e) if e.is_no_records_found() => return Ok(Vec::new()),
                Err(e) => return Err(e.to_string()),
            };
            Ok(lookup
                .answers()
                .iter()
                .filter_map(|r| match &r.data {
                    RData::TXT(txt) => Some(txt),
                    _ => None,
                })
                .take(MAX_TXT_RECORDS + 1)
                .map(|txt| txt.txt_data.iter().map(|c| String::from_utf8_lossy(c).into_owned()).collect::<String>())
                .collect())
        })
    }
}

pub fn resolver(configured: Option<&TxtResolverRef>) -> Arc<dyn TxtResolver> {
    static DEFAULT: LazyLock<Arc<dyn TxtResolver>> = LazyLock::new(|| {
        let resolver =
            hickory_resolver::TokioResolver::builder_tokio().and_then(|b| b.build()).map_err(|e| e.to_string());
        Arc::new(HickoryTxt(resolver))
    });
    configured.map(|r| r.0.clone()).unwrap_or_else(|| DEFAULT.clone())
}

/// `https://<handle>/.well-known/atproto-did`'s first line, trimmed. The
/// default is `xrpc::identity`'s SSRF-guarded fetch; tests inject a stub.
pub trait WellKnownFetcher: Send + Sync {
    fn fetch<'a>(&'a self, handle: &'a str) -> BoxFuture<'a, Result<String, String>>;
}

#[derive(Clone)]
pub struct WellKnownRef(pub Arc<dyn WellKnownFetcher>);

impl std::fmt::Debug for WellKnownRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WellKnownFetcher")
    }
}

/// What `_atproto.<handle>` holds (the account page's handle check).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsAnswer {
    One(String),
    /// Several `did=` records, which prove nothing.
    Several,
    /// No `did=` record or no such name.
    Nothing,
    Unavailable,
}

fn dns_answer(records: &[String]) -> DnsAnswer {
    // An incomplete RRset cannot establish that the proof is unique.
    if records.len() > MAX_TXT_RECORDS {
        return DnsAnswer::Unavailable;
    }
    let found: Vec<&str> =
        records.iter().filter(|r| r.len() <= MAX_TXT_BYTES).filter_map(|r| r.strip_prefix(PREFIX)).collect();
    match found.as_slice() {
        [did] => DnsAnswer::One(did.to_string()),
        [] => DnsAnswer::Nothing,
        _ => DnsAnswer::Several,
    }
}

pub async fn lookup_dns(r: &dyn TxtResolver, handle: &str) -> DnsAnswer {
    let name = format!("{SUBDOMAIN}.{handle}.");
    match tokio::time::timeout(TIMEOUT, r.txt(&name)).await {
        Ok(Ok(records)) => dns_answer(&records),
        Ok(Err(error)) => {
            tracing::debug!(%name, %error, "handle TXT lookup failed");
            DnsAnswer::Unavailable
        }
        Err(_) => {
            tracing::debug!(%name, "handle TXT lookup timed out");
            DnsAnswer::Unavailable
        }
    }
}

/// Reference `parseDnsResult`: zero or several `did=` records is no answer.
async fn resolve_dns(r: &dyn TxtResolver, handle: &str) -> Option<String> {
    match lookup_dns(r, handle).await {
        DnsAnswer::One(did) => Some(did),
        _ => None,
    }
}

pub async fn resolve<H>(r: &dyn TxtResolver, handle: &str, http: H) -> Option<String>
where
    H: std::future::Future<Output = Option<String>>,
{
    let dns = resolve_dns(r, handle);
    tokio::pin!(dns);
    tokio::pin!(http);
    let mut http_res: Option<Option<String>> = None;
    let dns_res = loop {
        tokio::select! {
            d = &mut dns => break d,
            h = &mut http, if http_res.is_none() => http_res = Some(h),
        }
    };
    let counted = |result: &str| crate::metrics::HANDLE_RESOLUTIONS.with_label_values(&[result]).inc();
    if dns_res.is_some() {
        counted("dns");
        return dns_res;
    }
    let h = match http_res {
        Some(h) => h,
        None => http.await,
    };
    let h = h.filter(|d| d.starts_with("did:"));
    counted(if h.is_some() { "http" } else { "not_found" });
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct Stub(HashMap<String, Vec<String>>);

    impl TxtResolver for Stub {
        fn txt<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Vec<String>, String>> {
            Box::pin(async move { self.0.get(name).cloned().ok_or_else(|| "NXDOMAIN".to_string()) })
        }
    }

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn parses_exactly_one_did_record() {
        let one = |d: &str| DnsAnswer::One(d.into());
        assert_eq!(dns_answer(&s(&["did=did:plc:abc"])), one("did:plc:abc"));
        assert_eq!(dns_answer(&s(&["v=spf1 -all", "did=did:plc:abc"])), one("did:plc:abc"));
        assert_eq!(dns_answer(&s(&["did=did:plc:a", "did=did:plc:b"])), DnsAnswer::Several);
        assert_eq!(dns_answer(&s(&["foo"])), DnsAnswer::Nothing);
        assert_eq!(dns_answer(&[]), DnsAnswer::Nothing);
        let mut over_limit = vec!["unrelated".to_string(); MAX_TXT_RECORDS + 1];
        over_limit[0] = "did=did:plc:first".into();
        over_limit[MAX_TXT_RECORDS] = "did=did:plc:second".into();
        assert_eq!(dns_answer(&over_limit), DnsAnswer::Unavailable);
        let long = format!("did={}", "x".repeat(MAX_TXT_BYTES));
        assert_eq!(dns_answer(&[long, "did=did:plc:abc".into()]), one("did:plc:abc"));
    }

    #[tokio::test]
    async fn dns_wins_then_http() {
        let mut m = HashMap::new();
        m.insert("_atproto.dns.test.".to_string(), s(&["did=did:plc:dns"]));
        let r = Stub(m);
        let http = |v: Option<&str>| {
            let v = v.map(String::from);
            async move { v }
        };
        assert_eq!(resolve(&r, "dns.test", http(Some("did:plc:http"))).await.as_deref(), Some("did:plc:dns"));
        assert_eq!(resolve(&r, "web.test", http(Some("did:plc:http"))).await.as_deref(), Some("did:plc:http"));
        assert_eq!(resolve(&r, "web.test", http(Some("not-a-did"))).await, None);
        assert_eq!(resolve(&r, "none.test", http(None)).await, None);
    }

    #[tokio::test]
    async fn dns_timeout_is_no_answer() {
        struct Hang;
        impl TxtResolver for Hang {
            fn txt<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Vec<String>, String>> {
                Box::pin(futures::future::pending())
            }
        }
        let (dns, got) = tokio::join!(
            lookup_dns(&Hang, "slow.test"),
            resolve(&Hang, "slow.test", async { Some("did:plc:http".to_string()) }),
        );
        assert_eq!(dns, DnsAnswer::Unavailable);
        assert_eq!(got.as_deref(), Some("did:plc:http"));
    }
}
