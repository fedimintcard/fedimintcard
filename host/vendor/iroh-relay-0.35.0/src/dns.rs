//! DNS resolver

use std::{
    fmt::{self, Write},
    future::Future,
    net::{IpAddr, Ipv6Addr, SocketAddr},
};

use anyhow::{bail, Context, Result};
use hickory_resolver::{
    config::{ResolverConfig, ResolverOpts, GOOGLE},
    net::runtime::TokioRuntimeProvider,
    proto::{op::Message, rr::RData},
    TokioResolver,
};
use iroh_base::NodeId;
use n0_future::{
    time::{self, Duration},
    StreamExt,
};
use url::Url;

use crate::node_info::NodeInfo;

/// The n0 testing DNS node origin, for production.
pub const N0_DNS_NODE_ORIGIN_PROD: &str = "dns.iroh.link";
/// The n0 testing DNS node origin, for testing.
pub const N0_DNS_NODE_ORIGIN_STAGING: &str = "staging-dns.iroh.link";

/// The DNS resolver used throughout `iroh`.
#[derive(Debug, Clone)]
pub struct DnsResolver(TokioResolver);

fn usable_system_config(
    system: Option<(ResolverConfig, ResolverOpts)>,
) -> (ResolverConfig, ResolverOpts) {
    let (config, options) = system.unwrap_or_default();
    let (domain, search, mut servers) = config.into_parts();
    servers.retain(|server| !WINDOWS_BAD_SITE_LOCAL_DNS_SERVERS.contains(&server.ip));
    // Preserve split DNS retries when an earlier Unix resolver returns NXDOMAIN.
    #[cfg(unix)]
    for server in &mut servers {
        server.trust_negative_responses = false;
    }
    if servers.is_empty() {
        servers = ResolverConfig::udp_and_tcp(&GOOGLE).into_parts().2;
    }
    (ResolverConfig::from_parts(domain, search, servers), options)
}

// The native POS library is embedded without an Android Activity or an Apple
// desktop SystemConfiguration session. Preserve the previous resolv.conf path.
#[cfg(any(
    test,
    any(
        target_os = "android",
        all(target_vendor = "apple", not(target_os = "macos"))
    )
))]
fn mobile_resolver_config(bytes: &[u8]) -> Option<(ResolverConfig, ResolverOpts)> {
    use hickory_resolver::{config::NameServerConfig, proto::rr::Name};
    let parsed = resolv_conf::Config::parse(bytes).ok()?;
    let servers = parsed
        .nameservers
        .iter()
        .map(|ip| NameServerConfig::udp_and_tcp(ip.into()))
        .collect();
    let domain = parsed
        .get_system_domain()
        .and_then(|name| name.parse().ok());
    let search = parsed
        .get_last_search_or_domain()
        .filter(|name| *name != "--")
        .map(Name::from_str_relaxed)
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    let mut opts = ResolverOpts::default();
    opts.ndots = parsed.ndots as usize;
    opts.timeout = Duration::from_secs(parsed.timeout.into());
    opts.attempts = parsed.attempts as usize;
    opts.edns0 = parsed.edns0;
    Some((ResolverConfig::from_parts(domain, search, servers), opts))
}

impl DnsResolver {
    /// Create a new DNS resolver with sensible cross-platform defaults.
    ///
    /// We first try to read the system's resolver from `/etc/resolv.conf`.
    /// This does not work at least on some Androids, therefore we fallback
    /// to the default `ResolverConfig` which uses eg. to google's `8.8.8.8` or `8.8.4.4`.
    pub fn new() -> Self {
        #[cfg(any(
            target_os = "android",
            all(target_vendor = "apple", not(target_os = "macos"))
        ))]
        let system = std::fs::read("/etc/resolv.conf")
            .ok()
            .and_then(|bytes| mobile_resolver_config(&bytes));
        #[cfg(not(any(
            target_os = "android",
            all(target_vendor = "apple", not(target_os = "macos"))
        )))]
        let system = hickory_resolver::system_conf::read_system_conf().ok();

        let (config, mut options) = usable_system_config(system);

        // see [`DnsResolver::lookup_ipv4_ipv6`] for info on why we avoid `LookupIpStrategy::Ipv4AndIpv6`
        options.ip_strategy = hickory_resolver::config::LookupIpStrategy::Ipv4thenIpv6;

        let mut builder =
            TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
        *builder.options_mut() = options;
        DnsResolver(builder.build().expect("plain DNS resolver configuration"))
    }

    /// Create a new DNS resolver configured with a single UDP DNS nameserver.
    pub fn with_nameserver(nameserver: SocketAddr) -> Self {
        let mut server = hickory_resolver::config::NameServerConfig::udp(nameserver.ip());
        server.connections[0].port = nameserver.port();
        let config = hickory_resolver::config::ResolverConfig::from_name_servers(vec![server]);

        let builder = TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
        DnsResolver(builder.build().expect("plain DNS resolver configuration"))
    }

    /// Removes all entries from the cache.
    pub fn clear_cache(&self) {
        self.0.clear_cache();
    }

    /// Lookup a TXT record.
    pub async fn lookup_txt(&self, host: impl ToString, timeout: Duration) -> Result<TxtLookup> {
        let host = host.to_string();
        let res = time::timeout(timeout, self.0.txt_lookup(host)).await??;
        Ok(TxtLookup(res))
    }

    /// Perform an ipv4 lookup with a timeout.
    pub async fn lookup_ipv4(
        &self,
        host: impl ToString,
        timeout: Duration,
    ) -> Result<impl Iterator<Item = IpAddr>> {
        let host = host.to_string();
        let addrs = time::timeout(timeout, self.0.ipv4_lookup(host)).await??;
        Ok(Message::from(addrs)
            .answers
            .into_iter()
            .filter_map(|record| match record.data {
                RData::A(ip) => Some(IpAddr::V4(ip.0)),
                _ => None,
            }))
    }

    /// Perform an ipv6 lookup with a timeout.
    pub async fn lookup_ipv6(
        &self,
        host: impl ToString,
        timeout: Duration,
    ) -> Result<impl Iterator<Item = IpAddr>> {
        let host = host.to_string();
        let addrs = time::timeout(timeout, self.0.ipv6_lookup(host)).await??;
        Ok(Message::from(addrs)
            .answers
            .into_iter()
            .filter_map(|record| match record.data {
                RData::AAAA(ip) => Some(IpAddr::V6(ip.0)),
                _ => None,
            }))
    }

    /// Resolve IPv4 and IPv6 in parallel with a timeout.
    ///
    /// `LookupIpStrategy::Ipv4AndIpv6` will wait for ipv6 resolution timeout, even if it is
    /// not usable on the stack, so we manually query both lookups concurrently and time them out
    /// individually.
    pub async fn lookup_ipv4_ipv6(
        &self,
        host: impl ToString,
        timeout: Duration,
    ) -> Result<impl Iterator<Item = IpAddr>> {
        let host = host.to_string();
        let res = tokio::join!(
            self.lookup_ipv4(host.clone(), timeout),
            self.lookup_ipv6(host, timeout)
        );

        match res {
            (Ok(ipv4), Ok(ipv6)) => Ok(LookupIter::Both(ipv4.chain(ipv6))),
            (Ok(ipv4), Err(_)) => Ok(LookupIter::Ipv4(ipv4)),
            (Err(_), Ok(ipv6)) => Ok(LookupIter::Ipv6(ipv6)),
            (Err(ipv4_err), Err(ipv6_err)) => {
                bail!("Ipv4: {:?}, Ipv6: {:?}", ipv4_err, ipv6_err)
            }
        }
    }

    /// Resolve a hostname from a URL to an IP address.
    pub async fn resolve_host(
        &self,
        url: &Url,
        prefer_ipv6: bool,
        timeout: Duration,
    ) -> Result<IpAddr> {
        let host = url.host().context("Invalid URL")?;
        match host {
            url::Host::Domain(domain) => {
                // Need to do a DNS lookup
                let lookup = tokio::join!(
                    self.lookup_ipv4(domain, timeout),
                    self.lookup_ipv6(domain, timeout)
                );
                let (v4, v6) = match lookup {
                    (Err(ipv4_err), Err(ipv6_err)) => {
                        bail!("Ipv4: {ipv4_err:?}, Ipv6: {ipv6_err:?}");
                    }
                    (Err(_), Ok(mut v6)) => (None, v6.next()),
                    (Ok(mut v4), Err(_)) => (v4.next(), None),
                    (Ok(mut v4), Ok(mut v6)) => (v4.next(), v6.next()),
                };
                if prefer_ipv6 { v6.or(v4) } else { v4.or(v6) }.context("No response")
            }
            url::Host::Ipv4(ip) => Ok(IpAddr::V4(ip)),
            url::Host::Ipv6(ip) => Ok(IpAddr::V6(ip)),
        }
    }

    /// Perform an ipv4 lookup with a timeout in a staggered fashion.
    ///
    /// From the moment this function is called, each lookup is scheduled after the delays in
    /// `delays_ms` with the first call being done immediately. `[200ms, 300ms]` results in calls
    /// at T+0ms, T+200ms and T+300ms. The `timeout` is applied to each call individually. The
    /// result of the first successful call is returned, or a summary of all errors otherwise.
    pub async fn lookup_ipv4_staggered(
        &self,
        host: impl ToString,
        timeout: Duration,
        delays_ms: &[u64],
    ) -> Result<impl Iterator<Item = IpAddr>> {
        let host = host.to_string();
        let f = || self.lookup_ipv4(host.clone(), timeout);
        stagger_call(f, delays_ms).await
    }

    /// Perform an ipv6 lookup with a timeout in a staggered fashion.
    ///
    /// From the moment this function is called, each lookup is scheduled after the delays in
    /// `delays_ms` with the first call being done immediately. `[200ms, 300ms]` results in calls
    /// at T+0ms, T+200ms and T+300ms. The `timeout` is applied to each call individually. The
    /// result of the first successful call is returned, or a summary of all errors otherwise.
    pub async fn lookup_ipv6_staggered(
        &self,
        host: impl ToString,
        timeout: Duration,
        delays_ms: &[u64],
    ) -> Result<impl Iterator<Item = IpAddr>> {
        let host = host.to_string();
        let f = || self.lookup_ipv6(host.clone(), timeout);
        stagger_call(f, delays_ms).await
    }

    /// Race an ipv4 and ipv6 lookup with a timeout in a staggered fashion.
    ///
    /// From the moment this function is called, each lookup is scheduled after the delays in
    /// `delays_ms` with the first call being done immediately. `[200ms, 300ms]` results in calls
    /// at T+0ms, T+200ms and T+300ms. The `timeout` is applied as stated in
    /// [`Self::lookup_ipv4_ipv6`]. The result of the first successful call is returned, or a
    /// summary of all errors otherwise.
    pub async fn lookup_ipv4_ipv6_staggered(
        &self,
        host: impl ToString,
        timeout: Duration,
        delays_ms: &[u64],
    ) -> Result<impl Iterator<Item = IpAddr>> {
        let host = host.to_string();
        let f = || self.lookup_ipv4_ipv6(host.clone(), timeout);
        stagger_call(f, delays_ms).await
    }

    /// Looks up node info by [`NodeId`] and origin domain name.
    ///
    /// To lookup nodes that published their node info to the DNS servers run by n0,
    /// pass [`N0_DNS_NODE_ORIGIN_PROD`] as `origin`.
    pub async fn lookup_node_by_id(&self, node_id: &NodeId, origin: &str) -> Result<NodeInfo> {
        let attrs = crate::node_info::TxtAttrs::<crate::node_info::IrohAttr>::lookup_by_id(
            self, node_id, origin,
        )
        .await?;
        let info = attrs.into();
        Ok(info)
    }

    /// Looks up node info by DNS name.
    pub async fn lookup_node_by_domain_name(&self, name: &str) -> Result<NodeInfo> {
        let attrs =
            crate::node_info::TxtAttrs::<crate::node_info::IrohAttr>::lookup_by_name(self, name)
                .await?;
        let info = attrs.into();
        Ok(info)
    }

    /// Looks up node info by DNS name in a staggered fashion.
    ///
    /// From the moment this function is called, each lookup is scheduled after the delays in
    /// `delays_ms` with the first call being done immediately. `[200ms, 300ms]` results in calls
    /// at T+0ms, T+200ms and T+300ms. The result of the first successful call is returned, or a
    /// summary of all errors otherwise.
    pub async fn lookup_node_by_domain_name_staggered(
        &self,
        name: &str,
        delays_ms: &[u64],
    ) -> Result<NodeInfo> {
        let f = || self.lookup_node_by_domain_name(name);
        stagger_call(f, delays_ms).await
    }

    /// Looks up node info by [`NodeId`] and origin domain name.
    ///
    /// From the moment this function is called, each lookup is scheduled after the delays in
    /// `delays_ms` with the first call being done immediately. `[200ms, 300ms]` results in calls
    /// at T+0ms, T+200ms and T+300ms. The result of the first successful call is returned, or a
    /// summary of all errors otherwise.
    pub async fn lookup_node_by_id_staggered(
        &self,
        node_id: &NodeId,
        origin: &str,
        delays_ms: &[u64],
    ) -> Result<NodeInfo> {
        let f = || self.lookup_node_by_id(node_id, origin);
        stagger_call(f, delays_ms).await
    }
}

impl Default for DnsResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl From<TokioResolver> for DnsResolver {
    fn from(resolver: TokioResolver) -> Self {
        DnsResolver(resolver)
    }
}

/// TXT records returned from [`DnsResolver::lookup_txt`]
#[derive(Debug, Clone)]
pub struct TxtLookup(pub(crate) hickory_resolver::lookup::Lookup);

impl From<hickory_resolver::lookup::Lookup> for TxtLookup {
    fn from(value: hickory_resolver::lookup::Lookup) -> Self {
        Self(value)
    }
}

impl IntoIterator for TxtLookup {
    type Item = TXT;

    type IntoIter = Box<dyn Iterator<Item = TXT>>;

    fn into_iter(self) -> Self::IntoIter {
        Box::new(
            Message::from(self.0)
                .answers
                .into_iter()
                .filter_map(|record| match record.data {
                    RData::TXT(txt) => Some(TXT(txt)),
                    _ => None,
                }),
        )
    }
}

/// Record data for a TXT record
#[derive(Debug, Clone)]
pub struct TXT(hickory_resolver::proto::rr::rdata::TXT);

impl TXT {
    /// Returns the raw character strings of this TXT record.
    pub fn txt_data(&self) -> &[Box<[u8]>] {
        &self.0.txt_data
    }
}

impl fmt::Display for TXT {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Deprecated IPv6 site-local anycast addresses still configured by windows.
///
/// Windows still configures these site-local addresses as soon even as an IPv6 loopback
/// interface is configured.  We do not want to use these DNS servers, the chances of them
/// being usable are almost always close to zero, while the chance of DNS configuration
/// **only** relying on these servers and not also being configured normally are also almost
/// zero.  The chance of the DNS resolver accidentally trying one of these and taking a
/// bunch of timeouts to figure out they're no good are on the other hand very high.
const WINDOWS_BAD_SITE_LOCAL_DNS_SERVERS: [IpAddr; 3] = [
    IpAddr::V6(Ipv6Addr::new(0xfec0, 0, 0, 0xffff, 0, 0, 0, 1)),
    IpAddr::V6(Ipv6Addr::new(0xfec0, 0, 0, 0xffff, 0, 0, 0, 2)),
    IpAddr::V6(Ipv6Addr::new(0xfec0, 0, 0, 0xffff, 0, 0, 0, 3)),
];

/// Helper enum to give a unified type to the iterators of [`DnsResolver::lookup_ipv4_ipv6`].
enum LookupIter<A, B> {
    Ipv4(A),
    Ipv6(B),
    Both(std::iter::Chain<A, B>),
}

impl<A: Iterator<Item = IpAddr>, B: Iterator<Item = IpAddr>> Iterator for LookupIter<A, B> {
    type Item = IpAddr;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            LookupIter::Ipv4(iter) => iter.next(),
            LookupIter::Ipv6(iter) => iter.next(),
            LookupIter::Both(iter) => iter.next(),
        }
    }
}

/// Staggers calls to the future F with the given delays.
///
/// The first call is performed immediately. The first call to succeed generates an Ok result
/// ignoring any previous error. If all calls fail, an error summarizing all errors is returned.
async fn stagger_call<T, F: Fn() -> Fut, Fut: Future<Output = Result<T>>>(
    f: F,
    delays_ms: &[u64],
) -> Result<T> {
    let mut calls = n0_future::FuturesUnorderedBounded::new(delays_ms.len() + 1);
    // NOTE: we add the 0 delay here to have a uniform set of futures. This is more performant than
    // using alternatives that allow futures of different types.
    for delay in std::iter::once(&0u64).chain(delays_ms) {
        let delay = Duration::from_millis(*delay);
        let fut = f();
        let staggered_fut = async move {
            time::sleep(delay).await;
            fut.await
        };
        calls.push(staggered_fut)
    }

    let mut errors = vec![];
    while let Some(call_result) = calls.next().await {
        match call_result {
            Ok(t) => return Ok(t),
            Err(e) => errors.push(e),
        }
    }

    bail!(
        "no calls succeed: [ {}]",
        errors.into_iter().fold(String::new(), |mut summary, e| {
            write!(summary, "{e} ").expect("infallible");
            summary
        })
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::atomic::AtomicUsize;

    use tracing_test::traced_test;

    use super::*;

    #[test]
    fn mobile_dns_uses_system_servers_and_falls_back_when_unavailable() {
        let (config, _) = usable_system_config(mobile_resolver_config(
            b"nameserver 192.0.2.8\nsearch local.test\n",
        ));
        assert_eq!(config.name_servers()[0].ip.to_string(), "192.0.2.8");
        assert_eq!(config.search().len(), 1);
        #[cfg(unix)]
        assert!(!config.name_servers()[0].trust_negative_responses);
        for system in [
            None,
            mobile_resolver_config(b""),
            mobile_resolver_config(b"nameserver fec0:0:0:ffff::1\n"),
        ] {
            let (config, _) = usable_system_config(system);
            assert!(config
                .name_servers()
                .iter()
                .any(|server| server.ip.to_string() == "8.8.8.8"));
        }
    }

    #[tokio::test]
    #[traced_test]
    async fn stagger_basic() {
        const CALL_RESULTS: &[Result<u8, u8>] = &[Err(2), Ok(3), Ok(5), Ok(7)];
        static DONE_CALL: AtomicUsize = AtomicUsize::new(0);
        let f = || {
            let r_pos = DONE_CALL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            async move {
                tracing::info!(r_pos, "call");
                CALL_RESULTS[r_pos].map_err(|e| anyhow::anyhow!("{e}"))
            }
        };

        let delays = [1000, 15];
        let result = stagger_call(f, &delays).await.unwrap();
        assert_eq!(result, 5)
    }
}
