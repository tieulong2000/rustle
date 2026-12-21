//! Reloadable configuration: the immutable snapshot shards run on, and the
//! reload that replaces it.

use std::sync::Arc;

use anyhow::Context;

use super::Shared;
use crate::auth::Authenticator;
use crate::config::Config;
use crate::dns::DnsCache;
use crate::policy::{AuthLimiter, ClientPolicy, DestPolicy};

/// The config-derived state `reload` replaces, as one immutable snapshot.
/// Connections hold the snapshot they were accepted under until they end.
pub(super) struct Live {
    pub(super) cfg: Arc<Config>,
    pub(super) auth: Arc<Authenticator>,
    pub(super) dns: Arc<DnsCache>,
    pub(super) egress: Arc<crate::egress::Egress>,
    /// One egress binding per plain listen address, position-aligned with
    /// `cfg.server.listen_addrs()`. An empty `listen_egress` entry falls
    /// back to the global `[egress]` binding.
    pub(super) plain_egress: Vec<Arc<crate::egress::Egress>>,
    pub(super) dest: Arc<DestPolicy>,
    pub(super) clients: Arc<ClientPolicy>,
    pub(super) limiter: Arc<AuthLimiter>,
    /// HTTPS proxy listener's acceptor (None = plain only).
    pub(super) tls: Option<tokio_rustls::TlsAcceptor>,
}

impl Live {
    /// Builds a snapshot, validating everything a config can get wrong
    /// (policies, TLS material). The DNS cache and the ban list survive a
    /// reload when their settings did not change.
    pub(super) fn build(cfg: Arc<Config>, prev: Option<&Live>, ktls: bool) -> anyhow::Result<Live> {
        let keep = |same: fn(&Config, &Config) -> bool| prev.filter(|p| same(&p.cfg, &cfg));
        let dns =
            match keep(|a, b| a.dns.ttl == b.dns.ttl && a.dns.max_entries == b.dns.max_entries) {
                Some(p) => p.dns.clone(),
                None => Arc::new(DnsCache::new(cfg.dns.ttl, cfg.dns.max_entries)),
            };
        let limiter = match keep(|a, b| {
            a.auth.max_failures == b.auth.max_failures
                && a.auth.failure_window == b.auth.failure_window
                && a.auth.ban_duration == b.auth.ban_duration
        }) {
            Some(p) => p.limiter.clone(),
            None => Arc::new(AuthLimiter::new(
                cfg.auth.max_failures,
                cfg.auth.failure_window,
                cfg.auth.ban_duration,
            )),
        };
        let tls = if cfg.tls.listen.is_empty() {
            None
        } else {
            Some(crate::tls::acceptor(&cfg.tls, ktls)?)
        };
        // Validated on every build (a bad bind_addr / interface keeps the
        // running snapshot); the parsed binding is kept across reloads
        // when it did not change.
        let egress = match keep(|a, b| {
            a.egress.bind_addr == b.egress.bind_addr
                && a.egress.bind_interface == b.egress.bind_interface
        }) {
            Some(p) => p.egress.clone(),
            None => Arc::new(crate::egress::Egress::from_config(
                &cfg.egress.bind_addr,
                &cfg.egress.bind_interface,
            )?),
        };
        // Per-listener egress: one binding per plain listen address.
        // The per-listener list and the listen list are both restart-only,
        // so they only change on restart, never on reload.
        let listen_addrs = cfg.server.listen_addrs()?;
        let per_listener = cfg.server.listen_egress_addrs()?;
        let plain_egress: Vec<Arc<crate::egress::Egress>> = listen_addrs
            .iter()
            .enumerate()
            .map(|(i, _)| match per_listener.get(i).copied().flatten() {
                Some(ip) => Arc::new(crate::egress::Egress { addr: Some(ip), iface: None }),
                None => egress.clone(),
            })
            .collect();
        Ok(Live {
            auth: Arc::new(Authenticator::new(&cfg.auth.api_keys)),
            dest: Arc::new(DestPolicy::from_config(&cfg)?),
            clients: Arc::new(ClientPolicy::from_config(&cfg)?),
            dns,
            egress: egress.clone(),
            plain_egress,
            limiter,
            tls,
            cfg,
        })
    }
}

/// Settings only a restart can apply (listeners, threads, pools, the log
/// writer). `reload` keeps the running value and reports them.
fn restart_required(old: &Config, new: &Config) -> Vec<&'static str> {
    let mut v = Vec::new();
    macro_rules! keys {
        ($($a:ident.$b:ident),* $(,)?) => {$(
            if format!("{:?}", old.$a.$b) != format!("{:?}", new.$a.$b) {
                v.push(concat!(stringify!($a), ".", stringify!($b)));
            }
        )*};
    }
    keys!(
        server.listen,
        server.listen_egress,
        server.pin_cores,
        server.admin_listen,
        server.socket_buffer_bytes,
        server.control_socket,
        tls.listen,
        tls.ktls,
        socks5.listen,
        http.upstream_keepalive,
        http.max_idle_per_origin,
        log.access,
        log.output,
        log.file,
        log.target,
    );
    v
}

/// `new` with the restart-only settings of `old`: what actually runs.
fn effective(old: &Config, mut new: Config) -> Config {
    new.server = old.server.clone();
    new.socks5 = old.socks5.clone();
    new.log = old.log.clone();
    new.tls.listen = old.tls.listen.clone();
    new.tls.ktls = old.tls.ktls;
    new.http.upstream_keepalive = old.http.upstream_keepalive;
    new.http.max_idle_per_origin = old.http.max_idle_per_origin;
    new
}

/// Outcome of a successful reload.
#[derive(Debug, Default)]
pub struct Reloaded {
    /// Changed settings that need a restart (still running with the old value).
    pub restart_required: Vec<&'static str>,
}

impl std::fmt::Display for Reloaded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "reloaded")?;
        if !self.restart_required.is_empty() {
            write!(
                f,
                "; restart required for: {}",
                self.restart_required.join(", ")
            )?;
        }
        Ok(())
    }
}

impl Shared {
    /// Validates `new`, then publishes it: shards pick it up for the
    /// connections they accept from then on. On error nothing changes.
    fn reload(&self, new: Config) -> anyhow::Result<Reloaded> {
        let _one_at_a_time = self.reload_lock.lock().unwrap();
        let prev = self.live.borrow().clone();
        let restart_required = restart_required(&prev.cfg, &new);
        let cfg = Arc::new(effective(&prev.cfg, new));
        let live = Live::build(cfg, Some(&prev), self.ktls)?;
        self.live.send_replace(Arc::new(live));
        Ok(Reloaded { restart_required })
    }
}

pub(super) fn reload_from_file(shared: &Shared) -> anyhow::Result<Reloaded> {
    let path = shared
        .config_path
        .as_deref()
        .context("no config file to reload (started without one)")?;
    let cfg = Config::load(path).with_context(|| format!("loading config {}", path.display()))?;
    shared.reload(cfg)
}
