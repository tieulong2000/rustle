//! `rustle check`: validate a config (parse, policies, TLS material)
//! without opening a single listener.

use std::path::PathBuf;

use anyhow::Context;

use super::resolve_config;
use crate::config::Config;
use crate::policy::{ClientPolicy, DestPolicy};

#[derive(clap::Args)]
pub struct Args {
    /// Config file (default: the usual lookup)
    pub config: Option<PathBuf>,
}

pub fn run(args: Args) -> anyhow::Result<i32> {
    let path = resolve_config(args.config)?;
    let cfg = Config::load(&path).with_context(|| format!("loading {}", path.display()))?;
    DestPolicy::from_config(&cfg).context("[filter]")?;
    ClientPolicy::from_config(&cfg).context("[auth] allow_clients")?;
    let egress =
        crate::egress::Egress::from_config(&cfg.egress.bind_addr, &cfg.egress.bind_interface)
            .context("[egress]")?;
    // Per-listener egress entries must be literal IPs and align with the
    // listen list: fail here, not at the first connection.
    cfg.server.listen_addrs().context("[server] listen")?;
    let per_listener = cfg.server.listen_egress_addrs().context("[server] listen_egress")?;
    if !cfg.tls.listen.is_empty() {
        crate::tls::acceptor(&cfg.tls, false).context("[tls] certificate / key")?;
    }
    println!("ok: {}", path.display());
    println!("  listen   {}", cfg.server.listen);
    if !egress.is_default() {
        let mut v = Vec::new();
        if let Some(a) = egress.addr {
            v.push(a.to_string());
        }
        if let Some(i) = &egress.iface {
            v.push(format!("iface:{i}"));
        }
        println!("  egress   {}", v.join(" "));
    }
    if !per_listener.is_empty() {
        println!("  per-port egress   {} (aligned with listen)", per_listener.len());
    }
    if !cfg.tls.listen.is_empty() {
        println!("  tls      {}", cfg.tls.listen);
    }
    if !cfg.socks5.listen.is_empty() {
        println!("  socks5   {}", cfg.socks5.listen);
    }
    if cfg.auth.api_keys.is_empty() {
        println!("  warning  no api_keys: this is an open relay");
    } else {
        println!("  api keys {}", cfg.auth.api_keys.len());
    }
    Ok(0)
}
