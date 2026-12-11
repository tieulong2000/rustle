//! Outbound source binding (`[egress]`): pin every upstream socket —
//! HTTP, CONNECT, SOCKS5 TCP and the SOCKS5 UDP relay — to a chosen
//! source IP and/or a chosen network interface, instead of the kernel's
//! default egress. The binding is resolved once at startup (validated
//! up front so a typo fails at `rustle check` / startup, not at the
//! first connect); the hot path then only matches families and applies
//! one `bind` or `bind_device`.
//!
//! An interface wins over a source IP when both are set (it also fixes
//! routing, which a bare source IP does not). A bare IP keeps the
//! kernel's routing while forcing the source address.

use std::net::{IpAddr, SocketAddr};

use anyhow::{Context, Result};

/// The resolved, immutable egress binding every upstream socket applies.
#[derive(Debug, Clone, Default)]
pub struct Egress {
    /// Source IP to bind every upstream socket to (port 0: the kernel
    /// picks an ephemeral source port). `None` = no source-IP binding.
    pub addr: Option<IpAddr>,
    /// Interface to bind every upstream socket to (Linux
    /// `SO_BINDTODEVICE`). Wins over `addr` when both are set.
    pub iface: Option<String>,
}

impl Egress {
    /// Parses and validates the `[egress]` config. A missing or empty
    /// `bind_addr` is not an error (default egress); a set one must
    /// parse as an IP. A set `bind_interface` must name an interface
    /// that exists (Linux: present under `/sys/class/net`; other
    /// platforms: accepted, checked lazily at bind time).
    pub fn from_config(bind_addr: &str, bind_interface: &str) -> Result<Egress> {
        let addr = if bind_addr.trim().is_empty() {
            None
        } else {
            let ip: IpAddr = bind_addr.trim().parse().with_context(|| {
                format!(
                    "egress.bind_addr `{}` is not an IP address",
                    bind_addr.trim()
                )
            })?;
            Some(ip)
        };
        let iface = if bind_interface.trim().is_empty() {
            None
        } else {
            let name = bind_interface.trim().to_string();
            #[cfg(target_os = "linux")]
            {
                std::fs::read_dir("/sys/class/net")
                    .with_context(|| "reading /sys/class/net (interface check)")?
                    .filter_map(|e| e.ok())
                    .any(|e| e.file_name().to_string_lossy() == name)
                    .then_some(())
                    .with_context(|| {
                        format!("egress.bind_interface `{name}` not found under /sys/class/net")
                    })?;
            }
            #[cfg(not(target_os = "linux"))]
            let _ = &name;
            Some(name)
        };
        Ok(Egress { addr, iface })
    }

    /// True when neither field is set: the default kernel egress.
    pub fn is_default(&self) -> bool {
        self.addr.is_none() && self.iface.is_none()
    }

    /// Opens an outbound TCP connection to `addr` with the binding
    /// applied. An interface (`SO_BINDTODEVICE`, which also fixes routing)
    /// or a source IP (`bind` to `ip:0`); an address whose family differs
    /// from `addr`'s is skipped silently. Unset, the kernel's own egress
    /// is used — what `TcpStream::connect` does.
    pub(crate) async fn connect(&self, addr: SocketAddr) -> std::io::Result<tokio::net::TcpStream> {
        let sock = match addr {
            SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4(),
            SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6(),
        }?;
        if let Some(name) = &self.iface {
            // SO_BINDTODEVICE (and tokio's `bind_device`) is Linux-only;
            // off Linux the interface is ignored like other off-Linux fast
            // paths, the source IP still applies.
            #[cfg(target_os = "linux")]
            sock.bind_device(Some(name.as_bytes()))?;
            #[cfg(not(target_os = "linux"))]
            {
                tracing::warn!(
                    "egress.bind_interface is Linux-only; `{name}` ignored on this platform"
                );
            }
        } else if let Some(ip) = self.addr {
            // A source whose family differs from the target's cannot bind;
            // skip it (the caller already routed to the right family).
            match (ip, addr) {
                (IpAddr::V4(_), SocketAddr::V4(_)) | (IpAddr::V6(_), SocketAddr::V6(_)) => {}
                _ => return sock.connect(addr).await,
            }
            sock.bind(SocketAddr::new(ip, 0))?;
        }
        sock.connect(addr).await
    }

    /// Bind an already-created socket's file descriptor to the configured
    /// interface (`SO_BINDTODEVICE`, which also fixes its routing). Used by
    /// the SOCKS5 UDP relay, whose socket is a `UdpSocket` (not a `TcpSocket`
    /// the `connect` path covers). A source IP is applied by the caller at
    /// bind time. No interface: a no-op.
    pub(crate) fn bind_fd_to_interface(&self, fd: std::os::unix::io::RawFd) -> std::io::Result<()> {
        let Some(name) = &self.iface else {
            return Ok(());
        };
        #[cfg(target_os = "linux")]
        {
            let nul = name.bytes().chain(std::iter::once(0)).collect::<Vec<u8>>();
            // SAFETY: `nul` is a NUL-terminated C string that outlives the
            // setsockopt call; `fd` is a valid, owned socket descriptor.
            let ok = unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_BINDTODEVICE,
                    nul.as_ptr() as *const libc::c_void,
                    nul.len() as libc::socklen_t,
                )
            };
            if ok != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = fd;
            tracing::warn!(
                "egress.bind_interface is Linux-only; `{name}` ignored on this platform"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr, TcpListener};

    #[test]
    fn default_is_empty() {
        let e = Egress::from_config("", "").unwrap();
        assert!(e.is_default());
        assert!(e.addr.is_none());
        assert!(e.iface.is_none());
    }

    #[test]
    fn addr_parses() {
        let e = Egress::from_config("171.244.52.4", "").unwrap();
        assert_eq!(e.addr, Some(IpAddr::from([171, 244, 52, 4])));
        assert!(e.iface.is_none());
    }

    #[test]
    fn bad_addr_rejected() {
        assert!(Egress::from_config("not-an-ip", "").is_err());
        assert!(Egress::from_config("300.1.2.3", "").is_err());
    }

    #[tokio::test]
    async fn family_mismatch_is_skipped_not_failed() {
        // A v4 source on a v6 target: skipped silently, still connects.
        let e = Egress::from_config("171.244.52.4", "").unwrap();
        let ln6 = TcpListener::bind("[::1]:0").unwrap();
        let s = e.connect(ln6.local_addr().unwrap()).await;
        assert!(s.is_ok());
        // A matching v4 family binds the source: local_addr shows it.
        let e = Egress::from_config("127.0.0.1", "").unwrap();
        let ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = ln.local_addr().unwrap().port();
        let s = e
            .connect(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))
            .await
            .unwrap();
        assert_eq!(
            s.local_addr().unwrap().ip(),
            IpAddr::from(Ipv4Addr::LOCALHOST)
        );
    }
}
