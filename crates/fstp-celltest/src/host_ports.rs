//! Loopback ports for the end-to-end tests that stand up a whole host with
//! `fstp-admin`. A host takes one base port and fixed offsets above it, so
//! its ports cannot come from the kernel one by one.
//!
//! Linux gives outgoing connections a port from 32768 up
//! (`net.ipv4.ip_local_port_range`). A port in that range can be taken
//! between this module's check and the service's own bind, which failed CI
//! run 45570214861 on port 38456. So the base and every offset stay below
//! it.

use std::io;
use std::net::{Ipv4Addr, TcpListener};

/// The first port of the default Linux range for outgoing connections.
pub const FIRST_EPHEMERAL: u16 = 32_768;

/// The lowest base port.
const LOWEST_BASE: u16 = 20_000;

/// The offsets of a host without a restore drill: ten service ports, then
/// the public port.
const SERVICE_OFFSETS: std::ops::RangeInclusive<u16> = 0..=PUBLIC_OFFSET;

/// The offset of the public port.
const PUBLIC_OFFSET: u16 = 10;

/// The offsets of the two servers that `fstp-admin drill` starts, 100 above
/// the ports of the live clusters (`fstp_admin::drill::port`).
const DRILL_OFFSETS: std::ops::RangeInclusive<u16> = 106..=107;

/// How many bases are tried.
const ATTEMPTS: usize = 200;

/// The ports of one host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostPorts {
    /// The base port of the configuration file.
    pub base: u16,
    /// The public port.
    pub public: u16,
}

impl HostPorts {
    /// Every port a host on `base` may bind, its drill servers included.
    fn all(base: u16) -> impl Iterator<Item = u16> {
        SERVICE_OFFSETS
            .chain(DRILL_OFFSETS)
            .map(move |offset| base.saturating_add(offset))
    }

    /// A base whose ports are all free on loopback now.
    ///
    /// # Errors
    ///
    /// No random bytes, or no free base in [`ATTEMPTS`] tries.
    pub fn free() -> io::Result<HostPorts> {
        for _ in 0..ATTEMPTS {
            let random = fstp_crypto::random_array::<2>()
                .map_err(|e| io::Error::other(format!("no random bytes: {e:?}")))?;
            let base = base_from(u16::from_be_bytes(random));
            // All of them are held at once, so no two share a port.
            let held: io::Result<Vec<TcpListener>> = HostPorts::all(base)
                .map(|port| TcpListener::bind((Ipv4Addr::LOCALHOST, port)))
                .collect();
            if held.is_ok() {
                return Ok(HostPorts {
                    base,
                    public: base.saturating_add(PUBLIC_OFFSET),
                });
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "no free port range for a host",
        ))
    }
}

/// One above the highest base whose drill ports stay below
/// [`FIRST_EPHEMERAL`].
const END_OF_BASES: u16 = FIRST_EPHEMERAL - *DRILL_OFFSETS.end();

/// The base port for `random`, in `LOWEST_BASE..END_OF_BASES`.
fn base_from(random: u16) -> u16 {
    const BASES: u16 = END_OF_BASES - LOWEST_BASE;
    LOWEST_BASE.saturating_add(random.checked_rem(BASES).unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The failure of CI run 45570214861: no port of any host lies in the
    /// range that Linux gives to outgoing connections.
    #[test]
    fn every_port_of_every_base_is_below_the_ephemeral_range() {
        for random in 0..=u16::MAX {
            let base = base_from(random);
            for port in HostPorts::all(base) {
                assert!((20_000..32_768).contains(&port), "base {base}: port {port}");
            }
        }
    }

    #[test]
    fn the_bases_use_the_whole_range() {
        assert_eq!(base_from(0), 20_000);
        assert_eq!((0..=u16::MAX).map(base_from).max(), Some(32_660));
    }

    #[test]
    fn a_free_host_can_bind_each_port_and_names_its_public_port() {
        let ports = HostPorts::free().unwrap();
        assert_eq!(ports.public, ports.base + 10);
        let held: Vec<_> = HostPorts::all(ports.base)
            .map(|p| TcpListener::bind((Ipv4Addr::LOCALHOST, p)).unwrap())
            .collect();
        assert_eq!(held.len(), 13);
    }
}
