use std::net::{IpAddr, Ipv6Addr};

/// The bits of an IPv6 address that name its network: one customer is usually given all the
/// addresses below them.
const IPV6_NETWORK_BITS: u32 = 64;

/// Where unauthenticated requests are counted for `address`: the address itself, or the
/// network of an IPv6 address, so that a caller cannot have a bucket for each of its addresses.
pub(super) fn source(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(address) => IpAddr::V6(Ipv6Addr::from_bits(address.to_bits() & network_mask())),
        v4 @ IpAddr::V4(_) => v4,
    }
}

fn network_mask() -> u128 {
    u128::MAX
        .checked_shl(u128::BITS.saturating_sub(IPV6_NETWORK_BITS))
        .unwrap_or(u128::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(address: &str) -> IpAddr {
        source(address.parse().unwrap())
    }

    #[test]
    fn ipv6_callers_are_counted_by_their_network() {
        assert_eq!(of("2001:db8:1:2:3:4:5:6"), of("2001:db8:1:2::1"));
        assert_ne!(of("2001:db8:1:2::1"), of("2001:db8:1:3::1"));
        assert_eq!(of("2001:db8:1:2:3:4:5:6").to_string(), "2001:db8:1:2::");
    }

    #[test]
    fn ipv4_callers_are_counted_by_their_address() {
        assert_eq!(of("192.0.2.7").to_string(), "192.0.2.7");
        assert_ne!(of("192.0.2.7"), of("192.0.2.8"));
        assert_eq!(of("::ffff:192.0.2.7"), of("192.0.2.7"));
    }
}
