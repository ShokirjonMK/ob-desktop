//! Interface addresses through getifaddrs(3) (read-only). Only (interface, ip, prefix) leaves this module;
//! the inventory later drops everything that is not an internal address (07 C.2).
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IfAddr {
    pub iface: String,
    pub ip: IpAddr,
    pub prefix: u8,
}

fn prefix_len(mask: &[u8]) -> u8 {
    mask.iter().map(|b| b.count_ones() as u8).sum()
}

pub fn list() -> Vec<IfAddr> {
    let mut out = Vec::new();
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs allocates a linked list we own until freeifaddrs; we only read it.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return out;
    }
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: `cur` is a valid node of the list returned by getifaddrs.
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        if ifa.ifa_addr.is_null() || ifa.ifa_name.is_null() {
            continue;
        }
        // SAFETY: ifa_name is a NUL-terminated C string owned by the list.
        let name = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) }
            .to_string_lossy()
            .into_owned();
        // SAFETY: sa_family is valid for every sockaddr.
        let fam = unsafe { (*ifa.ifa_addr).sa_family } as i32;
        match fam {
            libc::AF_INET => {
                // SAFETY: family AF_INET => the address is a sockaddr_in (same for the netmask when present).
                let a = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                let ip = Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr));
                let prefix = if ifa.ifa_netmask.is_null() {
                    32
                } else {
                    let m = unsafe { &*(ifa.ifa_netmask as *const libc::sockaddr_in) };
                    prefix_len(&m.sin_addr.s_addr.to_ne_bytes())
                };
                out.push(IfAddr {
                    iface: name,
                    ip: IpAddr::V4(ip),
                    prefix,
                });
            }
            libc::AF_INET6 => {
                // SAFETY: family AF_INET6 => sockaddr_in6.
                let a = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                let ip = Ipv6Addr::from(a.sin6_addr.s6_addr);
                let prefix = if ifa.ifa_netmask.is_null() {
                    128
                } else {
                    let m = unsafe { &*(ifa.ifa_netmask as *const libc::sockaddr_in6) };
                    prefix_len(&m.sin6_addr.s6_addr)
                };
                out.push(IfAddr {
                    iface: name,
                    ip: IpAddr::V6(ip),
                    prefix,
                });
            }
            _ => {}
        }
    }
    // SAFETY: frees the list allocated above exactly once.
    unsafe { libc::freeifaddrs(head) };
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_from_mask() {
        assert_eq!(prefix_len(&[255, 255, 255, 0]), 24);
        assert_eq!(prefix_len(&[255, 255, 240, 0]), 20);
        assert_eq!(prefix_len(&[0xff; 8]), 64);
    }

    #[test]
    fn list_has_loopback() {
        let l = list();
        assert!(l.iter().any(|a| a.ip.is_loopback()), "{l:?}");
    }
}
