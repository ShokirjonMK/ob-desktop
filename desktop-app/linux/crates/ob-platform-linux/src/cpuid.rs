//! CPUID (x86_64 only): vendor, family/model/stepping, hypervisor bit (leaf 1 ECX[31]) and hypervisor vendor (leaf 0x40000000).
//! On other architectures every function returns `None` / `false`.

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CpuidInfo {
    pub vendor: String,
    pub family: u32,
    pub model: u32,
    pub stepping: u32,
    pub hypervisor_bit: bool,
    /// 12-char vendor of leaf 0x40000000 when the hypervisor bit is set ("KVMKVMKVM", "VMwareVMware", "Microsoft Hv", ...)
    pub hypervisor_vendor: Option<String>,
    /// leaf 1 EAX (signature) + EBX bits 31..24 masked out (APIC id differs per core): stable per CPU model
    pub signature: u32,
}

/// Effective family/model as the Intel/AMD manuals define them.
pub fn decode_signature(eax: u32) -> (u32, u32, u32) {
    let stepping = eax & 0xf;
    let base_model = (eax >> 4) & 0xf;
    let base_family = (eax >> 8) & 0xf;
    let ext_model = (eax >> 16) & 0xf;
    let ext_family = (eax >> 20) & 0xff;
    let family = if base_family == 0xf {
        base_family + ext_family
    } else {
        base_family
    };
    let model = if base_family == 0x6 || base_family == 0xf {
        (ext_model << 4) | base_model
    } else {
        base_model
    };
    (family, model, stepping)
}

fn regs_to_string(regs: &[u32]) -> String {
    let mut b = Vec::with_capacity(regs.len() * 4);
    for r in regs {
        b.extend_from_slice(&r.to_le_bytes());
    }
    String::from_utf8_lossy(&b)
        .trim_matches(char::from(0))
        .trim()
        .to_string()
}

#[cfg(target_arch = "x86_64")]
pub fn read() -> Option<CpuidInfo> {
    use std::arch::x86_64::__cpuid;
    // CPUID is available on every x86_64 CPU and only reads identification registers (safe intrinsic since Rust 1.87).
    let l0 = __cpuid(0);
    let vendor = regs_to_string(&[l0.ebx, l0.edx, l0.ecx]);
    let l1 = if l0.eax >= 1 {
        __cpuid(1)
    } else {
        return Some(CpuidInfo {
            vendor,
            ..Default::default()
        });
    };
    let (family, model, stepping) = decode_signature(l1.eax);
    let hypervisor_bit = (l1.ecx >> 31) & 1 == 1;
    let hypervisor_vendor = if hypervisor_bit {
        // leaf 0x40000000 is reserved for hypervisors; on bare metal it returns zeros/garbage but never faults
        let h = __cpuid(0x4000_0000);
        let s = regs_to_string(&[h.ebx, h.ecx, h.edx]);
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    } else {
        None
    };
    Some(CpuidInfo {
        vendor,
        family,
        model,
        stepping,
        hypervisor_bit,
        hypervisor_vendor,
        signature: l1.eax,
    })
}

#[cfg(not(target_arch = "x86_64"))]
pub fn read() -> Option<CpuidInfo> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_decoding_matches_manuals() {
        // Intel Core i7-12700 (Alder Lake): 0x00090672 -> family 6, model 0x97, stepping 2
        assert_eq!(decode_signature(0x0009_0672), (6, 0x97, 2));
        // AMD Ryzen 7 5800X (Zen 3): 0x00A20F10 -> family 0x19, model 0x21, stepping 0
        assert_eq!(decode_signature(0x00A2_0F10), (0x19, 0x21, 0));
        // old family 5 (Pentium): model not extended
        assert_eq!(decode_signature(0x0000_0543), (5, 4, 3));
    }

    #[test]
    fn register_strings() {
        // "GenuineIntel" = EBX "Genu", EDX "ineI", ECX "ntel"
        assert_eq!(
            regs_to_string(&[0x756e_6547, 0x4965_6e69, 0x6c65_746e]),
            "GenuineIntel"
        );
    }

    #[test]
    fn read_does_not_panic() {
        let _ = read();
    }
}
