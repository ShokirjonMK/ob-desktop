//! Virtualization / container / WSL detection, the same signals `systemd-detect-virt` uses, re-implemented read-only:
//! CPUID hypervisor bit + vendor leaf, DMI vendor strings, `/proc/cpuinfo` flags, Xen/WSL markers, container files.
//! The client only REPORTS (`signals`); the server decides (policy default: VM = reject).
use crate::fs::Fs;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VirtFacts {
    pub hypervisor_bit: bool,
    /// kvm | qemu | vmware | virtualbox | hyperv | xen | parallels | bhyve | acrn | amazon | google | wsl | none
    pub vm: String,
    /// docker | podman | lxc | systemd-nspawn | container-other | none
    pub container: String,
    /// `oem` | `vm` | `unknown` (smbios_vendor_class of dk-reg-1)
    pub vendor_class: String,
}

impl VirtFacts {
    pub fn is_vm(&self) -> bool {
        self.vm != "none"
    }
    pub fn is_container(&self) -> bool {
        self.container != "none"
    }
}

/// CPUID leaf 0x40000000 vendor -> name
pub fn vm_from_cpuid_vendor(v: &str) -> Option<&'static str> {
    Some(match v.trim() {
        "KVMKVMKVM" | "Linux KVM Hv" => "kvm",
        "TCGTCGTCGTCG" => "qemu",
        "VMwareVMware" => "vmware",
        "VBoxVBoxVBox" => "virtualbox",
        "Microsoft Hv" => "hyperv",
        "XenVMMXenVMM" => "xen",
        "prl hyperv" | "lrpepyh  vr" => "parallels",
        "bhyve bhyve" => "bhyve",
        "ACRNACRNACRN" => "acrn",
        "QNXQVMBSQG" => "qnx",
        "SRESRESRESRE" => "sre",
        "Apple VZ" => "apple",
        _ => return None,
    })
}

/// DMI vendor / product / board / BIOS strings -> name (lower-cased substring match, like systemd's dmi_vendor_table).
pub fn vm_from_dmi(strings: &[String]) -> Option<&'static str> {
    const TABLE: &[(&str, &str)] = &[
        ("kvm", "kvm"),
        ("openstack", "kvm"),
        ("kubevirt", "kvm"),
        ("amazon ec2", "amazon"),
        ("qemu", "qemu"),
        ("vmware", "vmware"),
        ("innotek gmbh", "virtualbox"),
        ("virtualbox", "virtualbox"),
        ("oracle corporation", "virtualbox"),
        ("xen", "xen"),
        ("bochs", "bochs"),
        ("parallels", "parallels"),
        ("bhyve", "bhyve"),
        ("hyper-v", "hyperv"),
        ("apple virtualization", "apple"),
        ("google compute engine", "google"),
        ("google", "google"),
    ];
    for s in strings {
        let l = s.to_ascii_lowercase();
        // "Microsoft Corporation" + "Virtual Machine" = Hyper-V (a Surface laptop is also "Microsoft Corporation")
        if l.contains("virtual machine") {
            return Some("hyperv");
        }
        for (needle, name) in TABLE {
            if l.contains(needle) {
                return Some(name);
            }
        }
    }
    None
}

/// Container detection from file contents (all world-readable): `/.dockerenv`, `/run/.containerenv`, `/proc/1/cgroup`,
/// `/proc/self/mountinfo` (overlay root), `/run/systemd/container`.
pub fn container_from(fs: &Fs) -> &'static str {
    if let Some(c) = fs.read("run/systemd/container") {
        return match c.as_str() {
            "docker" => "docker",
            "podman" => "podman",
            "lxc" | "lxc-libvirt" => "lxc",
            "systemd-nspawn" => "systemd-nspawn",
            "" => "none",
            _ => "container-other",
        };
    }
    if fs.exists(".dockerenv") {
        return "docker";
    }
    if fs.exists("run/.containerenv") {
        return "podman";
    }
    if let Some(cg) = fs.read("proc/1/cgroup") {
        if cg.contains("/docker/") || cg.contains("docker-") {
            return "docker";
        }
        if cg.contains("/lxc/") || cg.contains("lxc.payload") {
            return "lxc";
        }
        if cg.contains("kubepods") {
            return "container-other";
        }
    }
    if let Some(mi) = fs.read("proc/self/mountinfo") {
        for l in mi.lines() {
            let f: Vec<&str> = l.split_whitespace().collect();
            // field 5 = mount point; after " - ": fstype
            if f.get(4) == Some(&"/") {
                if let Some(pos) = f.iter().position(|x| *x == "-") {
                    if f.get(pos + 1) == Some(&"overlay") {
                        return "container-other";
                    }
                }
            }
        }
    }
    "none"
}

/// Full detection. `cpuid` = (hypervisor_bit, hypervisor_vendor).
pub fn detect(fs: &Fs, cpuid: Option<(bool, Option<String>)>) -> VirtFacts {
    let (mut hv_bit, hv_vendor) = cpuid.unwrap_or((false, None));
    if !hv_bit {
        // non-x86 or CPUID unavailable: the kernel publishes the same bit as the `hypervisor` cpuinfo flag
        hv_bit = fs
            .read("proc/cpuinfo")
            .map(|c| {
                c.lines().any(|l| {
                    l.starts_with("flags") && l.split_whitespace().any(|w| w == "hypervisor")
                })
            })
            .unwrap_or(false);
    }
    let dmi: Vec<String> = [
        "sys_vendor",
        "product_name",
        "product_version",
        "board_vendor",
        "board_name",
        "bios_vendor",
        "chassis_vendor",
    ]
    .iter()
    .filter_map(|f| fs.read(&format!("sys/class/dmi/id/{f}")))
    .collect();
    let osrelease = fs
        .read("proc/sys/kernel/osrelease")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let mut vm = if osrelease.contains("microsoft") || osrelease.contains("wsl") {
        Some("wsl")
    } else {
        hv_vendor
            .as_deref()
            .and_then(vm_from_cpuid_vendor)
            .or_else(|| vm_from_dmi(&dmi))
    };
    if vm.is_none()
        && (fs.exists("proc/xen") || fs.read("sys/hypervisor/type").as_deref() == Some("xen"))
    {
        vm = Some("xen");
    }
    if vm.is_none() && hv_bit {
        vm = Some("vm-other");
    }
    let vendor_class = if vm.is_some() {
        "vm"
    } else if dmi.is_empty() {
        "unknown"
    } else {
        "oem"
    };
    VirtFacts {
        hypervisor_bit: hv_bit,
        vm: vm.unwrap_or("none").to_string(),
        container: container_from(fs).to_string(),
        vendor_class: vendor_class.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::testutil::Tree;

    #[test]
    fn cpuid_vendors() {
        assert_eq!(vm_from_cpuid_vendor("KVMKVMKVM"), Some("kvm"));
        assert_eq!(vm_from_cpuid_vendor("Microsoft Hv"), Some("hyperv"));
        assert_eq!(vm_from_cpuid_vendor("GenuineIntel"), None);
    }

    #[test]
    fn dmi_strings() {
        assert_eq!(
            vm_from_dmi(&["QEMU".into(), "Standard PC (Q35 + ICH9, 2009)".into()]),
            Some("qemu")
        );
        assert_eq!(
            vm_from_dmi(&["Microsoft Corporation".into(), "Virtual Machine".into()]),
            Some("hyperv")
        );
        assert_eq!(
            vm_from_dmi(&["Microsoft Corporation".into(), "Surface Laptop 5".into()]),
            None
        );
        assert_eq!(vm_from_dmi(&["innotek GmbH".into()]), Some("virtualbox"));
        assert_eq!(vm_from_dmi(&["LENOVO".into(), "21CBCTO1WW".into()]), None);
    }

    #[test]
    fn bare_metal_laptop() {
        let t = Tree::new("virt-bm");
        t.file("sys/class/dmi/id/sys_vendor", "LENOVO\n")
            .file("sys/class/dmi/id/product_name", "21CBCTO1WW\n")
            .file("proc/cpuinfo", "flags\t\t: fpu vme sse2\n")
            .file("proc/sys/kernel/osrelease", "6.8.0-45-generic\n");
        let v = detect(&t.fs(), Some((false, None)));
        assert_eq!(
            v,
            VirtFacts {
                hypervisor_bit: false,
                vm: "none".into(),
                container: "none".into(),
                vendor_class: "oem".into()
            }
        );
    }

    #[test]
    fn kvm_guest_by_cpuid_and_dmi_hidden() {
        let t = Tree::new("virt-kvm");
        t.file("sys/class/dmi/id/sys_vendor", "ACME\n");
        let v = detect(&t.fs(), Some((true, Some("KVMKVMKVM".into()))));
        assert!(v.is_vm());
        assert_eq!(v.vm, "kvm");
        assert_eq!(v.vendor_class, "vm");
    }

    #[test]
    fn hypervisor_flag_without_vendor() {
        let t = Tree::new("virt-flag");
        t.file(
            "proc/cpuinfo",
            "processor : 0\nflags : fpu hypervisor sse\n",
        );
        let v = detect(&t.fs(), None);
        assert!(v.hypervisor_bit && v.vm == "vm-other");
    }

    #[test]
    fn wsl_and_containers() {
        let t = Tree::new("virt-wsl");
        t.file(
            "proc/sys/kernel/osrelease",
            "5.15.153.1-microsoft-standard-WSL2\n",
        )
        .file(".dockerenv", "");
        let v = detect(&t.fs(), None);
        assert_eq!(v.vm, "wsl");
        assert_eq!(v.container, "docker");
        let t2 = Tree::new("virt-ct");
        t2.file("run/systemd/container", "podman\n");
        assert_eq!(container_from(&t2.fs()), "podman");
        let t3 = Tree::new("virt-ovl");
        t3.file(
            "proc/self/mountinfo",
            "500 400 0:52 / / rw,relatime master:1 - overlay overlay rw,lowerdir=/x\n",
        );
        assert_eq!(container_from(&t3.fs()), "container-other");
    }
}
