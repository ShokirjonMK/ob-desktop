//! Process self-protection applied at start-up (owner requirement: logs and app data must not be readable/alterable by
//! other programs). Read-only for the rest of the system; it only restricts THIS process (and its dialog children).
//!
//! * `umask(077)`: every file/dir the app creates is private to the user
//! * `prctl(PR_SET_DUMPABLE, 0)`: no core dumps, `/proc/<pid>/{mem,maps,environ,...}` become root-owned, other processes of
//!   the same user cannot `ptrace` / `process_vm_readv` us (only root / CAP_SYS_PTRACE still can: not defendable on the
//!   owner's own machine, see the report)
//! * `setrlimit(RLIMIT_CORE, 0)`: no core files even if dumpable is turned back on
//! * `prctl(PR_SET_NO_NEW_PRIVS, 1)`: neither we nor the dialogs we start can gain privileges (setuid), required for seccomp
//! * seccomp filter: `ptrace`, `process_vm_readv`, `process_vm_writev` fail with EPERM for this process and its children
//!   (the app never needs them; zenity/kdialog/D-Bus/tray do not use them)
//! * [`Locked`]: `mlock`ed, zeroized-on-drop buffer for secrets that must exist in RAM (the TPM-sealed state key)
//!
//! Yama `ptrace_scope` is only reported (`ptrace_scope()`): 0 = classic (same-uid ptrace allowed; our DUMPABLE=0 still
//! blocks it), 1+ = restricted.
#![allow(unsafe_code)]

use zeroize::Zeroize;

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct Report {
    pub umask_077: bool,
    pub not_dumpable: bool,
    pub core_limit_zero: bool,
    pub no_new_privs: bool,
    pub seccomp: bool,
    /// /proc/sys/kernel/yama/ptrace_scope (None = Yama not present)
    pub ptrace_scope: Option<u8>,
}

fn prctl(op: libc::c_int, a: libc::c_ulong) -> bool {
    let z: libc::c_ulong = 0; // prctl is variadic: pass full-width unsigned longs
                              // SAFETY: integer arguments only, no memory is passed.
    unsafe { libc::prctl(op, a, z, z, z) == 0 }
}

pub fn set_umask() {
    // SAFETY: umask only changes the process file-mode creation mask.
    unsafe {
        libc::umask(0o077);
    }
}

pub fn no_core_dumps() -> bool {
    let r = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: valid pointer to an initialised rlimit for the duration of the call.
    unsafe { libc::setrlimit(libc::RLIMIT_CORE, &r) == 0 }
}

pub fn ptrace_scope() -> Option<u8> {
    std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope")
        .ok()?
        .trim()
        .parse()
        .ok()
}

// ---------------------------------------------------------------------------------------------- seccomp (classic BPF)

const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const BPF_LD_W_ABS: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
const BPF_JEQ_K: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
const BPF_RET_K: u16 = 0x06; // BPF_RET | BPF_K

#[cfg(target_arch = "x86_64")]
const ARCH: u32 = 0xc000_003e; // AUDIT_ARCH_X86_64
#[cfg(target_arch = "x86_64")]
const DENY: [u32; 3] = [101, 310, 311]; // ptrace, process_vm_readv, process_vm_writev
#[cfg(target_arch = "aarch64")]
const ARCH: u32 = 0xc000_00b7; // AUDIT_ARCH_AARCH64
#[cfg(target_arch = "aarch64")]
const DENY: [u32; 3] = [117, 270, 271];

fn stmt(code: u16, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}
fn jeq(k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter {
        code: BPF_JEQ_K,
        jt,
        jf,
        k,
    }
}

/// The filter program (exposed for the unit test).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub fn filter() -> Vec<libc::sock_filter> {
    let mut f = vec![
        stmt(BPF_LD_W_ABS, 4), // seccomp_data.arch
        jeq(ARCH, 1, 0),
        stmt(BPF_RET_K, SECCOMP_RET_ALLOW), // other ABI (e.g. x32): leave alone
        stmt(BPF_LD_W_ABS, 0),              // seccomp_data.nr
    ];
    for (i, nr) in DENY.iter().enumerate() {
        let left = (DENY.len() - i - 1) as u8;
        // match -> jump to the ERRNO return (after the remaining compares and the ALLOW)
        f.push(jeq(*nr, left + 1, 0));
    }
    f.push(stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
    f.push(stmt(BPF_RET_K, SECCOMP_RET_ERRNO | libc::EPERM as u32));
    f
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub fn install_seccomp() -> bool {
    let f = filter();
    let prog = libc::sock_fprog {
        len: f.len() as u16,
        filter: f.as_ptr() as *mut libc::sock_filter,
    };
    let z: libc::c_ulong = 0;
    // SAFETY: prog points to `f`, which outlives the call; the kernel copies the program.
    unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER as libc::c_ulong,
            &prog as *const libc::sock_fprog as libc::c_ulong,
            z,
            z,
        ) == 0
    }
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub fn install_seccomp() -> bool {
    false
}

/// Apply everything (call first thing in `main`, before threads are started so the seccomp filter covers all of them).
pub fn apply() -> Report {
    set_umask();
    let not_dumpable = prctl(libc::PR_SET_DUMPABLE, 0);
    let core_limit_zero = no_core_dumps();
    let no_new_privs = prctl(libc::PR_SET_NO_NEW_PRIVS, 1);
    let seccomp = no_new_privs && install_seccomp();
    Report {
        umask_077: true,
        not_dumpable,
        core_limit_zero,
        no_new_privs,
        seccomp,
        ptrace_scope: ptrace_scope(),
    }
}

/// The packaged binary is setgid `tss` (audit L-02: only this process may open /dev/tpmrm0). Helper programs we start
/// (`systemctl`, `xdg-mime`) must not inherit that group: the child switches back to the real gid before exec (no-op when the
/// binary is not setgid, e.g. tests). Re-executing ourselves keeps the group on purpose.
pub fn without_tss(cmd: &mut std::process::Command) -> &mut std::process::Command {
    use std::os::unix::process::CommandExt;
    // SAFETY: getgid/getegid take no arguments and cannot fail.
    let (rgid, egid) = unsafe { (libc::getgid(), libc::getegid()) };
    if rgid != egid {
        cmd.gid(rgid);
    }
    cmd
}

/// Audit L2: the packaged binary is setgid `tss`. Sub-commands that never touch the TPM (`status`, `lang`, `--version`,
/// `--url`, `policy-sync`, `reset` without `--unregister`, help) give the group up at once (real, effective and saved gid
/// all become the caller's gid), so a bug or a hostile argument there can never reach `/dev/tpmrm0`. No-op when the binary
/// is not setgid (tests, `cargo run`) or the call fails.
pub fn drop_tss_group() -> bool {
    // SAFETY: getgid/getegid take no arguments and cannot fail; setresgid only changes this process's gids.
    unsafe {
        let (rgid, egid) = (libc::getgid(), libc::getegid());
        if rgid == egid {
            return false;
        }
        libc::setresgid(rgid, rgid, rgid) == 0 && libc::getegid() == rgid
    }
}

// ---------------------------------------------------------------------------------------------- locked secret buffer

/// A small secret kept out of swap (`mlock`, best effort: RLIMIT_MEMLOCK may forbid it) and wiped on drop.
pub struct Locked<const N: usize> {
    buf: Box<[u8; N]>,
    locked: bool,
}

impl<const N: usize> Locked<N> {
    pub fn new(src: &[u8; N]) -> Self {
        let mut buf = Box::new([0u8; N]);
        // SAFETY: buf is a live heap allocation of N bytes.
        let locked = unsafe { libc::mlock(buf.as_ptr() as *const libc::c_void, N) == 0 };
        buf.copy_from_slice(src);
        Locked { buf, locked }
    }
    pub fn get(&self) -> &[u8; N] {
        &self.buf
    }
    pub fn is_locked(&self) -> bool {
        self.locked
    }
}

impl<const N: usize> Drop for Locked<N> {
    fn drop(&mut self) {
        self.buf.zeroize();
        if self.locked {
            // SAFETY: same allocation that was locked in `new`.
            unsafe {
                libc::munlock(self.buf.as_ptr() as *const libc::c_void, N);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_shape() {
        let f = filter();
        assert_eq!(f.len(), 4 + DENY.len() + 2);
        // every deny compare jumps exactly onto the final ERRNO return
        for (i, ins) in f[4..4 + DENY.len()].iter().enumerate() {
            assert_eq!(4 + i + 1 + ins.jt as usize, f.len() - 1);
        }
        assert_eq!(f[f.len() - 1].k, SECCOMP_RET_ERRNO | libc::EPERM as u32);
    }

    /// Applies the real filter in a CHILD process (seccomp is irreversible) and checks ptrace is refused there.
    #[test]
    fn seccomp_blocks_ptrace_in_child() {
        // SAFETY: fork in a test; the child only calls async-signal-safe functions and _exit.
        unsafe {
            let pid = libc::fork();
            if pid == 0 {
                let ok = libc::prctl(
                    libc::PR_SET_NO_NEW_PRIVS,
                    1 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                ) == 0
                    && install_seccomp();
                let r = libc::ptrace(
                    libc::PTRACE_TRACEME,
                    0,
                    std::ptr::null_mut::<libc::c_void>(),
                    std::ptr::null_mut::<libc::c_void>(),
                );
                let blocked = r == -1 && *libc::__errno_location() == libc::EPERM;
                libc::_exit(if ok && blocked { 0 } else { 1 });
            }
            let mut st = 0;
            libc::waitpid(pid, &mut st, 0);
            assert!(
                libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0,
                "child status {st}"
            );
        }
    }

    #[test]
    fn locked_buffer_roundtrip() {
        let l = Locked::new(&[7u8; 32]);
        assert_eq!(l.get(), &[7u8; 32]);
    }
}
