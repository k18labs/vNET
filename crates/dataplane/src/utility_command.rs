//! Spawn dataplane and overlay utilities with the original networking privileges.
use std::process::Command;

/// The helper enables this once, before serving requests or starting workers.
/// Clients and agents keep their existing execution environment.
#[cfg(target_os = "linux")]
pub fn restrict_helper_utilities() {
    linux::RESTRICT.store(true, std::sync::atomic::Ordering::Relaxed);
}

pub fn network_command(program: &str) -> Command {
    #[cfg(target_os = "linux")]
    if linux::RESTRICT.load(std::sync::atomic::Ordering::Relaxed) {
        use std::os::unix::process::CommandExt;

        let mut command = Command::new(program);
        // SAFETY: this utility-child hook performs only direct Linux system
        // calls on stack data, without allocation, locks or changing libc's
        // process-wide credential state in the multithreaded service.
        unsafe { command.pre_exec(linux::drop_transition_caps) };
        return command;
    }
    Command::new(program)
}

#[cfg(target_os = "linux")]
mod linux {
    use std::{io, sync::atomic::AtomicBool};

    pub(super) static RESTRICT: AtomicBool = AtomicBool::new(false);

    // linux/capability.h: KILL, SETGID, SETUID, SETPCAP, SYS_PTRACE.
    const TRANSITION_CAPS: [u32; 5] = [5, 6, 7, 8, 19];

    fn syscall_result(result: libc::c_long) -> io::Result<libc::c_long> {
        if result == -1 {
            Err(io::Error::last_os_error())
        } else {
            Ok(result)
        }
    }

    fn prctl(option: i32, arg: u32, arg2: u32) -> io::Result<libc::c_long> {
        syscall_result(unsafe { libc::syscall(libc::SYS_prctl, option, arg, arg2, 0, 0) })
    }

    pub(super) fn drop_transition_caps() -> io::Result<()> {
        // Drop bounding bits before surrendering effective CAP_SETPCAP.
        // Older service profiles may have no transition bits to drop.
        let mut mask = 0;
        for cap in TRANSITION_CAPS {
            if prctl(libc::PR_CAPBSET_READ, cap, 0)? != 0 {
                prctl(libc::PR_CAPBSET_DROP, cap, 0)?;
            }
            prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_LOWER as u32, cap)?;
            mask |= 1 << cap;
        }
        // Capability ABI v3 supplies two 32-bit words, each with effective,
        // permitted and inheritable sets. All five transition bits are low.
        let mut header = [0x2008_0522_u32, 0];
        let mut data = [[0_u32; 3]; 2];
        syscall_result(unsafe {
            libc::syscall(libc::SYS_capget, header.as_mut_ptr(), data.as_mut_ptr())
        })?;
        for word in &mut data[0] {
            *word &= !mask;
        }
        syscall_result(unsafe { libc::syscall(libc::SYS_capset, header.as_ptr(), data.as_ptr()) })?;
        Ok(())
    }
}
