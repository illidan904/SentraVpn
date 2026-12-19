#![cfg(target_os = "android")]

//! Android-only native `tun2socks` process spawner with reliable TUN FD inheritance.
//!
//! Why this exists:
//! On Android (especially Android 16 / SDK 36), `java.lang.ProcessBuilder.start()` invokes
//! libcore's `UNIXProcess`/`jspawnhelper` `closeDescriptors()` loop, which closes every open
//! file descriptor `>= 3` in the child process before `execve` — regardless of `FD_CLOEXEC`.
//! That causes `libtun2socks.so -d fd://<tunFd>` to fail immediately with:
//! `unix.SetNonblock(<fd>) failed: bad file descriptor`.
//!
//! This JNI bridge duplicates the active `VpnService` TUN descriptor via `fcntl(F_DUPFD, 3)`
//! (creating a fresh untagged descriptor with `FD_CLOEXEC == 0` so Android `fdsan` ownership on
//! the parent's `ParcelFileDescriptor` is untouched) and spawns `libtun2socks.so` via Rust's
//! `std::process::Command`, which preserves non-`CLOEXEC` descriptors across `execve`.

use jni::objects::{JObject, JString};
use jni::sys::{jint, jintArray, jsize};
use jni::JNIEnv;
use std::os::unix::io::IntoRawFd;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

const PROCESS_STILL_RUNNING: jint = i32::MIN;

fn make_int_array<'local>(env: &mut JNIEnv<'local>, values: &[jint]) -> jintArray {
    match env.new_int_array(values.len() as jsize) {
        Ok(arr) => {
            if env.set_int_array_region(&arr, 0, values).is_ok() {
                arr.into_raw()
            } else {
                std::ptr::null_mut()
            }
        }
        Err(_) => std::ptr::null_mut(),
    }
}

/// Spawns `libtun2socks.so` with an explicitly inherited non-`CLOEXEC` duplicate of `tun_fd`.
///
/// Returns a 7-element `IntArray`:
///   `[0]` pid (> 0 on success, -1 on failure)
///   `[1]` stdout pipe read FD (>= 0 or -1)
///   `[2]` stderr pipe read FD (>= 0 or -1)
///   `[3]` child_tun_fd passed via `-d fd://<child_tun_fd>`
///   `[4]` orig_fd_flags (`F_GETFD` on `tun_fd`, or -1)
///   `[5]` dup_fd_flags_after (`F_GETFD` on `child_tun_fd` after clearing `FD_CLOEXEC`, or -1)
///   `[6]` error_code (0 on success; POSIX errno or negative stage code on failure)
#[no_mangle]
pub extern "system" fn Java_com_sentra_connect_SentraVpnService_nativeSpawnTun2socks<'local>(
    mut env: JNIEnv<'local>,
    _this: JObject<'local>,
    binary_path: JString<'local>,
    work_dir: JString<'local>,
    tun_fd: jint,
    mixed_port: jint,
    mtu: jint,
    log_level: JString<'local>,
) -> jintArray {
    let bin_str: String = match env.get_string(&binary_path) {
        Ok(s) => s.into(),
        Err(_) => return make_int_array(&mut env, &[-1, -1, -1, -1, -1, -1, -10]),
    };
    let work_dir_str: String = match env.get_string(&work_dir) {
        Ok(s) => s.into(),
        Err(_) => String::new(),
    };
    let log_level_str: String = match env.get_string(&log_level) {
        Ok(s) => s.into(),
        Err(_) => "warn".to_string(),
    };

    if tun_fd < 0 {
        return make_int_array(&mut env, &[-1, -1, -1, -1, -1, -1, -11]);
    }

    let orig_flags = unsafe { libc::fcntl(tun_fd as libc::c_int, libc::F_GETFD) };
    if orig_flags < 0 {
        let err = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EBADF);
        return make_int_array(&mut env, &[-1, -1, -1, -1, -1, -1, err as jint]);
    }

    // F_DUPFD creates a brand-new untagged FD >= 3 with FD_CLOEXEC guaranteed cleared (0).
    let child_tun_fd =
        unsafe { libc::fcntl(tun_fd as libc::c_int, libc::F_DUPFD, 3 as libc::c_int) };
    if child_tun_fd < 0 {
        let err = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(-12);
        return make_int_array(&mut env, &[-1, -1, -1, -1, orig_flags as jint, -1, err as jint]);
    }

    // Belt-and-suspenders: explicitly clear FD_CLOEXEC and verify F_GETFD before spawn.
    let set_res = unsafe { libc::fcntl(child_tun_fd, libc::F_SETFD, 0 as libc::c_int) };
    let dup_flags_after = unsafe { libc::fcntl(child_tun_fd, libc::F_GETFD) };
    if set_res < 0 || dup_flags_after < 0 || (dup_flags_after & libc::FD_CLOEXEC) != 0 {
        let err = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(-13);
        unsafe {
            libc::close(child_tun_fd);
        }
        return make_int_array(
            &mut env,
            &[
                -1,
                -1,
                -1,
                child_tun_fd as jint,
                orig_flags as jint,
                dup_flags_after as jint,
                err as jint,
            ],
        );
    }

    let fd_arg = format!("fd://{}", child_tun_fd);
    let proxy_arg = format!("socks5://127.0.0.1:{}", mixed_port);
    let mtu_arg = mtu.to_string();

    let mut cmd = Command::new(&bin_str);
    cmd.args([
        "-d",
        &fd_arg,
        "-p",
        &proxy_arg,
        "--mtu",
        &mtu_arg,
        "--loglevel",
        &log_level_str,
    ]);
    if !work_dir_str.is_empty() {
        cmd.current_dir(&work_dir_str);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    // Async-signal-safe pre_exec hook: double-ensure FD_CLOEXEC is 0 on child_tun_fd
    // right before execve in the child process.
    unsafe {
        cmd.pre_exec(move || {
            if unsafe { libc::fcntl(child_tun_fd, libc::F_SETFD, 0 as libc::c_int) } < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    match cmd.spawn() {
        Ok(mut child) => {
            let pid = child.id() as jint;
            let stdout_fd = child
                .stdout
                .take()
                .map(|s| s.into_raw_fd() as jint)
                .unwrap_or(-1);
            let stderr_fd = child
                .stderr
                .take()
                .map(|s| s.into_raw_fd() as jint)
                .unwrap_or(-1);
            // Child process has completed execve and holds its own kernel reference to the TUN
            // open file description; close parent's temporary duplicate while parent retains
            // ParcelFileDescriptor ownership.
            unsafe {
                libc::close(child_tun_fd);
            }
            make_int_array(
                &mut env,
                &[
                    pid,
                    stdout_fd,
                    stderr_fd,
                    child_tun_fd as jint,
                    orig_flags as jint,
                    dup_flags_after as jint,
                    0,
                ],
            )
        }
        Err(spawn_err) => {
            let err = spawn_err.raw_os_error().unwrap_or(-14) as jint;
            unsafe {
                libc::close(child_tun_fd);
            }
            make_int_array(
                &mut env,
                &[
                    -1,
                    -1,
                    -1,
                    child_tun_fd as jint,
                    orig_flags as jint,
                    dup_flags_after as jint,
                    err,
                ],
            )
        }
    }
}

/// Returns `fcntl(fd, F_GETFD)` or `-1` if `fd` is invalid/closed.
#[no_mangle]
pub extern "system" fn Java_com_sentra_connect_SentraVpnService_nativeGetFdFlags<'local>(
    _env: JNIEnv<'local>,
    _this: JObject<'local>,
    fd: jint,
) -> jint {
    if fd < 0 {
        return -1;
    }
    unsafe { libc::fcntl(fd as libc::c_int, libc::F_GETFD) as jint }
}

/// Non-blocking liveness/exit check via `waitpid(pid, WNOHANG)`.
/// Returns `i32::MIN` if still running, exit code (`>= 0`) if exited normally,
/// `128 + signal` if killed by signal, or `-1` on error/already reaped.
#[no_mangle]
pub extern "system" fn Java_com_sentra_connect_SentraVpnService_nativePollProcessExit<'local>(
    _env: JNIEnv<'local>,
    _this: JObject<'local>,
    pid: jint,
) -> jint {
    if pid <= 0 {
        return -1;
    }
    let mut status: libc::c_int = 0;
    let res = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) };
    if res == 0 {
        return PROCESS_STILL_RUNNING;
    }
    if res < 0 {
        let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if err == libc::EINTR {
            return PROCESS_STILL_RUNNING;
        }
        return -1;
    }
    unsafe {
        if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status) as jint
        } else if libc::WIFSIGNALED(status) {
            128 + (libc::WTERMSIG(status) as jint)
        } else {
            -1
        }
    }
}

/// Terminates and reaps a natively spawned child process (`SIGTERM` -> brief wait -> `SIGKILL`).
#[no_mangle]
pub extern "system" fn Java_com_sentra_connect_SentraVpnService_nativeStopProcess<'local>(
    _env: JNIEnv<'local>,
    _this: JObject<'local>,
    pid: jint,
) -> jint {
    if pid <= 0 {
        return 0;
    }
    let c_pid = pid as libc::pid_t;
    let mut status: libc::c_int = 0;

    let pre = unsafe { libc::waitpid(c_pid, &mut status, libc::WNOHANG) };
    if pre > 0
        || (pre < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD))
    {
        return 0;
    }

    unsafe {
        libc::kill(c_pid, libc::SIGTERM);
    }
    for _ in 0..10 {
        let res = unsafe { libc::waitpid(c_pid, &mut status, libc::WNOHANG) };
        if res > 0 {
            return 0;
        }
        if res < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD) {
            return 0;
        }
        thread::sleep(Duration::from_millis(20));
    }

    unsafe {
        libc::kill(c_pid, libc::SIGKILL);
        let _ = libc::waitpid(c_pid, &mut status, 0);
    }
    0
}
