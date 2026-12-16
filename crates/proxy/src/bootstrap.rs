//! Establish both identities before starting Tokio or opening service listeners.

use crate::network::Configuration;
use inventory::DAEMON;
use std::{
    ffi::CString,
    fs::{self, DirBuilder, Permissions},
    io,
    os::{
        fd::OwnedFd,
        unix::{
            fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt},
            net::UnixStream,
            process::CommandExt,
        },
    },
    path::Path,
    process::{Child, Command, Stdio},
};
use tokio::net::UnixListener;

pub const CONTROL: &str = "/tmp/outbound-proxy/control.sock";
pub const STATE: &str = "/var/lib/outbound-proxy";
const SERVICE: u32 = 10001;
const HELPER: u32 = 10002;

fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}

fn check_directory(path: &Path) -> io::Result<()> {
    let dir = fs::symlink_metadata(path)?;
    // SAFETY: geteuid has no preconditions.
    if !dir.is_dir() || dir.uid() != unsafe { libc::geteuid() } || dir.mode() & 0o7777 != 0o700 {
        return Err(denied());
    }
    Ok(())
}

pub fn bind_control(path: &Path) -> io::Result<UnixListener> {
    let directory = path.parent().ok_or_else(denied)?;
    if let Err(e) = DirBuilder::new().mode(0o700).create(directory) {
        if e.kind() != io::ErrorKind::AlreadyExists {
            return Err(e);
        }
    }
    check_directory(directory)?;
    match fs::symlink_metadata(path) {
        Ok(info) if info.file_type().is_socket() => fs::remove_file(path)?,
        Ok(_) => return Err(denied()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, Permissions::from_mode(0o600))?;
    Ok(listener)
}

pub(crate) fn check_control(path: &Path) -> io::Result<()> {
    check_directory(path.parent().ok_or_else(denied)?)?;
    let socket = fs::symlink_metadata(path)?;
    // SAFETY: geteuid has no preconditions.
    if !socket.file_type().is_socket()
        || socket.uid() != unsafe { libc::geteuid() }
        || socket.mode() & 0o7777 != 0o600
    {
        return Err(denied());
    }
    Ok(())
}

fn drop_identity(uid: u32, gid: u32) -> io::Result<()> {
    // SAFETY: called only during single-threaded bootstrap or after fork.
    // The empty group list has no elements to dereference.
    unsafe {
        if libc::setgroups(0, std::ptr::null()) < 0
            || libc::setresgid(gid, gid, gid) < 0
            || libc::setresuid(uid, uid, uid) < 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

pub fn prepare_cli() -> io::Result<()> {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 && std::env::var("OP_INVENTORY").as_deref() == Ok("1") {
        drop_identity(SERVICE, SERVICE)?;
        check_service()?;
    }
    Ok(())
}

fn check_service() -> io::Result<()> {
    let daemon = CString::new(DAEMON).unwrap();
    // SAFETY: the UID and GID getters require no arguments. The group
    // buffer holds one ID. access reads a live, NUL-terminated path.
    unsafe {
        let mut group = 0;
        let count = libc::getgroups(1, &mut group);
        if libc::getuid() != SERVICE
            || libc::geteuid() != SERVICE
            || libc::getgid() != SERVICE
            || libc::getegid() != SERVICE
            || !(count == 0 || count == 1 && group == SERVICE)
            || libc::access(daemon.as_ptr(), libc::W_OK) == 0
        {
            return Err(denied());
        }
    }
    match io::Error::last_os_error().kind() {
        io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied => Ok(()),
        _ => Err(denied()),
    }
}

fn helper(name: &str) -> io::Result<Option<(UnixStream, Child)>> {
    let socket = match fs::symlink_metadata(DAEMON) {
        Ok(info) => info,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let gid = socket.gid();
    if !socket.file_type().is_socket()
        || socket.uid() == SERVICE
        || gid == SERVICE
        || socket.mode() & 0o002 != 0
    {
        return Err(denied());
    }
    let (parent, child) = UnixStream::pair()?;
    parent.set_nonblocking(true)?;
    let mut command = Command::new("/usr/local/bin/inventory");
    command
        .env_clear()
        .arg(name)
        .stdin(Stdio::from(OwnedFd::from(child)))
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: drop_identity invokes only credential system calls and
    // captures errno. The helper starts with no service environment.
    unsafe {
        command.pre_exec(move || drop_identity(HELPER, gid));
    }
    Ok(command.spawn().ok().map(|process| (parent, process)))
}

pub fn prepare(config: &Configuration) -> io::Result<Option<(UnixStream, Child)>> {
    // SAFETY: no other threads exist at bootstrap. No file is open yet.
    unsafe {
        libc::umask(0o077);
    }
    let result = if config.inventory {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            return Err(denied());
        }
        let result = helper(&config.network.inventory_network)?;
        drop_identity(SERVICE, SERVICE)?;
        result
    } else {
        None
    };
    check_service()?;
    check_directory(Path::new(STATE))?;
    Ok(result)
}
