use std::{
    io,
    os::{fd::AsFd, unix::net::UnixStream},
    path::Path,
    process::ExitCode,
};

fn run() -> io::Result<()> {
    let mut args = std::env::args().skip(1);
    let name = args.next().ok_or(io::ErrorKind::InvalidInput)?;
    if args.next().is_some() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // SAFETY: no group buffer is needed to query the count. access reads
    // a NUL-terminated path. A readable or traversable catalog is unsafe.
    unsafe {
        if libc::getuid() != 10002
            || libc::geteuid() != 10002
            || libc::getgroups(0, std::ptr::null_mut()) != 0
            || libc::access(c"/var/lib/outbound-proxy".as_ptr(), libc::X_OK) == 0
            || libc::access(c"/var/lib/outbound-proxy".as_ptr(), libc::R_OK) == 0
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    let socket = UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
    socket.peer_addr()?;
    socket.set_nonblocking(true)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let socket = tokio::net::UnixStream::from_std(socket)?;
            inventory::serve(socket, &name, Path::new(inventory::DAEMON)).await
        })
}

fn main() -> ExitCode {
    if run().is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
