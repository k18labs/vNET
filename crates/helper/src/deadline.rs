use std::{
    io::{self, Read, Write},
    os::fd::AsRawFd,
    time::Instant,
};

pub(crate) fn wait_fd(stream: &impl AsRawFd, events: i16, deadline: Instant) -> io::Result<()> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "helper request deadline expired",
            ));
        }
        let millis = remaining
            .as_millis()
            .saturating_add(1)
            .min(i32::MAX as u128) as i32;
        let mut descriptor = libc::pollfd {
            fd: stream.as_raw_fd(),
            events,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut descriptor, 1, millis) };
        if ready > 0 {
            return Ok(());
        }
        if ready == 0 {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "helper request deadline expired",
            ));
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

pub(crate) fn read_deadline<T: AsRawFd>(
    mut stream: &T,
    bytes: &mut [u8],
    deadline: Instant,
) -> io::Result<()>
where
    for<'a> &'a T: Read,
{
    let mut offset = 0;
    while offset < bytes.len() {
        wait_fd(stream, libc::POLLIN, deadline)?;
        match stream.read(&mut bytes[offset..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "short helper frame",
                ));
            }
            Ok(count) => offset += count,
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.kind() == io::ErrorKind::Interrupted =>
            {
                continue;
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

pub(crate) fn write_deadline<T: AsRawFd>(
    mut stream: &T,
    bytes: &[u8],
    deadline: Instant,
) -> io::Result<()>
where
    for<'a> &'a T: Write,
{
    let mut offset = 0;
    while offset < bytes.len() {
        wait_fd(stream, libc::POLLOUT, deadline)?;
        match stream.write(&bytes[offset..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short helper response",
                ));
            }
            Ok(count) => offset += count,
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.kind() == io::ErrorKind::Interrupted =>
            {
                continue;
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}
