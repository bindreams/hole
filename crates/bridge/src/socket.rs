//! Platform-agnostic AF_UNIX listener and stream for local IPC.
//!
//! On macOS: wraps `tokio::net::UnixListener` / `UnixStream` directly.
//! On Windows: uses `socket2` to create AF_UNIX sockets, and polls a non-blocking
//! accept (IOCP-based async I/O works on any Winsock handle).

use std::io;
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

impl LocalStream {
    /// Reads what has arrived, whatever the runtime knows of it. `WouldBlock` if nothing has.
    pub(crate) fn read_now(&self, buf: &mut tokio::io::ReadBuf<'_>) -> io::Result<()> {
        let read = io::Read::read(&mut &*self.socket(), buf.initialize_unfilled())?;
        buf.advance(read);
        Ok(())
    }
}

// macOS ===============================================================================================================

#[cfg(target_os = "macos")]
mod imp {
    use std::io;
    use std::os::fd::{AsRawFd as _, OwnedFd};
    use std::path::Path;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    pub struct LocalListener {
        inner: tokio::net::UnixListener,
    }

    pub struct LocalStream {
        inner: tokio::net::UnixStream,
    }

    impl LocalListener {
        pub fn bind(path: &Path) -> io::Result<Self> {
            super::make_room(path)?;
            let inner = tokio::net::UnixListener::bind(path)?;
            Ok(Self { inner })
        }

        /// Bind with restrictive permissions (mode 0600) applied immediately
        /// after `bind()`. This minimizes the TOCTOU window: the socket is
        /// only accessible with default permissions for the duration of a
        /// single `chmod()` syscall. The final permissions (0660/root:hole)
        /// are applied later by `apply_socket_permissions()` in `ipc.rs`.
        pub fn bind_restricted(path: &Path) -> io::Result<Self> {
            let listener = Self::bind(path)?;
            // SAFETY: path is a valid, NUL-free UTF-8 string (same as used by bind).
            let c_path = std::ffi::CString::new(
                path.to_str()
                    .ok_or_else(|| io::Error::other("socket path is not valid UTF-8"))?,
            )
            .map_err(|e| io::Error::other(format!("invalid socket path: {e}")))?;
            // SAFETY: c_path is a valid C string pointing to the just-created socket.
            if unsafe { libc::chmod(c_path.as_ptr(), 0o600) } != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(listener)
        }

        /// `socket`, which listens already: somebody else bound it. A child that starts from now on does not inherit it.
        pub(crate) fn from_listening(socket: OwnedFd) -> io::Result<Self> {
            // SAFETY: `socket` is open for the whole call.
            if unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
                return Err(io::Error::last_os_error());
            }
            let listener = std::os::unix::net::UnixListener::from(socket);
            listener.set_nonblocking(true)?;
            let inner = tokio::net::UnixListener::from_std(listener)?;
            Ok(Self { inner })
        }

        pub async fn accept(&self) -> io::Result<LocalStream> {
            let (stream, _addr) = self.inner.accept().await?;
            Ok(LocalStream { inner: stream })
        }
    }

    impl LocalStream {
        pub async fn connect(path: &Path) -> io::Result<Self> {
            let inner = tokio::net::UnixStream::connect(path).await?;
            Ok(Self { inner })
        }

        pub(super) fn socket(&self) -> socket2::SockRef<'_> {
            socket2::SockRef::from(&self.inner)
        }
    }

    impl AsyncRead for LocalStream {
        fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for LocalStream {
        fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
        }
    }

    impl Unpin for LocalStream {}

    /// Blocks, without a time limit, until a `recv` or an `accept` on `socket` has an answer.
    pub(super) fn wait_until_readable(socket: &socket2::Socket) -> io::Result<()> {
        use std::os::fd::AsRawFd as _;
        let mut fd = libc::pollfd {
            fd: socket.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        loop {
            // SAFETY: `fd` is one live entry, and `socket` is open for the whole call.
            match unsafe { libc::poll(&mut fd, 1, -1) } {
                0 => unreachable!("poll without a time limit ran out of time"),
                1.. => return Ok(()),
                _ => {
                    let e = io::Error::last_os_error();
                    if e.kind() != io::ErrorKind::Interrupted {
                        return Err(e);
                    }
                }
            }
        }
    }
}

// Windows =============================================================================================================

#[cfg(target_os = "windows")]
mod imp {
    use socket2::Socket;
    use std::io;
    use std::os::windows::io::{AsRawSocket, FromRawSocket, IntoRawSocket};
    use std::path::Path;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use std::time::Duration;
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use windows::Win32::Networking::WinSock::{WSAPoll, POLLRDNORM, SOCKET, WSAPOLLFD};

    pub struct LocalListener {
        inner: Socket,
    }

    pub struct LocalStream {
        inner: tokio::net::TcpStream,
    }

    impl LocalListener {
        pub fn bind(path: &Path) -> io::Result<Self> {
            Self::bind_inner(path, false)
        }

        /// Bind with a restrictive DACL (SYSTEM + Administrators only) applied
        /// between `bind()` and `listen()`. Windows checks access when a
        /// connect opens the socket file, so one that opens it between the
        /// `bind()` and the restriction is judged by the list inherited from
        /// the parent directory, and can still reach the listener. The final
        /// DACL (adding the `hole` group) is applied later by
        /// `apply_socket_permissions()` in `ipc.rs`.
        pub fn bind_restricted(path: &Path) -> io::Result<Self> {
            Self::bind_inner(path, true)
        }

        fn bind_inner(path: &Path, restrict: bool) -> io::Result<Self> {
            let socket = super::Address::new(path)?.bind_without_listen()?;
            if restrict {
                // Use the shared base SDDL with P (protected) prefix to block
                // inherited ACEs from the parent directory.
                let sddl = crate::ipc::SDDL_BASE.replacen("D:", "D:P", 1);
                crate::ipc::set_dacl_from_sddl(path, &sddl, true)?;
            }
            socket.listen(128)?;
            // `accept` runs on a runtime thread, so it must not block.
            socket.set_nonblocking(true)?;
            Ok(Self { inner: socket })
        }

        pub async fn accept(&self) -> io::Result<LocalStream> {
            loop {
                match self.inner.accept() {
                    Ok((client, _addr)) => {
                        client.set_nonblocking(true)?;
                        let raw = client.into_raw_socket();
                        // SAFETY: raw socket is a valid AF_UNIX socket. TcpStream is used
                        // only for async I/O (read/write) which works on any Winsock handle
                        // via IOCP.
                        let std_stream = unsafe { std::net::TcpStream::from_raw_socket(raw) };
                        let tokio_stream = tokio::net::TcpStream::from_std(std_stream)?;
                        return Ok(LocalStream { inner: tokio_stream });
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        // Yield to tokio between accept polls so the task
                        // can be cancelled on shutdown.
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                    Err(e) => return Err(e),
                }
            }
        }
    }

    impl LocalStream {
        pub async fn connect(path: &Path) -> io::Result<Self> {
            let path = path.to_owned();
            let stream = tokio::task::spawn_blocking(move || -> io::Result<std::net::TcpStream> {
                let socket = super::Address::new(&path)?.connect()?.0;
                socket.set_nonblocking(true)?;
                let raw = socket.into_raw_socket();
                // SAFETY: same as accept — AF_UNIX socket used for I/O only.
                Ok(unsafe { std::net::TcpStream::from_raw_socket(raw) })
            })
            .await
            .map_err(|e| io::Error::other(format!("connect task panicked: {e}")))??;

            let tokio_stream = tokio::net::TcpStream::from_std(stream)?;
            Ok(Self { inner: tokio_stream })
        }

        pub(super) fn socket(&self) -> socket2::SockRef<'_> {
            socket2::SockRef::from(&self.inner)
        }
    }

    impl AsyncRead for LocalStream {
        fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for LocalStream {
        fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
        }
    }

    impl Unpin for LocalStream {}

    /// Blocks, without a time limit, until a `recv` or an `accept` on `socket` has an answer. The receive side must not
    /// be shut down at this end: `WSAPoll` never reports that.
    pub(super) fn wait_until_readable(socket: &Socket) -> io::Result<()> {
        let mut fds = [WSAPOLLFD {
            fd: SOCKET(socket.as_raw_socket() as usize),
            events: POLLRDNORM,
            ..Default::default()
        }];
        // SAFETY: `fds` is a live array of one entry, and `socket` is open for the whole call.
        match unsafe { WSAPoll(fds.as_mut_ptr(), 1, -1) } {
            0 => unreachable!("WSAPoll without a time limit ran out of time"),
            1.. => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    }
}

pub use imp::{LocalListener, LocalStream};

// The folder of the socket ============================================================================================
//
// The socket can live in a folder a standard user can add names to (one given with `--socket-path`, or on Windows the
// `hole` folder of `%ProgramData%` before the service has started once), and the bridge removes and makes names in it as
// the system. Both go through a handle on the folder, opened without
// following a link a user planted on the way to it. The bind itself, and the permissions set on the socket after it,
// name the socket by path: no platform binds a socket relative to a directory handle.

/// The folder of `path` (the working directory for a bare name) and the name in it.
fn split(path: &Path) -> io::Result<(&Path, &std::ffi::OsStr)> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "a socket path names a file"))?;
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    Ok((parent, name))
}

/// Removes the name at `path` (a stale socket), whatever it is, but not what it points at. A missing name or folder
/// is `Ok`.
pub fn remove(path: &Path) -> io::Result<()> {
    let (parent, name) = split(path)?;
    remove_name(parent, name)
}

/// Removes `name` in the folder `dir`, whatever it is, but not what it points at. A link planted on the way to the
/// folder is refused ([`util::dir::Refusal`]); a missing name or folder is `Ok`, and nothing is created.
fn remove_name(dir: &Path, name: &std::ffi::OsStr) -> io::Result<()> {
    let dir = match util::dir::Dir::open(dir, false, None) {
        Ok(dir) => dir,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    match dir.unlink(name) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

/// Makes the folder of `path` if it is missing and frees the name: a stale socket is removed. A name that cannot be
/// removed is the bind's error, not a warning before the bind's own. On Windows a folder this process may not add to is an
/// error before the stale socket is removed: opening it asks for that right.
fn make_room(path: &Path) -> io::Result<()> {
    let (parent, name) = split(path)?;
    util::dir::make_dir_and_free_name(parent, name)
}

/// This process may not make the bridge's socket.
#[derive(Debug, thiserror::Error)]
#[error("this process may not make the bridge's socket there")]
pub struct NotBound(#[source] pub io::Error);

impl NotBound {
    /// `error` of a bind, as this one if it says so.
    pub(crate) fn wrap(error: io::Error) -> io::Error {
        match error.kind() {
            io::ErrorKind::PermissionDenied => io::Error::new(error.kind(), NotBound(error)),
            _ => error,
        }
    }
}

/// Bind a listener at the given path, removing any stale socket file first.
/// Creates parent directories if they don't exist.
pub fn bind(path: &Path) -> io::Result<LocalListener> {
    LocalListener::bind(path)
}

/// Like [`bind`], but applies restrictive OS-level permissions during creation.
///
/// On macOS, restricts the socket file to mode 0600 right after the bind.
/// On Windows, applies a protected DACL (SYSTEM + Administrators only) between
/// `bind()` and `listen()`; a connect that opens the file before that is not
/// held to it.
#[allow(dead_code)]
pub(crate) fn bind_restricted(path: &Path) -> io::Result<LocalListener> {
    LocalListener::bind_restricted(path)
}

/// Connect to a listener at the given path.
pub async fn connect(path: &Path) -> io::Result<LocalStream> {
    LocalStream::connect(path).await
}

// Blocking ============================================================================================================

/// An AF_UNIX path that fits the platform's `sun_path`, for blocking sockets on every platform: for code that runs
/// before any async runtime exists. The sockets are not inherited by child processes.
///
/// A relative path is resolved against the process's working directory at each [`bind`](Self::bind) and
/// [`connect`](Self::connect).
pub struct Address {
    path: std::path::PathBuf,
    addr: socket2::SockAddr,
}

impl Address {
    /// `InvalidInput` when `path` does not fit `sun_path` (103 bytes on macOS, 107 on Windows).
    pub fn new(path: &Path) -> io::Result<Self> {
        Ok(Self {
            path: path.to_path_buf(),
            addr: socket2::SockAddr::unix(path)?,
        })
    }

    /// Makes the folder if missing, frees the name (a stale socket is removed), binds and listens.
    pub fn bind(&self) -> io::Result<BlockingListener> {
        let socket = self.bind_without_listen()?;
        socket.listen(128)?;
        // `accept` waits before it takes a connection; taking one must not block.
        socket.set_nonblocking(true)?;
        Ok(BlockingListener(socket))
    }

    /// [`bind`](Self::bind) without the `listen`: no connection completes until the caller listens. On Windows a
    /// connect that opened the socket file before the caller set its permissions is not held to them.
    fn bind_without_listen(&self) -> io::Result<socket2::Socket> {
        make_room(&self.path)?;
        let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
        socket.bind(&self.addr)?;
        Ok(socket)
    }

    pub fn connect(&self) -> io::Result<BlockingStream> {
        let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
        socket.connect(&self.addr)?;
        Ok(BlockingStream(socket))
    }
}

/// A listener made by [`Address::bind`].
pub struct BlockingListener(socket2::Socket);

impl BlockingListener {
    /// Blocks until a peer connects.
    pub fn accept(&self) -> io::Result<BlockingStream> {
        self.accept_with(socket2::Socket::accept)
    }

    /// [`accept`](Self::accept) with the step that takes a connection and closes it to inheritance handed in.
    fn accept_with(
        &self,
        mut take: impl FnMut(&socket2::Socket) -> io::Result<(socket2::Socket, socket2::SockAddr)>,
    ) -> io::Result<BlockingStream> {
        loop {
            imp::wait_until_readable(&self.0)?;
            let taken = {
                let _no_child_starts = lock_inheritable();
                take(&self.0)
            };
            match taken {
                Ok((socket, _)) => {
                    // An accepted socket can have the listener's mode.
                    socket.set_nonblocking(false)?;
                    return Ok(BlockingStream(socket));
                }
                // The connection that ended the wait is gone.
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
    }
}

/// Held while a [`BlockingListener`] takes a connection, and while a child that must not inherit one starts.
static INHERITABLE: Mutex<()> = Mutex::new(());

/// The lock guards no data, so a poisoned one is as good as any.
fn lock_inheritable() -> MutexGuard<'static, ()> {
    INHERITABLE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Runs `spawn`, which starts a child process, so that the child inherits no connection that a [`BlockingListener`] of
/// this process accepts. On macOS, accepting one and closing it to inheritance are two system calls, and a child
/// started between them would keep the connection open after this process has closed it or ended. (On Windows, an
/// accepted socket is as closed to inheritance as its listener from the start: measured on build 26100.)
///
/// Every start of a child that waits for this process to end goes through here: with such a connection, the peer and
/// the child could wait for each other. Any other child would only delay the peer until the child ends.
///
/// No accept takes a connection until `spawn` returns, so it must not wait for the child.
pub fn spawn_without_connections<R>(spawn: impl FnOnce() -> R) -> R {
    let _no_accept = lock_inheritable();
    spawn()
}

/// One end of a blocking connection. It never lends its socket, so every read goes through its [`io::Read`].
///
/// On Windows a blocking `recv` on an AF_UNIX socket can wait forever: if the peer shuts down or closes just as the
/// `recv` starts to wait, the wake-up can be lost (measured on Windows 11 build 26100, `afunix.sys` 10.0.26100.1150:
/// <https://github.com/bindreams/hole/issues/1525>). A read here first waits in `WSAPoll`, which did not lose it in
/// the same measurement. <https://github.com/dotnet/runtime/issues/139515> reports the same loss for overlapped
/// receives only.
///
/// A read has no time limit: it ends when the peer sends, shuts down or closes.
#[derive(Debug)]
pub struct BlockingStream(socket2::Socket);

impl BlockingStream {
    /// Ends what this end sends: the peer reads the end of the stream. There is no way to shut down the receive side,
    /// because on Windows a later read would wait forever.
    pub fn shutdown_write(&self) -> io::Result<()> {
        self.0.shutdown(std::net::Shutdown::Write)
    }
}

impl io::Read for BlockingStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        imp::wait_until_readable(&self.0)?;
        io::Read::read(&mut self.0, buf)
    }
}

impl io::Write for BlockingStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        io::Write::write(&mut self.0, buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        io::Write::flush(&mut self.0)
    }
}

#[cfg(test)]
#[path = "socket_tests.rs"]
mod socket_tests;
