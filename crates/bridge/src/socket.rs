//! Platform-agnostic AF_UNIX listener and stream for local IPC.
//!
//! On macOS: wraps `tokio::net::UnixListener` / `UnixStream` directly.
//! On Windows: uses `socket2` to create AF_UNIX sockets, with `spawn_blocking`
//! for accept (IOCP-based async I/O works on any Winsock handle).

use std::io;
use std::path::Path;

// macOS ===============================================================================================================

#[cfg(target_os = "macos")]
mod imp {
    use std::io;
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
}

// Windows =============================================================================================================

#[cfg(target_os = "windows")]
mod imp {
    use socket2::Socket;
    use std::io;
    use std::os::windows::io::{FromRawSocket, IntoRawSocket};
    use std::path::Path;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::task::{Context, Poll};
    use std::time::Duration;
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    pub struct LocalListener {
        inner: Arc<Socket>,
    }

    pub struct LocalStream {
        inner: tokio::net::TcpStream,
    }

    impl LocalListener {
        pub fn bind(path: &Path) -> io::Result<Self> {
            Self::bind_inner(path, false)
        }

        /// Bind with a restrictive DACL (SYSTEM + Administrators only) applied
        /// between `bind()` and `listen()`. No connections are possible before
        /// `listen()`, so this eliminates the TOCTOU race where the socket
        /// inherits a permissive DACL from the parent directory. The final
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
                if let Err(e) = crate::ipc::set_dacl_from_sddl(path, &sddl, true) {
                    let _ = super::remove(path);
                    return Err(e);
                }
            }
            socket.listen(128)?;
            // Non-blocking so accept() returns immediately with WouldBlock
            // when no connection is pending. This prevents spawn_blocking
            // from holding the blocking thread pool during shutdown.
            socket.set_nonblocking(true)?;
            Ok(Self {
                inner: Arc::new(socket),
            })
        }

        pub async fn accept(&self) -> io::Result<LocalStream> {
            loop {
                let socket = Arc::clone(&self.inner);
                match tokio::task::spawn_blocking(move || socket.accept()).await {
                    Ok(Ok((client, _addr))) => {
                        client.set_nonblocking(true)?;
                        let raw = client.into_raw_socket();
                        // SAFETY: raw socket is a valid AF_UNIX socket. TcpStream is used
                        // only for async I/O (read/write) which works on any Winsock handle
                        // via IOCP.
                        let std_stream = unsafe { std::net::TcpStream::from_raw_socket(raw) };
                        let tokio_stream = tokio::net::TcpStream::from_std(std_stream)?;
                        return Ok(LocalStream { inner: tokio_stream });
                    }
                    Ok(Err(e)) if e.kind() == io::ErrorKind::WouldBlock => {
                        // Yield to tokio between accept polls so the task
                        // can be cancelled on shutdown.
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                    Ok(Err(e)) => return Err(e),
                    Err(e) => return Err(io::Error::other(format!("accept task panicked: {e}"))),
                }
            }
        }
    }

    impl LocalStream {
        pub async fn connect(path: &Path) -> io::Result<Self> {
            let path = path.to_owned();
            let stream = tokio::task::spawn_blocking(move || -> io::Result<std::net::TcpStream> {
                let socket = super::Address::new(&path)?.connect()?;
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
}

pub use imp::{LocalListener, LocalStream};

// The folder of the socket ============================================================================================
//
// The socket lives in a folder a standard user can add names to (on Windows the `hole` folder of `%ProgramData%`),
// and the bridge removes and makes names in it as the system. Both go through a handle on the folder, opened without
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

/// Which file the name at `path` denotes, or `None` if there is none.
pub(crate) fn id_of(path: &Path) -> io::Result<Option<util::dir::FileId>> {
    let (parent, name) = split(path)?;
    util::dir::Dir::open(parent, false, None)?.id_of(name)
}

/// Removes the name at `path` if it is still the socket `own`: another bridge that binds the path takes the name over
/// ([`make_room`]).
pub(crate) fn remove_own(path: &Path, own: util::dir::FileId) -> io::Result<()> {
    if id_of(path)? != Some(own) {
        return Ok(());
    }
    remove(path)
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
/// removed is the bind's error, not a warning before the bind's own.
fn make_room(path: &Path) -> io::Result<()> {
    let (parent, name) = split(path)?;
    util::dir::make_dir_and_free_name(parent, name)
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
/// `bind()` and `listen()` to prevent a TOCTOU race on socket permissions.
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
    pub fn bind(&self) -> io::Result<socket2::Socket> {
        let socket = self.bind_without_listen()?;
        socket.listen(128)?;
        Ok(socket)
    }

    /// [`bind`](Self::bind) without the `listen`: no connection is possible until the caller listens, so it can set
    /// the socket's permissions first.
    pub fn bind_without_listen(&self) -> io::Result<socket2::Socket> {
        make_room(&self.path)?;
        let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
        socket.bind(&self.addr)?;
        Ok(socket)
    }

    pub fn connect(&self) -> io::Result<socket2::Socket> {
        let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
        socket.connect(&self.addr)?;
        Ok(socket)
    }
}

#[cfg(test)]
#[path = "socket_tests.rs"]
mod socket_tests;
