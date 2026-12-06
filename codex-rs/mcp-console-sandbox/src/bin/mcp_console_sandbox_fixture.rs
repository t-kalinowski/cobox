#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[path = "fixtures/filesystem_denies.rs"]
mod filesystem_denies;
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "fixtures/local_binding.rs"]
mod local_binding;

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn main() -> anyhow::Result<()> {
    use anyhow::Context;
    use std::io::Read;
    use std::io::Write;
    use std::net::TcpStream;

    let mut args = std::env::args().skip(1);
    #[cfg(target_os = "linux")]
    if std::env::args_os()
        .next()
        .as_deref()
        .and_then(|path| std::path::Path::new(path).file_name())
        == Some(std::ffi::OsStr::new("bwrap"))
    {
        // Executable selection seam: advertise supported host options, then
        // return a distinctive exit code without entering a namespace.
        if args.next().as_deref() == Some("--help") {
            if std::env::var_os("TEST_BWRAP_UNSUITABLE").is_none() {
                println!("--as-pid-1 --perms --ro-bind-fd");
                if std::env::var_os("TEST_BWRAP_NO_ARGV0").is_none() {
                    println!("--argv0");
                }
            }
            return Ok(());
        }
        if let Some(program) = std::env::var_os("TEST_BWRAP_EXECUTABLE") {
            use std::os::unix::process::CommandExt;
            return Err(std::process::Command::new(program)
                .args(std::env::args_os().skip(1))
                .exec()
                .into());
        }
        std::process::exit(97);
    }
    let operation = args.next().context("fixture operation")?;
    match operation.as_str() {
        "probe-filesystem-denies" => filesystem_denies::run(args)?,
        "probe-local-binding" => local_binding::run(args)?,
        "probe-denied-connect" => {
            let address = args.next().context("denied address")?.parse()?;
            println!("started");
            anyhow::ensure!(
                TcpStream::connect_timeout(&address, std::time::Duration::from_secs(3)).is_err(),
                "direct connection bypassed the network policy"
            );
            println!("denied");
        }
        "probe-write" => match std::fs::write(args.next().context("probe path")?, b"escaped") {
            Ok(()) => println!("write allowed"),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem
                ) =>
            {
                println!("write denied")
            }
            Err(error) => return Err(error.into()),
        },
        "environment-copy" => environment_copy::run(
            args.next().context("runner executable")?,
            args.next().context("interposer library")?,
            args.next().context("forbidden path")?,
        )?,
        "foreground-peer" => terminal::peer(args)?,
        "terminal" => terminal::target(&args.next().context("terminal kind")?)?,
        "adversary" => security::adversary()?,
        "survivor" => security::survivor(
            args.next().context("forbidden path")?,
            args.next().context("host address")?,
        )?,
        "owner" => owner::run(args.next().context("runner executable")?)?,
        "lifecycle" => lifecycle::run(&args.next().context("lifecycle operation")?)?,
        #[cfg(target_os = "linux")]
        "filesystem-socket-policy" => {
            let _local_pair = std::os::unix::net::UnixStream::pair()?;
            // An invalid socket type cannot create endpoints. Seccomp rejects
            // the VM family before the kernel validates the type.
            let mut fds = [-1; 2];
            let result = unsafe { libc::socketpair(libc::AF_VSOCK, -1, 0, fds.as_mut_ptr()) };
            let error = std::io::Error::last_os_error();
            anyhow::ensure!(
                result == -1 && error.raw_os_error() == Some(libc::EPERM),
                "expected the VM socket family to be denied: {error}"
            );
            println!("local pair allowed; VM family denied");
        }
        "local-ipc" => {
            use std::fs::File;
            use std::net::Shutdown;
            use std::os::fd::OwnedFd;
            use std::os::unix::net::UnixStream;
            use std::time::Duration;

            let (mut writer, reader) = UnixStream::pair()?;
            let operations: std::collections::BTreeMap<_, _> = [
                ("getsockname", writer.local_addr().map(|_| ())),
                ("getpeername", reader.peer_addr().map(|_| ())),
                ("getsockopt", reader.take_error().map(|_| ())),
                (
                    "setsockopt",
                    reader.set_read_timeout(Some(Duration::from_secs(5))),
                ),
                ("send", writer.write_all(b"probe")),
                ("shutdown", writer.shutdown(Shutdown::Write)),
            ]
            .into_iter()
            .map(|(name, result)| {
                (
                    name,
                    result.err().map(|error| error.raw_os_error().unwrap_or(-1)),
                )
            })
            .collect();

            // Descriptor I/O on a socketpair remains usable without the
            // socket-specific calls above. Closing the writer supplies EOF.
            let (writer, reader) = UnixStream::pair()?;
            let mut writer = File::from(OwnedFd::from(writer));
            let mut reader = File::from(OwnedFd::from(reader));
            writer.write_all(b"local IPC")?;
            drop(writer);
            let mut received = Vec::new();
            reader.read_to_end(&mut received)?;
            serde_json::to_writer(
                std::io::stdout(),
                &serde_json::json!({"operations": operations, "bytes": received}),
            )?;
        }
        "close-stdin" => {
            use std::fs::File;
            use std::os::fd::FromRawFd;

            // SAFETY: this fixture owns stdin and uses its readable stderr as
            // a test gate. Neither descriptor is otherwise adopted or read.
            let mut gate = unsafe {
                drop(File::from_raw_fd(libc::STDIN_FILENO));
                File::from_raw_fd(libc::STDERR_FILENO)
            };
            std::io::stdout().write_all(b"closed")?;
            std::io::stdout().flush()?;
            gate.read_exact(&mut [0])?;
        }
        "stdin-file" | "stdin-identity" => {
            use std::fs::File;
            use std::io::IsTerminal;
            use std::io::Seek;
            use std::io::SeekFrom;
            use std::os::fd::FromRawFd;
            use std::os::unix::fs::MetadataExt;

            // SAFETY: the fixture adopts its stdin once and does not use Stdin.
            let mut stdin = unsafe { File::from_raw_fd(libc::STDIN_FILENO) };
            let result = if operation == "stdin-file" {
                let offset = stdin.stream_position()?;
                let mut tail = Vec::new();
                stdin.read_to_end(&mut tail)?;
                stdin.seek(SeekFrom::Start(1))?;
                serde_json::json!({"offset": offset, "tail": tail})
            } else {
                let metadata = stdin.metadata()?;
                serde_json::json!({
                    "dev": metadata.dev(), "ino": metadata.ino(),
                    "rdev": metadata.rdev(), "tty": stdin.is_terminal()
                })
            };
            serde_json::to_writer(std::io::stdout(), &result)?;
        }
        "stdout" | "stderr" | "ready-stdin" | "tagged-stdin" => {
            if operation == "ready-stdin" {
                std::io::stdout().write_all(b"ready")?;
                std::io::stdout().flush()?;
            }
            let mut input = Vec::new();
            std::io::stdin().read_to_end(&mut input)?;
            if operation == "tagged-stdin" {
                std::io::stdout().write_all(std::env::var("INPUT_TAG")?.as_bytes())?;
            }
            if operation == "stderr" {
                std::io::stderr().write_all(&input)?;
            } else {
                std::io::stdout().write_all(&input)?;
            }
        }
        "context" => {
            let environment: std::collections::BTreeMap<_, _> = std::env::vars().collect();
            serde_json::to_writer(
                std::io::stdout(),
                &serde_json::json!({
                    "cwd": std::env::current_dir()?, "environment": environment
                }),
            )?;
        }
        "write" => std::fs::write(args.next().context("file path")?, b"created")?,
        "exit" => std::process::exit(args.next().context("exit code")?.parse()?),
        "signal" => {
            let signal: i32 = args.next().context("signal")?.parse()?;
            // SAFETY: the fixture intentionally signals itself.
            if unsafe { libc::raise(signal) } != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            anyhow::bail!("signal did not terminate the fixture");
        }
        #[cfg(target_os = "linux")]
        "signal-init" => {
            // Exercise signals delivered to namespace init itself, independently
            // of the runner's control channel. sigwait is the forwarding barrier.
            let group = args.next();
            let mut duplicates = Vec::new();
            let forwarded = [libc::SIGHUP, libc::SIGINT, libc::SIGQUIT, libc::SIGTERM];
            unsafe {
                match group.as_deref() {
                    Some("setsid") => anyhow::ensure!(libc::setsid() >= 0),
                    Some("setpgid") => anyhow::ensure!(libc::setpgid(0, 0) == 0),
                    Some(_) => anyhow::bail!("unknown signal group setup"),
                    None => {}
                }
                let mut mask = std::mem::zeroed();
                libc::sigemptyset(&mut mask);
                for signal in forwarded {
                    libc::sigaddset(&mut mask, signal);
                }
                anyhow::ensure!(
                    libc::pthread_sigmask(libc::SIG_BLOCK, &mask, std::ptr::null_mut()) == 0
                );
                anyhow::ensure!(
                    libc::getppid() == 1,
                    "target must have namespace init as parent"
                );
                for signal in forwarded {
                    anyhow::ensure!(libc::kill(1, signal) == 0);
                    let mut received = 0;
                    anyhow::ensure!(libc::sigwait(&mask, &mut received) == 0);
                    anyhow::ensure!(received == signal, "init forwarded the wrong signal");
                    if group.is_some() {
                        // The harness holds init after its group send until we
                        // consume the signal, then waits for init to poll again.
                        std::io::stdout().write_all(&[signal as u8])?;
                        std::io::stdout().flush()?;
                        std::io::stdin().read_exact(&mut [0])?;
                        let timeout = libc::timespec {
                            tv_sec: 0,
                            tv_nsec: 0,
                        };
                        let duplicate = libc::sigtimedwait(&mask, std::ptr::null_mut(), &timeout);
                        if duplicate >= 0 {
                            duplicates.push(duplicate);
                        } else {
                            anyhow::ensure!(
                                std::io::Error::last_os_error().raw_os_error()
                                    == Some(libc::EAGAIN)
                            );
                        }
                    }
                }
            }
            if group.is_some() {
                serde_json::to_writer(std::io::stdout(), &duplicates)?;
            }
            std::process::exit(42);
        }
        "descriptors" => {
            #[cfg(target_os = "linux")]
            let directory = "/proc/self/fd";
            #[cfg(target_os = "macos")]
            let directory = "/dev/fd";
            let mut fds = std::fs::read_dir(directory)?
                .map(|entry| {
                    let entry = entry?;
                    entry
                        .file_name()
                        .to_str()
                        .context("descriptor name")?
                        .parse::<i32>()
                        .map_err(Into::into)
                })
                .collect::<anyhow::Result<Vec<_>>>()?;
            // read_dir has closed its own fd; report all remaining descriptors.
            fds.retain(|fd| *fd > 2 && unsafe { libc::fcntl(*fd, libc::F_GETFD) } >= 0);
            fds.sort_unstable();
            serde_json::to_writer(std::io::stdout(), &fds)?;
        }
        "connect" => {
            TcpStream::connect(args.next().context("address")?)?;
        }
        #[cfg(target_os = "macos")]
        "proxy-listener-transport" => {
            use std::net::Ipv4Addr;
            use std::net::Ipv6Addr;
            use std::net::SocketAddr;
            use std::net::TcpListener;
            use std::net::UdpSocket;

            let endpoint: SocketAddr = std::env::var("HTTP_PROXY")?
                .trim_start_matches("http://")
                .parse()?;
            let other_family = if endpoint.is_ipv4() {
                SocketAddr::from((Ipv6Addr::LOCALHOST, endpoint.port()))
            } else {
                SocketAddr::from((Ipv4Addr::LOCALHOST, endpoint.port()))
            };
            TcpListener::bind((endpoint.ip(), 0)).context("permitted local listener")?;
            let datagram = UdpSocket::bind((endpoint.ip(), 0))?;
            for result in [
                datagram.connect(endpoint),
                TcpStream::connect_timeout(&other_family, std::time::Duration::from_secs(1))
                    .map(drop),
            ] {
                anyhow::ensure!(
                    matches!(result, Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied),
                    "proxy network policy must select its TCP listener's address family"
                );
            }
            println!("bound\nproxy TCP endpoint only");
        }
        "proxy-get" | "proxy-get-with-binding-denied" => {
            if operation == "proxy-get-with-binding-denied" {
                local_binding::check(/*denied*/ true)?;
            }
            let url = args.next().context("URL")?;
            let address = std::env::var("HTTP_PROXY")?;
            let mut stream = TcpStream::connect(address.trim_start_matches("http://"))
                .with_context(|| format!("connect to HTTP proxy {address}"))?;
            let authority = url
                .strip_prefix("http://")
                .context("HTTP URL")?
                .split('/')
                .next()
                .context("authority")?;
            write!(
                stream,
                "GET {url} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n"
            )
            .context("send HTTP request through proxy")?;
            std::io::copy(&mut stream, &mut std::io::stdout())
                .context("read HTTP response from proxy")?;
        }
        #[cfg(target_os = "macos")]
        "pty" => {
            use std::fs::File;
            use std::os::fd::FromRawFd;
            use std::os::unix::fs::OpenOptionsExt;

            let path = args.next().context("host PTY path")?;
            let host_readable = match File::options()
                .read(true)
                .custom_flags(libc::O_NOCTTY)
                .open(path)
            {
                Ok(_) => true,
                Err(error) if error.raw_os_error() == Some(libc::EPERM) => false,
                Err(error) => return Err(error.into()),
            };
            let (mut master, mut slave) = (-1, -1);
            // SAFETY: openpty initializes both descriptors; null uses default
            // terminal settings and does not request the slave pathname.
            if unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            } != 0
            {
                return Err(std::io::Error::last_os_error().into());
            }
            let mut name = [0; libc::PATH_MAX as usize];
            // SAFETY: slave is an open PTY and name provides the stated space.
            let error = unsafe { libc::ttyname_r(slave, name.as_mut_ptr(), name.len()) };
            anyhow::ensure!(
                error == 0,
                "PTY name lookup: {}",
                std::io::Error::from_raw_os_error(error)
            );
            // SAFETY: the fixture owns the two newly opened descriptors.
            let (mut master, mut slave) =
                unsafe { (File::from_raw_fd(master), File::from_raw_fd(slave)) };
            slave.write_all(b"output")?;
            let mut output = [0; 6];
            master.read_exact(&mut output)?;
            master.write_all(b"input\n")?;
            let mut input = [0; 6];
            slave.read_exact(&mut input)?;
            serde_json::to_writer(
                std::io::stdout(),
                &serde_json::json!({
                    "host_readable": host_readable,
                    "output": String::from_utf8(output.to_vec())?,
                    "input": String::from_utf8(input.to_vec())?,
                }),
            )?;
        }
        #[cfg(target_os = "macos")]
        "sysctl" => {
            let name = std::ffi::CString::new(args.next().context("sysctl name")?)?;
            let mut length = 0;
            // SAFETY: a null output requests the size of the named sysctl only.
            if unsafe {
                libc::sysctlbyname(
                    name.as_ptr(),
                    std::ptr::null_mut(),
                    &mut length,
                    std::ptr::null_mut(),
                    0,
                )
            } != 0
            {
                return Err(std::io::Error::last_os_error().into());
            }
        }
        _ => anyhow::bail!("unknown fixture operation: {operation}"),
    }
    Ok(())
}

#[cfg(windows)]
#[path = "fixtures/windows.rs"]
mod windows;
#[cfg(windows)]
fn main() -> anyhow::Result<()> {
    windows::run()
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn main() {}
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "fixtures/environment_copy.rs"]
mod environment_copy;
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "fixtures/lifecycle.rs"]
mod lifecycle;
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "fixtures/owner.rs"]
mod owner;
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "fixtures/security.rs"]
mod security;
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "fixtures/terminal.rs"]
mod terminal;
