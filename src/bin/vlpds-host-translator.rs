//! Separate, opt-in host adapter. No command-line overrides or request logging.
#[cfg(not(unix))]
fn main() {
    std::process::exit(1);
}

#[cfg(unix)]
#[tokio::main]
async fn main() -> std::process::ExitCode {
    match supervisor::run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(_) => {
            eprintln!("ALERT host translator stopped; check identity, credentials, rotation and listener");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(unix)]
mod supervisor {
    use anyhow::{ensure, Result};
    use serde::Deserialize;
    use std::{
        fs,
        io::Read,
        net::SocketAddr,
        os::unix::fs::{MetadataExt, OpenOptionsExt},
        path::{Path, PathBuf},
        sync::Arc,
        time::Duration,
    };
    use tokio::{
        net::TcpListener,
        sync::Semaphore,
        time::{sleep, Instant},
    };
    use vlpds::xrpc::agent_phone::HostTranslator;

    const ROOT: &str = "/Library/AgentTranslator";
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Inventory {
        host_uid: u32,
        pds_uid: u32,
        socket_gid: u32,
        socket: PathBuf,
        listen: SocketAddr,
        rotate_at: i64,
    }
    impl Inventory {
        fn verify(&self, uid: u32, effective: u32) -> Result<()> {
            ensure!(
                uid == effective
                    && uid != 0
                    && uid == self.host_uid
                    && uid != self.pds_uid
                    && self.pds_uid != 0
                    && self.socket_gid != 0
            );
            ensure!(
                self.listen.port() != 0
                    && match self.listen.ip() {
                        std::net::IpAddr::V4(ip) => ip.is_private(),
                        std::net::IpAddr::V6(ip) => ip.is_unique_local(),
                    }
            );
            ensure!(self.socket.is_absolute() && self.socket.file_name() == Some("proof.sock".as_ref()));
            Ok(())
        }
    }
    // macOS extended ACLs can grant access beyond the POSIX mode bits.
    #[cfg(target_os = "macos")]
    fn reject_acl(path: &Path) -> Result<()> {
        let output = std::process::Command::new("/usr/bin/find")
            .env_clear()
            .arg(path)
            .args(["-prune", "-acl", "-print"])
            .output()?;
        ensure!(output.status.success() && output.stdout.is_empty() && output.stderr.is_empty());
        Ok(())
    }
    fn read(path: &Path, uid: u32) -> Result<Vec<u8>> {
        let m = fs::symlink_metadata(path)?;
        ensure!(
            m.is_file()
                && m.uid() == uid
                && m.nlink() == 1
                && m.mode() & 0o7777 == if uid == 0 { 0o444 } else { 0o400 }
        );
        #[cfg(target_os = "macos")]
        reject_acl(path)?;
        let file =
            fs::OpenOptions::new().read(true).custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK).open(path)?;
        let opened = file.metadata()?;
        ensure!(
            opened.dev() == m.dev()
                && opened.ino() == m.ino()
                && opened.uid() == uid
                && opened.mode() == m.mode()
                && opened.nlink() == 1
        );
        let mut bytes = Vec::new();
        file.take(65537).read_to_end(&mut bytes)?;
        ensure!(!bytes.is_empty() && bytes.len() <= 65536);
        Ok(bytes)
    }
    fn now() -> i64 {
        time::OffsetDateTime::now_utc().unix_timestamp()
    }
    fn expiry(der: &[u8], at: i64) -> Result<i64> {
        let (rest, cert) =
            x509_parser::parse_x509_certificate(der).map_err(|_| anyhow::anyhow!("invalid certificate"))?;
        let validity = cert.validity();
        ensure!(rest.is_empty() && at >= validity.not_before.timestamp() && at < validity.not_after.timestamp());
        Ok(validity.not_after.timestamp())
    }
    const LIMIT: usize = 4;
    async fn accept(
        listener: &TcpListener,
        slots: Arc<Semaphore>,
    ) -> std::io::Result<(tokio::sync::OwnedSemaphorePermit, tokio::net::TcpStream)> {
        let permit = slots.acquire_owned().await.map_err(|_| std::io::Error::other("closed"))?;
        listener.accept().await.map(|(stream, _)| (permit, stream))
    }

    #[derive(Debug, PartialEq)]
    enum Recovery {
        Delay(u64),
        Restart,
        Stop,
    }
    // All accept errors, including ENFILE and EMFILE, take this same path.
    // An occasional successful handshake must not reset the restart cap.
    fn recovery(failures: u32, restarts: u32) -> Recovery {
        match failures {
            1..=6 => Recovery::Delay(1 << (failures - 1)),
            _ if restarts < 2 => Recovery::Restart,
            _ => Recovery::Stop,
        }
    }
    #[derive(Default)]
    struct AcceptErrors {
        last: Option<Instant>,
        count: u32,
    }
    impl AcceptErrors {
        fn record(&mut self, now: Instant) -> u32 {
            if self.last.is_some_and(|previous| now.duration_since(previous) >= Duration::from_secs(60)) {
                self.count = 0;
            }
            self.last = Some(now);
            self.count += 1;
            self.count
        }
    }
    fn rotation(at: i64, rotate_at: i64, end: i64) -> Result<Duration> {
        ensure!(rotate_at > at && rotate_at <= end);
        Ok(Duration::from_secs(rotate_at.abs_diff(at)))
    }
    pub async fn run() -> Result<()> {
        let root = Path::new(ROOT);
        for dir in root.ancestors() {
            #[cfg(target_os = "macos")]
            reject_acl(dir)?;
            let m = fs::symlink_metadata(dir)?;
            ensure!(m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0);
        }
        let config: Inventory = serde_json::from_slice(&read(&root.join("inventory.json"), 0)?)?;
        let uid = nix::unistd::getuid().as_raw();
        config.verify(uid, nix::unistd::geteuid().as_raw())?;
        let private = root.join("credentials");
        let m = fs::symlink_metadata(&private)?;
        ensure!(m.is_dir() && m.uid() == uid && m.mode() & 0o7777 == 0o700);
        #[cfg(target_os = "macos")]
        reject_acl(&private)?;
        let load = |name: &str| read(&private.join(name), uid);
        let leaf = load("server.der")?;
        let ca = load("client-ca.der")?;
        let at = now();
        let end = expiry(&leaf, at)?.min(expiry(&ca, at)?);
        let deadline = Instant::now()
            .checked_add(rotation(at, config.rotate_at, end)?)
            .ok_or_else(|| anyhow::anyhow!("invalid deadline"))?;
        let mut pin = [0; 32];
        hex::decode_to_slice(load("host-client.sha256")?, &mut pin)?;
        let key = rustls_pki_types::PrivateKeyDer::try_from(load("server-key.der")?)
            .map_err(|_| anyhow::anyhow!("invalid key"))?;
        let service = HostTranslator::new(
            vec![leaf.into()],
            key,
            ca.into(),
            pin,
            config.socket,
            config.pds_uid,
            config.socket_gid,
        )?;
        let slots = Arc::new(Semaphore::new(LIMIT));
        let mut restarts = 0;
        let mut warned = false;
        loop {
            ensure!(now() < config.rotate_at && Instant::now() < deadline);
            let listener = TcpListener::bind(config.listen).await?;
            let mut errors = AcceptErrors::default();
            loop {
                let remaining = config.rotate_at - now();
                ensure!(remaining > 0 && Instant::now() < deadline);
                if !warned && remaining <= 7 * 86400 {
                    eprintln!("ALERT host translator credential rotation due within seven days");
                    warned = true;
                }
                let result = tokio::select! {
                    biased;
                    _ = tokio::time::sleep_until(deadline) => anyhow::bail!("rotation due"),
                    _ = sleep(Duration::from_secs(remaining.min(30) as u64)) => continue,
                    result = accept(&listener, slots.clone()) => result,
                };
                match result {
                    Ok((permit, stream)) => {
                        ensure!(now() < config.rotate_at && Instant::now() < deadline);
                        let handler = service.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _ = tokio::time::timeout_at(deadline, handler.serve_one(stream)).await;
                        });
                    }
                    Err(_) => {
                        let failures = errors.record(Instant::now());
                        if failures == 1 {
                            eprintln!("ALERT host translator accept failed; backing off");
                        }
                        match recovery(failures, restarts) {
                            Recovery::Delay(seconds) => sleep(Duration::from_secs(seconds)).await,
                            Recovery::Restart => break,
                            Recovery::Stop => anyhow::bail!("listener retry limit"),
                        }
                    }
                }
            }
            drop(listener);
            restarts += 1;
            eprintln!("ALERT host translator listener restarting in one minute");
            sleep(Duration::from_secs(60)).await;
        }
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn only_private_addresses_and_the_inventory_identity() {
            let mut c = Inventory {
                host_uid: 11,
                pds_uid: 12,
                socket_gid: 13,
                socket: "/private/service/proof.sock".into(),
                listen: "10.2.3.4:9443".parse().unwrap(),
                rotate_at: 0,
            };
            assert!(c.verify(11, 11).is_ok());
            assert!(c.verify(11, 12).is_err());
            assert!(c.verify(12, 11).is_err());
            for uid in [0, 12, 13] {
                assert!(c.verify(uid, uid).is_err());
            }
            for addr in [
                "0.0.0.0:9443",
                "127.0.0.1:9443",
                "192.0.2.1:9443",
                "10.0.0.1:0",
                "[::]:9443",
                "[::ffff:10.2.3.4]:9443",
            ] {
                c.listen = addr.parse().unwrap();
                assert!(c.verify(11, 11).is_err());
            }
            c.listen = "[fd00::1]:9443".parse().unwrap();
            assert!(c.verify(11, 11).is_ok());
        }
        #[test]
        fn clock_and_der_checks() {
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let mut params = rcgen::CertificateParams::new(vec!["host.example".into()]).unwrap();
            params.not_before = time::OffsetDateTime::from_unix_timestamp(100).unwrap();
            params.not_after = time::OffsetDateTime::from_unix_timestamp(200).unwrap();
            let cert = params.self_signed(&key).unwrap();
            assert_eq!(expiry(cert.der(), 100).unwrap(), 200);
            assert!(expiry(cert.der(), 99).is_err());
            assert!(expiry(cert.der(), 200).is_err());
            assert!(expiry(&[1, 2], 100).is_err());
        }
        #[test]
        fn intermittent_accepts_do_not_erase_exhaustion() {
            let start = Instant::now();
            let mut errors = AcceptErrors::default();
            for n in 0..7 {
                assert_eq!(errors.record(start + Duration::from_secs(n * 45)), n as u32 + 1);
            }
            assert_eq!(errors.record(start + Duration::from_secs(6 * 45 + 60)), 1);
        }
        #[test]
        fn bounded_accept_retries() {
            for (i, seconds) in [1, 2, 4, 8, 16, 32].into_iter().enumerate() {
                assert_eq!(recovery(i as u32 + 1, 0), Recovery::Delay(seconds));
            }
            assert_eq!(recovery(7, 0), Recovery::Restart);
            assert_eq!(recovery(7, 1), Recovery::Restart);
            assert_eq!(recovery(7, 2), Recovery::Stop);
        }
        #[test]
        fn rotation_cannot_outlive_credentials() {
            assert!(rotation(100, 100, 200).is_err());
            assert!(rotation(100, 201, 200).is_err());
            assert_eq!(rotation(100, 150, 200).unwrap(), Duration::from_secs(50));
        }
        #[tokio::test]
        async fn fifth_connection_waits_for_capacity() {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let slots = Arc::new(Semaphore::new(LIMIT));
            let mut held = Vec::new();
            let mut clients = Vec::new();
            for _ in 0..4 {
                clients.push(tokio::net::TcpStream::connect(addr).await.unwrap());
                held.push(accept(&listener, slots.clone()).await.unwrap());
            }
            clients.push(tokio::net::TcpStream::connect(addr).await.unwrap());
            assert!(tokio::time::timeout(Duration::from_millis(20), accept(&listener, slots.clone())).await.is_err());
            held.pop();
            let _fifth = tokio::time::timeout(Duration::from_secs(2), accept(&listener, slots)).await.unwrap().unwrap();
        }
        #[test]
        fn credential_must_be_private_regular_and_unaliased() {
            use std::os::unix::fs::{symlink, PermissionsExt};
            let dir =
                std::env::temp_dir().join(format!("translator-test-{}-{}", std::process::id(), rand::random::<u64>()));
            fs::create_dir(&dir).unwrap();
            let file = dir.join("synthetic");
            fs::write(&file, b"test").unwrap();
            let uid = fs::metadata(&file).unwrap().uid();
            fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(read(&file, uid).is_err());
            fs::set_permissions(&file, fs::Permissions::from_mode(if uid == 0 { 0o444 } else { 0o400 })).unwrap();
            assert_eq!(read(&file, uid).unwrap(), b"test");
            assert!(read(&file, uid + 1).is_err());
            let link = dir.join("link");
            symlink(&file, &link).unwrap();
            assert!(read(&link, uid).is_err());
            fs::hard_link(&file, dir.join("alias")).unwrap();
            assert!(read(&file, uid).is_err());
            fs::remove_dir_all(dir).unwrap();
        }
    }
}
