#![cfg(all(feature = "device", any(target_os = "linux", target_os = "android")))]

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixDatagram as StdUnixDatagram;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixDatagram;
use zero_tun::{adopt_owned_fd, AdoptedTunOwner, OwnedTunDevice, TunAcquisitionOutcome, TunDevice};

fn dgram_socketpair() -> (OwnedFd, UnixDatagram) {
    let mut fds = [-1; 2];
    // Intentionally create tun end without SOCK_NONBLOCK or SOCK_CLOEXEC to mirror
    // Android VpnService.Builder.establish().detachFd() default flags.
    let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) };
    assert_eq!(rc, 0, "socketpair failed: {}", io::Error::last_os_error());
    let tun_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let peer_std = unsafe { StdUnixDatagram::from_raw_fd(fds[1]) };
    peer_std
        .set_nonblocking(true)
        .expect("set peer nonblocking");
    let peer = UnixDatagram::from_std(peer_std).expect("register async peer datagram");
    (tun_fd, peer)
}

// F_GETFD observes a process-wide slot, not the original socket. Run only
// tests that probe a closed number away from concurrent descriptor allocation.
fn in_isolated_process(test: &str) -> bool {
    const CHILD: &str = "ZERO_TUN_EXTERNAL_FD_CHILD";
    let name = format!("external_fd::{test}");
    if let Some(selected) = std::env::var_os(CHILD) {
        assert_eq!(selected, name.as_str(), "unexpected isolated fd test");
        return true;
    }

    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &name, "--test-threads=1"])
        .env(CHILD, &name)
        .output()
        .expect("run isolated fd test");
    // An unmatched --exact filter also exits successfully.
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed; 0 failed"),
        "isolated {name} ({}):\n{stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    false
}

fn fd_is_closed(fd: i32) -> bool {
    let rc = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    rc < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EBADF)
}

#[tokio::test]
async fn external_owned_fd_sends_receives_packets_and_emits_close_receipt() {
    if !in_isolated_process("external_owned_fd_sends_receives_packets_and_emits_close_receipt") {
        return;
    }

    let (tun_fd, peer) = dgram_socketpair();
    let raw_tun_fd = tun_fd.as_raw_fd();

    let mut tun = adopt_owned_fd(tun_fd, "tun0").expect("adopt external OwnedFd");
    assert_eq!(tun.name(), "tun0");
    assert_eq!(tun.as_raw_fd(), raw_tun_fd);

    // Must set FD_CLOEXEC and O_NONBLOCK automatically.
    let fd_flags = unsafe { libc::fcntl(raw_tun_fd, libc::F_GETFD) };
    assert_ne!(fd_flags & libc::FD_CLOEXEC, 0, "FD_CLOEXEC must be set");
    let fl_flags = unsafe { libc::fcntl(raw_tun_fd, libc::F_GETFL) };
    assert_ne!(fl_flags & libc::O_NONBLOCK, 0, "O_NONBLOCK must be set");

    // External descriptors skip privileged ioctl/ip commands while validating inputs.
    tun.configure(
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        IpAddr::V4(Ipv4Addr::new(255, 255, 255, 0)),
        1500,
    )
    .expect("external configure is a validated no-op");
    assert_eq!(
        tun.configure(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            1500,
        )
        .unwrap_err()
        .kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(
        tun.configure(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            IpAddr::V4(Ipv4Addr::new(255, 255, 255, 0)),
            0,
        )
        .unwrap_err()
        .kind(),
        io::ErrorKind::InvalidInput
    );

    // Send a raw packet from peer -> TUN and verify async read.
    let inbound_packet = [0x45_u8, 0x00, 0x00, 0x14, 1, 2, 3, 4];
    let written = peer.send(&inbound_packet).await.expect("peer send");
    assert_eq!(written, inbound_packet.len());
    let mut read_buf = [0_u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(2), tun.read(&mut read_buf))
        .await
        .expect("tun read timeout")
        .expect("read packet from tun");
    assert_eq!(&read_buf[..n], &inbound_packet);

    // Write a raw packet from TUN -> peer and verify peer receives it.
    let outbound_packet = [0x45_u8, 0x00, 0x00, 0x18, 9, 8, 7, 6];
    tun.write_all(&outbound_packet)
        .await
        .expect("write packet to tun");
    let mut peer_buf = [0_u8; 64];
    let peer_n = tokio::time::timeout(Duration::from_secs(2), peer.recv(&mut peer_buf))
        .await
        .expect("peer recv timeout")
        .expect("peer recv");
    assert_eq!(peer_n, outbound_packet.len());
    assert_eq!(&peer_buf[..peer_n], &outbound_packet);

    // Explicit close emits receipt and closes the exact descriptor once.
    let identity = tun.owned_identity();
    assert!(identity.closed().is_none());
    let receipt = tun.close_owned().expect("close_owned emits receipt");
    assert_eq!(receipt.interface(), "tun0");
    assert!(receipt.identity().same_owner(&identity));
    assert!(identity.closed().is_some_and(|c| c.matches(&identity)));
    assert!(fd_is_closed(raw_tun_fd), "adopted fd must be closed");
    drop(peer);
}

#[tokio::test]
async fn external_owned_fd_into_channels_bridges_packets() {
    let (tun_fd, peer) = dgram_socketpair();
    let tun = adopt_owned_fd(tun_fd, "tun-ch").expect("adopt external OwnedFd");
    let (tx, mut rx) = tun.into_channels().expect("bridge external fd to channels");

    let pkt_in = vec![0x45, 0x00, 0x00, 0x14, 0xaa, 0xbb];
    let written = peer.send(&pkt_in).await.expect("peer send");
    assert_eq!(written, pkt_in.len());
    let got = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("recv timeout")
        .expect("packet received");
    assert_eq!(got, pkt_in);

    let pkt_out = vec![0x45, 0x00, 0x00, 0x14, 0xcc, 0xdd];
    tx.send(pkt_out.clone()).await.expect("send packet to tun");
    let mut peer_buf = [0_u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(2), peer.recv(&mut peer_buf))
        .await
        .expect("peer recv timeout")
        .expect("peer recv");
    assert_eq!(n, pkt_out.len());
    assert_eq!(&peer_buf[..n], pkt_out.as_slice());

    drop(tx);
    drop(rx);
    drop(peer);
}

#[tokio::test]
async fn external_owned_fd_rejects_invalid_names_and_closes_fd_without_leak() {
    if !in_isolated_process("external_owned_fd_rejects_invalid_names_and_closes_fd_without_leak") {
        return;
    }

    let (tun_fd, _peer) = dgram_socketpair();
    let raw = tun_fd.as_raw_fd();
    let err = adopt_owned_fd(tun_fd, "")
        .err()
        .expect("empty name rejected");
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    assert!(fd_is_closed(raw), "failed adopt_owned_fd must close fd");

    let (tun_fd2, _peer2) = dgram_socketpair();
    let raw2 = tun_fd2.as_raw_fd();
    let err2 = adopt_owned_fd(tun_fd2, "tun\0bad")
        .err()
        .expect("nul name rejected");
    assert_eq!(err2.kind(), io::ErrorKind::InvalidInput);
    assert!(fd_is_closed(raw2), "failed adopt_owned_fd must close fd");
}

#[tokio::test]
async fn adopted_tun_owner_acquire_external_fd_duplicates_and_closes_idempotently() {
    if !in_isolated_process(
        "adopted_tun_owner_acquire_external_fd_duplicates_and_closes_idempotently",
    ) {
        return;
    }

    let (tun_fd, peer) = dgram_socketpair();
    let raw_caller_fd = tun_fd.as_raw_fd();
    let owner = AdoptedTunOwner::new();
    let mut io = owner
        .acquire_external_fd(raw_caller_fd, "android-tun0")
        .expect("acquire external fd");
    assert_eq!(io.name(), "android-tun0");

    // Caller closes its original OwnedFd immediately; owner's dup stays live.
    drop(tun_fd);
    assert!(fd_is_closed(raw_caller_fd));

    let pkt = [0x45_u8, 0x00, 0x00, 0x14, 0x11, 0x22];
    let written = peer.send(&pkt).await.expect("peer send");
    assert_eq!(written, pkt.len());
    let mut buf = [0_u8; 32];
    let n = tokio::time::timeout(Duration::from_secs(2), io.read(&mut buf))
        .await
        .expect("read timeout")
        .expect("read via duplicated fd");
    assert_eq!(&buf[..n], &pkt);

    let identity = io.owned_identity().clone();
    let receipt = io.close_owned().expect("close_owned succeeds");
    assert_eq!(receipt.interface(), "android-tun0");
    assert!(receipt.identity().same_owner(&identity));
    assert!(matches!(
        owner.outcome(),
        TunAcquisitionOutcome::Closed(ref closed) if closed.identity().same_owner(&identity)
    ));
    // Calling owner.close() again is idempotent (no double-close).
    let second = owner.close().expect("idempotent close returns receipt");
    assert!(second.identity().same_owner(&identity));
    drop(peer);
}
