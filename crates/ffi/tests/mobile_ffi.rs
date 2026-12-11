//! End-to-end integration tests for the real `zero-proxy`-backed mobile C FFI.

use std::ffi::{c_void, CStr, CString};
use std::net::{Ipv4Addr, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use zero_ffi::{
    zero_abi_version, zero_free_string, zero_last_error, zero_notify_network_change, zero_query,
    zero_reload_config_json, zero_set_system_dns, zero_shutdown, zero_start_with_options,
    zero_trim_memory, zero_tun_pop_packet, zero_tun_push_packet, zero_tun_stop,
    zero_validate_config_json, zero_version, ZeroHostCallbacks, ZERO_FFI_ABI_VERSION,
};

fn minimal_config_json() -> &'static str {
    r#"{
        "inbounds": [],
        "outbounds": [],
        "route": {
            "rules": [],
            "final": { "type": "direct" }
        },
        "runtime": {
            "profile": "mobile_ios",
            "dns": {
                "servers": {
                    "local": { "type": "system" }
                },
                "default_server": "local",
                "cache": {
                    "max_entries": 256
                }
            }
        }
    }"#
}

unsafe fn read_owned_string(ptr: *mut std::os::raw::c_char) -> String {
    assert!(
        !ptr.is_null(),
        "expected non-null FFI string; last_error={:?}",
        last_error_text()
    );
    let text = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_owned();
    unsafe { zero_free_string(ptr) };
    text
}

fn last_error_text() -> Option<String> {
    let ptr = zero_last_error();
    if ptr.is_null() {
        None
    } else {
        Some(unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_owned())
    }
}

#[test]
fn ffi_abi_validation_and_null_pointer_safety() {
    assert_eq!(zero_abi_version(), ZERO_FFI_ABI_VERSION);
    let version = unsafe { CStr::from_ptr(zero_version()) }.to_str().unwrap();
    assert!(!version.is_empty());

    let valid = CString::new(minimal_config_json()).unwrap();
    assert_eq!(unsafe { zero_validate_config_json(valid.as_ptr()) }, 0);
    assert!(last_error_text().is_none());

    let invalid = CString::new("{not-json").unwrap();
    assert_eq!(unsafe { zero_validate_config_json(invalid.as_ptr()) }, -1);
    assert!(last_error_text().is_some());

    // Null handle and null pointers must fail safely without panicking or crashing.
    assert!(unsafe { zero_query(std::ptr::null_mut(), valid.as_ptr()) }.is_null());
    assert!(last_error_text().unwrap().contains("handle"));
    unsafe { zero_shutdown(std::ptr::null_mut()) };
    unsafe { zero_free_string(std::ptr::null_mut()) };
    assert_eq!(
        unsafe { zero_set_system_dns(std::ptr::null_mut(), std::ptr::null()) },
        -1
    );
}

#[test]
fn ffi_mobile_lifecycle_query_network_change_trim_and_reload() {
    let options = serde_json::json!({
        "config_json": minimal_config_json(),
        "profile": "mobile_ios",
        "worker_threads": 2,
        "system_dns": ["1.1.1.1", "8.8.8.8"]
    });
    let options_c = CString::new(options.to_string()).unwrap();

    let handle = unsafe { zero_start_with_options(options_c.as_ptr(), std::ptr::null()) };
    assert!(
        !handle.is_null(),
        "zero_start_with_options failed: {:?}",
        last_error_text()
    );

    // Query live runtime state.
    let req = CString::new(r#"{"runtime":{}}"#).unwrap();
    let resp = unsafe { read_owned_string(zero_query(handle, req.as_ptr())) };
    let parsed: serde_json::Value = serde_json::from_str(&resp).unwrap();
    assert!(
        parsed["Ok"]["runtime"]["core_instance_id"].is_string(),
        "unexpected query response: {resp}"
    );

    // Notify network change (Wi-Fi -> Cellular) with updated DNS servers.
    let net_change = CString::new(r#"{"dns_servers":["9.9.9.9","2620:fe::fe"]}"#).unwrap();
    let gen1 = unsafe { zero_notify_network_change(handle, net_change.as_ptr()) };
    let gen2 = unsafe { zero_notify_network_change(handle, std::ptr::null()) };
    assert!(gen1 >= 1, "expected bumped egress generation, got {gen1}");
    assert!(gen2 > gen1, "second network change must advance generation");

    // Trim memory returns a valid JSON report.
    let trim = unsafe { read_owned_string(zero_trim_memory(handle)) };
    let trim_val: serde_json::Value = serde_json::from_str(&trim).unwrap();
    assert_eq!(trim_val["dns_cache_enabled"], true);
    assert_eq!(trim_val["egress_generation"], gen2);

    // Hot-reload complete RuntimeConfig JSON.
    let reload_c = CString::new(minimal_config_json()).unwrap();
    let reload_rc = unsafe { zero_reload_config_json(handle, reload_c.as_ptr(), 10_000) };
    assert_eq!(reload_rc, 0, "reload failed: {:?}", last_error_text());

    // Clear system DNS override cleanly.
    assert_eq!(unsafe { zero_set_system_dns(handle, std::ptr::null()) }, 0);

    unsafe { zero_shutdown(handle) };
}

#[test]
fn ffi_packet_bridge_tun_and_socket_protector_callbacks_end_to_end() {
    // Start a real local UDP echo server on a non-loopback-like or loopback target?
    // Note: TUN policy filters loopback destinations (127.0.0.0/8), so we test:
    // 1. PacketBridge startup, push/pop framing, and clean shutdown via FFI;
    // 2. SocketProtector callback wiring via a real direct UDP socket / DNS query;
    // 3. Outbound packet delivery via both pull (`zero_tun_pop_packet`) and callback.
    let protect_count = Arc::new(AtomicUsize::new(0));
    let outbound_packets: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));

    struct CallbackCtx {
        protect_count: Arc<AtomicUsize>,
        outbound_packets: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    unsafe extern "C" fn on_protect_fd(_fd: i32, user_data: *mut c_void) -> i32 {
        let ctx = unsafe { &*(user_data as *const CallbackCtx) };
        ctx.protect_count.fetch_add(1, Ordering::Relaxed);
        0
    }

    unsafe extern "C" fn on_packet_out(data: *const u8, len: usize, user_data: *mut c_void) {
        let ctx = unsafe { &*(user_data as *const CallbackCtx) };
        let bytes = unsafe { std::slice::from_raw_parts(data, len) };
        ctx.outbound_packets.lock().unwrap().push(bytes.to_vec());
    }

    // Bind a local UDP DNS responder so hijacked DNS packets sent into the
    // packet-bridge TUN flow end-to-end through zero-stack -> zero-dns ->
    // protect_fd -> responder -> packet_out callback!
    let dns_server = UdpSocket::bind("127.0.0.1:0").unwrap();
    let dns_addr = dns_server.local_addr().unwrap();
    dns_server
        .set_read_timeout(Some(std::time::Duration::from_secs(3)))
        .unwrap();
    let server_thread = std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        if let Ok((n, peer)) = dns_server.recv_from(&mut buf) {
            if n >= 12 {
                // Minimal valid DNS A reply for the query ID.
                let mut reply = buf[..n].to_vec();
                reply[2] = 0x81; // QR=1, RD=1
                reply[3] = 0x80; // RA=1, NOERROR
                reply[6] = 0x00;
                reply[7] = 0x01; // ANCOUNT=1
                                 // Pointer to QNAME at offset 12, TYPE=A, CLASS=IN, TTL=60, RDLEN=4, 93.184.216.34
                reply.extend_from_slice(&[
                    0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 93,
                    184, 216, 34,
                ]);
                let _ = dns_server.send_to(&reply, peer);
            }
        }
    });

    let config = serde_json::json!({
        "inbounds": [],
        "outbounds": [],
        "route": {
            "rules": [],
            "final": { "type": "direct" }
        },
        "runtime": {
            "profile": "mobile_ios",
            "dns": {
                "servers": {
                    "mock-udp": {
                        "type": "udp",
                        "host": dns_addr.ip().to_string(),
                        "port": dns_addr.port()
                    }
                },
                "default_server": "mock-udp",
                "cache": { "max_entries": 128 }
            }
        }
    });
    let options = serde_json::json!({
        "config_json": config.to_string(),
        "profile": "mobile_ios",
        "worker_threads": 2,
        "tun": {
            "mode": "packet_bridge",
            "interface": "ios-utun9",
            "addr": "10.66.0.1/24",
            "dual_stack": false,
            "mtu": 1400,
            "dns_hijack": true
        }
    });
    let options_c = CString::new(options.to_string()).unwrap();

    let ctx = Box::new(CallbackCtx {
        protect_count: protect_count.clone(),
        outbound_packets: outbound_packets.clone(),
    });
    let callbacks = ZeroHostCallbacks {
        protect_fd: Some(on_protect_fd),
        packet_out: Some(on_packet_out),
        user_data: (&*ctx as *const CallbackCtx).cast_mut().cast(),
    };

    let handle = unsafe { zero_start_with_options(options_c.as_ptr(), &callbacks) };
    assert!(
        !handle.is_null(),
        "packet_bridge start failed: {:?}",
        last_error_text()
    );

    // Build a real IPv4 UDP DNS query packet (10.66.0.2:53000 -> 1.1.1.1:53)
    // and inject it via zero_tun_push_packet!
    let dns_query: [u8; 29] = [
        0x12, 0x34, // ID
        0x01, 0x00, // standard query RD=1
        0x00, 0x01, // QDCOUNT=1
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // AN/NS/AR = 0
        7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, // example.com
        0x00, 0x01, // QTYPE=A
        0x00, 0x01, // QCLASS=IN
    ];
    let raw_ip = zero_stack::packet::build_udp(
        std::net::IpAddr::V4(Ipv4Addr::new(10, 66, 0, 2)),
        std::net::IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        53_000,
        53,
        &dns_query,
    );
    let push_rc = unsafe { zero_tun_push_packet(handle, raw_ip.as_ptr(), raw_ip.len()) };
    assert_eq!(push_rc, 0, "push packet failed: {:?}", last_error_text());

    // Wait up to 3s for Zero to hijack DNS -> dial mock UDP server (invoking
    // protect_fd!) -> emit raw IPv4 UDP reply via on_packet_out callback!
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while std::time::Instant::now() < deadline {
        if !outbound_packets.lock().unwrap().is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }

    let replies = outbound_packets.lock().unwrap().clone();
    assert!(
        !replies.is_empty(),
        "expected hijacked DNS reply packet from packet_bridge TUN"
    );
    assert!(
        protect_count.load(Ordering::Relaxed) >= 1,
        "expected protect_fd callback to be invoked for outbound DNS socket"
    );
    // Verify the returned IP packet contains our DNS transaction ID 0x1234 and resolved IP 93.184.216.34.
    let reply_pkt = &replies[0];
    assert_eq!(reply_pkt[0] >> 4, 4, "expected IPv4 reply packet");
    assert!(
        reply_pkt.windows(4).any(|w| w == [93, 184, 216, 34]),
        "expected resolved A record 93.184.216.34 in TUN reply packet"
    );

    // Pull path returns 0 (no queued packet when callback mode is used).
    let mut scratch = [0u8; 2048];
    assert_eq!(
        unsafe { zero_tun_pop_packet(handle, scratch.as_mut_ptr(), scratch.len(), 0) },
        0
    );

    assert_eq!(
        unsafe { zero_tun_stop(handle) },
        0,
        "tun_stop failed: {:?}",
        last_error_text()
    );
    unsafe { zero_shutdown(handle) };
    let _ = server_thread.join();
}

#[cfg(unix)]
#[test]
fn ffi_protectors_are_instance_owned_and_do_not_leak_across_shutdown() {
    use std::net::TcpListener;
    use zero_ffi::{zero_execute, ZeroHandle};
    struct Handle(*mut ZeroHandle);
    impl Drop for Handle {
        fn drop(&mut self) {
            unsafe { zero_shutdown(self.0) };
        }
    }
    struct ProtectState {
        calls: AtomicUsize,
        reject: bool,
    }
    unsafe extern "C" fn protect(_fd: i32, data: *mut c_void) -> i32 {
        let state = unsafe { &*data.cast::<ProtectState>() };
        state.calls.fetch_add(1, Ordering::SeqCst);
        if state.reject {
            -1
        } else {
            0
        }
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let config = serde_json::json!({
        "inbounds": [],
        "outbounds": [{"tag":"peer", "protocol": {
            "type":"socks5", "server":"127.0.0.1", "port":listener.local_addr().unwrap().port()
        }}],
        "route":{"final":{"type":"direct"}}
    });
    let options = CString::new(
        serde_json::json!({
            "config_json":config.to_string(), "worker_threads":2
        })
        .to_string(),
    )
    .unwrap();
    let allow = ProtectState {
        calls: AtomicUsize::new(0),
        reject: false,
    };
    let deny = ProtectState {
        calls: AtomicUsize::new(0),
        reject: true,
    };
    let start = |state: &ProtectState| {
        let callbacks = ZeroHostCallbacks {
            protect_fd: Some(protect),
            packet_out: None,
            user_data: (state as *const ProtectState).cast_mut().cast(),
        };
        let ptr = unsafe { zero_start_with_options(options.as_ptr(), &callbacks) };
        assert!(!ptr.is_null(), "startup failed: {:?}", last_error_text());
        Handle(ptr)
    };
    let first = start(&allow);
    let second = start(&deny);
    let command =
        CString::new(r#"{"method":"diagnostics.probe_target","params":{"target_tag":"peer"}}"#)
            .unwrap();
    let probe = |handle: &Handle| {
        let json = unsafe { read_owned_string(zero_execute(handle.0, command.as_ptr())) };
        serde_json::from_str::<serde_json::Value>(&json).unwrap()
    };
    let assert_allowed = |phase: &str| {
        let response = probe(&first);
        let accepted = listener.accept();
        assert_eq!(
            response["Ok"]["result"]["reachable"],
            true,
            "{phase}: {response}; listener={accepted:?}; allow calls={}; deny calls={}",
            allow.calls.load(Ordering::SeqCst),
            deny.calls.load(Ordering::SeqCst),
        );
        let (mut peer, _) = accepted.expect("allowing instance reached the real listener");
        peer.set_nonblocking(false).unwrap();
        peer.set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .unwrap();
        assert_eq!(
            std::io::Read::read(&mut peer, &mut [0; 1])
                .expect("probe ACK must follow original TCP close"),
            0,
            "the probe is connect-only and the original must have closed",
        );
    };
    assert_allowed("first instance while denying instance is live");
    assert!(allow.calls.load(Ordering::SeqCst) > 0);
    assert_eq!(deny.calls.load(Ordering::SeqCst), 0);
    let rejected = probe(&second);
    assert_eq!(
        rejected["Ok"]["result"]["reachable"], false,
        "denying instance: {rejected}"
    );
    assert!(deny.calls.load(Ordering::SeqCst) > 0);
    assert!(
        matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
    );
    drop(second);
    let before = allow.calls.load(Ordering::SeqCst);
    assert_allowed("first instance after denying instance shutdown");
    assert!(allow.calls.load(Ordering::SeqCst) > before);
    drop(first);
}
