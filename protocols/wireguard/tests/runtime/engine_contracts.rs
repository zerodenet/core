//! First-party WireGuard Noise engine contract tests:
//! - PSK handshake acceptance & mismatched PSK rejection
//! - Stateless CookieReply challenge/response round-trip under load
//! - Exact timer expiration & `next_timer_delay` projection (90s / 180s / 540s)
//! - Compile-time `ZeroizeOnDrop` verification on AEAD & X25519 key types
use std::{net::SocketAddr, sync::Arc, time::Duration};

use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::ZeroizeOnDrop;

use super::{
    index_table::IndexTable,
    packet::{Packet, WgKind},
    rate_limiter::RateLimiter,
    timers::{REJECT_AFTER_TIME, REKEY_ATTEMPT_TIME},
    tunn::{Tunn, TunnResult},
};

#[test]
fn wireguard_aead_and_static_secret_types_zeroize_on_drop() {
    fn requires_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    fn requires_zeroize<T: zeroize::Zeroize>() {}
    requires_zeroize_on_drop::<ChaCha20Poly1305>();
    requires_zeroize_on_drop::<XChaCha20Poly1305>();
    requires_zeroize::<StaticSecret>();
    assert!(std::mem::needs_drop::<StaticSecret>());
}

fn make_tunn(
    priv_byte: u8,
    peer_byte: u8,
    psk: Option<[u8; 32]>,
    rate_limit: u64,
) -> (Tunn, Arc<RateLimiter>) {
    let secret = StaticSecret::from([priv_byte; 32]);
    let public = PublicKey::from(&secret);
    let peer_secret = StaticSecret::from([peer_byte; 32]);
    let peer_public = PublicKey::from(&peer_secret);
    let rl = Arc::new(RateLimiter::new(&public, rate_limit));
    let tunn = Tunn::new(
        secret,
        peer_public,
        psk,
        None,
        IndexTable::from_os_rng(),
        Arc::clone(&rl),
    )
    .unwrap();
    (tunn, rl)
}

#[test]
fn preshared_key_handshake_succeeds_when_matching_and_rejects_mismatch() {
    let psk = [0x42; 32];
    let (mut a, _) = make_tunn(1, 2, Some(psk), 100);
    let (mut b, _) = make_tunn(2, 1, Some(psk), 100);

    let init = a.format_handshake_initiation(false).unwrap();
    let TunnResult::WriteToNetwork(WgKind::HandshakeResp(resp)) =
        b.handle_incoming_packet(WgKind::HandshakeInit(init))
    else {
        panic!("expected handshake response");
    };
    let TunnResult::WriteToNetwork(WgKind::Data(keepalive)) =
        a.handle_incoming_packet(WgKind::HandshakeResp(resp))
    else {
        panic!("expected confirmation keepalive");
    };
    let TunnResult::WriteToTunnel(plain) = b.handle_incoming_packet(WgKind::Data(keepalive)) else {
        panic!("expected empty keepalive plaintext");
    };
    assert!(plain.is_empty());

    // Mismatched PSK must fail HandshakeResp verification on initiator.
    let (mut c, _) = make_tunn(3, 4, Some([0x11; 32]), 100);
    let (mut d, _) = make_tunn(4, 3, Some([0x22; 32]), 100);
    let init = c.format_handshake_initiation(false).unwrap();
    let TunnResult::WriteToNetwork(WgKind::HandshakeResp(resp)) =
        d.handle_incoming_packet(WgKind::HandshakeInit(init))
    else {
        panic!("responder still replies with its own PSK");
    };
    assert!(matches!(
        c.handle_incoming_packet(WgKind::HandshakeResp(resp)),
        TunnResult::Err(_)
    ));
}

#[test]
fn cookie_reply_challenge_authenticates_mac2_retry_under_load() {
    let src: SocketAddr = "198.51.100.7:51820".parse().unwrap();
    let (mut client, _) = make_tunn(5, 6, None, 100);
    // Rate limit 0 forces an immediate CookieReply challenge on the first handshake.
    let (mut server, server_rl) = make_tunn(6, 5, None, 0);

    let first_init = client.format_handshake_initiation(false).unwrap();
    let first_wire: Packet = WgKind::HandshakeInit(first_init).into();
    let Err(TunnResult::WriteToNetwork(WgKind::CookieReply(cookie_reply))) =
        server_rl.verify_packet(src, first_wire)
    else {
        panic!("expected CookieReply when server is under load");
    };

    assert!(matches!(
        client.handle_incoming_packet(WgKind::CookieReply(cookie_reply)),
        TunnResult::Done
    ));
    assert!(client.handshake.has_cookie());

    // Retry initiation now includes MAC2 computed with the decrypted cookie.
    let retry_init = client.format_handshake_initiation(true).unwrap();
    let retry_wire: Packet = WgKind::HandshakeInit(retry_init).into();
    let verified = server_rl
        .verify_packet(src, retry_wire)
        .unwrap_or_else(|_| panic!("valid MAC2 must bypass rate limit"));
    assert!(matches!(
        server.handle_incoming_packet(verified),
        TunnResult::WriteToNetwork(WgKind::HandshakeResp(_))
    ));
}

#[test]
fn expiration_boundaries_wipe_sessions_at_180s_and_park_at_90s_or_540s() {
    let (mut client, _) = make_tunn(7, 8, None, 100);
    let (mut server, _) = make_tunn(8, 7, None, 100);

    // Exhausted handshake attempts park the peer at exactly REKEY_ATTEMPT_TIME (90s).
    let init = client.format_handshake_initiation(false).unwrap();
    let started = client.timers.time_last_handshake_started;
    assert!(client.next_timer_delay().is_some());
    assert!(!client.refresh_expiration_at(started + REKEY_ATTEMPT_TIME - Duration::from_millis(1)));
    assert!(client.refresh_expiration_at(started + REKEY_ATTEMPT_TIME));
    assert!(client.is_expired());
    assert!(client.next_timer_delay().is_none());

    // Fresh handshake establishes session; session expires strictly after REJECT_AFTER_TIME (180s),
    // and full connection expires at 3 * REJECT_AFTER_TIME (540s).
    let TunnResult::WriteToNetwork(WgKind::HandshakeResp(resp)) =
        server.handle_incoming_packet(WgKind::HandshakeInit(init))
    else {
        panic!("expected response");
    };
    // Re-initiate on client to revive cleanly from expiration.
    let init2 = client.format_handshake_initiation(false).unwrap();
    assert!(!client.is_expired());
    let TunnResult::WriteToNetwork(WgKind::HandshakeResp(resp2)) =
        server.handle_incoming_packet(WgKind::HandshakeInit(init2))
    else {
        panic!("expected second response");
    };
    let _ = resp;
    assert!(matches!(
        client.handle_incoming_packet(WgKind::HandshakeResp(resp2)),
        TunnResult::WriteToNetwork(WgKind::Data(_))
    ));
    let established = client.timers.time_session_established;
    assert!(client.prepared_data_session_live(1, established + REJECT_AFTER_TIME));
    assert!(!client
        .prepared_data_session_live(1, established + REJECT_AFTER_TIME + Duration::from_nanos(1)));
    assert!(!client.refresh_expiration_at(established + REJECT_AFTER_TIME + Duration::from_secs(1)));
    assert!(client.current_session().is_none());
    assert!(client.refresh_expiration_at(established + REJECT_AFTER_TIME * 3));
    assert!(client.is_expired());
    assert!(client.next_timer_delay().is_none());
}
