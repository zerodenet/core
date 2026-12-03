use super::*;

#[test]
fn controlled_selection_preserves_the_original_snapshot_no_probe_cases() {
    let control = EgressInterfaceControl::default();
    let loopback: SocketAddr = "127.0.0.1:9".parse().unwrap();
    assert_eq!(
        control.select_for_packet_send(loopback).binding_reason(),
        EgressBindingReason::Loopback
    );
    let ordinary = control.select_for_packet_send("192.0.2.1:9".parse().unwrap());
    assert_eq!(
        ordinary.binding_reason(),
        EgressBindingReason::NoConfiguredInterface
    );
    assert!(ordinary.interface().is_none());
    assert_eq!(
        ordinary.route_lookup_status(),
        EgressRouteLookupStatus::Skipped
    );
    assert_eq!(ordinary.generation(), control.generation());
    let wildcard: SocketAddr = "0.0.0.0:9".parse().unwrap();
    assert_eq!(
        control.select_for_packet_send(wildcard).binding_reason(),
        EgressBindingReason::NoConfiguredInterface
    );
    control.replace_tunnel_addresses(["10.0.0.1".parse().unwrap()]);
    let unavailable = control.select_for_packet_send(wildcard);
    assert_eq!(
        unavailable.binding_reason(),
        EgressBindingReason::TunEgressUnavailable
    );
    assert_eq!(
        unavailable.ensure_connectable().unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );
    control.clear();
    let interface = EgressInterface::new("declared-physical", 1).unwrap();
    control.replace(Some(interface.clone()));
    let actual = control.select_for_packet_send("192.0.2.1:9".parse().unwrap());
    assert_eq!(actual.interface(), Some(&interface));
    assert_eq!(actual.generation(), control.generation());
    assert_eq!(
        actual.route_lookup_status(),
        EgressRouteLookupStatus::Skipped
    );
    assert_eq!(
        actual.binding_reason(),
        EgressBindingReason::TunAddressesUnavailable
    );
}

#[test]
fn controlled_packet_selection_uses_the_published_egress_of_each_family() {
    let control = EgressInterfaceControl::default();
    let physical = EgressInterface::new("declared-physical", 1)
        .unwrap()
        .with_socket_mark(42)
        .unwrap();
    let ipv4 = "192.0.2.1:9".parse().unwrap();
    let ipv6 = "[2001:db8::1]:9".parse().unwrap();
    control.replace_tunnel_addresses(["10.0.0.1".parse().unwrap(), "fd66::1".parse().unwrap()]);
    control.replace_for(false, Some(physical.clone()));
    control.mark_unavailable_for(true, "no_ipv6_route");

    let selected = control.select_for_packet_send(ipv4);
    selected.ensure_connectable().unwrap();
    assert_eq!(selected.interface(), Some(&physical));
    assert_eq!(selected.binding_reason(), EgressBindingReason::TunRoute);
    assert_eq!(selected.generation(), control.generation());
    assert_eq!(
        selected.route_lookup_status(),
        EgressRouteLookupStatus::Skipped
    );

    let unavailable = control.select_for_packet_send(ipv6);
    assert_eq!(
        unavailable.binding_reason(),
        EgressBindingReason::TunEgressUnavailable
    );
    assert_eq!(unavailable.unavailable_reason(), Some("no_ipv6_route"));
    assert_eq!(
        unavailable.ensure_connectable().unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );

    let loopback = control.select_for_packet_send("[::1]:9".parse().unwrap());
    loopback.ensure_connectable().unwrap();
    assert!(loopback.interface().is_none());
    assert_eq!(loopback.binding_reason(), EgressBindingReason::Loopback);
}
