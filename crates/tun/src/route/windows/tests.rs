use super::{desired_host_exclusions, select_usable_default_route, MIB_IPFORWARD_ROW2};
use crate::route::{EgressUnavailableReason, FamilyEgressState, RouteInterface};
use std::net::IpAddr;

#[test]
fn skips_a_disconnected_lower_metric_default_route() {
    let routes = [default_route(18, 5), default_route(10, 45)];

    let selected = select_usable_default_route(
        &routes,
        77,
        |interface_index| interface_index != 18,
        |route| u64::from(route.Metric),
    )
    .expect("connected higher-metric route should remain eligible");

    assert_eq!(selected.InterfaceIndex, 10);
}

#[test]
fn excludes_tun_and_non_default_routes_before_ranking() {
    let mut non_default = default_route(5, 0);
    non_default.DestinationPrefix.PrefixLength = 1;
    let routes = [default_route(77, 0), non_default, default_route(18, 25)];

    let selected =
        select_usable_default_route(&routes, 77, |_| true, |route| u64::from(route.Metric))
            .expect("physical default route should remain eligible");

    assert_eq!(selected.InterfaceIndex, 18);
}

#[test]
fn returns_none_when_every_physical_default_route_is_unusable() {
    let routes = [default_route(18, 5), default_route(10, 45)];

    assert!(
        select_usable_default_route(&routes, 77, |_| false, |route| u64::from(route.Metric),)
            .is_none()
    );
}

#[test]
fn skips_expired_and_loopback_default_routes() {
    let mut expired = default_route(18, 1);
    expired.ValidLifetime = 0;
    let mut loopback = default_route(19, 2);
    loopback.Loopback = true;
    let healthy = default_route(10, 45);
    let routes = [expired, loopback, healthy];

    let selected =
        select_usable_default_route(&routes, 77, |_| true, |route| u64::from(route.Metric))
            .expect("healthy default route should be selected over expired/loopback entries");

    assert_eq!(selected.InterfaceIndex, 10);
}

fn default_route(interface_index: u32, metric: u32) -> MIB_IPFORWARD_ROW2 {
    MIB_IPFORWARD_ROW2 {
        InterfaceIndex: interface_index,
        Metric: metric,
        ValidLifetime: u32::MAX,
        ..Default::default()
    }
}

#[test]
fn windows_desired_exclusions_skip_on_link_gateway_dns_and_keep_off_link_dns() {
    let available =
        FamilyEgressState::Available(RouteInterface::new("Wi-Fi".to_owned(), 10).unwrap());
    let captured = ["0.0.0.0/1".parse().unwrap(), "128.0.0.0/1".parse().unwrap()];
    let connected = ["192.168.1.0/24".parse().unwrap()];
    let excluded: Vec<IpAddr> = vec![
        "192.168.1.1".parse().unwrap(),
        "192.168.1.53".parse().unwrap(),
        "1.1.1.1".parse().unwrap(),
        "8.8.8.8".parse().unwrap(),
        "2606:4700:4700::1111".parse().unwrap(),
    ];

    assert_eq!(
        desired_host_exclusions(&excluded, false, &available, &captured, &connected),
        vec![
            "1.1.1.1".parse::<IpAddr>().unwrap(),
            "8.8.8.8".parse::<IpAddr>().unwrap(),
        ]
    );
    let unavailable = FamilyEgressState::Unavailable(EgressUnavailableReason::NoDefaultRoute);
    assert!(
        desired_host_exclusions(&excluded, false, &unavailable, &captured, &connected).is_empty()
    );
}
