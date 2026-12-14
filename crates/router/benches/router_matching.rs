use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;

use zero_core::{Address, MacAddress};
use zero_router::{RouteAction, RouteContext, RouteMode, Rule, RuleCondition, RuleSet};

fn build_realistic_ruleset() -> RuleSet {
    let mut rules = Vec::new();
    for i in 0..32 {
        rules.push(Rule {
            condition: RuleCondition::Domain(vec![
                format!("service-{i}.internal.example"),
                format!("cdn-{i}.assets.example"),
            ]),
            action: RouteAction::Route(format!("group-{i}")),
            mode: RouteMode::Auto,
        });
    }
    for i in 0..16 {
        rules.push(Rule {
            condition: RuleCondition::DomainKeyword(vec![
                format!("telemetry-{i}"),
                format!("tracker-{i}"),
            ]),
            action: RouteAction::Reject,
            mode: RouteMode::Auto,
        });
    }
    for i in 0..12 {
        rules.push(Rule {
            condition: RuleCondition::ProcessPath(vec![
                format!(r"C:\Program Files\Vendor{i}\App\*"),
                format!("/opt/vendor-{i}/bin/*"),
            ]),
            action: RouteAction::Direct,
            mode: RouteMode::Auto,
        });
    }
    rules.push(Rule {
        condition: RuleCondition::SourceMac(vec![
            MacAddress::parse("aa:bb:cc:dd:ee:01").unwrap(),
            MacAddress::parse("aa:bb:cc:dd:ee:02").unwrap(),
        ]),
        action: RouteAction::Route("lan-media".to_owned()),
        mode: RouteMode::Auto,
    });
    rules.push(Rule {
        condition: RuleCondition::Domain(vec!["target.example.com".to_owned()]),
        action: RouteAction::Route("proxy".to_owned()),
        mode: RouteMode::Auto,
    });
    RuleSet::new(rules, RouteAction::Direct)
}

fn bench_case(name: &str, iterations: usize, mut f: impl FnMut()) {
    // Warmup
    for _ in 0..(iterations / 10).max(1) {
        f();
    }
    let start = Instant::now();
    for _ in 0..iterations {
        f();
    }
    let elapsed = start.elapsed();
    let ns_per_op = elapsed.as_nanos() as f64 / iterations as f64;
    let mops = (iterations as f64) / elapsed.as_secs_f64() / 1_000_000.0;
    println!(
        "{name:36} {:8.1} ns/op  ({:6.2} M lookups/s)",
        ns_per_op, mops
    );
}

fn main() {
    let ruleset = build_realistic_ruleset();
    let domain_addr = Address::Domain("api.target.example.com".to_owned());
    let miss_addr = Address::Domain("unmatched.public-site.org".to_owned());
    let src_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50));
    let other_mac = MacAddress::parse("11:22:33:44:55:66").unwrap();

    bench_case("domain+keyword+process_path hit", 100_000, || {
        let ctx = RouteContext::new(&domain_addr)
            .with_source_ip(Some(src_ip))
            .with_source_mac(Some(other_mac))
            .with_process_path(Some(r"C:\Users\Alice\Desktop\browser.exe"));
        black_box(ruleset.decide_ref_with_context(ctx));
    });

    bench_case("full-scan miss (62 rules)", 100_000, || {
        let ctx = RouteContext::new(&miss_addr)
            .with_source_ip(Some(src_ip))
            .with_source_mac(Some(other_mac))
            .with_process_path(Some(r"C:\Users\Alice\Desktop\browser.exe"));
        black_box(ruleset.decide_ref_with_context(ctx));
    });

    bench_case("process_path hit (rule #59)", 100_000, || {
        let ctx = RouteContext::new(&miss_addr)
            .with_process_path(Some(r"C:\Program Files\Vendor11\App\worker.exe"));
        black_box(ruleset.decide_ref_with_context(ctx));
    });
}
