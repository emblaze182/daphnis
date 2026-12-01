//! What the rules on the name tree cost: resolving one device's
//! grants from a rules file (at connect, and for every device on reload),
//! and checking one request against them.

use criterion::{black_box, criterion_group, criterion_main, Criterion};
use moqt::Namespace;
use moqt_relay::rules::{Rules, Want};

fn ns(text: &str) -> Namespace {
    Namespace::new(text.split('/'))
}

/// `count` rules: the sibling rule, a monitor rule, and rules for other
/// customers that do not match the device.
fn rules(count: usize) -> Rules {
    let mut text =
        String::from("** subscribe {parent}/**\nch/acme/*/monitor subscribe {up:2}/**\n");
    for number in 2..count {
        text.push_str(&format!(
            "xx/customer{number}/* subscribe xx/customer{number}/shared/**\n"
        ));
    }
    Rules::parse(&text).expect("rules")
}

fn bench(c: &mut Criterion) {
    let device = ns("xx/acme/site7/4711");
    for count in [10, 100, 1000] {
        let rules = rules(count);
        c.bench_function(&format!("grants of one device, {count} rules"), |b| {
            b.iter(|| rules.grants(black_box(&device)))
        });
    }
    let grants = rules(1000).grants(&device);
    let allowed = Want::Subscribe(ns("xx/acme/site7/4712/to/4711"));
    let refused = Want::Subscribe(ns("xx/acme/site9/5001/to/4711"));
    c.bench_function("check one request, allowed", |b| {
        b.iter(|| grants.allows(black_box(&allowed)))
    });
    c.bench_function("check one request, refused", |b| {
        b.iter(|| grants.allows(black_box(&refused)))
    });
}

criterion_group!(benches, bench);
criterion_main!(benches);
