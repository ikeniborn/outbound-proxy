use criterion::{criterion_group, criterion_main, BatchSize, Criterion};
use hyper::{Method, Request};
use std::hint::black_box;

fn forwarding(c: &mut Criterion) {
    for (method, target) in [
        (Method::GET, "http://origin.invalid/data"),
        (Method::CONNECT, "origin.invalid:443"),
    ] {
        let request = Request::builder()
            .method(method.clone())
            .uri(target)
            .header("Host", "origin.invalid")
            .header("Connection", "x-extra, keep-alive")
            .header("x-extra", "ignored")
            .header("Proxy-Authorization", "discard")
            .body(())
            .unwrap();
        c.bench_function(&format!("prepare {method}"), |b| {
            b.iter_batched_ref(
                || request.clone(),
                |candidate| proxy::forward::prepare(black_box(candidate)).unwrap(),
                BatchSize::SmallInput,
            )
        });
    }
}
criterion_group!(benches, forwarding);
criterion_main!(benches);
