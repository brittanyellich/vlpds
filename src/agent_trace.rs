//! Test-only capture on the future that actually processes a synthetic request.
//! Never print captured records or the matching credential on failure.
use std::sync::{Arc, Mutex};
use tracing::instrument::WithSubscriber;

#[derive(Clone, Default)]
struct Sink(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(crate) async fn checked<F: std::future::Future>(markers: &[&str], work: F) -> F::Output {
    let sink = Sink::default();
    let output = sink.clone();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .flatten_event(true)
        .with_span_events(tracing_subscriber::fmt::format::FmtSpan::NEW)
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || sink.clone())
        .finish();
    let result = async {
        tracing::info!("capture-active");
        work.await
    }
    .with_subscriber(subscriber)
    .await;
    let records = output.0.lock().unwrap();
    let logs = std::str::from_utf8(&records).expect("invalid trace encoding");
    assert!(logs.contains("capture-active"), "inactive trace capture");
    for marker in markers.iter().copied().chain(["did:", "did%3A", "did%3a", "-----BEGIN CERTIFICATE", "Bearer "]) {
        assert!(!marker.is_empty() && !logs.contains(marker), "sensitive material in agent traces");
    }
    result
}

#[tokio::test]
#[should_panic(expected = "sensitive material in agent traces")]
async fn detects_span_fields_even_without_events() {
    checked(&["synthetic-canary"], async {
        let _span = tracing::info_span!("sample", payload = "synthetic-canary");
    })
    .await;
}
