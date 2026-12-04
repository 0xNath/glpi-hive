//! Prometheus `/metrics` exposition and lightweight HTTP exporter for `glpi-hive`.
//!
//! Exposes:
//! - `hive_requests_total{provider,status}` (counter)
//! - `hive_cache_hits_total` (counter)
//! - `hive_cache_misses_total` (counter)
//! - `hive_secrets_redacted_total` (counter)
//! - `hive_hitl_approvals_total{decision}` (counter)
//! - `hive_circuit_breaker_state{provider}` (gauge: `0=closed`, `1=half_open`, `2=open`)
//! - `hive_request_duration_seconds` (histogram with `_bucket`, `_sum`, `_count`)

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::circuit_breaker::CircuitState;

/// Standard Prometheus HTTP/LLM latency histogram bucket upper bounds (in seconds).
pub const DEFAULT_LATENCY_BUCKETS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0,
];

/// Content-Type header for Prometheus text exposition format 0.0.4.
pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

#[derive(Debug)]
struct LatencyHistogram {
    bounds: Vec<f64>,
    bucket_counts: Vec<u64>,
    count: u64,
    sum_seconds: f64,
}

impl LatencyHistogram {
    fn new(bounds: &[f64]) -> Self {
        let mut sorted = bounds.to_vec();
        sorted.sort_by(f64::total_cmp);
        let len = sorted.len();
        Self {
            bounds: sorted,
            bucket_counts: vec![0; len],
            count: 0,
            sum_seconds: 0.0,
        }
    }

    fn observe(&mut self, seconds: f64) {
        let value = if seconds.is_finite() && seconds >= 0.0 {
            seconds
        } else {
            0.0
        };
        for (idx, &upper) in self.bounds.iter().enumerate() {
            if value <= upper {
                self.bucket_counts[idx] = self.bucket_counts[idx].saturating_add(1);
            }
        }
        self.count = self.count.saturating_add(1);
        self.sum_seconds += value;
    }
}

/// Thread-safe Prometheus metrics registry for `glpi-hive`.
#[derive(Debug)]
pub struct HiveMetrics {
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    secrets_redacted: AtomicU64,
    requests: Mutex<BTreeMap<(String, String), u64>>,
    hitl_approvals: Mutex<BTreeMap<String, u64>>,
    circuit_states: Mutex<BTreeMap<String, u64>>,
    latency: Mutex<LatencyHistogram>,
}

impl Default for HiveMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl HiveMetrics {
    /// Create a new metrics registry with [`DEFAULT_LATENCY_BUCKETS`].
    pub fn new() -> Self {
        Self::with_buckets(DEFAULT_LATENCY_BUCKETS)
    }

    /// Create a new metrics registry with custom histogram bucket boundaries.
    pub fn with_buckets(buckets: &[f64]) -> Self {
        Self {
            cache_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
            secrets_redacted: AtomicU64::new(0),
            requests: Mutex::new(BTreeMap::new()),
            hitl_approvals: Mutex::new(BTreeMap::new()),
            circuit_states: Mutex::new(BTreeMap::new()),
            latency: Mutex::new(LatencyHistogram::new(buckets)),
        }
    }

    /// Increment `hive_requests_total{provider,status}`.
    pub fn inc_request(&self, provider: &str, status: &str) {
        if let Ok(mut map) = self.requests.lock() {
            let entry = map
                .entry((provider.to_owned(), status.to_owned()))
                .or_insert(0);
            *entry = entry.saturating_add(1);
        }
    }

    /// Increment `hive_cache_hits_total`.
    pub fn inc_cache_hit(&self) {
        self.cache_hits.fetch_add(1, Ordering::Relaxed);
    }

    /// Increment `hive_cache_misses_total`.
    pub fn inc_cache_miss(&self) {
        self.cache_misses.fetch_add(1, Ordering::Relaxed);
    }

    /// Increment `hive_secrets_redacted_total` by `count`.
    pub fn add_secrets_redacted(&self, count: u64) {
        self.secrets_redacted.fetch_add(count, Ordering::Relaxed);
    }

    /// Increment `hive_hitl_approvals_total{decision}` (e.g. `"approved"`, `"rejected"`, `"pending"`).
    pub fn inc_hitl_approval(&self, decision: &str) {
        if let Ok(mut map) = self.hitl_approvals.lock() {
            let entry = map.entry(decision.to_owned()).or_insert(0);
            *entry = entry.saturating_add(1);
        }
    }

    /// Set `hive_circuit_breaker_state{provider}` (`0=closed`, `1=half_open`, `2=open`).
    pub fn set_circuit_breaker_state(&self, provider: &str, state: CircuitState) {
        if let Ok(mut map) = self.circuit_states.lock() {
            map.insert(provider.to_owned(), state.as_metric_value());
        }
    }

    /// Observe a request latency sample in `hive_request_duration_seconds`.
    pub fn observe_request_duration(&self, duration: Duration) {
        self.observe_request_duration_secs(duration.as_secs_f64());
    }

    /// Observe a request latency sample in seconds.
    pub fn observe_request_duration_secs(&self, seconds: f64) {
        if let Ok(mut hist) = self.latency.lock() {
            hist.observe(seconds);
        }
    }

    /// Render all metrics in Prometheus Text Exposition Format 0.0.4.
    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(2048);

        // 1. hive_requests_total{provider,status}
        out.push_str("# HELP hive_requests_total Total LLM and pipeline requests processed by provider and status.\n");
        out.push_str("# TYPE hive_requests_total counter\n");
        if let Ok(map) = self.requests.lock() {
            for ((provider, status), value) in map.iter() {
                let _ = writeln!(
                    out,
                    "hive_requests_total{{provider=\"{}\",status=\"{}\"}} {value}",
                    escape_label(provider),
                    escape_label(status),
                );
            }
        }

        // 2. hive_cache_hits_total
        out.push_str("# HELP hive_cache_hits_total Total ACL-scoped prompt cache hits.\n");
        out.push_str("# TYPE hive_cache_hits_total counter\n");
        let _ = writeln!(
            out,
            "hive_cache_hits_total {}",
            self.cache_hits.load(Ordering::Relaxed)
        );

        // 3. hive_cache_misses_total
        out.push_str("# HELP hive_cache_misses_total Total ACL-scoped prompt cache misses.\n");
        out.push_str("# TYPE hive_cache_misses_total counter\n");
        let _ = writeln!(
            out,
            "hive_cache_misses_total {}",
            self.cache_misses.load(Ordering::Relaxed)
        );

        // 4. hive_secrets_redacted_total
        out.push_str("# HELP hive_secrets_redacted_total Total secrets redacted before RAG indexing or LLM submission.\n");
        out.push_str("# TYPE hive_secrets_redacted_total counter\n");
        let _ = writeln!(
            out,
            "hive_secrets_redacted_total {}",
            self.secrets_redacted.load(Ordering::Relaxed)
        );

        // 5. hive_hitl_approvals_total{decision}
        out.push_str(
            "# HELP hive_hitl_approvals_total Total Human-in-the-Loop tool approval decisions.\n",
        );
        out.push_str("# TYPE hive_hitl_approvals_total counter\n");
        if let Ok(map) = self.hitl_approvals.lock() {
            for (decision, value) in map.iter() {
                let _ = writeln!(
                    out,
                    "hive_hitl_approvals_total{{decision=\"{}\"}} {value}",
                    escape_label(decision),
                );
            }
        }

        // 6. hive_circuit_breaker_state{provider}
        out.push_str("# HELP hive_circuit_breaker_state Current provider circuit breaker state (0=closed, 1=half_open, 2=open).\n");
        out.push_str("# TYPE hive_circuit_breaker_state gauge\n");
        if let Ok(map) = self.circuit_states.lock() {
            for (provider, value) in map.iter() {
                let _ = writeln!(
                    out,
                    "hive_circuit_breaker_state{{provider=\"{}\"}} {value}",
                    escape_label(provider),
                );
            }
        }

        // 7. hive_request_duration_seconds histogram
        out.push_str(
            "# HELP hive_request_duration_seconds Request processing latency in seconds.\n",
        );
        out.push_str("# TYPE hive_request_duration_seconds histogram\n");
        if let Ok(hist) = self.latency.lock() {
            for (bound, count) in hist.bounds.iter().zip(hist.bucket_counts.iter()) {
                let _ = writeln!(
                    out,
                    "hive_request_duration_seconds_bucket{{le=\"{bound}\"}} {count}"
                );
            }
            let _ = writeln!(
                out,
                "hive_request_duration_seconds_bucket{{le=\"+Inf\"}} {}",
                hist.count
            );
            let _ = writeln!(
                out,
                "hive_request_duration_seconds_sum {:.6}",
                hist.sum_seconds
            );
            let _ = writeln!(out, "hive_request_duration_seconds_count {}", hist.count);
        }

        out
    }
}

/// Serve Prometheus `/metrics` (and `/healthz`) over HTTP/1.1 until `shutdown` fires.
pub async fn serve_metrics(
    listener: TcpListener,
    metrics: Arc<HiveMetrics>,
    mut shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    return Ok(());
                }
            }
            accept_res = listener.accept() => {
                let (mut socket, _) = accept_res?;
                let metrics_ref = Arc::clone(&metrics);
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let Ok(n) = socket.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");

                    let (status_line, content_type, body) = match (method, path) {
                        ("GET", "/metrics") => (
                            "HTTP/1.1 200 OK",
                            PROMETHEUS_CONTENT_TYPE,
                            metrics_ref.render_prometheus(),
                        ),
                        ("GET", "/healthz") => (
                            "HTTP/1.1 200 OK",
                            "text/plain; charset=utf-8",
                            "ok\n".to_owned(),
                        ),
                        _ => (
                            "HTTP/1.1 404 Not Found",
                            "text/plain; charset=utf-8",
                            "not found\n".to_owned(),
                        ),
                    };

                    let response = format!(
                        "{status_line}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                    let _ = socket.shutdown().await;
                });
            }
        }
    }
}

fn escape_label(raw: &str) -> String {
    let mut escaped = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\n' => escaped.push_str("\\n"),
            other => escaped.push(other),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_all_required_prometheus_metrics_and_histogram_buckets() {
        let metrics = HiveMetrics::new();
        metrics.inc_request("ollama_local", "ok");
        metrics.inc_request("ollama_local", "ok");
        metrics.inc_request("ollama_local", "sovereign_blocked");
        metrics.inc_cache_hit();
        metrics.inc_cache_miss();
        metrics.inc_cache_miss();
        metrics.add_secrets_redacted(3);
        metrics.inc_hitl_approval("approved");
        metrics.inc_hitl_approval("rejected");
        metrics.set_circuit_breaker_state("ollama_local", CircuitState::Open);
        metrics.set_circuit_breaker_state("mistral_cloud", CircuitState::Closed);
        metrics.observe_request_duration(Duration::from_millis(45));
        metrics.observe_request_duration(Duration::from_millis(600));

        let output = metrics.render_prometheus();

        assert!(output.contains("# TYPE hive_requests_total counter"));
        assert!(output.contains("hive_requests_total{provider=\"ollama_local\",status=\"ok\"} 2"));
        assert!(output.contains(
            "hive_requests_total{provider=\"ollama_local\",status=\"sovereign_blocked\"} 1"
        ));
        assert!(output.contains("hive_cache_hits_total 1"));
        assert!(output.contains("hive_cache_misses_total 2"));
        assert!(output.contains("hive_secrets_redacted_total 3"));
        assert!(output.contains("hive_hitl_approvals_total{decision=\"approved\"} 1"));
        assert!(output.contains("hive_hitl_approvals_total{decision=\"rejected\"} 1"));
        assert!(output.contains("hive_circuit_breaker_state{provider=\"ollama_local\"} 2"));
        assert!(output.contains("hive_circuit_breaker_state{provider=\"mistral_cloud\"} 0"));
        assert!(output.contains("# TYPE hive_request_duration_seconds histogram"));
        assert!(output.contains("hive_request_duration_seconds_bucket{le=\"0.05\"} 1"));
        assert!(output.contains("hive_request_duration_seconds_bucket{le=\"1\"} 2"));
        assert!(output.contains("hive_request_duration_seconds_bucket{le=\"+Inf\"} 2"));
        assert!(output.contains("hive_request_duration_seconds_count 2"));
    }

    #[tokio::test]
    async fn serves_prometheus_metrics_over_http() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let metrics = Arc::new(HiveMetrics::new());
        metrics.inc_cache_hit();
        metrics.inc_request("ollama_local", "ok");

        let (tx, rx) = watch::channel(false);
        let srv = tokio::spawn(serve_metrics(listener, Arc::clone(&metrics), rx));

        let resp = reqwest::get(format!("http://{addr}/metrics"))
            .await
            .expect("GET /metrics");
        assert_eq!(resp.status(), 200);
        assert_eq!(
            resp.headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok()),
            Some(PROMETHEUS_CONTENT_TYPE)
        );
        let body = resp.text().await.expect("body");
        assert!(body.contains("hive_cache_hits_total 1"));
        assert!(body.contains("hive_requests_total{provider=\"ollama_local\",status=\"ok\"} 1"));

        let _ = tx.send(true);
        srv.await.expect("server join").expect("server ok");
    }
}
