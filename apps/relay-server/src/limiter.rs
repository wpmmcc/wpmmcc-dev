//! Per-user 10 Mbps (`10_000_000` bps = `1_250_000` B/s) token bucket bandwidth shaper.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const DEFAULT_MAX_BPS: u64 = 10_000_000;

struct Bucket {
    tokens: f64,
    last_refill: Instant,
}

/// Thread-safe per-user token bucket enforcing the commercial 10 Mbps relay ceiling.
#[derive(Default)]
pub struct TokenBucketRegistry {
    buckets: Mutex<HashMap<String, Bucket>>,
}

impl TokenBucketRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Consume `bytes` from `user_id`'s bucket, sleeping cleanly if exceeding `max_bps` (capped <= 10 Mbps).
    pub async fn consume(&self, user_id: &str, max_bps: u64, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let capped_bps = max_bps.clamp(64_000, DEFAULT_MAX_BPS);
        let rate_bytes_per_sec = capped_bps as f64 / 8.0;
        let burst_cap = (rate_bytes_per_sec * 0.1).clamp(4096.0, 131_072.0);
        let req = bytes as f64;

        let wait = {
            let mut guard = self.buckets.lock().expect("token bucket lock");
            let now = Instant::now();
            let entry = guard.entry(user_id.to_string()).or_insert_with(|| Bucket {
                tokens: burst_cap * 0.1,
                last_refill: now,
            });

            let elapsed = now.duration_since(entry.last_refill).as_secs_f64();
            entry.tokens = (entry.tokens + elapsed * rate_bytes_per_sec).min(burst_cap);
            entry.last_refill = now;

            entry.tokens -= req;
            if entry.tokens < 0.0 {
                let deficit = -entry.tokens;
                Duration::from_secs_f64(deficit / rate_bytes_per_sec)
            } else {
                Duration::ZERO
            }
        };

        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
    }
}
