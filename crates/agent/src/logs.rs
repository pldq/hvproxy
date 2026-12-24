use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use tokio::sync::mpsc;

use crate::unix_ms;

#[derive(Debug, Clone)]
pub struct AgentLog {
    pub ts_ms: u64,
    pub level: String,
    pub message: String,
}

#[derive(Clone)]
pub struct LogForwarder {
    tx: mpsc::Sender<AgentLog>,
    dropped: Arc<AtomicU64>,
}

impl LogForwarder {
    pub fn new(capacity: usize) -> (LogForwarder, mpsc::Receiver<AgentLog>) {
        let (tx, rx) = mpsc::channel(capacity);
        (
            LogForwarder {
                tx,
                dropped: Arc::new(AtomicU64::new(0)),
            },
            rx,
        )
    }

    pub fn info(&self, msg: impl Into<String>) {
        let message = msg.into();
        tracing::info!("{message}");
        self.push("info", message);
    }

    pub fn warn(&self, msg: impl Into<String>) {
        let message = msg.into();
        tracing::warn!("{message}");
        self.push("warn", message);
    }

    pub fn error(&self, msg: impl Into<String>) {
        let message = msg.into();
        tracing::error!("{message}");
        self.push("error", message);
    }

    fn push(&self, level: &str, message: String) {
        let entry = AgentLog {
            ts_ms: unix_ms(),
            level: level.to_string(),
            message,
        };
        if self.tx.try_send(entry).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn dropped_logs(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn drops_when_queue_full_and_counts() {
        let (fwd, mut rx) = LogForwarder::new(2);
        fwd.info("a");
        fwd.warn("b");
        fwd.error("c");
        assert_eq!(fwd.dropped_logs(), 1);
        let first = rx.recv().await.unwrap();
        assert_eq!(
            (first.level.as_str(), first.message.as_str()),
            ("info", "a")
        );
        assert!(first.ts_ms > 1_700_000_000_000);
        let second = rx.recv().await.unwrap();
        assert_eq!(
            (second.level.as_str(), second.message.as_str()),
            ("warn", "b")
        );
    }
}
