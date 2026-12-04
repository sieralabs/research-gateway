//! Singleflight: coalesce identical concurrent operations.
//!
//! If several requests ask for the same key at the same time, ONE
//! caller (the leader) runs the future and every other caller (the
//! followers) awaits and shares the leader's result. Used by core::fetch
//! so two agents fetching the same URL trigger ONE upstream fetch.
//!
//! Safety: if the leader is dropped without publishing (panic/abort),
//! followers see the watch channel close and run the work themselves
//! instead of hanging. After the leader publishes, the map entry is
//! removed, so a LATER request for the same key starts a fresh flight.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
use tokio::sync::watch;

pub struct Singleflight<T: Clone> {
    inner: Arc<Mutex<HashMap<String, FlightEntry<T>>>>,
}

/// The receiving half published in the map. The LEADER keeps the sender
/// itself: if the leader dies without publishing, the channel closes,
/// every follower's `changed()` errors, and they run the work solo.
struct FlightEntry<T> {
    rx: watch::Receiver<Option<T>>,
}

enum FlightRole<T> {
    Leader(watch::Sender<Option<T>>),
    Follower(watch::Receiver<Option<T>>),
}

impl<T: Clone> Singleflight<T> {
    pub fn new() -> Self {
        Singleflight {
            inner: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Run `fut` under `key`. Concurrent callers with the same key
    /// share one execution and get the same result. The result must be
    /// `Clone`. Lock failures degrade to running solo (never hangs).
    pub async fn run<F>(&self, key: &str, fut: F) -> T
    where
        F: Future<Output = T>,
    {
        // Scope the mutex guard strictly: it must be dropped before any
        // await so the future stays Send (and lock contention stays
        // bounded to the map lookup).
        let joined = {
            match self.inner.lock() {
                Ok(mut map) => Some(match map.get(key) {
                    Some(entry) => FlightRole::Follower(entry.rx.clone()),
                    None => {
                        let (tx, rx) = watch::channel(None);
                        map.insert(key.to_string(), FlightEntry { rx });
                        FlightRole::Leader(tx)
                    }
                }),
                Err(_) => None,
            }
        };
        let role = match joined {
            Some(role) => role,
            None => return fut.await, // degraded: run solo
        };

        match role {
            FlightRole::Leader(tx) => {
                let out = fut.await;
                // Publish FIRST (followers already waiting), then retire
                // the flight so later requests start a fresh one.
                let _ = tx.send(Some(out.clone()));
                if let Ok(mut map) = self.inner.lock() {
                    map.remove(key);
                }
                out
            }
            FlightRole::Follower(mut rx) => loop {
                match rx.changed().await {
                    Ok(()) => {
                        if let Some(value) = rx.borrow().clone() {
                            return value;
                        }
                    }
                    Err(_) => {
                        // Leader vanished without publishing (panic or
                        // abort): run the work ourselves, never hang.
                        return fut.await;
                    }
                }
            },
        }
    }
}

impl<T: Clone> Clone for Singleflight<T> {
    fn clone(&self) -> Self {
        Singleflight {
            inner: self.inner.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// N concurrent identical flights run the work exactly once and all
    /// receive the leader's result.
    #[tokio::test]
    async fn coalesces_concurrent_identical_work() {
        let sf = Singleflight::<String>::new();
        let calls = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let sf = sf.clone();
            let calls = calls.clone();
            handles.push(tokio::spawn(async move {
                sf.run("same-url", async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    "shared-result".to_string()
                })
                .await
            }));
        }
        for h in handles {
            assert_eq!(h.await.unwrap(), "shared-result");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    /// Distinct keys never coalesce; sequential same-key calls after
    /// completion start fresh flights (map entry retired).
    #[tokio::test]
    async fn distinct_keys_and_sequential_reruns_do_not_coalesce() {
        let sf = Singleflight::<u32>::new();
        let calls = Arc::new(AtomicUsize::new(0));

        let a = {
            let calls = calls.clone();
            sf.run("a", async move {
                calls.fetch_add(1, Ordering::SeqCst);
                1
            })
            .await
        };
        let b = {
            let calls = calls.clone();
            sf.run("b", async move {
                calls.fetch_add(1, Ordering::SeqCst);
                2
            })
            .await
        };
        assert_eq!((a, b), (1, 2));

        // Same key AFTER the first flight completed: fresh execution.
        let again = {
            let calls = calls.clone();
            sf.run("a", async move {
                calls.fetch_add(1, Ordering::SeqCst);
                3
            })
            .await
        };
        assert_eq!(again, 3);
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }
}
