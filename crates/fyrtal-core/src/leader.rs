//! Active/passive HA leader election via PostgreSQL session advisory locks.
//!
//! Multiple stateless `fyrtal-control` or `fyrtal-cloud` instances can run
//! concurrently behind a load balancer: every replica serves HTTP API, Console
//! UI, and agent mTLS traffic, while only the single instance holding
//! `pg_try_advisory_lock(LEADER_LOCK_ID)` runs singleton background loops
//! (`rollout`, `public` ACME issuance, `scheduler`, `notify`, `gitops`, and
//! cloud `billing`/`mail`/`accounts`).
//!
//! Because PostgreSQL automatically releases session advisory locks when the
//! leader's TCP connection drops, failover completes within ~2 seconds with no
//! etcd or Raft dependency.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use sqlx::{PgPool, Row};
use tokio::sync::watch;

/// Fixed 64-bit advisory lock key (`"fyrtalHA"` in ASCII).
pub const LEADER_LOCK_ID: i64 = 0x6679_7274_616c_4841;

const RETRY_EVERY: Duration = Duration::from_secs(2);
const HEARTBEAT_EVERY: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub struct Leader {
    rx: watch::Receiver<bool>,
}

impl Leader {
    /// Starts the background lock-maintenance loop on a dedicated DB connection.
    pub fn start(pool: PgPool) -> Arc<Self> {
        let (tx, rx) = watch::channel(false);
        tokio::spawn(maintain_lock(pool, tx));
        Arc::new(Self { rx })
    }

    /// Creates a static leader handle (used in tests or single-node fixtures).
    #[cfg(test)]
    pub fn always_leader() -> Arc<Self> {
        let (_tx, rx) = watch::channel(true);
        Arc::new(Self { rx })
    }

    /// True while this control-plane instance currently holds the leader lock.
    pub fn is_leader(&self) -> bool {
        *self.rx.borrow()
    }

    /// Waits until leadership changes, returning the new `is_leader` value.
    pub async fn changed(&self) -> bool {
        let mut rx = self.rx.clone();
        if rx.changed().await.is_err() {
            return false;
        }
        let val = *rx.borrow();
        val
    }
}

async fn maintain_lock(pool: PgPool, tx: watch::Sender<bool>) {
    loop {
        let mut conn = match pool.acquire().await {
            Ok(c) => c,
            Err(e) => {
                let _ = tx.send(false);
                eprintln!("fyrtal-ha: waiting for DB connection to compete for leader lock: {e}");
                tokio::time::sleep(RETRY_EVERY).await;
                continue;
            }
        };

        let acquired: bool = match sqlx::query("SELECT pg_try_advisory_lock($1)")
            .bind(LEADER_LOCK_ID)
            .fetch_one(&mut *conn)
            .await
        {
            Ok(row) => row.get(0),
            Err(e) => {
                let _ = tx.send(false);
                eprintln!("fyrtal-ha: advisory lock query failed: {e}");
                drop(conn);
                tokio::time::sleep(RETRY_EVERY).await;
                continue;
            }
        };

        if !acquired {
            let _ = tx.send(false);
            drop(conn);
            tokio::time::sleep(RETRY_EVERY).await;
            continue;
        }

        if !*tx.borrow() {
            eprintln!("fyrtal-ha: acquired leader lock; running background controllers");
        }
        let _ = tx.send(true);

        // Hold the dedicated connection open and verify it stays alive.
        loop {
            tokio::time::sleep(HEARTBEAT_EVERY).await;
            let alive = sqlx::query("SELECT 1").execute(&mut *conn).await.is_ok();
            if !alive {
                eprintln!("fyrtal-ha: lost DB connection; stepping down from leadership");
                let _ = tx.send(false);
                break;
            }
        }
        drop(conn);
        tokio::time::sleep(RETRY_EVERY).await;
    }
}

/// Runs a singleton background controller loop only while this instance holds
/// the PostgreSQL leader lock. If leadership is lost, the inner future is
/// cancelled immediately and restarted once leadership is re-acquired.
pub async fn run_as_leader<F, Fut>(leader: Arc<Leader>, name: &'static str, mut make: F)
where
    F: FnMut() -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send,
{
    loop {
        while !leader.is_leader() {
            let _ = leader.changed().await;
        }
        let mut rx = leader.rx.clone();
        let lost = async move {
            loop {
                if rx.changed().await.is_err() || !*rx.borrow() {
                    break;
                }
            }
        };
        tokio::select! {
            _ = make() => {
                eprintln!("fyrtal-ha: leader task {name} exited unexpectedly; restarting in 2s");
                tokio::time::sleep(RETRY_EVERY).await;
            }
            _ = lost => {
                eprintln!("fyrtal-ha: paused leader task {name} after stepping down");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn run_as_leader_starts_on_gain_and_cancels_on_loss() {
        let (tx, rx) = watch::channel(false);
        let leader = Arc::new(Leader { rx });
        let started = Arc::new(AtomicUsize::new(0));
        let started_bg = started.clone();

        let task = tokio::spawn(run_as_leader(leader, "test-loop", move || {
            let s = started_bg.clone();
            async move {
                s.fetch_add(1, Ordering::SeqCst);
                std::future::pending::<()>().await;
            }
        }));

        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(started.load(Ordering::SeqCst), 0, "must not run before leadership");

        tx.send(true).unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(started.load(Ordering::SeqCst), 1, "starts once leader");

        tx.send(false).unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        tx.send(true).unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(started.load(Ordering::SeqCst), 2, "restarts cleanly when leadership is re-acquired");

        task.abort();
    }
}
