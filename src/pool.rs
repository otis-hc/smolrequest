use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::time::Instant;
use url::Url;

use crate::conn::Conn;
#[cfg(feature = "http2")]
use crate::http2::H2;
use crate::proxy::Intercepted;

/// Connections are shared only between requests to the same scheme, host
/// and port, through the same proxy.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Key {
    https: bool,
    host: String,
    port: u16,
    proxy: Option<Intercepted>,
}

impl Key {
    pub(crate) fn of(url: &Url, proxy: Option<&Intercepted>) -> Option<Self> {
        Some(Self {
            https: url.scheme() == "https",
            host: url.host_str()?.to_owned(),
            port: url.port_or_known_default()?,
            proxy: proxy.cloned(),
        })
    }
}

#[derive(Debug)]
struct Idle<T> {
    conn: T,
    since: Instant,
}

/// Idle HTTP/1.1 connections across all hosts, and separately HTTP/2 ones,
/// whatever the per-host limit.
const MAX_IDLE: usize = 256;

/// Idle HTTP/1.1 connections, and shared HTTP/2 ones. Expired ones are
/// dropped when their key is looked up, and from every key at most once per
/// idle timeout; there is no background task.
#[derive(Debug)]
pub(crate) struct Pool {
    idle: Mutex<Shelf>,
    #[cfg(feature = "http2")]
    h2: Mutex<HashMap<Key, Idle<H2>>>,
    max_per_host: usize,
    timeout: Option<Duration>,
}

#[derive(Debug, Default)]
struct Shelf {
    by_key: HashMap<Key, Vec<Idle<Conn>>>,
    len: usize,
    next_sweep: Option<Instant>,
}

impl Shelf {
    fn drop_oldest(&mut self, key: &Key) {
        let Some(list) = self.by_key.get_mut(key) else {
            return;
        };
        if !list.is_empty() {
            list.remove(0);
            self.len = self.len.saturating_sub(1);
        }
        if list.is_empty() {
            self.by_key.remove(key);
        }
    }

    /// The most recent entry for `key` that is `usable`, dropping those
    /// tried before it.
    fn take(&mut self, key: &Key, mut usable: impl FnMut(&mut Idle<Conn>) -> bool) -> Option<Conn> {
        let list = self.by_key.get_mut(key)?;
        let mut found = None;
        while let Some(mut entry) = list.pop() {
            self.len = self.len.saturating_sub(1);
            if usable(&mut entry) {
                found = Some(entry.conn);
                break;
            }
        }
        if list.is_empty() {
            self.by_key.remove(key);
        }
        found
    }

    fn oldest_key(&self) -> Option<Key> {
        self.by_key
            .iter()
            .filter_map(|(key, list)| Some((list.first()?.since, key)))
            .min_by_key(|(since, _)| *since)
            .map(|(_, key)| key.clone())
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Pool {
    pub(crate) fn new(max_per_host: usize, timeout: Option<Duration>) -> Self {
        Self {
            idle: Mutex::default(),
            #[cfg(feature = "http2")]
            h2: Mutex::default(),
            max_per_host,
            timeout,
        }
    }

    fn expired<T>(&self, idle: &Idle<T>) -> bool {
        self.timeout.is_some_and(|t| idle.since.elapsed() >= t)
    }

    /// The most recently used live connection for `key`.
    pub(crate) fn take(&self, key: &Key) -> Option<Conn> {
        lock(&self.idle).take(key, |entry| !self.expired(entry) && entry.conn.is_open())
    }

    pub(crate) fn put(&self, key: Key, conn: Conn) {
        if self.max_per_host == 0 {
            return;
        }
        let mut guard = lock(&self.idle);
        let idle = &mut *guard;
        let now = Instant::now();
        // Hosts not contacted again would otherwise hold their sockets
        // until the client is dropped.
        if let Some(timeout) = self.timeout
            && idle.next_sweep.is_none_or(|at| now >= at)
        {
            idle.by_key.retain(|_, list| {
                list.retain(|entry| !self.expired(entry));
                !list.is_empty()
            });
            idle.len = idle.by_key.values().map(Vec::len).sum();
            idle.next_sweep = now.checked_add(timeout);
        }
        if idle
            .by_key
            .get(&key)
            .is_some_and(|list| list.len() >= self.max_per_host)
        {
            idle.drop_oldest(&key);
        } else if idle.len >= MAX_IDLE
            && let Some(oldest) = idle.oldest_key()
        {
            idle.drop_oldest(&oldest);
        }
        idle.by_key
            .entry(key)
            .or_default()
            .push(Idle { conn, since: now });
        idle.len = idle.len.saturating_add(1);
        drop(guard);
    }

    /// A handle to `key`'s HTTP/2 connection, which stays shared.
    #[cfg(feature = "http2")]
    pub(crate) fn h2(&self, key: &Key) -> Option<H2> {
        let mut h2 = lock(&self.h2);
        let entry = h2.get_mut(key)?;
        if self.expired(entry) {
            h2.remove(key);
            return None;
        }
        entry.since = Instant::now();
        let conn = entry.conn.clone();
        drop(h2);
        Some(conn)
    }

    #[cfg(feature = "http2")]
    pub(crate) fn put_h2(&self, key: Key, conn: H2) {
        if self.max_per_host > 0 {
            let mut h2 = lock(&self.h2);
            h2.retain(|_, entry| !self.expired(entry));
            if h2.len() >= MAX_IDLE
                && !h2.contains_key(&key)
                && let Some(oldest) = h2
                    .iter()
                    .min_by_key(|(_, entry)| entry.since)
                    .map(|(key, _)| key.clone())
            {
                h2.remove(&oldest);
            }
            h2.insert(
                key,
                Idle {
                    conn,
                    since: Instant::now(),
                },
            );
            drop(h2);
        }
    }

    #[cfg(feature = "http2")]
    pub(crate) fn remove_h2(&self, key: &Key) {
        lock(&self.h2).remove(key);
    }
}
