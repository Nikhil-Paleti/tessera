//! In-memory store for WebAuthn ceremony state between `start` and `finish`.
//! Single process, so memory is enough. Entries expire after 5 minutes.
//!
//! `start` needs no login, so the store must stay small without ever refusing the
//! owner. Each client (an IP, or an IPv6 /64) keeps only its newest few entries, and
//! when the whole store is full the oldest entry makes room. A flood from one place
//! only pushes out its own entries.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::crypto::random_token;

const TTL: Duration = Duration::from_mins(5);
const MAX_ENTRIES: usize = 4096;
const PER_CLIENT: usize = 4;

struct Entry<T> {
    created: Instant,
    client: String,
    value: T,
}

pub struct Pending<T> {
    entries: Mutex<HashMap<String, Entry<T>>>,
}

impl<T> Pending<T> {
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Store `value` for `client` (see [`client_key`]) and return a random id for the
    /// client to send back.
    pub fn insert(&self, client: &str, value: T) -> String {
        let mut entries = self.entries.lock().expect("pending lock poisoned");
        let now = Instant::now();
        entries.retain(|_, e| now.duration_since(e.created) < TTL);
        let mine = entries.values().filter(|e| e.client == client).count();
        if mine >= PER_CLIENT {
            evict_oldest(&mut entries, |e| e.client == client);
        }
        if entries.len() >= MAX_ENTRIES {
            evict_oldest(&mut entries, |_| true);
        }
        let id = random_token();
        let client = client.to_owned();
        entries.insert(
            id.clone(),
            Entry {
                created: now,
                client,
                value,
            },
        );
        id
    }

    /// Remove and return the value, if it exists and hasn't expired. Single use.
    pub fn take(&self, id: &str) -> Option<T> {
        let mut entries = self.entries.lock().expect("pending lock poisoned");
        let entry = entries.remove(id)?;
        (entry.created.elapsed() < TTL).then_some(entry.value)
    }
}

fn evict_oldest<T>(entries: &mut HashMap<String, Entry<T>>, which: impl Fn(&Entry<T>) -> bool) {
    let oldest = entries
        .iter()
        .filter(|(_, e)| which(e))
        .min_by_key(|(_, e)| e.created)
        .map(|(id, _)| id.clone());
    if let Some(id) = oldest {
        entries.remove(&id);
    }
}

/// Who a ceremony belongs to: the IP, or its /64 for IPv6, since one host usually
/// holds a whole /64.
pub fn client_key(ip: &str) -> String {
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V6(v6)) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
        _ => ip.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn take_is_single_use() {
        let p = Pending::new();
        let id = p.insert("a", 7);
        assert_eq!(p.take(&id), Some(7));
        assert_eq!(p.take(&id), None);
        assert_eq!(p.take("unknown"), None);
    }

    #[test]
    fn a_flood_only_pushes_out_its_own_entries() {
        let p = Pending::new();
        let owner = p.insert("owner", 0);
        for i in 0..MAX_ENTRIES {
            p.insert("attacker", i);
        }
        assert_eq!(p.take(&owner), Some(0));
    }

    #[test]
    fn store_stays_bounded() {
        let p = Pending::new();
        for i in 0..MAX_ENTRIES + 10 {
            p.insert(&i.to_string(), i);
        }
        assert_eq!(p.entries.lock().unwrap().len(), MAX_ENTRIES);
    }

    #[test]
    fn ipv6_clients_are_grouped_by_64() {
        assert_eq!(
            client_key("2001:db8:1:2:aaaa::1"),
            client_key("2001:db8:1:2:bbbb::9")
        );
        assert_ne!(client_key("2001:db8:1:2::1"), client_key("2001:db8:1:3::1"));
        assert_eq!(client_key("1.2.3.4"), "1.2.3.4");
    }
}
