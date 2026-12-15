//! In-memory store for WebAuthn ceremony state between `start` and `finish`.
//! Single process, so memory is enough. Entries expire after 5 minutes.
//!
//! `start` needs no login, so the store must stay small without ever refusing the
//! owner. Each client (an IP, or an IPv6 /64) keeps only its newest few entries, each
//! IPv6 /48 (one site's allocation, 65,536 /64s) only its newest few dozen, and when
//! the whole store is full the oldest entry makes room. A flood from one place only
//! pushes out its own entries.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::crypto::random_token;

const TTL: Duration = Duration::from_mins(5);
const MAX_ENTRIES: usize = 4096;
const PER_CLIENT: usize = 4;
const PER_NETWORK: usize = 64;

struct Entry<T> {
    created: Instant,
    client: String,
    network: Option<String>,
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
        let network = network_of_client(client);
        if let Some(net) = &network {
            let ours = |e: &Entry<T>| e.network.as_ref() == Some(net);
            if entries.values().filter(|e| ours(e)).count() >= PER_NETWORK {
                evict_oldest(&mut entries, ours);
            }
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
                network,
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

/// The IPv6 /48 an address is in. One site usually gets a whole /48, so a single
/// attacker can hold tens of thousands of /64s but few /48s. None for IPv4.
pub fn network_key(ip: &str) -> Option<String> {
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V6(v6)) => {
            let s = v6.segments();
            Some(format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2]))
        }
        _ => None,
    }
}

/// The /48 of a [`client_key`], which may carry a label in front ("enroll …").
fn network_of_client(client: &str) -> Option<String> {
    let key = client.rsplit(' ').next()?;
    network_key(key.strip_suffix("/64")?)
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
    fn one_ipv6_network_cannot_fill_the_store() {
        let p = Pending::new();
        let owner = p.insert(&client_key("2001:db8:aaaa::1"), 0);
        for i in 0..MAX_ENTRIES {
            // A new /64 every time, all in one /48.
            let ip = format!("2001:db8:bbbb:{:x}::1", i);
            p.insert(&format!("enroll {}", client_key(&ip)), i);
        }
        assert!(p.entries.lock().unwrap().len() <= PER_NETWORK + 1);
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
        assert_eq!(
            network_key("2001:db8:1:2::1").as_deref(),
            Some("2001:db8:1::/48")
        );
        assert_eq!(network_key("1.2.3.4"), None);
        assert_eq!(
            network_of_client(&format!("enroll {}", client_key("2001:db8:1:2::1"))),
            network_key("2001:db8:1:9::5")
        );
        assert_eq!(network_of_client("1.2.3.4"), None);
    }
}
