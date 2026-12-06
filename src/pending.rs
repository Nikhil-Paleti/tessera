//! In-memory store for WebAuthn ceremony state between `start` and `finish`.
//! Single process, so memory is enough. Entries expire after 5 minutes and the
//! store is capped so unauthenticated `start` calls can't grow it without bound.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::crypto::random_token;

const TTL: Duration = Duration::from_mins(5);
const MAX_ENTRIES: usize = 256;

/// The store is at its cap. The caller answers "busy, try again".
#[derive(Debug)]
pub struct Full;

pub struct Pending<T> {
    entries: Mutex<HashMap<String, (Instant, T)>>,
}

impl<T> Pending<T> {
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Store `value` and return a random id for the client to send back.
    pub fn insert(&self, value: T) -> Result<String, Full> {
        let mut entries = self.entries.lock().expect("pending lock poisoned");
        let now = Instant::now();
        entries.retain(|_, (created, _)| now.duration_since(*created) < TTL);
        if entries.len() >= MAX_ENTRIES {
            return Err(Full);
        }
        let id = random_token();
        entries.insert(id.clone(), (now, value));
        Ok(id)
    }

    /// Remove and return the value, if it exists and hasn't expired. Single use.
    pub fn take(&self, id: &str) -> Option<T> {
        let mut entries = self.entries.lock().expect("pending lock poisoned");
        let (created, value) = entries.remove(id)?;
        (created.elapsed() < TTL).then_some(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn take_is_single_use() {
        let p = Pending::new();
        let id = p.insert(7).unwrap();
        assert_eq!(p.take(&id), Some(7));
        assert_eq!(p.take(&id), None);
        assert_eq!(p.take("unknown"), None);
    }

    #[test]
    fn store_is_capped() {
        let p = Pending::new();
        for i in 0..MAX_ENTRIES {
            p.insert(i).unwrap();
        }
        assert!(p.insert(0).is_err());
    }
}
