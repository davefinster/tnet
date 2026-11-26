//! A cache of OAuth access tokens.
//!
//! An OAuth client's id and secret are exchanged for an access token that
//! works for an hour. Keeping it means one exchange an hour rather than one
//! per command.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};

use crate::fsutil;

/// A token this close to expiring is treated as expired, so that it cannot
/// lapse between being read here and reaching the API.
const EXPIRY_MARGIN: SignedDuration = SignedDuration::from_secs(60);

#[derive(Clone, Serialize, Deserialize)]
struct CachedToken {
    access_token: String,
    expires_at: Timestamp,
}

// Written by hand rather than derived, so that a token cannot end up in a
// log through `{:?}`. The cache is a field of `Client` and of `Tnet`, so
// this is what keeps their debug output free of tokens as well.
impl std::fmt::Debug for CachedToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachedToken")
            .field("access_token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Access tokens by OAuth client, in memory and optionally in a file.
///
/// It can be shared between threads. Problems with the file never fail a
/// request: an unreadable cache is an empty one, and a cache that cannot be
/// saved costs an extra exchange next time.
#[derive(Debug, Default)]
pub struct TokenCache {
    path: Option<PathBuf>,
    tokens: Mutex<BTreeMap<String, CachedToken>>,
}

impl TokenCache {
    /// A cache that lasts as long as the process.
    pub fn in_memory() -> TokenCache {
        TokenCache::default()
    }

    /// A cache kept in the file at `path`, which is created when first needed.
    pub fn in_file(path: impl Into<PathBuf>) -> TokenCache {
        let path = path.into();
        let tokens = std::fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        TokenCache {
            path: Some(path),
            tokens: Mutex::new(tokens),
        }
    }

    /// The token stored under `key`, if it is still good for a while.
    pub fn get(&self, key: &str) -> Option<String> {
        let tokens = self.lock();
        let token = tokens.get(key)?;
        let usable_until = token.expires_at.checked_sub(EXPIRY_MARGIN).ok()?;
        (Timestamp::now() < usable_until).then(|| token.access_token.clone())
    }

    /// Stores a token that expires `expires_in` from now.
    pub fn put(&self, key: &str, access_token: &str, expires_in: SignedDuration) {
        let Ok(expires_at) = Timestamp::now().checked_add(expires_in) else {
            return;
        };
        let mut tokens = self.lock();
        // While the file is being rewritten anyway, drop what has expired.
        let now = Timestamp::now();
        tokens.retain(|_, token| token.expires_at > now);
        tokens.insert(
            key.to_string(),
            CachedToken {
                access_token: access_token.to_string(),
                expires_at,
            },
        );
        self.save(&tokens);
    }

    /// Drops the token stored under `key`, for when the API rejects it.
    pub fn forget(&self, key: &str) {
        let mut tokens = self.lock();
        if tokens.remove(key).is_some() {
            self.save(&tokens);
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, CachedToken>> {
        // A poisoned lock means another thread panicked while holding it.
        // The map is still a valid map, so carry on with it.
        self.tokens
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn save(&self, tokens: &BTreeMap<String, CachedToken>) {
        let Some(path) = &self.path else { return };
        if let Ok(json) = serde_json::to_vec_pretty(tokens) {
            let _ = fsutil::write_private(path, &json);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: SignedDuration = SignedDuration::from_secs(3600);

    #[test]
    fn returns_a_fresh_token_and_not_an_expiring_one() {
        let cache = TokenCache::in_memory();
        cache.put("fresh", "token-a", HOUR);
        cache.put("expiring", "token-b", SignedDuration::from_secs(30));

        assert_eq!(cache.get("fresh").as_deref(), Some("token-a"));
        assert_eq!(cache.get("expiring"), None);
        assert_eq!(cache.get("absent"), None);
    }

    #[test]
    fn forgets_a_token() {
        let cache = TokenCache::in_memory();
        cache.put("client", "token", HOUR);
        cache.forget("client");
        assert_eq!(cache.get("client"), None);
    }

    #[test]
    fn debug_does_not_reveal_a_token() {
        let cache = TokenCache::in_memory();
        cache.put("client", "access-s3cr3t", HOUR);
        let shown = format!("{cache:?}");
        assert!(shown.contains("client"), "{shown}");
        assert!(!shown.contains("s3cr3t"), "{shown}");
    }

    #[test]
    fn a_file_cache_survives_being_reopened() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache").join("tokens.json");

        TokenCache::in_file(&path).put("client", "token", HOUR);

        assert_eq!(
            TokenCache::in_file(&path).get("client").as_deref(),
            Some("token")
        );
    }

    #[test]
    fn a_corrupt_file_is_an_empty_cache() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tokens.json");
        std::fs::write(&path, "not json").unwrap();

        let cache = TokenCache::in_file(&path);
        assert_eq!(cache.get("client"), None);
        cache.put("client", "token", HOUR);
        assert_eq!(
            TokenCache::in_file(&path).get("client").as_deref(),
            Some("token")
        );
    }
}
