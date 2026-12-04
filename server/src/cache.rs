//! ACL-scoped bounded LRU + TTL prompt cache for `glpi-hive`.
//!
//! Security & privacy invariant (**zero cross-ACL cache leakage**):
//! Every cache key is derived via SHA-256 over the caller's exact canonicalized
//! GLPI ACL set (`user_id`, sorted `entity_ids`, sorted `group_ids`, sorted
//! `profile_rights`, `can_see_private`, `is_technician`), the `sovereign_only`
//! flag, the target model identifier, the SHA-256 hash of the system prompt,
//! and the normalized user prompt. Two callers with different GLPI entities,
//! groups, profile rights, or sovereignty requirements can NEVER share a cache
//! entry, even for byte-identical prompts.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::acl::AccessScope;

/// Canonical ACL context used to derive a cryptographic cache partition fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AclCacheContext {
    pub user_id: i64,
    pub entity_ids: Vec<i64>,
    pub group_ids: Vec<i64>,
    pub profile_rights: Vec<String>,
    pub can_see_private: bool,
    pub is_technician: bool,
    pub sovereign_only: bool,
}

impl AclCacheContext {
    /// Build a normalized [`AclCacheContext`] from a GLPI [`AccessScope`],
    /// profile rights, and `sovereign_only` flag.
    ///
    /// Collections are sorted and deduplicated so set ordering never causes
    /// spurious cache misses while any actual ACL difference always produces
    /// a distinct SHA-256 fingerprint.
    pub fn from_scope(
        scope: &AccessScope,
        profile_rights: &[String],
        sovereign_only: bool,
    ) -> Self {
        let mut entity_ids: Vec<i64> = scope.entities.iter().copied().collect();
        entity_ids.sort_unstable();
        entity_ids.dedup();

        let mut group_ids: Vec<i64> = scope.groups.iter().copied().collect();
        group_ids.sort_unstable();
        group_ids.dedup();

        let mut rights: Vec<String> = profile_rights
            .iter()
            .map(|r| r.trim().to_ascii_lowercase())
            .filter(|r| !r.is_empty())
            .collect();
        rights.sort();
        rights.dedup();

        Self {
            user_id: scope.user_id,
            entity_ids,
            group_ids,
            profile_rights: rights,
            can_see_private: scope.can_see_private,
            is_technician: scope.is_technician,
            sovereign_only,
        }
    }

    /// Compute the deterministic hex SHA-256 fingerprint of this normalized ACL context.
    pub fn fingerprint(&self) -> String {
        let mut hasher = Sha256::new();
        hash_field_bytes(&mut hasher, b"user_id", &self.user_id.to_be_bytes());
        hash_i64_slice(&mut hasher, b"entities", &self.entity_ids);
        hash_i64_slice(&mut hasher, b"groups", &self.group_ids);
        hash_str_slice(&mut hasher, b"profile_rights", &self.profile_rights);
        hash_field_bytes(
            &mut hasher,
            b"can_see_private",
            &[u8::from(self.can_see_private)],
        );
        hash_field_bytes(
            &mut hasher,
            b"is_technician",
            &[u8::from(self.is_technician)],
        );
        hash_field_bytes(
            &mut hasher,
            b"sovereign_only",
            &[u8::from(self.sovereign_only)],
        );
        hex::encode(hasher.finalize())
    }
}

/// Normalize a user prompt before key hashing:
/// trims outer whitespace and collapses consecutive Unicode whitespace runs
/// into a single ASCII space.
pub fn normalize_prompt(prompt: &str) -> String {
    prompt.split_whitespace().collect::<Vec<&str>>().join(" ")
}

/// Compute a hex SHA-256 digest of a UTF-8 string (e.g. system prompt).
pub fn sha256_str(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

/// Cryptographic cache key strictly binding ACL fingerprint, sovereignty flag,
/// model name, system prompt hash, and normalized user prompt.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PromptCacheKey(String);

impl PromptCacheKey {
    /// Derive `SHA-256(acl_fingerprint || model || system_prompt_hash || normalized_user_prompt)`
    /// using length-prefixed framing to prevent delimiter collisions.
    pub fn build(
        acl: &AclCacheContext,
        model: &str,
        system_prompt: &str,
        user_prompt: &str,
    ) -> Self {
        let acl_fp = acl.fingerprint();
        let system_hash = sha256_str(system_prompt);
        let normalized_user = normalize_prompt(user_prompt);

        let mut hasher = Sha256::new();
        hash_field_bytes(&mut hasher, b"acl_fingerprint", acl_fp.as_bytes());
        hash_field_bytes(
            &mut hasher,
            b"sovereign_only",
            &[u8::from(acl.sovereign_only)],
        );
        hash_field_bytes(&mut hasher, b"model", model.trim().as_bytes());
        hash_field_bytes(&mut hasher, b"system_prompt_hash", system_hash.as_bytes());
        hash_field_bytes(
            &mut hasher,
            b"normalized_user_prompt",
            normalized_user.as_bytes(),
        );
        Self(hex::encode(hasher.finalize()))
    }

    /// Borrow the hex-encoded SHA-256 cache key.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Runtime counters for [`PromptCache`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CacheStats {
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub expirations: u64,
    pub bypasses: u64,
}

/// Cached LLM completion payload with creation metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedResponse {
    pub content: String,
    pub model: String,
    pub sovereign_only: bool,
}

#[derive(Debug, Clone)]
struct CacheEntry {
    response: CachedResponse,
    expires_at: Instant,
}

/// Bounded LRU + TTL prompt cache partitioned strictly by [`PromptCacheKey`].
#[derive(Debug)]
pub struct PromptCache {
    max_entries: usize,
    ttl: Duration,
    entries: HashMap<PromptCacheKey, CacheEntry>,
    /// Front = least recently used (eviction candidate), Back = most recently used.
    lru_order: VecDeque<PromptCacheKey>,
    stats: CacheStats,
}

impl PromptCache {
    /// Create a new bounded LRU + TTL cache.
    pub fn new(max_entries: usize, ttl: Duration) -> Self {
        Self {
            max_entries,
            ttl,
            entries: HashMap::with_capacity(max_entries.min(1024)),
            lru_order: VecDeque::with_capacity(max_entries.min(1024)),
            stats: CacheStats::default(),
        }
    }

    /// Current cache counters.
    pub fn stats(&self) -> CacheStats {
        self.stats
    }

    /// Number of currently stored entries (including any not yet lazily expired).
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the cache currently holds zero entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Look up `key` at the current wall-clock `Instant`.
    /// When `bypass_cache` is `true`, skips lookup without mutating LRU state
    /// and records a bypass + miss.
    pub fn get(&mut self, key: &PromptCacheKey, bypass_cache: bool) -> Option<CachedResponse> {
        self.get_at(key, bypass_cache, Instant::now())
    }

    /// Look up `key` at an explicit `now` timestamp (useful for deterministic TTL tests).
    pub fn get_at(
        &mut self,
        key: &PromptCacheKey,
        bypass_cache: bool,
        now: Instant,
    ) -> Option<CachedResponse> {
        if bypass_cache {
            self.stats.bypasses += 1;
            self.stats.misses += 1;
            return None;
        }

        let is_expired = match self.entries.get(key) {
            Some(entry) => now >= entry.expires_at,
            None => {
                self.stats.misses += 1;
                return None;
            }
        };

        if is_expired {
            self.entries.remove(key);
            self.remove_from_lru(key);
            self.stats.expirations += 1;
            self.stats.misses += 1;
            return None;
        }

        self.promote_to_mru(key);
        self.stats.hits += 1;
        self.entries.get(key).map(|e| e.response.clone())
    }

    /// Insert or update `key` at the current wall-clock `Instant`.
    /// When `bypass_cache` is `true` or `max_entries == 0` or `ttl == Duration::ZERO`,
    /// the write is skipped cleanly.
    pub fn put(&mut self, key: PromptCacheKey, response: CachedResponse, bypass_cache: bool) {
        self.put_at(key, response, bypass_cache, Instant::now());
    }

    /// Insert or update `key` at an explicit `now` timestamp.
    pub fn put_at(
        &mut self,
        key: PromptCacheKey,
        response: CachedResponse,
        bypass_cache: bool,
        now: Instant,
    ) {
        if bypass_cache || self.max_entries == 0 || self.ttl.is_zero() {
            return;
        }

        // Prune expired entries opportunistically before evicting live ones.
        self.purge_expired_at(now);

        let entry = CacheEntry {
            response,
            expires_at: now + self.ttl,
        };

        if self.entries.contains_key(&key) {
            self.entries.insert(key.clone(), entry);
            self.promote_to_mru(&key);
            return;
        }

        while self.entries.len() >= self.max_entries {
            if let Some(evicted_key) = self.lru_order.pop_front() {
                if self.entries.remove(&evicted_key).is_some() {
                    self.stats.evictions += 1;
                }
            } else {
                break;
            }
        }

        self.lru_order.push_back(key.clone());
        self.entries.insert(key, entry);
    }

    /// Remove all entries whose TTL has elapsed at `now`, returning how many were purged.
    pub fn purge_expired_at(&mut self, now: Instant) -> usize {
        let expired: Vec<PromptCacheKey> = self
            .entries
            .iter()
            .filter(|(_, v)| now >= v.expires_at)
            .map(|(k, _)| k.clone())
            .collect();

        let count = expired.len();
        for key in expired {
            self.entries.remove(&key);
            self.remove_from_lru(&key);
            self.stats.expirations += 1;
        }
        count
    }

    /// Clear all cached entries while preserving cumulative counters.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.lru_order.clear();
    }

    fn promote_to_mru(&mut self, key: &PromptCacheKey) {
        self.remove_from_lru(key);
        self.lru_order.push_back(key.clone());
    }

    fn remove_from_lru(&mut self, key: &PromptCacheKey) {
        if let Some(pos) = self.lru_order.iter().position(|k| k == key) {
            self.lru_order.remove(pos);
        }
    }
}

fn hash_field_bytes(hasher: &mut Sha256, label: &[u8], value: &[u8]) {
    hasher.update((label.len() as u64).to_be_bytes());
    hasher.update(label);
    hasher.update((value.len() as u64).to_be_bytes());
    hasher.update(value);
}

fn hash_i64_slice(hasher: &mut Sha256, label: &[u8], values: &[i64]) {
    hasher.update((label.len() as u64).to_be_bytes());
    hasher.update(label);
    hasher.update((values.len() as u64).to_be_bytes());
    for v in values {
        hasher.update(v.to_be_bytes());
    }
}

fn hash_str_slice(hasher: &mut Sha256, label: &[u8], values: &[String]) {
    hasher.update((label.len() as u64).to_be_bytes());
    hasher.update(label);
    hasher.update((values.len() as u64).to_be_bytes());
    for s in values {
        hasher.update((s.len() as u64).to_be_bytes());
        hasher.update(s.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    fn scope(user_id: i64, entities: &[i64], groups: &[i64], can_see_private: bool) -> AccessScope {
        AccessScope {
            user_id,
            entities: entities.iter().copied().collect::<HashSet<_>>(),
            groups: groups.iter().copied().collect::<HashSet<_>>(),
            can_see_private,
            is_technician: true,
        }
    }

    fn sample_response(content: &str) -> CachedResponse {
        CachedResponse {
            content: content.to_owned(),
            model: "mistral:7b".to_owned(),
            sovereign_only: false,
        }
    }

    #[test]
    fn different_entities_or_groups_never_share_cached_responses() {
        let mut cache = PromptCache::new(64, Duration::from_secs(300));
        let sys = "You are GLPI Hive Copilot.";
        let prompt = "How do I reset the VPN gateway?";

        // User A in entity 1, group 10
        let acl_a = AclCacheContext::from_scope(
            &scope(10, &[1], &[10], false),
            &["technician".to_owned()],
            false,
        );
        // User B in entity 2, group 10 (different entity!)
        let acl_b = AclCacheContext::from_scope(
            &scope(10, &[2], &[10], false),
            &["technician".to_owned()],
            false,
        );
        // User C in entity 1, group 20 (different group!)
        let acl_c = AclCacheContext::from_scope(
            &scope(10, &[1], &[20], false),
            &["technician".to_owned()],
            false,
        );
        // User D same entity/group, different profile rights
        let acl_d = AclCacheContext::from_scope(
            &scope(10, &[1], &[10], false),
            &["super-admin".to_owned()],
            false,
        );
        // User E same entity/group, sovereign_only = true
        let acl_e = AclCacheContext::from_scope(
            &scope(10, &[1], &[10], false),
            &["technician".to_owned()],
            true,
        );

        let key_a = PromptCacheKey::build(&acl_a, "mistral:7b", sys, prompt);
        let key_b = PromptCacheKey::build(&acl_b, "mistral:7b", sys, prompt);
        let key_c = PromptCacheKey::build(&acl_c, "mistral:7b", sys, prompt);
        let key_d = PromptCacheKey::build(&acl_d, "mistral:7b", sys, prompt);
        let key_e = PromptCacheKey::build(&acl_e, "mistral:7b", sys, prompt);

        assert_ne!(key_a, key_b);
        assert_ne!(key_a, key_c);
        assert_ne!(key_a, key_d);
        assert_ne!(key_a, key_e);

        cache.put(
            key_a.clone(),
            sample_response("Entity 1 secret answer"),
            false,
        );

        // Same user/ACL with whitespace-equivalent prompt hits cache.
        let key_a_ws = PromptCacheKey::build(
            &acl_a,
            "mistral:7b",
            sys,
            "  How do I   reset the\nVPN gateway? ",
        );
        assert_eq!(key_a, key_a_ws);
        assert_eq!(
            cache.get(&key_a_ws, false).unwrap().content,
            "Entity 1 secret answer"
        );

        // Every other ACL partition MUST miss!
        assert!(cache.get(&key_b, false).is_none());
        assert!(cache.get(&key_c, false).is_none());
        assert!(cache.get(&key_d, false).is_none());
        assert!(cache.get(&key_e, false).is_none());

        let stats = cache.stats();
        assert_eq!(stats.hits, 1);
        assert_eq!(stats.misses, 4);
    }

    #[test]
    fn ttl_expiry_and_bypass_cache_work_deterministically() {
        let mut cache = PromptCache::new(10, Duration::from_secs(60));
        let acl = AclCacheContext::from_scope(&scope(1, &[1], &[5], false), &[], false);
        let key = PromptCacheKey::build(&acl, "mistral:7b", "sys", "restart nginx");

        let t0 = Instant::now();
        cache.put_at(
            key.clone(),
            sample_response("systemctl restart nginx"),
            false,
            t0,
        );

        // Hit before TTL expires
        assert!(
            cache
                .get_at(&key, false, t0 + Duration::from_secs(30))
                .is_some()
        );
        assert_eq!(cache.stats().hits, 1);

        // Explicit bypass_cache forces a miss without deleting the entry
        assert!(
            cache
                .get_at(&key, true, t0 + Duration::from_secs(31))
                .is_none()
        );
        assert_eq!(cache.stats().bypasses, 1);
        assert_eq!(cache.stats().misses, 1);
        assert_eq!(cache.len(), 1);

        // Expired at t0 + 60s
        assert!(
            cache
                .get_at(&key, false, t0 + Duration::from_secs(60))
                .is_none()
        );
        assert_eq!(cache.stats().expirations, 1);
        assert_eq!(cache.stats().misses, 2);
        assert!(cache.is_empty());
    }

    #[test]
    fn lru_eviction_evicts_least_recently_used_entry() {
        let mut cache = PromptCache::new(2, Duration::from_secs(300));
        let acl = AclCacheContext::from_scope(&scope(1, &[1], &[], false), &[], false);
        let k1 = PromptCacheKey::build(&acl, "m", "s", "prompt 1");
        let k2 = PromptCacheKey::build(&acl, "m", "s", "prompt 2");
        let k3 = PromptCacheKey::build(&acl, "m", "s", "prompt 3");

        let t0 = Instant::now();
        cache.put_at(k1.clone(), sample_response("r1"), false, t0);
        cache.put_at(k2.clone(), sample_response("r2"), false, t0);

        // Touch k1 so k2 becomes the LRU entry
        assert_eq!(cache.get_at(&k1, false, t0).unwrap().content, "r1");

        // Inserting k3 must evict k2, keeping k1 and k3
        cache.put_at(k3.clone(), sample_response("r3"), false, t0);

        assert_eq!(cache.stats().evictions, 1);
        assert!(cache.get_at(&k2, false, t0).is_none());
        assert_eq!(cache.get_at(&k1, false, t0).unwrap().content, "r1");
        assert_eq!(cache.get_at(&k3, false, t0).unwrap().content, "r3");
    }
}
