//! Integration tests for `glpi-hive` v0.3.0:
//! - ACL-scoped bounded LRU + TTL prompt cache (`cache`)
//! - Hybrid BM25 + cosine Reciprocal Rank Fusion retriever with ACL pre-filtering (`rag_ranker`)
//! - Sovereign-safe provider circuit breaker (`circuit_breaker`)
//! - Prometheus `/metrics` exposition & HTTP server (`metrics`)

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::TcpListener;
use tokio::sync::watch;

use glpi_hive::acl::{AccessScope, DocumentChunk, Visibility};
use glpi_hive::cache::{AclCacheContext, CachedResponse, PromptCache, PromptCacheKey};
use glpi_hive::circuit_breaker::{
    CircuitBreakerConfig, CircuitBreakerError, CircuitBreakerRegistry, CircuitState,
};
use glpi_hive::config::LlmProfile;
use glpi_hive::metrics::{HiveMetrics, PROMETHEUS_CONTENT_TYPE, serve_metrics};
use glpi_hive::rag::IndexedChunk;
use glpi_hive::rag_ranker::{HybridRrfRetriever, RankableDocument, RrfConfig, SourceKind};

fn make_profile(name: &str, is_local: bool) -> LlmProfile {
    LlmProfile {
        name: name.to_owned(),
        base_url: if is_local {
            "http://127.0.0.1:11434/v1".to_owned()
        } else {
            "https://api.mistral.ai/v1".to_owned()
        },
        model: if is_local {
            "mistral:7b".to_owned()
        } else {
            "mistral-large-latest".to_owned()
        },
        api_key: if is_local {
            None
        } else {
            Some("test-key".to_owned())
        },
        is_local,
        timeout_secs: 30,
    }
}

#[allow(clippy::too_many_arguments)]
fn make_doc(
    chunk_id: &str,
    source_kind: SourceKind,
    title: &str,
    text: &str,
    entities_id: i64,
    groups: &[i64],
    visibility: Visibility,
    embedding: Vec<f32>,
) -> RankableDocument {
    RankableDocument {
        item: IndexedChunk {
            chunk: DocumentChunk {
                chunk_id: chunk_id.to_owned(),
                text: text.to_owned(),
                entities_id,
                groups: groups.iter().copied().collect(),
                visibility,
                source_ref: format!("{}:/{chunk_id}", source_kind.as_str()),
            },
            source_id: format!("{}-{chunk_id}", source_kind.as_str()),
            title: title.to_owned(),
            url_or_path: format!("{}:/{chunk_id}", source_kind.as_str()),
            content_hash: "sha256-stub".to_owned(),
            chunk_index: 0,
            embedding: Some(embedding),
        },
        source_kind,
        required_profile_rights: HashSet::new(),
    }
}

#[test]
fn acl_scoped_cache_prevents_cross_tenant_and_sovereign_leakage() {
    let mut cache = PromptCache::new(4, Duration::from_secs(120));
    let t0 = Instant::now();

    let scope_entity_1 = AccessScope {
        user_id: 101,
        entities: HashSet::from([1]),
        groups: HashSet::from([10]),
        can_see_private: false,
        is_technician: true,
    };
    let scope_entity_2 = AccessScope {
        user_id: 102,
        entities: HashSet::from([2]),
        groups: HashSet::from([10]),
        can_see_private: false,
        is_technician: true,
    };

    let acl_1 = AclCacheContext::from_scope(&scope_entity_1, &["tech".to_owned()], true);
    let acl_2 = AclCacheContext::from_scope(&scope_entity_2, &["tech".to_owned()], true);
    let acl_1_non_sovereign =
        AclCacheContext::from_scope(&scope_entity_1, &["tech".to_owned()], false);

    let key_1 = PromptCacheKey::build(&acl_1, "mistral:7b", "sys-prompt", "Reset AD password");
    let key_2 = PromptCacheKey::build(&acl_2, "mistral:7b", "sys-prompt", "Reset AD password");
    let key_1_cloud = PromptCacheKey::build(
        &acl_1_non_sovereign,
        "mistral:7b",
        "sys-prompt",
        "Reset AD password",
    );

    cache.put_at(
        key_1.clone(),
        CachedResponse {
            content: "Entity 1 AD runbook".to_owned(),
            model: "mistral:7b".to_owned(),
            sovereign_only: true,
        },
        false,
        t0,
    );

    // Same entity + sovereign_only -> HIT
    assert_eq!(
        cache
            .get_at(&key_1, false, t0 + Duration::from_secs(10))
            .unwrap()
            .content,
        "Entity 1 AD runbook"
    );
    // Different entity -> MISS (zero cross-ACL leakage)
    assert!(
        cache
            .get_at(&key_2, false, t0 + Duration::from_secs(10))
            .is_none()
    );
    // Same entity, different sovereign_only flag -> MISS
    assert!(
        cache
            .get_at(&key_1_cloud, false, t0 + Duration::from_secs(10))
            .is_none()
    );
    // Explicit bypass -> MISS
    assert!(
        cache
            .get_at(&key_1, true, t0 + Duration::from_secs(11))
            .is_none()
    );
    // After TTL -> EXPIRED MISS
    assert!(
        cache
            .get_at(&key_1, false, t0 + Duration::from_secs(121))
            .is_none()
    );

    let stats = cache.stats();
    assert_eq!(stats.hits, 1);
    assert_eq!(stats.misses, 4);
    assert_eq!(stats.bypasses, 1);
    assert_eq!(stats.expirations, 1);
}

#[test]
fn hybrid_rrf_retriever_combines_kb_smb_sharepoint_after_acl_filter() {
    let retriever = HybridRrfRetriever::new(RrfConfig::default());
    let docs = vec![
        make_doc(
            "kb-vpn",
            SourceKind::Kb,
            "IPsec VPN Error 809",
            "IPsec VPN error 809 firewall UDP 500 4500",
            1,
            &[10],
            Visibility::Public,
            vec![0.92, 0.08],
        ),
        make_doc(
            "smb-vpn",
            SourceKind::Smb,
            "Network Firewall Rules",
            "UDP 500 4500 NAT traversal guide",
            1,
            &[10],
            Visibility::Internal,
            vec![0.85, 0.15],
        ),
        make_doc(
            "sp-vpn-forbidden",
            SourceKind::SharePoint,
            "IPsec VPN Error 809 Confidential",
            "IPsec VPN error 809 exact root credentials for entity 99",
            99,
            &[],
            Visibility::Public,
            vec![1.0, 0.0],
        ),
        make_doc(
            "sp-vpn-allowed",
            SourceKind::SharePoint,
            "VPN Client Upgrade Notes",
            "VPN client error 809 Windows 11 patch",
            1,
            &[],
            Visibility::Internal,
            vec![0.70, 0.30],
        ),
    ];

    let scope = AccessScope {
        user_id: 7,
        entities: HashSet::from([1]),
        groups: HashSet::from([10]),
        can_see_private: false,
        is_technician: true,
    };

    let citations = retriever.rank(
        &docs,
        "ipsec vpn error 809",
        Some(&[1.0, 0.0]),
        &scope,
        &HashSet::new(),
        3,
    );

    assert_eq!(citations.len(), 3);
    assert_eq!(citations[0].chunk_id, "kb-vpn");
    assert_eq!(citations[0].source_kind, SourceKind::Kb);
    assert!(citations.iter().all(|c| c.chunk_id != "sp-vpn-forbidden"));

    let source_kinds: HashSet<SourceKind> = citations.iter().map(|c| c.source_kind).collect();
    assert_eq!(
        source_kinds,
        HashSet::from([SourceKind::Kb, SourceKind::Smb, SourceKind::SharePoint])
    );
}

#[tokio::test]
async fn circuit_breaker_sovereign_lock_and_prometheus_metrics_end_to_end() {
    let mut cb = CircuitBreakerRegistry::new(CircuitBreakerConfig {
        failure_threshold: 2,
        cooldown: Duration::from_secs(30),
        half_open_max_probes: 1,
    });
    let metrics = Arc::new(HiveMetrics::new());

    let local = make_profile("ollama_local", true);
    let cloud = make_profile("mistral_cloud", false);
    let t0 = Instant::now();

    // Trip local Ollama circuit
    cb.record_failure_at(&local.name, t0);
    let state = cb.record_failure_at(&local.name, t0);
    assert_eq!(state, CircuitState::Open);
    metrics.set_circuit_breaker_state(&local.name, state);
    metrics.set_circuit_breaker_state(&cloud.name, CircuitState::Closed);

    // 1. Sovereign request MUST fail closed (never route to cloud!)
    let err = cb
        .select_backend_at(&local, Some(&cloud), true, t0 + Duration::from_secs(2))
        .unwrap_err();
    assert!(matches!(
        err,
        CircuitBreakerError::SovereignFailClosed { .. }
    ));
    metrics.inc_request(&local.name, "sovereign_fail_closed");

    // 2. Non-sovereign request fails over cleanly to cloud
    let route = cb
        .select_backend_at(&local, Some(&cloud), false, t0 + Duration::from_secs(2))
        .expect("non-sovereign fallback");
    assert_eq!(route.provider_name, "mistral_cloud");
    assert!(route.used_fallback);
    metrics.inc_request(&route.provider_name, "ok");
    metrics.inc_cache_miss();
    metrics.add_secrets_redacted(2);
    metrics.inc_hitl_approval("approved");
    metrics.observe_request_duration(Duration::from_millis(120));

    // 3. Verify live Prometheus /metrics HTTP scrape
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (tx, rx) = watch::channel(false);
    let srv = tokio::spawn(serve_metrics(listener, Arc::clone(&metrics), rx));

    let resp = reqwest::get(format!("http://{addr}/metrics"))
        .await
        .expect("scrape /metrics");
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some(PROMETHEUS_CONTENT_TYPE)
    );
    let body = resp.text().await.expect("text");
    assert!(body.contains(
        "hive_requests_total{provider=\"ollama_local\",status=\"sovereign_fail_closed\"} 1"
    ));
    assert!(body.contains("hive_requests_total{provider=\"mistral_cloud\",status=\"ok\"} 1"));
    assert!(body.contains("hive_cache_hits_total 0"));
    assert!(body.contains("hive_cache_misses_total 1"));
    assert!(body.contains("hive_secrets_redacted_total 2"));
    assert!(body.contains("hive_hitl_approvals_total{decision=\"approved\"} 1"));
    assert!(body.contains("hive_circuit_breaker_state{provider=\"ollama_local\"} 2"));
    assert!(body.contains("hive_circuit_breaker_state{provider=\"mistral_cloud\"} 0"));
    assert!(body.contains("hive_request_duration_seconds_bucket{le=\"0.25\"} 1"));
    assert!(body.contains("hive_request_duration_seconds_count 1"));

    let _ = tx.send(true);
    srv.await.expect("join").expect("ok");
}
