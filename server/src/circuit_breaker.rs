//! Sovereign-safe per-provider circuit breaker for `glpi-hive` LLM backends.
//!
//! Security & sovereignty invariant (**Sovereign Lock**):
//! When an entity or request carries `sovereign_only = true`, the router and
//! circuit breaker MUST NEVER fail over to any external cloud LLM (`is_local == false`).
//! When the local Ollama/vLLM circuit is `Open`, a `sovereign_only = true` request
//! fails closed cleanly with an actionable [`CircuitBreakerError::SovereignFailClosed`]
//! error instead of leaking data to a cloud provider.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::LlmProfile;

/// Operational state of a single LLM provider circuit breaker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CircuitState {
    /// Healthy: requests flow normally to the provider.
    Closed,
    /// Tripped after consecutive upstream errors: requests are short-circuited
    /// until the cooldown window elapses.
    Open,
    /// Cooldown elapsed: a bounded number of probe requests are permitted to test recovery.
    HalfOpen,
}

impl CircuitState {
    /// Numeric Prometheus gauge representation (`0 = closed`, `1 = half_open`, `2 = open`).
    pub fn as_metric_value(self) -> u64 {
        match self {
            Self::Closed => 0,
            Self::HalfOpen => 1,
            Self::Open => 2,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::HalfOpen => "half_open",
            Self::Open => "open",
        }
    }
}

/// Configuration for [`CircuitBreakerRegistry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CircuitBreakerConfig {
    /// Consecutive upstream errors required to transition `Closed -> Open`.
    pub failure_threshold: u32,
    /// Duration the circuit stays `Open` before transitioning to `HalfOpen`.
    pub cooldown: Duration,
    /// Maximum concurrent probe requests allowed while `HalfOpen`.
    pub half_open_max_probes: u32,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: 3,
            cooldown: Duration::from_secs(30),
            half_open_max_probes: 1,
        }
    }
}

/// Errors returned by sovereign-safe provider selection.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CircuitBreakerError {
    #[error(
        "sovereign lock active: local provider '{primary}' circuit is open and cloud failover is forbidden (retry in {retry_after_secs}s or restore local LLM backend)"
    )]
    SovereignFailClosed {
        primary: String,
        retry_after_secs: u64,
    },
    #[error(
        "sovereign lock active: primary provider '{primary}' is not a local backend; external cloud calls are forbidden"
    )]
    SovereignNonLocalPrimary { primary: String },
    #[error(
        "all eligible LLM providers are currently open (primary='{primary}', fallback={fallback:?}); retry in {retry_after_secs}s"
    )]
    AllProvidersOpen {
        primary: String,
        fallback: Option<String>,
        retry_after_secs: u64,
    },
}

/// Selected backend returned by [`CircuitBreakerRegistry::select_backend_at`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutingDecision {
    pub provider_name: String,
    pub is_local: bool,
    pub used_fallback: bool,
    pub primary_state: CircuitState,
}

#[derive(Debug, Clone)]
struct ProviderCircuit {
    state: CircuitState,
    consecutive_failures: u32,
    opened_at: Option<Instant>,
    half_open_probes: u32,
}

impl Default for ProviderCircuit {
    fn default() -> Self {
        Self {
            state: CircuitState::Closed,
            consecutive_failures: 0,
            opened_at: None,
            half_open_probes: 0,
        }
    }
}

/// Per-provider circuit breaker registry with sovereign-safe failover routing.
#[derive(Debug, Clone)]
pub struct CircuitBreakerRegistry {
    config: CircuitBreakerConfig,
    circuits: HashMap<String, ProviderCircuit>,
}

impl Default for CircuitBreakerRegistry {
    fn default() -> Self {
        Self::new(CircuitBreakerConfig::default())
    }
}

impl CircuitBreakerRegistry {
    pub fn new(config: CircuitBreakerConfig) -> Self {
        let normalized = CircuitBreakerConfig {
            failure_threshold: config.failure_threshold.max(1),
            cooldown: config.cooldown,
            half_open_max_probes: config.half_open_max_probes.max(1),
        };
        Self {
            config: normalized,
            circuits: HashMap::new(),
        }
    }

    pub fn config(&self) -> CircuitBreakerConfig {
        self.config
    }

    /// Inspect (and if cooldown elapsed, advance `Open -> HalfOpen`) a provider's state.
    pub fn state(&mut self, provider: &str) -> CircuitState {
        self.state_at(provider, Instant::now())
    }

    /// Deterministic clock variant of [`Self::state`].
    pub fn state_at(&mut self, provider: &str, now: Instant) -> CircuitState {
        let circuit = self.circuits.entry(provider.to_owned()).or_default();
        Self::maybe_advance_to_half_open(circuit, self.config.cooldown, now);
        circuit.state
    }

    /// Return a snapshot of all tracked provider states for Prometheus export.
    pub fn snapshot_states_at(&mut self, now: Instant) -> Vec<(String, CircuitState)> {
        let cooldown = self.config.cooldown;
        let mut out: Vec<(String, CircuitState)> = self
            .circuits
            .iter_mut()
            .map(|(name, circuit)| {
                Self::maybe_advance_to_half_open(circuit, cooldown, now);
                (name.clone(), circuit.state)
            })
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// Check whether a request is allowed to call `provider` at `now`.
    /// When `HalfOpen`, reserves a probe slot up to `half_open_max_probes`.
    pub fn allow_request(&mut self, provider: &str) -> bool {
        self.allow_request_at(provider, Instant::now())
    }

    /// Deterministic clock variant of [`Self::allow_request`].
    pub fn allow_request_at(&mut self, provider: &str, now: Instant) -> bool {
        let cooldown = self.config.cooldown;
        let max_probes = self.config.half_open_max_probes;
        let circuit = self.circuits.entry(provider.to_owned()).or_default();

        Self::maybe_advance_to_half_open(circuit, cooldown, now);

        match circuit.state {
            CircuitState::Closed => true,
            CircuitState::Open => false,
            CircuitState::HalfOpen => {
                if circuit.half_open_probes < max_probes {
                    circuit.half_open_probes += 1;
                    true
                } else {
                    false
                }
            }
        }
    }

    /// Record a successful upstream call, closing the circuit and resetting error counts.
    pub fn record_success(&mut self, provider: &str) {
        let circuit = self.circuits.entry(provider.to_owned()).or_default();
        circuit.state = CircuitState::Closed;
        circuit.consecutive_failures = 0;
        circuit.opened_at = None;
        circuit.half_open_probes = 0;
    }

    /// Record an upstream error at wall-clock `Instant::now()`.
    pub fn record_failure(&mut self, provider: &str) -> CircuitState {
        self.record_failure_at(provider, Instant::now())
    }

    /// Deterministic clock variant of [`Self::record_failure`].
    pub fn record_failure_at(&mut self, provider: &str, now: Instant) -> CircuitState {
        let threshold = self.config.failure_threshold;
        let circuit = self.circuits.entry(provider.to_owned()).or_default();

        match circuit.state {
            CircuitState::HalfOpen => {
                // Probe failed: immediately re-open the circuit for another full cooldown.
                circuit.state = CircuitState::Open;
                circuit.opened_at = Some(now);
                circuit.half_open_probes = 0;
                circuit.consecutive_failures = threshold;
            }
            CircuitState::Closed => {
                circuit.consecutive_failures = circuit.consecutive_failures.saturating_add(1);
                if circuit.consecutive_failures >= threshold {
                    circuit.state = CircuitState::Open;
                    circuit.opened_at = Some(now);
                    circuit.half_open_probes = 0;
                }
            }
            CircuitState::Open => {
                circuit.opened_at = Some(now);
            }
        }
        circuit.state
    }

    /// Remaining cooldown seconds until `provider` transitions from `Open` to `HalfOpen`.
    pub fn retry_after_secs_at(&self, provider: &str, now: Instant) -> u64 {
        let Some(circuit) = self.circuits.get(provider) else {
            return 0;
        };
        if circuit.state != CircuitState::Open {
            return 0;
        }
        let Some(opened_at) = circuit.opened_at else {
            return 0;
        };
        let elapsed = now.saturating_duration_since(opened_at);
        self.config.cooldown.saturating_sub(elapsed).as_secs()
    }

    /// Sovereign-safe backend selection using primary + optional fallback profile.
    pub fn select_backend(
        &mut self,
        primary: &LlmProfile,
        fallback: Option<&LlmProfile>,
        sovereign_only: bool,
    ) -> Result<RoutingDecision, CircuitBreakerError> {
        self.select_backend_at(primary, fallback, sovereign_only, Instant::now())
    }

    /// Deterministic clock variant of [`Self::select_backend`].
    ///
    /// - If `sovereign_only == true` and `!primary.is_local`, fails closed immediately.
    /// - If `primary` is `Closed` (or `HalfOpen` with a probe slot), routes to `primary`.
    /// - If `primary` is `Open`:
    ///   - When `sovereign_only == true`: NEVER routes to any cloud (`!is_local`) fallback;
    ///     fails closed cleanly with [`CircuitBreakerError::SovereignFailClosed`].
    ///   - When `sovereign_only == false`: routes to `fallback` if configured and healthy.
    pub fn select_backend_at(
        &mut self,
        primary: &LlmProfile,
        fallback: Option<&LlmProfile>,
        sovereign_only: bool,
        now: Instant,
    ) -> Result<RoutingDecision, CircuitBreakerError> {
        if sovereign_only && !primary.is_local {
            return Err(CircuitBreakerError::SovereignNonLocalPrimary {
                primary: primary.name.clone(),
            });
        }

        let primary_state = self.state_at(&primary.name, now);
        if self.allow_request_at(&primary.name, now) {
            return Ok(RoutingDecision {
                provider_name: primary.name.clone(),
                is_local: primary.is_local,
                used_fallback: false,
                primary_state,
            });
        }

        let retry_after_secs = self.retry_after_secs_at(&primary.name, now);

        // SOVEREIGN LOCK: never fail over to an external cloud LLM when sovereign_only is true!
        if sovereign_only {
            return Err(CircuitBreakerError::SovereignFailClosed {
                primary: primary.name.clone(),
                retry_after_secs,
            });
        }

        if let Some(fb) = fallback
            && self.allow_request_at(&fb.name, now)
        {
            return Ok(RoutingDecision {
                provider_name: fb.name.clone(),
                is_local: fb.is_local,
                used_fallback: true,
                primary_state,
            });
        }

        Err(CircuitBreakerError::AllProvidersOpen {
            primary: primary.name.clone(),
            fallback: fallback.map(|f| f.name.clone()),
            retry_after_secs,
        })
    }

    fn maybe_advance_to_half_open(circuit: &mut ProviderCircuit, cooldown: Duration, now: Instant) {
        if circuit.state == CircuitState::Open
            && let Some(opened_at) = circuit.opened_at
            && now.saturating_duration_since(opened_at) >= cooldown
        {
            circuit.state = CircuitState::HalfOpen;
            circuit.half_open_probes = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local_ollama() -> LlmProfile {
        LlmProfile {
            name: "ollama_local".to_owned(),
            base_url: "http://127.0.0.1:11434/v1".to_owned(),
            model: "mistral:7b".to_owned(),
            api_key: None,
            is_local: true,
            timeout_secs: 30,
        }
    }

    fn cloud_mistral() -> LlmProfile {
        LlmProfile {
            name: "mistral_cloud".to_owned(),
            base_url: "https://api.mistral.ai/v1".to_owned(),
            model: "mistral-large-latest".to_owned(),
            api_key: Some("secret".to_owned()),
            is_local: false,
            timeout_secs: 30,
        }
    }

    #[test]
    fn transitions_closed_to_open_to_half_open_and_recovers() {
        let mut cb = CircuitBreakerRegistry::new(CircuitBreakerConfig {
            failure_threshold: 3,
            cooldown: Duration::from_secs(30),
            half_open_max_probes: 1,
        });
        let t0 = Instant::now();

        assert_eq!(cb.state_at("ollama_local", t0), CircuitState::Closed);
        assert_eq!(
            cb.record_failure_at("ollama_local", t0),
            CircuitState::Closed
        );
        assert_eq!(
            cb.record_failure_at("ollama_local", t0),
            CircuitState::Closed
        );
        assert_eq!(cb.record_failure_at("ollama_local", t0), CircuitState::Open);
        assert!(!cb.allow_request_at("ollama_local", t0 + Duration::from_secs(10)));

        // After 30s cooldown -> HalfOpen, allowing exactly 1 probe
        let t1 = t0 + Duration::from_secs(30);
        assert_eq!(cb.state_at("ollama_local", t1), CircuitState::HalfOpen);
        assert!(cb.allow_request_at("ollama_local", t1));
        assert!(!cb.allow_request_at("ollama_local", t1));

        // Probe failure re-opens circuit
        assert_eq!(cb.record_failure_at("ollama_local", t1), CircuitState::Open);

        // Wait another cooldown, probe succeeds -> Closed
        let t2 = t1 + Duration::from_secs(30);
        assert!(cb.allow_request_at("ollama_local", t2));
        cb.record_success("ollama_local");
        assert_eq!(cb.state_at("ollama_local", t2), CircuitState::Closed);
    }

    #[test]
    fn sovereign_lock_fails_closed_instead_of_routing_to_cloud() {
        let mut cb = CircuitBreakerRegistry::new(CircuitBreakerConfig {
            failure_threshold: 2,
            cooldown: Duration::from_secs(60),
            half_open_max_probes: 1,
        });
        let ollama = local_ollama();
        let cloud = cloud_mistral();
        let t0 = Instant::now();

        // Trip the local Ollama circuit
        cb.record_failure_at(&ollama.name, t0);
        cb.record_failure_at(&ollama.name, t0);
        assert_eq!(cb.state_at(&ollama.name, t0), CircuitState::Open);

        // sovereign_only = true -> MUST FAIL CLOSED, NEVER cloud!
        let err = cb
            .select_backend_at(&ollama, Some(&cloud), true, t0 + Duration::from_secs(5))
            .unwrap_err();
        assert_eq!(
            err,
            CircuitBreakerError::SovereignFailClosed {
                primary: "ollama_local".to_owned(),
                retry_after_secs: 55,
            }
        );
        assert!(err.to_string().contains("sovereign lock active"));

        // sovereign_only = false -> routes cleanly to configured cloud fallback
        let decision = cb
            .select_backend_at(&ollama, Some(&cloud), false, t0 + Duration::from_secs(5))
            .expect("non-sovereign falls back to cloud");
        assert_eq!(decision.provider_name, "mistral_cloud");
        assert!(!decision.is_local);
        assert!(decision.used_fallback);
        assert_eq!(decision.primary_state, CircuitState::Open);
    }

    #[test]
    fn sovereign_lock_rejects_non_local_primary() {
        let mut cb = CircuitBreakerRegistry::default();
        let cloud = cloud_mistral();
        let err = cb
            .select_backend_at(&cloud, None, true, Instant::now())
            .unwrap_err();
        assert_eq!(
            err,
            CircuitBreakerError::SovereignNonLocalPrimary {
                primary: "mistral_cloud".to_owned(),
            }
        );
    }
}
