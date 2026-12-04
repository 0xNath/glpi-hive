<?php

/**
 * FinOps & AI Governance reporter for glpi-hive (`v0.2.0`).
 *
 * Transforms `FinOps` Valkey snapshots into KPI cards, local vs cloud routing splits,
 * per-entity quota progress bars (80% warning / 100% danger thresholds), top model
 * breakdown tables, and formula-injection-safe CSV exports.
 *
 * @license GPL-3.0-or-later
 */

declare(strict_types=1);

namespace GlpiPlugin\Hive;

final class FinOpsReporter
{
    public const WARN_THRESHOLD_PCT   = 80.0;
    public const DANGER_THRESHOLD_PCT = 100.0;

    /**
     * Classify whether a model identifier represents a local on-premise deployment
     * (Ollama, vLLM, llama.cpp) or a cloud API endpoint.
     */
    public static function classifyProviderTier(string $model, ?string $explicitTier = null): string
    {
        if ($explicitTier !== null) {
            $tier = strtolower(trim($explicitTier));
            if ($tier === 'local' || $tier === 'cloud') {
                return $tier;
            }
        }

        $lower = strtolower(trim($model));
        if ($lower === '') {
            return 'local';
        }

        // Cloud API indicators take precedence when explicitly prefixed or hosted.
        if (preg_match('/^(openai|azure|anthropic|mistral-large|mistral-medium|mistral-small|gpt-|o1|o3|claude-|gemini-)/', $lower) === 1) {
            return 'cloud';
        }

        // Local Ollama/vLLM/llama.cpp patterns (e.g. "mistral:7b", "llama3:8b", "ollama/...", "vllm/...").
        if (
            str_contains($lower, ':')
            || str_starts_with($lower, 'ollama/')
            || str_starts_with($lower, 'vllm/')
            || str_starts_with($lower, 'local')
            || preg_match('/^(llama|qwen|phi|deepseek|gemma|mixtral|codellama)/', $lower) === 1
        ) {
            return 'local';
        }

        return 'cloud';
    }

    /**
     * Map a utilization percentage to a native Tabler progress bar color class.
     */
    public static function progressBarClass(float $percent): string
    {
        if ($percent >= self::DANGER_THRESHOLD_PCT) {
            return 'bg-danger';
        }
        if ($percent >= self::WARN_THRESHOLD_PCT) {
            return 'bg-warning';
        }
        return 'bg-primary';
    }

    /**
     * Quantize a percentage (0..100) to the nearest 5% step for CSP-safe width classes
     * (`.hive-w-0` .. `.hive-w-100`) without requiring inline `style="width:..."`.
     */
    public static function quantizedWidthClass(float $percent): string
    {
        $clamped = max(0.0, min(100.0, $percent));
        $step = (int) (round($clamped / 5.0) * 5);
        return 'hive-w-' . $step;
    }

    /**
     * Build a complete FinOps & AI Governance dashboard report from a parsed snapshot
     * and optional per-entity/global budget caps.
     *
     * @param array<string, mixed> $snapshot Parsed snapshot from `FinOps::parseSnapshot()` or enriched JSON
     * @param array{
     *   monthly_cap_usd?: float,
     *   entity_caps_usd?: array<int, float>,
     *   entity_names?: array<int, string>
     * } $options
     * @return array<string, mixed>
     */
    public static function buildReport(array $snapshot, array $options = []): array
    {
        $monthlyCap = max(0.0, (float) ($options['monthly_cap_usd'] ?? ($snapshot['monthly_cap_usd'] ?? 100.0)));
        $entityCaps = is_array($options['entity_caps_usd'] ?? null) ? $options['entity_caps_usd'] : [];
        $entityNames = is_array($options['entity_names'] ?? null) ? $options['entity_names'] : [];

        $rows = is_array($snapshot['entity_models'] ?? null) ? $snapshot['entity_models'] : [];

        $localRequests = 0;
        $cloudRequests = 0;
        $totalRequests = 0;
        $totalTokens = 0;
        $totalCost = 0.0;

        /** @var array<int, array{entity_id: int, entity_name: string, requests: int, tokens: int, spend_usd: float, cap_usd: float}> */
        $byEntity = [];
        /** @var array<string, array{model: string, tier: string, requests: int, tokens: int, cost_usd: float}> */
        $byModel = [];

        foreach ($rows as $row) {
            if (!is_array($row)) {
                continue;
            }
            $entityId = (int) ($row['entity_id'] ?? 0);
            $model = trim((string) ($row['model'] ?? 'unknown')) ?: 'unknown';
            $requests = max(0, (int) ($row['requests'] ?? 0));
            $tokens = max(0, (int) ($row['tokens'] ?? 0));
            $cost = max(0.0, (float) ($row['estimated_cost_usd'] ?? 0.0));
            $explicitTier = isset($row['provider_tier']) && is_string($row['provider_tier'])
                ? $row['provider_tier']
                : null;
            $tier = self::classifyProviderTier($model, $explicitTier);

            $totalRequests += $requests;
            $totalTokens += $tokens;
            $totalCost += $cost;

            if ($tier === 'local') {
                $localRequests += $requests;
            } else {
                $cloudRequests += $requests;
            }

            if (!isset($byEntity[$entityId])) {
                $byEntity[$entityId] = [
                    'entity_id'   => $entityId,
                    'entity_name' => (string) ($entityNames[$entityId] ?? ('Entity #' . $entityId)),
                    'requests'    => 0,
                    'tokens'      => 0,
                    'spend_usd'   => 0.0,
                    'cap_usd'     => max(0.0, (float) ($entityCaps[$entityId] ?? $monthlyCap)),
                ];
            }
            $byEntity[$entityId]['requests'] += $requests;
            $byEntity[$entityId]['tokens'] += $tokens;
            $byEntity[$entityId]['spend_usd'] += $cost;

            if (!isset($byModel[$model])) {
                $byModel[$model] = [
                    'model'    => $model,
                    'tier'     => $tier,
                    'requests' => 0,
                    'tokens'   => 0,
                    'cost_usd' => 0.0,
                ];
            }
            $byModel[$model]['requests'] += $requests;
            $byModel[$model]['tokens'] += $tokens;
            $byModel[$model]['cost_usd'] += $cost;
        }

        // Allow snapshot-level monthly spend override if provided (e.g. rolling 30d total).
        $monthlySpend = isset($snapshot['monthly_spend_usd'])
            ? max(0.0, (float) $snapshot['monthly_spend_usd'])
            : round($totalCost, 4);

        $budgetPct = $monthlyCap > 0.0 ? round(($monthlySpend / $monthlyCap) * 100.0, 1) : 0.0;
        $localPct = $totalRequests > 0 ? round(($localRequests / $totalRequests) * 100.0, 1) : 0.0;
        $cloudPct = $totalRequests > 0 ? round(($cloudRequests / $totalRequests) * 100.0, 1) : 0.0;

        $cacheHits = max(0, (int) ($snapshot['prompt_cache_hits'] ?? 0));
        $cacheMisses = max(0, (int) ($snapshot['prompt_cache_misses'] ?? 0));
        $cacheTotal = $cacheHits + $cacheMisses;
        $cacheHitRatePct = $cacheTotal > 0 ? round(($cacheHits / $cacheTotal) * 100.0, 1) : 0.0;

        $deflectedTickets = max(0, (int) ($snapshot['deflected_tickets'] ?? 0));
        $deflectionAttempts = max(0, (int) ($snapshot['deflection_attempts'] ?? $deflectedTickets));
        $deflectionRatePct = $deflectionAttempts > 0
            ? round(($deflectedTickets / $deflectionAttempts) * 100.0, 1)
            : 0.0;

        $avgLatencyMs = max(0, (int) round((float) ($snapshot['avg_latency_ms'] ?? 0)));

        $entityQuotas = [];
        foreach ($byEntity as $entity) {
            $cap = $entity['cap_usd'];
            $spend = round($entity['spend_usd'], 4);
            $pct = $cap > 0.0 ? round(($spend / $cap) * 100.0, 1) : 0.0;
            $entityQuotas[] = [
                'entity_id'      => $entity['entity_id'],
                'entity_name'    => $entity['entity_name'],
                'requests'       => $entity['requests'],
                'tokens'         => $entity['tokens'],
                'spend_usd'      => $spend,
                'cap_usd'        => round($cap, 4),
                'utilization_pct'=> $pct,
                'bar_class'      => self::progressBarClass($pct),
                'width_class'    => self::quantizedWidthClass($pct),
                'status'         => $pct >= self::DANGER_THRESHOLD_PCT
                    ? 'exceeded'
                    : ($pct >= self::WARN_THRESHOLD_PCT ? 'warning' : 'ok'),
            ];
        }
        usort($entityQuotas, static fn (array $a, array $b): int => $b['utilization_pct'] <=> $a['utilization_pct']);

        $topModels = [];
        foreach ($byModel as $m) {
            $sharePct = $totalTokens > 0 ? round(($m['tokens'] / $totalTokens) * 100.0, 1) : 0.0;
            $topModels[] = [
                'model'     => $m['model'],
                'tier'      => $m['tier'],
                'requests'  => $m['requests'],
                'tokens'    => $m['tokens'],
                'cost_usd'  => round($m['cost_usd'], 4),
                'share_pct' => $sharePct,
            ];
        }
        usort($topModels, static fn (array $a, array $b): int => $b['tokens'] <=> $a['tokens']);

        $draftsGenerated = max(0, (int) ($snapshot['drafts_generated'] ?? 0));
        $draftsAccepted = max(0, (int) ($snapshot['drafts_accepted'] ?? 0));
        $draftRatePct = $draftsGenerated > 0 ? round(($draftsAccepted / $draftsGenerated) * 100.0, 1) : 0.0;

        return [
            'kpis' => [
                'monthly_spend_usd'      => round($monthlySpend, 4),
                'monthly_cap_usd'        => round($monthlyCap, 4),
                'budget_utilization_pct' => $budgetPct,
                'budget_bar_class'       => self::progressBarClass($budgetPct),
                'budget_width_class'     => self::quantizedWidthClass($budgetPct),
                'local_requests'         => $localRequests,
                'cloud_requests'         => $cloudRequests,
                'local_routing_pct'      => $localPct,
                'cloud_routing_pct'      => $cloudPct,
                'prompt_cache_hits'      => $cacheHits,
                'prompt_cache_misses'    => $cacheMisses,
                'cache_hit_rate_pct'     => $cacheHitRatePct,
                'deflected_tickets'      => $deflectedTickets,
                'deflection_rate_pct'    => $deflectionRatePct,
                'avg_latency_ms'         => $avgLatencyMs,
                'total_requests'         => $totalRequests,
                'total_tokens'           => $totalTokens,
                'drafts_generated'       => $draftsGenerated,
                'drafts_accepted'        => $draftsAccepted,
                'draft_acceptance_pct'   => $draftRatePct,
            ],
            'entity_quotas' => $entityQuotas,
            'top_models'    => $topModels,
            'tools'         => [
                'executed'         => max(0, (int) ($snapshot['tool_calls_executed'] ?? 0)),
                'pending_approval' => max(0, (int) ($snapshot['tool_calls_pending_approval'] ?? 0)),
                'denied'           => max(0, (int) ($snapshot['tool_calls_denied'] ?? 0)),
            ],
        ];
    }

    /**
     * Neutralize CSV formula injection (OWASP CSV Injection):
     * any cell starting with `=`, `+`, `-`, `@`, `\t`, or `\r` (even after leading spaces)
     * is prefixed with a single quote `'`.
     */
    public static function sanitizeCsvCell(mixed $value): string
    {
        $str = (string) $value;
        if ($str === '') {
            return '';
        }

        $firstChar = $str[0];
        $trimmedLeft = ltrim($str, ' ');
        $firstNonSpace = $trimmedLeft !== '' ? $trimmedLeft[0] : '';

        $dangerous = ['=', '+', '-', '@', "\t", "\r"];
        if (in_array($firstChar, $dangerous, true) || in_array($firstNonSpace, $dangerous, true)) {
            return "'" . $str;
        }

        return $str;
    }

    /**
     * Format a single RFC 4180 CSV row with formula-injection neutralization.
     *
     * @param list<mixed> $cells
     */
    public static function formatCsvRow(array $cells): string
    {
        $escaped = [];
        foreach ($cells as $cell) {
            $safe = self::sanitizeCsvCell($cell);
            if (
                str_contains($safe, ',')
                || str_contains($safe, '"')
                || str_contains($safe, "\n")
                || str_contains($safe, "\r")
            ) {
                $safe = '"' . str_replace('"', '""', $safe) . '"';
            }
            $escaped[] = $safe;
        }
        return implode(',', $escaped) . "\r\n";
    }

    /**
     * Export a FinOps report (entity quotas + top models) as a formula-safe CSV document.
     *
     * @param array<string, mixed> $report Report produced by `buildReport()`
     */
    public static function exportCsv(array $report): string
    {
        $out = self::formatCsvRow([
            'Section',
            'Entity ID',
            'Name / Model',
            'Provider Tier',
            'Requests',
            'Tokens',
            'Spend (USD)',
            'Cap (USD)',
            'Utilization / Share (%)',
            'Status',
        ]);

        $entities = is_array($report['entity_quotas'] ?? null) ? $report['entity_quotas'] : [];
        foreach ($entities as $e) {
            $out .= self::formatCsvRow([
                'entity_quota',
                $e['entity_id'] ?? 0,
                $e['entity_name'] ?? '',
                'mixed',
                $e['requests'] ?? 0,
                $e['tokens'] ?? 0,
                number_format((float) ($e['spend_usd'] ?? 0.0), 4, '.', ''),
                number_format((float) ($e['cap_usd'] ?? 0.0), 4, '.', ''),
                number_format((float) ($e['utilization_pct'] ?? 0.0), 1, '.', ''),
                $e['status'] ?? 'ok',
            ]);
        }

        $models = is_array($report['top_models'] ?? null) ? $report['top_models'] : [];
        foreach ($models as $m) {
            $out .= self::formatCsvRow([
                'model_usage',
                '',
                $m['model'] ?? 'unknown',
                $m['tier'] ?? 'cloud',
                $m['requests'] ?? 0,
                $m['tokens'] ?? 0,
                number_format((float) ($m['cost_usd'] ?? 0.0), 4, '.', ''),
                '',
                number_format((float) ($m['share_pct'] ?? 0.0), 1, '.', ''),
                'active',
            ]);
        }

        return $out;
    }
}
