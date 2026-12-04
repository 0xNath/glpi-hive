<?php

/**
 * FinOps & Adoption statistics loader and aggregator for glpi-hive (`front/finops.php`).
 *
 * Reads the JSON snapshot exported by the Rust server (`ai:finops:snapshot` in Valkey)
 * and fails open to empty counters when Valkey is unavailable.
 *
 * @license GPL-3.0-or-later
 */

declare(strict_types=1);

namespace GlpiPlugin\Hive;

final class FinOps
{
    public const SNAPSHOT_KEY = 'ai:finops:snapshot';

    /**
     * @return array<string, mixed>
     */
    public static function emptySnapshot(): array
    {
        return [
            'day'                         => 0,
            'entity_models'               => [],
            'drafts_generated'            => 0,
            'drafts_accepted'             => 0,
            'draft_acceptance_rate'       => 0.0,
            'tool_calls_executed'         => 0,
            'tool_calls_pending_approval' => 0,
            'tool_calls_denied'           => 0,
            'total_tokens'                => 0,
            'total_requests'              => 0,
            'total_cost_usd'              => 0.0,
        ];
    }

    /**
     * Decode and normalize a `FinOpsSnapshot` JSON string produced by `server/src/quota.rs`.
     *
     * @return array<string, mixed>
     */
    public static function parseSnapshot(?string $rawJson): array
    {
        $base = self::emptySnapshot();
        if (!is_string($rawJson) || trim($rawJson) === '') {
            return $base;
        }

        try {
            $decoded = json_decode($rawJson, true, 512, JSON_THROW_ON_ERROR);
            if (!is_array($decoded)) {
                return $base;
            }
        } catch (\Throwable) {
            return $base;
        }

        $rows = [];
        $totalTokens = 0;
        $totalRequests = 0;
        $totalCost = 0.0;

        if (is_array($decoded['entity_models'] ?? null)) {
            foreach ($decoded['entity_models'] as $row) {
                if (!is_array($row)) {
                    continue;
                }
                $tokens = max(0, (int) ($row['tokens'] ?? 0));
                $requests = max(0, (int) ($row['requests'] ?? 0));
                $cost = max(0.0, (float) ($row['estimated_cost_usd'] ?? 0.0));
                $totalTokens += $tokens;
                $totalRequests += $requests;
                $totalCost += $cost;

                $rowEntry = [
                    'entity_id'          => (int) ($row['entity_id'] ?? 0),
                    'model'              => (string) ($row['model'] ?? 'unknown'),
                    'requests'           => $requests,
                    'tokens'             => $tokens,
                    'estimated_cost_usd' => round($cost, 4),
                ];
                if (isset($row['provider_tier']) && is_string($row['provider_tier'])) {
                    $rowEntry['provider_tier'] = $row['provider_tier'];
                }
                $rows[] = $rowEntry;
            }
        }

        $generated = max(0, (int) ($decoded['drafts_generated'] ?? 0));
        $accepted = max(0, (int) ($decoded['drafts_accepted'] ?? 0));
        $rate = $generated > 0 ? round($accepted / $generated, 3) : 0.0;

        $result = [
            'day'                         => (int) ($decoded['day'] ?? 0),
            'entity_models'               => $rows,
            'drafts_generated'            => $generated,
            'drafts_accepted'             => $accepted,
            'draft_acceptance_rate'       => $rate,
            'tool_calls_executed'         => max(0, (int) ($decoded['tool_calls_executed'] ?? 0)),
            'tool_calls_pending_approval' => max(0, (int) ($decoded['tool_calls_pending_approval'] ?? 0)),
            'tool_calls_denied'           => max(0, (int) ($decoded['tool_calls_denied'] ?? 0)),
            'total_tokens'                => $totalTokens,
            'total_requests'              => $totalRequests,
            'total_cost_usd'              => round($totalCost, 4),
            'monthly_spend_usd'           => isset($decoded['monthly_spend_usd'])
                ? round(max(0.0, (float) $decoded['monthly_spend_usd']), 4)
                : round($totalCost, 4),
            'monthly_cap_usd'             => isset($decoded['monthly_cap_usd'])
                ? round(max(0.0, (float) $decoded['monthly_cap_usd']), 4)
                : 100.0,
            'prompt_cache_hits'           => max(0, (int) ($decoded['prompt_cache_hits'] ?? 0)),
            'prompt_cache_misses'         => max(0, (int) ($decoded['prompt_cache_misses'] ?? 0)),
            'deflected_tickets'           => max(0, (int) ($decoded['deflected_tickets'] ?? 0)),
            'deflection_attempts'         => max(0, (int) ($decoded['deflection_attempts'] ?? 0)),
            'avg_latency_ms'              => max(0, (int) round((float) ($decoded['avg_latency_ms'] ?? 0))),
        ];

        return $result;
    }

    /**
     * Load the latest FinOps snapshot from Valkey (or an injected reader in tests), fail-open.
     *
     * @param (callable(string): ?string)|null $reader
     * @return array<string, mixed>
     */
    public static function loadSnapshot(?callable $reader = null): array
    {
        try {
            if ($reader !== null) {
                return self::parseSnapshot($reader(self::SNAPSHOT_KEY));
            }
            if (!class_exists(\Redis::class)) {
                return self::emptySnapshot();
            }

            $cfg = Config::all();
            $timeoutSec = max(0.05, ((int) ($cfg['queue_timeout_ms'] ?? 200)) / 1000.0);
            $dsn = is_string($cfg['valkey_dsn'] ?? null) ? $cfg['valkey_dsn'] : 'unix:///run/valkey/valkey.sock';
            $db = (int) ($cfg['valkey_db'] ?? 6);
            $username = is_string($cfg['valkey_username'] ?? null) ? $cfg['valkey_username'] : 'rt-ai';
            $password = is_string($cfg['valkey_password'] ?? null) ? $cfg['valkey_password'] : '';

            $redis = new \Redis();
            if (str_starts_with($dsn, 'unix://')) {
                $ok = $redis->connect(substr($dsn, 7), 0, $timeoutSec);
            } else {
                $parts = parse_url($dsn);
                $host = is_array($parts) && is_string($parts['host'] ?? null) ? $parts['host'] : '127.0.0.1';
                $port = is_array($parts) && isset($parts['port']) ? (int) $parts['port'] : 6379;
                $ok = $redis->connect($host, $port, $timeoutSec);
            }
            if (!$ok) {
                return self::emptySnapshot();
            }
            if ($username !== '' && $password !== '') {
                $redis->auth([$username, $password]);
            } elseif ($password !== '') {
                $redis->auth($password);
            }
            if ($db > 0) {
                $redis->select($db);
            }
            $raw = $redis->get(self::SNAPSHOT_KEY);
            $redis->close();
            return self::parseSnapshot(is_string($raw) ? $raw : null);
        } catch (\Throwable $e) {
            error_log('[glpi-hive] FinOps::loadSnapshot failed open: ' . $e->getMessage());
            return self::emptySnapshot();
        }
    }
}
