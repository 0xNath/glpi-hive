<?php

/**
 * Fail-open intelligent email notification helper for glpi-hive.
 *
 * Designed for GLPI's `QueuedNotification` / `NotificationTarget` hooks:
 * - Reads a pre-computed AI summary from Valkey keyed by `(ticket_id, date_mod, audience)`
 *   within a strict bounded latency budget (`smart_mail_budget_ms`).
 * - If the cache misses, optionally enqueues an asynchronous `mail.summary` job and
 *   returns the standard GLPI fallback text immediately.
 * - Never blocks or throws: if Valkey, the Rust server, or the LLM is slow or down,
 *   GLPI sends its standard email notification without delay.
 *
 * @license GPL-3.0-or-later
 */

declare(strict_types=1);

namespace GlpiPlugin\Hive;

final class SmartMail
{
    public const VALID_AUDIENCES = ['requester', 'technician'];

    /**
     * Build the `rt-ai` ACL-compliant Valkey cache key for a ticket revision summary.
     */
    public static function cacheKey(int $ticketId, string $dateMod, string $audience = 'requester'): string
    {
        $safeAudience = in_array($audience, self::VALID_AUDIENCES, true) ? $audience : 'requester';
        $revHash = hash('sha256', trim($dateMod));
        return sprintf('ai:mail:summary:%d:%s:%s', max(0, $ticketId), substr($revHash, 0, 16), $safeAudience);
    }

    /**
     * Fetch a cached AI summary from Valkey (or an injected getter in tests), falling back
     * immediately to `$fallbackText` on cache miss, disabled config, or any error.
     *
     * @param (callable(string, int): ?string)|null $cacheGetter Receives ($cacheKey, $budgetMs)
     * @param array<string, mixed>|null $callerScope Optional scope used to enqueue async warming on miss
     * @return array{text: string, used_ai: bool, queued_async: bool}
     */
    public static function getSummaryOrFallback(
        int $ticketId,
        string $dateMod,
        string $fallbackText,
        string $audience = 'requester',
        ?callable $cacheGetter = null,
        ?JobQueue $queue = null,
        ?array $callerScope = null,
        ?bool $enabledOverride = null
    ): array {
        try {
            $cfg = Config::all();
            $enabled = $enabledOverride ?? !empty($cfg['enable_smart_mail']);
            if (!$enabled || $ticketId <= 0 || trim($dateMod) === '') {
                return [
                    'text'         => $fallbackText,
                    'used_ai'      => false,
                    'queued_async' => false,
                ];
            }

            $budgetMs = max(50, min(2000, (int) ($cfg['smart_mail_budget_ms'] ?? 400)));
            $key = self::cacheKey($ticketId, $dateMod, $audience);

            $getter = $cacheGetter ?? static fn (string $k, int $ms): ?string => self::readFromValkey($k, $ms, $cfg);
            $cached = $getter($key, $budgetMs);
            if (is_string($cached) && trim($cached) !== '') {
                return [
                    'text'         => trim($cached),
                    'used_ai'      => true,
                    'queued_async' => false,
                ];
            }

            // Cache miss: warm asynchronously without blocking standard email delivery.
            $queued = false;
            if ($callerScope !== null) {
                $activeQueue = $queue ?? JobQueue::fromConfig();
                $queued = $activeQueue->enqueue(
                    'mail.summary',
                    $callerScope,
                    [
                        'ticket_id' => $ticketId,
                        'date_mod'  => $dateMod,
                        'audience'  => in_array($audience, self::VALID_AUDIENCES, true) ? $audience : 'requester',
                        'prompt'    => MentionHook::redactText($fallbackText),
                    ],
                    'internal',
                    'default'
                );
            }

            return [
                'text'         => $fallbackText,
                'used_ai'      => false,
                'queued_async' => $queued,
            ];
        } catch (\Throwable $e) {
            error_log('[glpi-hive] SmartMail::getSummaryOrFallback failed open: ' . $e->getMessage());
            return [
                'text'         => $fallbackText,
                'used_ai'      => false,
                'queued_async' => false,
            ];
        }
    }

    /**
     * Enrich GLPI notification template data (`QueuedNotification` / `ITEM_GET_DATA` hook).
     *
     * @param array<string, mixed> $data
     * @param (callable(string, int): ?string)|null $cacheGetter
     * @return array<string, mixed>
     */
    public static function enrichNotificationData(
        array $data,
        int $ticketId,
        string $dateMod,
        string $audience = 'requester',
        ?callable $cacheGetter = null,
        ?bool $enabledOverride = null
    ): array {
        $fallback = is_string($data['##ticket.content##'] ?? null) ? $data['##ticket.content##'] : '';
        $res = self::getSummaryOrFallback(
            $ticketId,
            $dateMod,
            $fallback,
            $audience,
            $cacheGetter,
            null,
            null,
            $enabledOverride
        );

        $data['##hive.summary##'] = $res['used_ai'] ? $res['text'] : '';
        $data['##hive.summary_used##'] = $res['used_ai'] ? '1' : '0';
        return $data;
    }

    /**
     * Read a single cached summary key from Valkey within `$budgetMs` (fail-open).
     *
     * @param array<string, mixed> $cfg
     */
    private static function readFromValkey(string $key, int $budgetMs, array $cfg): ?string
    {
        if (!class_exists(\Redis::class)) {
            return null;
        }

        $timeoutSec = max(0.05, $budgetMs / 1000.0);
        $dsn = is_string($cfg['valkey_dsn'] ?? null) ? $cfg['valkey_dsn'] : 'unix:///run/valkey/valkey.sock';
        $db = (int) ($cfg['valkey_db'] ?? 6);
        $username = is_string($cfg['valkey_username'] ?? null) ? $cfg['valkey_username'] : 'rt-ai';
        $password = is_string($cfg['valkey_password'] ?? null) ? $cfg['valkey_password'] : '';

        $redis = new \Redis();
        if (str_starts_with($dsn, 'unix://')) {
            $connected = $redis->connect(substr($dsn, 7), 0, $timeoutSec);
        } else {
            $parts = parse_url($dsn);
            $host = is_array($parts) && is_string($parts['host'] ?? null) ? $parts['host'] : '127.0.0.1';
            $port = is_array($parts) && isset($parts['port']) ? (int) $parts['port'] : 6379;
            $connected = $redis->connect($host, $port, $timeoutSec);
        }

        if (!$connected) {
            return null;
        }

        if ($username !== '' && $password !== '') {
            $redis->auth([$username, $password]);
        } elseif ($password !== '') {
            $redis->auth($password);
        }

        if ($db > 0) {
            $redis->select($db);
        }

        $value = $redis->get($key);
        $redis->close();

        return is_string($value) ? $value : null;
    }
}
