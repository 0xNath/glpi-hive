<?php

/**
 * Non-blocking, fail-open job queue producer for glpi-hive.
 *
 * PHP-FPM never performs blocking LLM calls: it stamps the GLPI-verified caller scope
 * onto a JSON job envelope and pushes it to Valkey (or an injected transport in tests).
 *
 * @license GPL-3.0-or-later
 */

declare(strict_types=1);

namespace GlpiPlugin\Hive;

final class JobQueue
{
    public const VALID_SENSITIVITIES = ['public', 'internal', 'restricted'];

    /** @var callable(string, string): void */
    private $pushFn;

    /**
     * @param callable(string, string): void $pushFn Receives ($queueKey, $jsonPayload)
     */
    public function __construct(callable $pushFn)
    {
        $this->pushFn = $pushFn;
    }

    /**
     * Build a normalized job envelope with GLPI-verified caller scope.
     *
     * @param array<string, mixed> $callerScope
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    public static function buildEnvelope(
        string $jobType,
        array $callerScope,
        array $payload,
        string $sensitivity = 'internal',
        ?string $jobId = null
    ): array {
        if ($jobType === '') {
            throw new \InvalidArgumentException('jobType must not be empty');
        }

        if (!in_array($sensitivity, self::VALID_SENSITIVITIES, true)) {
            throw new \InvalidArgumentException('Unsupported sensitivity level: ' . $sensitivity);
        }

        $entities = array_values(array_unique(array_map(
            static fn ($id): int => (int) $id,
            is_array($callerScope['entities'] ?? null) ? $callerScope['entities'] : []
        )));

        $groups = array_values(array_unique(array_map(
            static fn ($id): int => (int) $id,
            is_array($callerScope['groups'] ?? null) ? $callerScope['groups'] : []
        )));

        $normalizedScope = [
            'user_id'         => (int) ($callerScope['user_id'] ?? 0),
            'entities'        => $entities,
            'groups'          => $groups,
            'can_see_private' => (bool) ($callerScope['can_see_private'] ?? false),
        ];

        return [
            'schema_version' => 1,
            'job_id'         => $jobId ?? bin2hex(random_bytes(16)),
            'job_type'       => $jobType,
            'sensitivity'    => $sensitivity,
            'created_at'     => gmdate('Y-m-d\TH:i:s\Z'),
            'caller_scope'   => $normalizedScope,
            'payload'        => $payload,
        ];
    }

    /**
     * Enqueue a job envelope. Always fails open: returns false on transport/encoding error.
     *
     * @param array<string, mixed> $callerScope
     * @param array<string, mixed> $payload
     */
    public function enqueue(
        string $jobType,
        array $callerScope,
        array $payload,
        string $sensitivity = 'internal',
        string $priority = 'default'
    ): bool {
        try {
            $envelope = self::buildEnvelope($jobType, $callerScope, $payload, $sensitivity);
            $encoded = json_encode($envelope, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
            $queueKey = Config::queueKey($priority);
            ($this->pushFn)($queueKey, $encoded);
            return true;
        } catch (\Throwable $e) {
            error_log('[glpi-hive] JobQueue::enqueue failed open: ' . $e->getMessage());
            return false;
        }
    }
}
