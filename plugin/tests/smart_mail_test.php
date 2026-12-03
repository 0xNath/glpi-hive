<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\Hive\JobQueue;
use GlpiPlugin\Hive\SmartMail;

$tests = [
    'cacheKey stays within ai:* ACL and varies by ticket, date_mod, and audience' => static function (): void {
        $k1 = SmartMail::cacheKey(42, '2026-12-03 23:00:00', 'requester');
        $k2 = SmartMail::cacheKey(42, '2026-12-03 23:05:00', 'requester');
        $k3 = SmartMail::cacheKey(42, '2026-12-03 23:00:00', 'technician');

        assertTrue(str_starts_with($k1, 'ai:mail:summary:42:'), 'must stay in ai:* ACL');
        assertTrue($k1 !== $k2, 'different date_mod must produce different key');
        assertTrue($k1 !== $k3, 'different audience must produce different key');
    },

    'getSummaryOrFallback returns cached AI summary on hit' => static function (): void {
        $res = SmartMail::getSummaryOrFallback(
            42,
            '2026-12-03 23:00:00',
            'Standard GLPI body',
            'requester',
            static fn (string $key, int $budgetMs): ?string => 'Your VPN ticket is being worked on.',
            null,
            null,
            true
        );

        assertSame(true, $res['used_ai']);
        assertSame('Your VPN ticket is being worked on.', $res['text']);
        assertSame(false, $res['queued_async']);
    },

    'getSummaryOrFallback falls back immediately and enqueues async warming on miss' => static function (): void {
        $captured = [];
        $queue = new JobQueue(static function (string $key, string $json) use (&$captured): void {
            $captured[] = [$key, $json];
        });

        $res = SmartMail::getSummaryOrFallback(
            42,
            '2026-12-03 23:00:00',
            'Standard body with password=Secret123',
            'technician',
            static fn (string $key, int $budgetMs): ?string => null,
            $queue,
            ['user_id' => 7, 'entities' => [1], 'groups' => [], 'can_see_private' => true],
            true
        );

        assertSame(false, $res['used_ai']);
        assertSame('Standard body with password=Secret123', $res['text']);
        assertSame(true, $res['queued_async']);
        assertSame(1, count($captured));

        $envelope = json_decode($captured[0][1], true, 512, JSON_THROW_ON_ERROR);
        assertSame('mail.summary', $envelope['job_type']);
        assertTrue(!str_contains($envelope['payload']['prompt'], 'Secret123'), 'queued prompt must redact secrets');
    },

    'getSummaryOrFallback fails open immediately when Valkey getter throws' => static function (): void {
        $res = SmartMail::getSummaryOrFallback(
            42,
            '2026-12-03 23:00:00',
            'Standard GLPI notification',
            'requester',
            static function (string $key, int $budgetMs): ?string {
                throw new RuntimeException('Valkey timeout after 400ms');
            },
            null,
            null,
            true
        );

        assertSame(false, $res['used_ai']);
        assertSame('Standard GLPI notification', $res['text']);
    },

    'enrichNotificationData injects hive summary tag when cached' => static function (): void {
        $data = SmartMail::enrichNotificationData(
            ['##ticket.content##' => 'Original text'],
            42,
            '2026-12-03 23:00:00',
            'requester',
            static fn (string $key, int $budgetMs): ?string => 'AI summary text',
            true
        );

        assertSame('AI summary text', $data['##hive.summary##']);
        assertSame('1', $data['##hive.summary_used##']);
    },
];

$passed = 0;
foreach ($tests as $name => $fn) {
    $fn();
    $passed++;
    echo "PASS: {$name}\n";
}

echo "\nAll {$passed} PHP SmartMail tests passed.\n";
