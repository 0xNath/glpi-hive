<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\Hive\Config;
use GlpiPlugin\Hive\JobQueue;

$tests = [
    'buildEnvelope normalizes caller scope and metadata' => static function (): void {
        $envelope = JobQueue::buildEnvelope(
            'ticket.mention',
            [
                'user_id'         => '42',
                'entities'        => ['0', 3, 3],
                'groups'          => ['7', 7, 12],
                'can_see_private' => 1,
            ],
            ['ticket_id' => 101],
            'restricted',
            'job-fixed-1'
        );

        assertSame(1, $envelope['schema_version']);
        assertSame('job-fixed-1', $envelope['job_id']);
        assertSame('ticket.mention', $envelope['job_type']);
        assertSame('restricted', $envelope['sensitivity']);
        assertSame(42, $envelope['caller_scope']['user_id']);
        assertSame([0, 3], $envelope['caller_scope']['entities']);
        assertSame([7, 12], $envelope['caller_scope']['groups']);
        assertSame(true, $envelope['caller_scope']['can_see_private']);
        assertSame(['ticket_id' => 101], $envelope['payload']);
    },

    'enqueue pushes JSON payload to prioritized queue key' => static function (): void {
        $captured = [];
        $queue = new JobQueue(static function (string $key, string $json) use (&$captured): void {
            $captured[] = [$key, $json];
        });

        $ok = $queue->enqueue(
            'ticket.draft',
            ['user_id' => 5, 'entities' => [1], 'groups' => [], 'can_see_private' => false],
            ['ticket_id' => 99],
            'internal',
            'high'
        );

        assertTrue($ok, 'enqueue should return true on success');
        assertSame(1, count($captured));
        assertSame('ai:queue:high', $captured[0][0]);

        $decoded = json_decode($captured[0][1], true, 512, JSON_THROW_ON_ERROR);
        assertSame('ticket.draft', $decoded['job_type']);
        assertSame([1], $decoded['caller_scope']['entities']);
    },

    'enqueue fails open when transport throws' => static function (): void {
        $queue = new JobQueue(static function (string $key, string $json): void {
            throw new RuntimeException('Valkey connection refused');
        });

        $ok = $queue->enqueue(
            'ticket.mention',
            ['user_id' => 5, 'entities' => [1]],
            ['ticket_id' => 99]
        );

        assertSame(false, $ok, 'enqueue must fail open and return false');
    },

    'enqueue fails open on invalid sensitivity' => static function (): void {
        $called = false;
        $queue = new JobQueue(static function (string $key, string $json) use (&$called): void {
            $called = true;
        });

        $ok = $queue->enqueue(
            'ticket.mention',
            ['user_id' => 5, 'entities' => [1]],
            ['ticket_id' => 99],
            'secret-invalid'
        );

        assertSame(false, $ok);
        assertSame(false, $called, 'transport must not be called for invalid envelope');
    },

    'Config::queueKey sanitizes priority name' => static function (): void {
        assertSame('ai:queue:default', Config::queueKey('default'));
        assertSame('ai:queue:high', Config::queueKey('HIGH!!'));
    },
];

$passed = 0;
foreach ($tests as $name => $fn) {
    $fn();
    $passed++;
    echo "PASS: {$name}\n";
}

echo "\nAll {$passed} PHP queue tests passed.\n";
