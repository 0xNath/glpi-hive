<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\Hive\JobQueue;
use GlpiPlugin\Hive\MentionHook;

$tests = [
    'containsMention detects @IA case-insensitively and ignores emails' => static function (): void {
        assertSame(true, MentionHook::containsMention('<p>@IA summarize this ticket</p>'));
        assertSame(true, MentionHook::containsMention('Bonjour @ia, peux-tu vérifier ?'));
        assertSame(false, MentionHook::containsMention('Contact user@ia.example.com for details'));
        assertSame(false, MentionHook::containsMention('Regular followup without mention'));
    },

    'redactText applies documentaliste redactor and built-in fallback' => static function (): void {
        $raw = 'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret password=MySecret123 sk-1234567890abcdef CUSTOM_SECRET';
        $redacted = MentionHook::redactText(
            $raw,
            static fn (string $t): string => str_replace('CUSTOM_SECRET', '[DOC_REDACTED]', $t)
        );

        assertTrue(!str_contains($redacted, 'eyJhbGciOiJIUzI1NiJ9'), 'bearer token must be redacted');
        assertTrue(!str_contains($redacted, 'MySecret123'), 'password must be redacted');
        assertTrue(!str_contains($redacted, 'sk-1234567890abcdef'), 'API key must be redacted');
        assertTrue(str_contains($redacted, '[DOC_REDACTED]'), 'documentaliste redactor must run');
    },

    'handleFollowup enqueues redacted ticket.mention job with restricted sensitivity for private followups' => static function (): void {
        $captured = [];
        $queue = new JobQueue(static function (string $key, string $json) use (&$captured): void {
            $captured[] = [$key, $json];
        });

        $item = new stdClass();
        $item->fields = [
            'id'         => 77,
            'itemtype'   => 'Ticket',
            'items_id'   => 420,
            'users_id'   => 9,
            'is_private' => 1,
            'content'    => '<p>@IA check why nginx fails with token=ghp_1234567890abcdef</p>',
        ];

        $session = [
            'glpiID'             => 9,
            'glpiactiveentities' => [1, 2],
            'glpigroups'         => [5],
            'glpiactiveprofile'  => [
                'interface' => 'central',
                'name'      => 'Technician',
                'followup'  => 8192,
            ],
        ];

        $ok = MentionHook::handleFollowup($item, $queue, $session);
        assertSame(true, $ok);
        assertSame(1, count($captured));

        $envelope = json_decode($captured[0][1], true, 512, JSON_THROW_ON_ERROR);
        assertSame('ticket.mention', $envelope['job_type']);
        assertSame('restricted', $envelope['sensitivity']);
        assertSame(9, $envelope['caller_scope']['user_id']);
        assertSame([1, 2], $envelope['caller_scope']['entities']);
        assertSame(420, $envelope['payload']['ticket_id']);
        assertSame(true, $envelope['payload']['is_private']);
        assertTrue(!str_contains($envelope['payload']['prompt'], 'ghp_1234567890abcdef'));
    },

    'handleFollowup ignores non-mention followups and fails open on queue errors' => static function (): void {
        $queue = new JobQueue(static function (string $key, string $json): void {
            throw new RuntimeException('Valkey unreachable');
        });

        $noMention = new stdClass();
        $noMention->fields = [
            'id'       => 1,
            'itemtype' => 'Ticket',
            'items_id' => 10,
            'content'  => 'Just a normal reply',
        ];
        assertSame(false, MentionHook::handleFollowup($noMention, $queue));

        $withMention = new stdClass();
        $withMention->fields = [
            'id'       => 2,
            'itemtype' => 'Ticket',
            'items_id' => 10,
            'content'  => '@IA help please',
        ];
        assertSame(false, MentionHook::handleFollowup($withMention, $queue), 'must fail open');
    },
];

$passed = 0;
foreach ($tests as $name => $fn) {
    $fn();
    $passed++;
    echo "PASS: {$name}\n";
}

echo "\nAll {$passed} PHP mention hook tests passed.\n";
