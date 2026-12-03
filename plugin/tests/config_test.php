<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\Hive\Config;

$tests = [
    'defaults include secured keys and ai:jobs queue' => static function (): void {
        $defaults = Config::defaults();
        assertSame('rt-ai', $defaults['valkey_username']);
        assertSame('ai:jobs', $defaults['queue_key']);
        assertSame(1, $defaults['require_local_for_private']);
        assertSame(['valkey_password'], Config::SECURED_KEYS);
    },

    'sanitizeUpdate clamps timeouts, db, and rejects non-ai queue keys' => static function (): void {
        $clean = Config::sanitizeUpdate([
            'valkey_dsn'           => '  redis://127.0.0.1:6379  ',
            'valkey_db'            => 99,
            'valkey_username'      => 'rt-ai',
            'valkey_password'      => '', // empty must NOT overwrite stored secret
            'queue_key'            => 'rt:s:forbidden',
            'queue_timeout_ms'     => 10,
            'smart_mail_budget_ms' => 99999,
            'bot_user_id'          => -5,
            'default_chat_profile' => 'local_chat!@#',
            'enable_ia_mention'    => '1',
            'enable_smart_mail'    => '0',
        ]);

        assertSame('redis://127.0.0.1:6379', $clean['valkey_dsn']);
        assertSame(15, $clean['valkey_db']);
        assertTrue(!array_key_exists('valkey_password', $clean), 'empty password must be omitted');
        assertSame('ai:jobs', $clean['queue_key'], 'non-ai queue key must fall back to ai:jobs');
        assertSame(50, $clean['queue_timeout_ms']);
        assertSame(2000, $clean['smart_mail_budget_ms']);
        assertSame(0, $clean['bot_user_id']);
        assertSame('local_chat', $clean['default_chat_profile']);
        assertSame(1, $clean['enable_ia_mention']);
        assertSame(0, $clean['enable_smart_mail']);
    },

    'sanitizeUpdate keeps non-empty password replacement' => static function (): void {
        $clean = Config::sanitizeUpdate(['valkey_password' => 'new-secret']);
        assertSame('new-secret', $clean['valkey_password']);
    },
];

$passed = 0;
foreach ($tests as $name => $fn) {
    $fn();
    $passed++;
    echo "PASS: {$name}\n";
}

echo "\nAll {$passed} PHP config tests passed.\n";
