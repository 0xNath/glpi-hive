<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

if (!class_exists(\Config::class)) {
    class Config
    {
        /** @var array<string, mixed> */
        public static array $values = [];

        /** @return array<string, mixed> */
        public static function getConfigurationValues(string $context): array
        {
            return $context === \GlpiPlugin\Hive\Config::CONTEXT ? self::$values : [];
        }
    }
}

if (!class_exists(\GLPIKey::class)) {
    class GLPIKey
    {
        public function decrypt(?string $value): string
        {
            if ($value === null) {
                return '';
            }
            if (str_starts_with($value, 'ENC:')) {
                return substr($value, 4);
            }
            if (str_starts_with($value, 'EMPTY:')) {
                return '';
            }
            throw new \RuntimeException('not encrypted');
        }
    }
}

use GlpiPlugin\Hive\Config as HiveConfig;

$tests = [
    'defaults include secured keys and ai:jobs queue' => static function (): void {
        $defaults = HiveConfig::defaults();
        assertSame('rt-ai', $defaults['valkey_username']);
        assertSame('ai:jobs', $defaults['queue_key']);
        assertSame(1, $defaults['require_local_for_private']);
        assertSame(['valkey_password'], HiveConfig::SECURED_KEYS);
    },

    'sanitizeUpdate clamps timeouts, db, and rejects non-ai queue keys' => static function (): void {
        $clean = HiveConfig::sanitizeUpdate([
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
        $clean = HiveConfig::sanitizeUpdate(['valkey_password' => 'new-secret']);
        assertSame('new-secret', $clean['valkey_password']);
    },

    'all() transparently decrypts SECURED_KEYS via GLPIKey and falls back safely on plaintext' => static function (): void {
        \Config::$values = [
            'valkey_password' => 'ENC:s3cr3t-valkey-pass',
            'valkey_username' => 'rt-ai',
        ];
        $cfg = HiveConfig::all();
        assertSame('s3cr3t-valkey-pass', $cfg['valkey_password'], 'encrypted valkey_password must decrypt cleanly');
        assertSame('rt-ai', $cfg['valkey_username']);

        // Unencrypted legacy/test value (decrypt throws) must fall back safely to plaintext.
        \Config::$values = [
            'valkey_password' => 'legacy-plaintext-pass',
        ];
        $cfgPlain = HiveConfig::all();
        assertSame('legacy-plaintext-pass', $cfgPlain['valkey_password'], 'plaintext valkey_password must fall back safely');

        // Empty decrypt result must preserve stored value rather than blanking it.
        \Config::$values = [
            'valkey_password' => 'EMPTY:unencrypted-fallback',
        ];
        $cfgEmpty = HiveConfig::all();
        assertSame('EMPTY:unencrypted-fallback', $cfgEmpty['valkey_password'], 'empty decrypt result must fall back to stored value');
    },

    'front/config.php never echoes decrypted valkey_password into HTML inputs' => static function (): void {
        $html = file_get_contents(dirname(__DIR__) . '/front/config.php');
        assertTrue(is_string($html) && $html !== '', 'front/config.php must be readable');
        assertTrue(
            str_contains($html, 'name="valkey_password" value=""'),
            'valkey_password input must always render with empty value'
        );
        assertTrue(
            !str_contains($html, "\$cfg['valkey_password']"),
            'front/config.php must never echo $cfg[valkey_password]'
        );
    },
];

$passed = 0;
foreach ($tests as $name => $fn) {
    $fn();
    $passed++;
    echo "PASS: {$name}\n";
}

echo "\nAll {$passed} PHP config tests passed.\n";
