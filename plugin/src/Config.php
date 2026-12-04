<?php

/**
 * Configuration defaults, validation, and accessors for glpi-hive.
 *
 * @license GPL-3.0-or-later
 */

declare(strict_types=1);

namespace GlpiPlugin\Hive;

final class Config
{
    public const CONTEXT = 'plugin:hive';

    /**
     * Keys encrypted with GLPI's master key via Hooks::SECURED_CONFIGS.
     *
     * @var list<string>
     */
    public const SECURED_KEYS = [
        'valkey_password',
    ];

    /**
     * @return array<string, mixed>
     */
    public static function defaults(): array
    {
        return [
            'valkey_dsn'                => 'unix:///run/valkey/valkey.sock',
            'valkey_db'                 => 6,
            'valkey_username'           => 'rt-ai',
            'valkey_password'           => '',
            'queue_key'                 => 'ai:jobs',
            'queue_prefix'              => 'ai:queue:',
            'queue_timeout_ms'          => 200,
            'bot_user_id'               => 0,
            'default_chat_profile'      => 'local_chat',
            'enable_shared_draft'       => 1,
            'enable_ia_mention'         => 1,
            'enable_copilot_panel'      => 1,
            'enable_smart_mail'         => 0,
            'smart_mail_budget_ms'      => 400,
            'require_local_for_private' => 1,
        ];
    }

    /**
     * Load plugin configuration merged with defaults.
     * Fails open to defaults if GLPI's Config class is unavailable or throws.
     *
     * @return array<string, mixed>
     */
    public static function all(): array
    {
        $defaults = self::defaults();

        if (!class_exists(\Config::class)) {
            return $defaults;
        }

        try {
            $stored = \Config::getConfigurationValues(self::CONTEXT);
            if (!is_array($stored)) {
                return $defaults;
            }

            // GLPI encrypts SECURED_CONFIGS at rest via GLPIKey and returns ciphertext from
            // Config::getConfigurationValues(). Decrypt secured keys transparently on read.
            if (class_exists(\GLPIKey::class)) {
                $glpiKey = new \GLPIKey();
                if (method_exists($glpiKey, 'decrypt')) {
                    foreach (self::SECURED_KEYS as $securedKey) {
                        if (!isset($stored[$securedKey]) || !is_string($stored[$securedKey]) || $stored[$securedKey] === '') {
                            continue;
                        }
                        try {
                            $decrypted = @$glpiKey->decrypt($stored[$securedKey]);
                            if (is_string($decrypted) && $decrypted !== '') {
                                $stored[$securedKey] = $decrypted;
                            }
                        } catch (\Throwable) {
                            // Preserve stored value if not encrypted with GLPIKey (e.g. legacy/test value).
                        }
                    }
                }
            }

            return array_merge($defaults, $stored);
        } catch (\Throwable $e) {
            error_log('[glpi-hive] Config::all failed open: ' . $e->getMessage());
            return $defaults;
        }
    }

    /**
     * Sanitize and clamp administrator-submitted configuration values.
     *
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public static function sanitizeUpdate(array $input): array
    {
        $defaults = self::defaults();
        $out = [];

        if (isset($input['valkey_dsn']) && is_string($input['valkey_dsn'])) {
            $dsn = trim($input['valkey_dsn']);
            $out['valkey_dsn'] = $dsn !== '' ? $dsn : $defaults['valkey_dsn'];
        }

        if (isset($input['valkey_db'])) {
            $out['valkey_db'] = max(0, min(15, (int) $input['valkey_db']));
        }

        if (isset($input['valkey_username']) && is_string($input['valkey_username'])) {
            $user = trim($input['valkey_username']);
            $out['valkey_username'] = $user !== '' ? $user : $defaults['valkey_username'];
        }

        // Only overwrite the encrypted password when a non-empty replacement is supplied.
        if (isset($input['valkey_password']) && is_string($input['valkey_password']) && $input['valkey_password'] !== '') {
            $out['valkey_password'] = $input['valkey_password'];
        }

        if (isset($input['queue_key']) && is_string($input['queue_key'])) {
            $key = trim($input['queue_key']);
            $out['queue_key'] = str_starts_with($key, 'ai:') ? $key : $defaults['queue_key'];
        }

        if (isset($input['queue_timeout_ms'])) {
            $out['queue_timeout_ms'] = max(50, min(5000, (int) $input['queue_timeout_ms']));
        }

        if (isset($input['bot_user_id'])) {
            $out['bot_user_id'] = max(0, (int) $input['bot_user_id']);
        }

        if (isset($input['default_chat_profile']) && is_string($input['default_chat_profile'])) {
            $profile = preg_replace('/[^a-zA-Z0-9_-]/', '', $input['default_chat_profile']);
            $out['default_chat_profile'] = ($profile !== null && $profile !== '')
                ? $profile
                : $defaults['default_chat_profile'];
        }

        if (isset($input['smart_mail_budget_ms'])) {
            $out['smart_mail_budget_ms'] = max(50, min(2000, (int) $input['smart_mail_budget_ms']));
        }

        foreach (
            [
                'enable_shared_draft',
                'enable_ia_mention',
                'enable_copilot_panel',
                'enable_smart_mail',
                'require_local_for_private',
            ] as $flag
        ) {
            if (array_key_exists($flag, $input)) {
                $out[$flag] = !empty($input[$flag]) ? 1 : 0;
            }
        }

        return $out;
    }

    /**
     * Persist sanitized configuration into GLPI's plugin:hive context (fail-open).
     *
     * @param array<string, mixed> $input
     */
    public static function save(array $input): bool
    {
        if (!class_exists(\Config::class)) {
            return false;
        }

        try {
            $clean = self::sanitizeUpdate($input);
            if ($clean === []) {
                return true;
            }
            \Config::setConfigurationValues(self::CONTEXT, $clean);
            return true;
        } catch (\Throwable $e) {
            error_log('[glpi-hive] Config::save failed open: ' . $e->getMessage());
            return false;
        }
    }

    public static function queueKey(string $priority = 'default'): string
    {
        $cfg = self::all();
        $prefix = is_string($cfg['queue_prefix'] ?? null) ? $cfg['queue_prefix'] : 'ai:queue:';
        $safePriority = preg_replace('/[^a-z0-9_-]/', '', strtolower($priority)) ?: 'default';
        return $prefix . $safePriority;
    }
}
