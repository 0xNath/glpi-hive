<?php

/**
 * Configuration defaults and accessors for glpi-hive.
 *
 * @license GPL-3.0-or-later
 */

declare(strict_types=1);

namespace GlpiPlugin\Hive;

final class Config
{
    public const CONTEXT = 'plugin:hive';

    /**
     * @return array<string, mixed>
     */
    public static function defaults(): array
    {
        return [
            'valkey_dsn'               => 'unix:///run/valkey/valkey.sock',
            'valkey_db'                => 6,
            'valkey_username'          => 'rt-ai',
            'valkey_password'          => '',
            'queue_prefix'             => 'ai:queue:',
            'queue_timeout_ms'         => 200,
            'enable_shared_draft'      => 1,
            'enable_ia_mention'        => 1,
            'enable_copilot_panel'     => 1,
            'enable_smart_mail'        => 0,
            'smart_mail_budget_ms'     => 400,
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
            return array_merge($defaults, $stored);
        } catch (\Throwable $e) {
            error_log('[glpi-hive] Config::all failed open: ' . $e->getMessage());
            return $defaults;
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
