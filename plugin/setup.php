<?php

/**
 * glpi-hive: AI assistant, enterprise document RAG, and intelligent notifications for GLPI.
 *
 * GLPI is the sole authority on identity and access rights. PHP-FPM never performs
 * blocking LLM calls: jobs are enqueued asynchronously for the Rust server (`server/`),
 * and every external dependency fails open so GLPI keeps working if Valkey or the server
 * is down.
 *
 * @license GPL-3.0-or-later
 */

declare(strict_types=1);

use Glpi\Plugin\Hooks;

define('PLUGIN_HIVE_VERSION', '0.2.0');
define('PLUGIN_HIVE_MIN_GLPI', '11.0.0');
define('PLUGIN_HIVE_MAX_GLPI', '12.0.99');

spl_autoload_register(static function (string $class): void {
    $prefix = 'GlpiPlugin\\Hive\\';
    if (!str_starts_with($class, $prefix)) {
        return;
    }
    $file = __DIR__ . '/src/' . str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';
    if (is_file($file)) {
        require_once $file;
    }
});

/**
 * @return array<string, mixed>
 */
function plugin_version_hive(): array
{
    return [
        'name'         => 'Hive',
        'version'      => PLUGIN_HIVE_VERSION,
        'author'       => 'glpi-hive contributors',
        'license'      => 'GPLv3+',
        'homepage'     => 'https://github.com/0xNath/glpi-hive',
        'requirements' => [
            'glpi' => ['min' => PLUGIN_HIVE_MIN_GLPI, 'max' => PLUGIN_HIVE_MAX_GLPI],
            'php'  => ['min' => '8.2'],
        ],
    ];
}

function plugin_hive_check_prerequisites(): bool
{
    if (version_compare(PHP_VERSION, '8.2.0', '<')) {
        echo 'glpi-hive requires PHP 8.2 or newer.';
        return false;
    }
    return true;
}

/** @param bool $verbose */
function plugin_hive_check_config($verbose = false): bool
{
    return true;
}

function plugin_init_hive(): void
{
    global $PLUGIN_HOOKS;

    // Secrets encrypted with GLPI's master key (and rotated by glpi:security:changekey).
    // Declared before any class loading: nothing may throw before the try block below.
    $PLUGIN_HOOKS[Hooks::SECURED_CONFIGS]['hive'] = [
        'valkey_password',
    ];

    // Fail-open wrapper: GLPI deactivates a plugin whose plugin_init throws, and opcache
    // may serve mixed files during an upgrade.
    try {
        if (!class_exists(\GlpiPlugin\Hive\Config::class)) {
            return;
        }

        $PLUGIN_HOOKS[Hooks::CONFIG_PAGE]['hive'] = 'front/config.php';

        if (class_exists(\Plugin::class)) {
            \Plugin::registerClass(\GlpiPlugin\Hive\ProfileTab::class, [
                'addtabon' => ['Profile'],
            ]);
        }

        $PLUGIN_HOOKS[Hooks::ITEM_ADD]['hive'] = [
            'ITILFollowup' => 'plugin_hive_item_add_followup',
        ];

        // Guard optional GLPI 11/12 hooks so removed constants never throw on GLPI 12+.
        if (defined(Hooks::class . '::CSRF_COMPLIANT')) {
            $PLUGIN_HOOKS[constant(Hooks::class . '::CSRF_COMPLIANT')]['hive'] = true;
        }
        if (defined(Hooks::class . '::ADD_CSS')) {
            $PLUGIN_HOOKS[constant(Hooks::class . '::ADD_CSS')]['hive'] = [
                'public/css/hive.css',
            ];
        }
        if (defined(Hooks::class . '::ADD_JAVASCRIPT')) {
            $PLUGIN_HOOKS[constant(Hooks::class . '::ADD_JAVASCRIPT')]['hive'] = [
                'public/js/hive-copilot.js',
            ];
        }
    } catch (\Throwable $e) {
        error_log('[glpi-hive] plugin_init_hive failed open: ' . $e->getMessage());
    }
}
