<?php

declare(strict_types=1);

/**
 * GLPI 12 runtime compatibility regression test for glpi-hive.
 *
 * Simulates GLPI 12.0.2 where Glpi\Plugin\Hooks::CSRF_COMPLIANT was removed.
 */

namespace Glpi\Plugin {
    if (!class_exists(Hooks::class)) {
        class Hooks
        {
            public const SECURED_CONFIGS = 'secured_configs';
            public const CONFIG_PAGE     = 'config_page';
            public const ITEM_ADD        = 'item_add';
            public const ADD_CSS         = 'add_css';
            public const ADD_JAVASCRIPT  = 'add_javascript';
        }
    }
}

namespace {
    require_once __DIR__ . '/bootstrap.php';
    require_once dirname(__DIR__) . '/setup.php';

    assert(!defined(\Glpi\Plugin\Hooks::class . '::CSRF_COMPLIANT'), 'Test must simulate GLPI 12 without CSRF_COMPLIANT');

    global $PLUGIN_HOOKS;
    $PLUGIN_HOOKS = [];

    plugin_init_hive();

    if (($PLUGIN_HOOKS['secured_configs']['hive'] ?? null) !== ['valkey_password']) {
        fwrite(STDERR, "FAIL: secured_configs not registered on GLPI 12\n");
        exit(1);
    }
    if (($PLUGIN_HOOKS['config_page']['hive'] ?? null) !== 'front/config.php') {
        fwrite(STDERR, "FAIL: config_page not registered on GLPI 12\n");
        exit(1);
    }
    if (!isset($PLUGIN_HOOKS['item_add']['hive']['ITILFollowup'])) {
        fwrite(STDERR, "FAIL: item_add hook not registered on GLPI 12\n");
        exit(1);
    }
    if (($PLUGIN_HOOKS['add_css']['hive'] ?? null) !== ['css/hive.css']) {
        fwrite(STDERR, "FAIL: add_css must use public/-relative path 'css/hive.css', got " . var_export($PLUGIN_HOOKS['add_css']['hive'] ?? null, true) . "\n");
        exit(1);
    }
    if (($PLUGIN_HOOKS['add_javascript']['hive'] ?? null) !== ['js/hive-copilot.js']) {
        fwrite(STDERR, "FAIL: add_javascript must use public/-relative path 'js/hive-copilot.js', got " . var_export($PLUGIN_HOOKS['add_javascript']['hive'] ?? null, true) . "\n");
        exit(1);
    }

    $meta = plugin_version_hive();
    if (($meta['requirements']['glpi']['min'] ?? '') !== '11.0.0' || version_compare((string) ($meta['requirements']['glpi']['max'] ?? '0'), '12.0.99', '<')) {
        fwrite(STDERR, "FAIL: invalid GLPI version requirements\n");
        exit(1);
    }

    echo "OK: glpi12_compat_test (hive)\n";
}
