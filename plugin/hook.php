<?php

/**
 * GLPI lifecycle and event hooks for glpi-hive.
 *
 * @license GPL-3.0-or-later
 */

declare(strict_types=1);

function plugin_hive_install(): bool
{
    try {
        if (class_exists('Config')) {
            \Config::setConfigurationValues(
                \GlpiPlugin\Hive\Config::CONTEXT,
                \GlpiPlugin\Hive\Config::defaults()
            );
        }
    } catch (\Throwable $e) {
        error_log('[glpi-hive] install warning: ' . $e->getMessage());
        return false;
    }

    return true;
}

function plugin_hive_uninstall(): bool
{
    try {
        if (class_exists('Config')) {
            \Config::deleteConfigurationValues(
                \GlpiPlugin\Hive\Config::CONTEXT,
                array_keys(\GlpiPlugin\Hive\Config::defaults())
            );
        }
    } catch (\Throwable $e) {
        error_log('[glpi-hive] uninstall warning: ' . $e->getMessage());
        return false;
    }

    return true;
}

/**
 * Hook invoked when a ticket followup is added.
 * Always fails open: never throws or blocks GLPI's request lifecycle.
 *
 * @param mixed $item
 */
function plugin_hive_item_add_followup($item): void
{
    try {
        // Milestone 1.4: detect @IA mentions and enqueue a `ticket.mention` job via JobQueue.
        unset($item);
    } catch (\Throwable $e) {
        error_log('[glpi-hive] followup hook failed open: ' . $e->getMessage());
    }
}
