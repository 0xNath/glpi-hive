<?php

/**
 * Profile rights tab for glpi-hive.
 *
 * @license GPL-3.0-or-later
 */

declare(strict_types=1);

namespace GlpiPlugin\Hive;

final class ProfileTab
{
    /**
     * Right definitions exposed on GLPI's Profile administration screen.
     *
     * @return list<array{field: string, label: string, rights: array<int, string>}>
     */
    public static function getAllRights(): array
    {
        return [
            [
                'field'  => Access::RIGHTNAME,
                'label'  => 'Hive AI Assistant',
                'rights' => [
                    Access::RIGHT_USE_COPILOT    => 'Use AI assistant (@IA, shared draft, copilot)',
                    Access::RIGHT_APPROVE_ACTION => 'Approve n8n action workflows (HITL)',
                ],
            ],
        ];
    }

    /**
     * Seed default profile rights on plugin installation (fail-open).
     */
    public static function installDefaults(): void
    {
        if (!class_exists(\ProfileRight::class)) {
            return;
        }

        try {
            \ProfileRight::addProfileRights([Access::RIGHTNAME]);
            global $DB;
            if (isset($DB) && is_object($DB) && method_exists($DB, 'request')) {
                $superAdmins = $DB->request([
                    'SELECT' => ['profiles_id'],
                    'FROM'   => 'glpi_profilerights',
                    'WHERE'  => [
                        'name'   => 'config',
                        'rights' => ['&', 2],
                    ],
                ]);
                $defaultRights = Access::RIGHT_USE_COPILOT | Access::RIGHT_APPROVE_ACTION;
                foreach ($superAdmins as $row) {
                    $pid = (int) ($row['profiles_id'] ?? 0);
                    if ($pid > 0) {
                        \ProfileRight::updateProfileRights($pid, [Access::RIGHTNAME => $defaultRights]);
                    }
                }
            }
        } catch (\Throwable $e) {
            error_log('[glpi-hive] ProfileTab::installDefaults failed open: ' . $e->getMessage());
        }
    }

    /**
     * Remove plugin profile rights on plugin uninstall (fail-open).
     */
    public static function uninstallDefaults(): void
    {
        if (!class_exists(\ProfileRight::class)) {
            return;
        }

        try {
            \ProfileRight::deleteProfileRights([Access::RIGHTNAME]);
        } catch (\Throwable $e) {
            error_log('[glpi-hive] ProfileTab::uninstallDefaults failed open: ' . $e->getMessage());
        }
    }

    /**
     * @param object $item
     */
    public function getTabNameForItem(object $item, int $withtemplate = 0): string
    {
        if ($withtemplate !== 0) {
            return '';
        }
        if ($item instanceof \Profile) {
            return 'Hive AI';
        }
        return '';
    }

    /**
     * @param object $item
     */
    public static function displayTabContentForItem(object $item, int $tabnum = 1, int $withtemplate = 0): bool
    {
        unset($tabnum, $withtemplate);
        if (!$item instanceof \Profile) {
            return false;
        }

        $profileId = (int) ($item->fields['id'] ?? 0);
        if ($profileId <= 0) {
            return false;
        }

        $canEdit = class_exists(\Session::class) && \Session::haveRight('profile', 2);
        echo '<div class="spaced">';
        echo '<form method="post" action="' . htmlspecialchars(\Profile::getFormURL(), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') . '">';
        echo '<input type="hidden" name="id" value="' . $profileId . '">';
        if (method_exists($item, 'displayRightsChoiceMatrix')) {
            $item->displayRightsChoiceMatrix(self::getAllRights(), [
                'canedit' => $canEdit,
                'title'   => 'Hive AI Assistant',
            ]);
        }
        if ($canEdit) {
            echo '<div class="center"><button type="submit" name="update" value="1" class="btn btn-primary">Save</button></div>';
        }
        echo '</form></div>';

        return true;
    }
}
