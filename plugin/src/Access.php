<?php

/**
 * Authoritative GLPI access control and caller scope resolution for glpi-hive.
 *
 * GLPI is the sole authority on identity, entities, groups, and profile rights.
 * Never trust entity or group claims supplied by the browser.
 *
 * @license GPL-3.0-or-later
 */

declare(strict_types=1);

namespace GlpiPlugin\Hive;

final class Access
{
    public const RIGHTNAME = 'plugin_hive';

    public const RIGHT_USE_COPILOT = 1;
    public const RIGHT_APPROVE_ACTION = 2;

    /**
     * Return true iff the current GLPI session is allowed to use the AI assistant.
     *
     * @param array<string, mixed>|null $session Optional session array override for unit tests.
     */
    public static function canUse(?array $session = null): bool
    {
        $sess = $session ?? ($_SESSION ?? []);
        if ((int) ($sess['glpiID'] ?? 0) <= 0) {
            return false;
        }

        $profile = is_array($sess['glpiactiveprofile'] ?? null) ? $sess['glpiactiveprofile'] : [];
        if (($profile['interface'] ?? '') !== 'central') {
            return false;
        }

        $rightValue = (int) ($profile[self::RIGHTNAME] ?? 0);
        if (($rightValue & self::RIGHT_USE_COPILOT) === self::RIGHT_USE_COPILOT) {
            return true;
        }

        // Default fallback when the dedicated right has not been configured yet:
        // allow technicians who have ticket UPDATE right or config UPDATE right.
        if (!array_key_exists(self::RIGHTNAME, $profile)) {
            $ticketRight = (int) ($profile['ticket'] ?? 0);
            $configRight = (int) ($profile['config'] ?? 0);
            return ($ticketRight & 2) === 2 || ($configRight & 2) === 2;
        }

        return false;
    }

    /**
     * Return true iff the session is authorized to approve n8n `action` tools (HITL).
     *
     * @param array<string, mixed>|null $session
     */
    public static function canApproveActions(?array $session = null): bool
    {
        if (!self::canUse($session)) {
            return false;
        }
        $sess = $session ?? ($_SESSION ?? []);
        $profile = is_array($sess['glpiactiveprofile'] ?? null) ? $sess['glpiactiveprofile'] : [];
        $rightValue = (int) ($profile[self::RIGHTNAME] ?? 0);
        return ($rightValue & self::RIGHT_APPROVE_ACTION) === self::RIGHT_APPROVE_ACTION;
    }

    /**
     * Compute the GLPI-verified caller scope stamped onto every queued AI job.
     *
     * @param array<string, mixed>|null $session
     * @return array{user_id: int, entities: list<int>, groups: list<int>, can_see_private: bool, is_technician: bool, profiles: list<string>}
     */
    public static function buildCallerScope(?array $session = null): array
    {
        $sess = $session ?? ($_SESSION ?? []);
        $userId = max(0, (int) ($sess['glpiID'] ?? 0));

        $rawEntities = is_array($sess['glpiactiveentities'] ?? null)
            ? $sess['glpiactiveentities']
            : [];
        if ($rawEntities === [] && isset($sess['glpiactive_entity'])) {
            $rawEntities = [(int) $sess['glpiactive_entity']];
        }
        $entities = array_values(array_unique(array_map(
            static fn ($id): int => (int) $id,
            $rawEntities
        )));
        sort($entities);

        $rawGroups = is_array($sess['glpigroups'] ?? null) ? $sess['glpigroups'] : [];
        $groups = array_values(array_unique(array_map(
            static fn ($id): int => (int) $id,
            $rawGroups
        )));
        sort($groups);

        $profile = is_array($sess['glpiactiveprofile'] ?? null) ? $sess['glpiactiveprofile'] : [];
        $isTechnician = ($profile['interface'] ?? '') === 'central';

        // GLPI right bit for seeing private followups (followup READ + SEEPRIVATE = 8192).
        $followupRight = (int) ($profile['followup'] ?? 0);
        $canSeePrivate = $isTechnician && (($followupRight & 8192) === 8192 || !empty($profile['see_private']));

        $profiles = [];
        if (isset($profile['name']) && is_string($profile['name']) && trim($profile['name']) !== '') {
            $profiles[] = trim($profile['name']);
        }

        return [
            'user_id'         => $userId,
            'entities'        => $entities,
            'groups'          => $groups,
            'can_see_private' => $canSeePrivate,
            'is_technician'   => $isTechnician,
            'profiles'        => $profiles,
        ];
    }
}
