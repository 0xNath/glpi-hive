<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\Hive\Access;
use GlpiPlugin\Hive\ProfileTab;

$tests = [
    'canUse denies anonymous and helpdesk sessions' => static function (): void {
        assertSame(false, Access::canUse([]));
        assertSame(false, Access::canUse([
            'glpiID'            => 12,
            'glpiactiveprofile' => [
                'interface'       => 'helpdesk',
                Access::RIGHTNAME => Access::RIGHT_USE_COPILOT,
            ],
        ]));
    },

    'canUse and canApproveActions enforce dedicated profile right bits' => static function (): void {
        $techSession = [
            'glpiID'            => 7,
            'glpiactiveprofile' => [
                'interface'       => 'central',
                'name'            => 'Technician',
                Access::RIGHTNAME => Access::RIGHT_USE_COPILOT,
            ],
        ];
        assertSame(true, Access::canUse($techSession));
        assertSame(false, Access::canApproveActions($techSession));

        $adminSession = [
            'glpiID'            => 2,
            'glpiactiveprofile' => [
                'interface'       => 'central',
                'name'            => 'Super-Admin',
                Access::RIGHTNAME => Access::RIGHT_USE_COPILOT | Access::RIGHT_APPROVE_ACTION,
            ],
        ];
        assertSame(true, Access::canUse($adminSession));
        assertSame(true, Access::canApproveActions($adminSession));
    },

    'buildCallerScope derives authoritative scope from GLPI session' => static function (): void {
        $scope = Access::buildCallerScope([
            'glpiID'             => '15',
            'glpiactiveentities' => ['3', 1, 3],
            'glpigroups'         => ['20', 10, 20],
            'glpiactiveprofile'  => [
                'interface' => 'central',
                'name'      => 'Technician',
                'followup'  => 8192,
            ],
        ]);

        assertSame(15, $scope['user_id']);
        assertSame([1, 3], $scope['entities']);
        assertSame([10, 20], $scope['groups']);
        assertSame(true, $scope['can_see_private']);
        assertSame(true, $scope['is_technician']);
        assertSame(['Technician'], $scope['profiles']);
    },

    'ProfileTab exposes Hive AI rights matrix' => static function (): void {
        $rights = ProfileTab::getAllRights();
        assertSame(1, count($rights));
        assertSame(Access::RIGHTNAME, $rights[0]['field']);
        assertTrue(isset($rights[0]['rights'][Access::RIGHT_USE_COPILOT]));
        assertTrue(isset($rights[0]['rights'][Access::RIGHT_APPROVE_ACTION]));
    },
];

$passed = 0;
foreach ($tests as $name => $fn) {
    $fn();
    $passed++;
    echo "PASS: {$name}\n";
}

echo "\nAll {$passed} PHP access tests passed.\n";
