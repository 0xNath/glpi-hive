<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\Hive\FinOps;

$tests = [
    'parseSnapshot aggregates tokens, costs, draft rate, and tool stats' => static function (): void {
        $json = json_encode([
            'day'                         => 20790,
            'entity_models'               => [
                ['entity_id' => 1, 'model' => 'mistral:7b', 'requests' => 10, 'tokens' => 5000, 'estimated_cost_usd' => 0.0],
                ['entity_id' => 1, 'model' => 'mistral-large', 'requests' => 2, 'tokens' => 3000, 'estimated_cost_usd' => 0.012],
            ],
            'drafts_generated'            => 4,
            'drafts_accepted'             => 3,
            'tool_calls_executed'         => 6,
            'tool_calls_pending_approval' => 2,
            'tool_calls_denied'           => 1,
        ], JSON_THROW_ON_ERROR);

        $snap = FinOps::parseSnapshot($json);
        assertSame(12, $snap['total_requests']);
        assertSame(8000, $snap['total_tokens']);
        assertSame(0.012, $snap['total_cost_usd']);
        assertSame(0.75, $snap['draft_acceptance_rate']);
        assertSame(6, $snap['tool_calls_executed']);
        assertSame(2, $snap['tool_calls_pending_approval']);
        assertSame(1, $snap['tool_calls_denied']);
    },

    'loadSnapshot fails open when Valkey reader throws or returns invalid JSON' => static function (): void {
        $empty1 = FinOps::loadSnapshot(static function (string $key): ?string {
            assertSame('ai:finops:snapshot', $key);
            throw new RuntimeException('Valkey down');
        });
        assertSame(0, $empty1['total_tokens']);
        assertSame([], $empty1['entity_models']);

        $empty2 = FinOps::parseSnapshot('{bad-json');
        assertSame(0, $empty2['total_requests']);
    },
];

$passed = 0;
foreach ($tests as $name => $fn) {
    $fn();
    $passed++;
    echo "PASS: {$name}\n";
}

echo "\nAll {$passed} PHP FinOps tests passed.\n";
