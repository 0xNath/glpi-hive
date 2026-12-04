<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\Hive\FinOps;
use GlpiPlugin\Hive\FinOpsReporter;

$tests = [
    'buildReport computes KPIs, local/cloud routing split, and entity quota thresholds' => static function (): void {
        $json = json_encode([
            'day'                         => 20791,
            'monthly_cap_usd'             => 100.0,
            'prompt_cache_hits'           => 75,
            'prompt_cache_misses'         => 25,
            'deflected_tickets'           => 18,
            'deflection_attempts'         => 30,
            'avg_latency_ms'              => 420,
            'drafts_generated'            => 10,
            'drafts_accepted'             => 8,
            'tool_calls_executed'         => 12,
            'tool_calls_pending_approval' => 3,
            'tool_calls_denied'           => 1,
            'entity_models'               => [
                ['entity_id' => 1, 'model' => 'mistral:7b', 'requests' => 60, 'tokens' => 60000, 'estimated_cost_usd' => 0.0],
                ['entity_id' => 1, 'model' => 'mistral-large', 'requests' => 20, 'tokens' => 30000, 'estimated_cost_usd' => 85.0],
                ['entity_id' => 2, 'model' => 'gpt-4o', 'requests' => 20, 'tokens' => 10000, 'estimated_cost_usd' => 55.0],
            ],
        ], JSON_THROW_ON_ERROR);

        $snap = FinOps::parseSnapshot($json);
        $report = FinOpsReporter::buildReport($snap, [
            'monthly_cap_usd' => 200.0,
            'entity_caps_usd' => [1 => 100.0, 2 => 50.0],
            'entity_names'    => [1 => 'HQ Support', 2 => 'EMEA Ops'],
        ]);

        $kpis = $report['kpis'];
        assertSame(140.0, $kpis['monthly_spend_usd']);
        assertSame(200.0, $kpis['monthly_cap_usd']);
        assertSame(70.0, $kpis['budget_utilization_pct']);
        assertSame('bg-primary', $kpis['budget_bar_class']);
        assertSame('hive-w-70', $kpis['budget_width_class']);

        // 60 local / 40 cloud out of 100 requests
        assertSame(60.0, $kpis['local_routing_pct']);
        assertSame(40.0, $kpis['cloud_routing_pct']);
        assertSame(75.0, $kpis['cache_hit_rate_pct']);
        assertSame(18, $kpis['deflected_tickets']);
        assertSame(60.0, $kpis['deflection_rate_pct']);
        assertSame(420, $kpis['avg_latency_ms']);
        assertSame(80.0, $kpis['draft_acceptance_pct']);

        // Entity quotas sorted by utilization descending: Entity 2 (110% danger) then Entity 1 (85% warning)
        assertSame(2, count($report['entity_quotas']));
        assertSame(2, $report['entity_quotas'][0]['entity_id']);
        assertSame('bg-danger', $report['entity_quotas'][0]['bar_class']);
        assertSame('exceeded', $report['entity_quotas'][0]['status']);
        assertSame('hive-w-100', $report['entity_quotas'][0]['width_class']);

        assertSame(1, $report['entity_quotas'][1]['entity_id']);
        assertSame('bg-warning', $report['entity_quotas'][1]['bar_class']);
        assertSame('warning', $report['entity_quotas'][1]['status']);
        assertSame('hive-w-85', $report['entity_quotas'][1]['width_class']);

        // Top models sorted by tokens descending
        assertSame('mistral:7b', $report['top_models'][0]['model']);
        assertSame('local', $report['top_models'][0]['tier']);
        assertSame(60.0, $report['top_models'][0]['share_pct']);
        assertSame('mistral-large', $report['top_models'][1]['model']);
        assertSame('cloud', $report['top_models'][1]['tier']);
    },

    'progressBarClass enforces 80% warning and 100% danger thresholds' => static function (): void {
        assertSame('bg-primary', FinOpsReporter::progressBarClass(0.0));
        assertSame('bg-primary', FinOpsReporter::progressBarClass(79.9));
        assertSame('bg-warning', FinOpsReporter::progressBarClass(80.0));
        assertSame('bg-warning', FinOpsReporter::progressBarClass(99.9));
        assertSame('bg-danger', FinOpsReporter::progressBarClass(100.0));
        assertSame('bg-danger', FinOpsReporter::progressBarClass(145.0));
    },

    'sanitizeCsvCell and exportCsv neutralize CSV formula injection payloads' => static function (): void {
        assertSame("'=cmd|' /C calc'!A0", FinOpsReporter::sanitizeCsvCell("=cmd|' /C calc'!A0"));
        assertSame("'+SUM(A1:A2)", FinOpsReporter::sanitizeCsvCell('+SUM(A1:A2)'));
        assertSame("'-2+3", FinOpsReporter::sanitizeCsvCell('-2+3'));
        assertSame("'@SUM(1+1)", FinOpsReporter::sanitizeCsvCell('@SUM(1+1)'));
        assertSame("'\t=1+1", FinOpsReporter::sanitizeCsvCell("\t=1+1"));
        assertSame("'\r=1+1", FinOpsReporter::sanitizeCsvCell("\r=1+1"));
        assertSame("'  =HYPERLINK(\"http://evil\")", FinOpsReporter::sanitizeCsvCell('  =HYPERLINK("http://evil")'));
        assertSame('Normal Entity', FinOpsReporter::sanitizeCsvCell('Normal Entity'));

        $report = FinOpsReporter::buildReport(
            [
                'entity_models' => [
                    ['entity_id' => 1, 'model' => '=IMPORTXML("http://evil")', 'requests' => 1, 'tokens' => 100, 'estimated_cost_usd' => 0.01],
                ],
            ],
            [
                'entity_names' => [1 => '@malicious_entity'],
            ]
        );

        $csv = FinOpsReporter::exportCsv($report);
        assertTrue(str_contains($csv, "'@malicious_entity"), 'Entity formula not neutralized');
        assertTrue(str_contains($csv, "\"'=IMPORTXML(\"\"http://evil\"\")\""), 'Model formula not neutralized & quoted');
    },
];

$passed = 0;
foreach ($tests as $name => $fn) {
    $fn();
    $passed++;
    echo "PASS: {$name}\n";
}

echo "\nAll {$passed} PHP FinOpsReporter tests passed.\n";
