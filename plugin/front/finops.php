<?php

/**
 * FinOps & AI Governance dashboard for glpi-hive (`front/finops.php`, `v0.2.0`).
 *
 * Displays KPI cards (monthly spend vs cap, local Ollama/vLLM vs cloud routing %,
 * prompt cache hit rate, deflected self-service tickets, average latency), per-entity
 * quota progress bars (80% warning / 100% danger thresholds), top model usage breakdown,
 * operational tool execution counters, and formula-injection-safe CSV export.
 *
 * Strict CSP compliant: external stylesheet only, zero inline scripts/styles/handlers.
 *
 * @license GPL-3.0-or-later
 */

declare(strict_types=1);

use GlpiPlugin\Hive\FinOps;
use GlpiPlugin\Hive\FinOpsReporter;

if (is_file(__DIR__ . '/../../../inc/includes.php')) {
    require_once __DIR__ . '/../../../inc/includes.php';
}

\Session::checkRight('config', \READ);

$snap = FinOps::loadSnapshot();
$report = FinOpsReporter::buildReport($snap);

if (isset($_GET['export']) && $_GET['export'] === 'csv') {
    header('Content-Type: text/csv; charset=UTF-8');
    header('Content-Disposition: attachment; filename="glpi-hive-finops.csv"');
    header('X-Content-Type-Options: nosniff');
    echo FinOpsReporter::exportCsv($report);
    exit;
}

$kpis = $report['kpis'];
$entityQuotas = $report['entity_quotas'];
$topModels = $report['top_models'];
$tools = $report['tools'];
$esc = static fn (mixed $v): string => htmlspecialchars((string) $v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');

\Html::header('Hive FinOps & AI Governance', $_SERVER['PHP_SELF'] ?? '', 'config', 'plugins');
?>
<link rel="stylesheet" href="../public/css/hive.css">
<div class="container-fluid py-3">
    <div class="d-flex align-items-center justify-content-between flex-wrap gap-2 mb-4">
        <div>
            <h2 class="mb-1"><i class="ti ti-chart-bar text-primary me-2" aria-hidden="true"></i>glpi-hive — FinOps &amp; AI Governance</h2>
            <div class="text-muted small">Real-time spend tracking, hybrid local/cloud routing governance, and entity quota controls.</div>
        </div>
        <div class="btn-list">
            <a class="btn btn-outline-primary" href="?export=csv">
                <i class="ti ti-download me-1" aria-hidden="true"></i>Export CSV
            </a>
        </div>
    </div>

    <div class="row row-cards mb-4">
        <div class="col-sm-6 col-lg-4 col-xl-2">
            <div class="card card-sm">
                <div class="card-body">
                    <div class="text-muted small mb-1"><i class="ti ti-coin me-1" aria-hidden="true"></i>Monthly Spend vs Cap</div>
                    <div class="hive-kpi-value">$<?= $esc(number_format((float) $kpis['monthly_spend_usd'], 2)) ?></div>
                    <div class="small text-muted mb-2">Cap: $<?= $esc(number_format((float) $kpis['monthly_cap_usd'], 2)) ?> (<?= $esc($kpis['budget_utilization_pct']) ?>%)</div>
                    <div class="progress progress-sm">
                        <div class="progress-bar <?= $esc($kpis['budget_bar_class']) ?> <?= $esc($kpis['budget_width_class']) ?>" role="progressbar" aria-valuenow="<?= $esc($kpis['budget_utilization_pct']) ?>" aria-valuemin="0" aria-valuemax="100"></div>
                    </div>
                </div>
            </div>
        </div>

        <div class="col-sm-6 col-lg-4 col-xl-2">
            <div class="card card-sm">
                <div class="card-body">
                    <div class="text-muted small mb-1"><i class="ti ti-server me-1" aria-hidden="true"></i>Local vs Cloud Routing</div>
                    <div class="hive-kpi-value"><?= $esc($kpis['local_routing_pct']) ?>% <span class="fs-5 text-muted">local</span></div>
                    <div class="small text-muted"><?= $esc($kpis['cloud_routing_pct']) ?>% cloud (<?= $esc($kpis['local_requests']) ?> / <?= $esc($kpis['total_requests']) ?> req)</div>
                </div>
            </div>
        </div>

        <div class="col-sm-6 col-lg-4 col-xl-2">
            <div class="card card-sm">
                <div class="card-body">
                    <div class="text-muted small mb-1"><i class="ti ti-bolt me-1" aria-hidden="true"></i>Prompt Cache Hit Rate</div>
                    <div class="hive-kpi-value"><?= $esc($kpis['cache_hit_rate_pct']) ?>%</div>
                    <div class="small text-muted"><?= $esc($kpis['prompt_cache_hits']) ?> hits / <?= $esc($kpis['prompt_cache_misses']) ?> misses</div>
                </div>
            </div>
        </div>

        <div class="col-sm-6 col-lg-4 col-xl-2">
            <div class="card card-sm">
                <div class="card-body">
                    <div class="text-muted small mb-1"><i class="ti ti-shield-check me-1" aria-hidden="true"></i>Deflected Tickets</div>
                    <div class="hive-kpi-value"><?= $esc($kpis['deflected_tickets']) ?></div>
                    <div class="small text-muted"><?= $esc($kpis['deflection_rate_pct']) ?>% self-service rate</div>
                </div>
            </div>
        </div>

        <div class="col-sm-6 col-lg-4 col-xl-2">
            <div class="card card-sm">
                <div class="card-body">
                    <div class="text-muted small mb-1"><i class="ti ti-clock me-1" aria-hidden="true"></i>Average Latency</div>
                    <div class="hive-kpi-value"><?= $esc($kpis['avg_latency_ms']) ?> ms</div>
                    <div class="small text-muted"><?= $esc($kpis['total_tokens']) ?> total tokens</div>
                </div>
            </div>
        </div>

        <div class="col-sm-6 col-lg-4 col-xl-2">
            <div class="card card-sm">
                <div class="card-body">
                    <div class="text-muted small mb-1"><i class="ti ti-checks me-1" aria-hidden="true"></i>Draft Acceptance</div>
                    <div class="hive-kpi-value"><?= $esc($kpis['draft_acceptance_pct']) ?>%</div>
                    <div class="small text-muted"><?= $esc($kpis['drafts_accepted']) ?> / <?= $esc($kpis['drafts_generated']) ?> drafts</div>
                </div>
            </div>
        </div>
    </div>

    <div class="card mb-4">
        <div class="card-header">
            <h3 class="card-title"><i class="ti ti-building me-2" aria-hidden="true"></i>Per-Entity Quota Utilization</h3>
        </div>
        <div class="table-responsive">
            <table class="table table-vcenter card-table">
                <thead>
                    <tr>
                        <th>Entity</th>
                        <th>Requests</th>
                        <th>Tokens</th>
                        <th>Spend / Cap (USD)</th>
                        <th>Quota Progress</th>
                        <th>Status</th>
                    </tr>
                </thead>
                <tbody>
                    <?php if ($entityQuotas === []) : ?>
                        <tr><td colspan="6" class="text-muted">No entity usage recorded yet.</td></tr>
                    <?php else : ?>
                        <?php foreach ($entityQuotas as $eq) : ?>
                            <tr>
                                <td><strong><?= $esc($eq['entity_name']) ?></strong> <span class="text-muted small">#<?= $esc($eq['entity_id']) ?></span></td>
                                <td><?= $esc($eq['requests']) ?></td>
                                <td><?= $esc($eq['tokens']) ?></td>
                                <td>$<?= $esc(number_format((float) $eq['spend_usd'], 4)) ?> / $<?= $esc(number_format((float) $eq['cap_usd'], 2)) ?></td>
                                <td>
                                    <div class="d-flex align-items-center gap-2">
                                        <div class="progress progress-sm flex-fill">
                                            <div class="progress-bar <?= $esc($eq['bar_class']) ?> <?= $esc($eq['width_class']) ?>" role="progressbar" aria-valuenow="<?= $esc($eq['utilization_pct']) ?>" aria-valuemin="0" aria-valuemax="100"></div>
                                        </div>
                                        <span class="small text-muted"><?= $esc($eq['utilization_pct']) ?>%</span>
                                    </div>
                                </td>
                                <td>
                                    <?php if ($eq['status'] === 'exceeded') : ?>
                                        <span class="badge bg-danger-lt text-danger">Cap Exceeded</span>
                                    <?php elseif ($eq['status'] === 'warning') : ?>
                                        <span class="badge bg-warning-lt text-warning">Near Cap (&ge;80%)</span>
                                    <?php else : ?>
                                        <span class="badge bg-green-lt text-green">Healthy</span>
                                    <?php endif; ?>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>

    <div class="row row-cards">
        <div class="col-lg-8">
            <div class="card">
                <div class="card-header">
                    <h3 class="card-title"><i class="ti ti-cpu me-2" aria-hidden="true"></i>Top Model Usage Breakdown</h3>
                </div>
                <div class="table-responsive">
                    <table class="table table-vcenter card-table table-striped">
                        <thead>
                            <tr>
                                <th>Model</th>
                                <th>Tier</th>
                                <th>Requests</th>
                                <th>Tokens</th>
                                <th>Token Share</th>
                                <th>Estimated Cost (USD)</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php if ($topModels === []) : ?>
                                <tr><td colspan="6" class="text-muted">No model usage data recorded yet.</td></tr>
                            <?php else : ?>
                                <?php foreach ($topModels as $m) : ?>
                                    <tr>
                                        <td><code><?= $esc($m['model']) ?></code></td>
                                        <td>
                                            <?php if ($m['tier'] === 'local') : ?>
                                                <span class="badge bg-green-lt text-green">Local (Ollama/vLLM)</span>
                                            <?php else : ?>
                                                <span class="badge bg-azure-lt text-azure">Cloud API</span>
                                            <?php endif; ?>
                                        </td>
                                        <td><?= $esc($m['requests']) ?></td>
                                        <td><?= $esc($m['tokens']) ?></td>
                                        <td><?= $esc($m['share_pct']) ?>%</td>
                                        <td>$<?= $esc(number_format((float) $m['cost_usd'], 4)) ?></td>
                                    </tr>
                                <?php endforeach; ?>
                            <?php endif; ?>
                        </tbody>
                    </table>
                </div>
            </div>
        </div>

        <div class="col-lg-4">
            <div class="card">
                <div class="card-header">
                    <h3 class="card-title"><i class="ti ti-tools me-2" aria-hidden="true"></i>Operational Tool Governance</h3>
                </div>
                <div class="card-body">
                    <div class="d-flex justify-content-between align-items-center mb-2">
                        <span class="text-muted">Executed (Allowlisted)</span>
                        <span class="badge bg-green-lt text-green"><?= $esc($tools['executed']) ?></span>
                    </div>
                    <div class="d-flex justify-content-between align-items-center mb-2">
                        <span class="text-muted">Pending HITL Approval</span>
                        <span class="badge bg-warning-lt text-warning"><?= $esc($tools['pending_approval']) ?></span>
                    </div>
                    <div class="d-flex justify-content-between align-items-center">
                        <span class="text-muted">Denied / Blocked</span>
                        <span class="badge bg-danger-lt text-danger"><?= $esc($tools['denied']) ?></span>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>
<?php
\Html::footer();
