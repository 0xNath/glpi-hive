<?php

/**
 * FinOps & Adoption dashboard for glpi-hive (`front/finops.php`).
 *
 * Displays per-entity/model token usage, estimated cost, shared draft acceptance rate,
 * and operational tool execution counters (fail-open if Valkey is unreachable).
 *
 * @license GPL-3.0-or-later
 */

declare(strict_types=1);

use GlpiPlugin\Hive\FinOps;

if (is_file(__DIR__ . '/../../../inc/includes.php')) {
    require_once __DIR__ . '/../../../inc/includes.php';
}

\Session::checkRight('config', \READ);

$snap = FinOps::loadSnapshot();
$esc = static fn (mixed $v): string => htmlspecialchars((string) $v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');

\Html::header('Hive FinOps & Adoption', $_SERVER['PHP_SELF'] ?? '', 'config', 'plugins');
?>
<div class="container-fluid">
    <h2>glpi-hive — FinOps &amp; Adoption Dashboard</h2>

    <div class="row mb-4">
        <div class="col-md-3">
            <div class="card p-3">
                <div class="text-muted">Total Requests</div>
                <div class="h3"><?= $esc($snap['total_requests']) ?></div>
            </div>
        </div>
        <div class="col-md-3">
            <div class="card p-3">
                <div class="text-muted">Total Tokens</div>
                <div class="h3"><?= $esc($snap['total_tokens']) ?></div>
            </div>
        </div>
        <div class="col-md-3">
            <div class="card p-3">
                <div class="text-muted">Estimated Cost (USD)</div>
                <div class="h3">$<?= $esc(number_format((float) $snap['total_cost_usd'], 4)) ?></div>
            </div>
        </div>
        <div class="col-md-3">
            <div class="card p-3">
                <div class="text-muted">Draft Acceptance Rate</div>
                <div class="h3"><?= $esc(round(((float) $snap['draft_acceptance_rate']) * 100, 1)) ?>%</div>
                <small class="text-muted"><?= $esc($snap['drafts_accepted']) ?> / <?= $esc($snap['drafts_generated']) ?> drafts</small>
            </div>
        </div>
    </div>

    <div class="card mb-4">
        <div class="card-header"><strong>Per-Entity &amp; Model Usage</strong></div>
        <div class="card-body">
            <table class="table table-striped">
                <thead>
                    <tr>
                        <th>Entity ID</th>
                        <th>Model</th>
                        <th>Requests</th>
                        <th>Tokens</th>
                        <th>Estimated Cost (USD)</th>
                    </tr>
                </thead>
                <tbody>
                    <?php if ($snap['entity_models'] === []) : ?>
                        <tr><td colspan="5" class="text-muted">No usage data recorded yet.</td></tr>
                    <?php else : ?>
                        <?php foreach ($snap['entity_models'] as $row) : ?>
                            <tr>
                                <td><?= $esc($row['entity_id']) ?></td>
                                <td><?= $esc($row['model']) ?></td>
                                <td><?= $esc($row['requests']) ?></td>
                                <td><?= $esc($row['tokens']) ?></td>
                                <td>$<?= $esc(number_format((float) $row['estimated_cost_usd'], 4)) ?></td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>

    <div class="card">
        <div class="card-header"><strong>Operational Tool Executions (n8n &amp; Dynatrace)</strong></div>
        <div class="card-body">
            <ul>
                <li>Executed: <strong><?= $esc($snap['tool_calls_executed']) ?></strong></li>
                <li>Pending HITL Approval: <strong><?= $esc($snap['tool_calls_pending_approval']) ?></strong></li>
                <li>Denied: <strong><?= $esc($snap['tool_calls_denied']) ?></strong></li>
            </ul>
        </div>
    </div>
</div>
<?php
\Html::footer();
