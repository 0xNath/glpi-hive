<?php

/**
 * Native GLPI Tabler AI Copilot endpoint (`front/copilot.php`) for Ticket, Change,
 * and Problem items (`v0.2.0`).
 *
 * Enforces GLPI session authentication, `Access::canUse()`, and item-level `READ`
 * permissions. Strict CSP compliant: loads external stylesheet and deferred script only.
 *
 * @license GPL-3.0-or-later
 */

declare(strict_types=1);

use GlpiPlugin\Hive\Access;
use GlpiPlugin\Hive\Config;
use GlpiPlugin\Hive\CopilotPresenter;

if (is_file(__DIR__ . '/../../../inc/includes.php')) {
    require_once __DIR__ . '/../../../inc/includes.php';
}

if (class_exists(\Session::class)) {
    \Session::checkLoginUser();
}

if (!Access::canUse()) {
    http_response_code(403);
    echo '<div class="alert alert-danger m-3">Forbidden: Hive AI Copilot right required.</div>';
    exit;
}

$cfg = Config::all();
if (empty($cfg['enable_copilot_panel'])) {
    http_response_code(503);
    echo '<div class="alert alert-warning m-3">Hive AI Copilot panel is disabled in plugin configuration.</div>';
    exit;
}

$itemtype = CopilotPresenter::normalizeItemtype((string) ($_GET['itemtype'] ?? 'Ticket'));
$itemsId = max(0, (int) ($_GET['items_id'] ?? ($_GET['id'] ?? 0)));
$isEmbedded = !empty($_GET['embed']);

// Verify caller can read the target ITIL item when running inside GLPI.
if ($itemsId > 0 && class_exists('\\' . $itemtype)) {
    $fqcn = '\\' . $itemtype;
    $item = new $fqcn();
    if (!$item->getFromDB($itemsId) || !$item->can($itemsId, \READ)) {
        http_response_code(403);
        echo '<div class="alert alert-danger m-3">Access denied for requested ' . htmlspecialchars($itemtype, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') . '.</div>';
        exit;
    }
}

$csrfToken = '';
if (class_exists(\Session::class) && method_exists(\Session::class, 'getNewCSRFToken')) {
    $csrfToken = (string) \Session::getNewCSRFToken();
}

$esc = static fn (mixed $v): string => htmlspecialchars((string) $v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');

if (!$isEmbedded && class_exists(\Html::class)) {
    \Html::header('Hive AI Copilot', $_SERVER['PHP_SELF'] ?? '', 'helpdesk', 'ticket');
}
?>
<link rel="stylesheet" href="../public/css/hive.css">
<div class="<?= $isEmbedded ? 'hive-copilot-embed' : 'container-fluid py-3' ?>">
    <?= CopilotPresenter::renderPanel([
        'itemtype'         => $itemtype,
        'items_id'         => $itemsId,
        'ask_endpoint'     => '../ajax/ask.php',
        'stream_endpoint'  => '',
        'approve_endpoint' => '../ajax/ask.php',
        'csrf_token'       => $csrfToken,
        'can_approve'      => Access::canApproveActions(),
        'redaction_active' => false,
    ]) ?>
</div>
<script defer src="../public/js/hive-copilot.js"></script>
<?php
if (!$isEmbedded && class_exists(\Html::class)) {
    \Html::footer();
}
