<?php

/**
 * Non-blocking AJAX endpoint for Copilot / Shared Draft requests (`ajax/ask.php`).
 *
 * Enforces GLPI session, CSRF, and profile rights; computes caller scope strictly
 * from GLPI's server-side session (never trusts client-supplied entities/groups);
 * redacts secrets; and fails open if Valkey or the Rust server is unavailable.
 *
 * @license GPL-3.0-or-later
 */

declare(strict_types=1);

use GlpiPlugin\Hive\Access;
use GlpiPlugin\Hive\Config;
use GlpiPlugin\Hive\CopilotPresenter;
use GlpiPlugin\Hive\JobQueue;
use GlpiPlugin\Hive\PromptCatalog;

header('Content-Type: application/json; charset=UTF-8');

try {
    if (is_file(__DIR__ . '/../../../inc/includes.php')) {
        require_once __DIR__ . '/../../../inc/includes.php';
    }

    if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
        http_response_code(405);
        echo json_encode(['ok' => false, 'error' => 'Method not allowed']);
        exit;
    }

    if (class_exists(\Session::class)) {
        \Session::checkLoginUser();
        if (method_exists(\Session::class, 'checkCSRF')) {
            \Session::checkCSRF($_POST);
        }
    }

    if (!Access::canUse()) {
        http_response_code(403);
        echo json_encode(['ok' => false, 'error' => 'Forbidden']);
        exit;
    }

    $cfg = Config::all();
    $mode = is_string($_POST['mode'] ?? null) ? trim($_POST['mode']) : 'copilot';
    if (!in_array($mode, ['copilot', 'draft'], true)) {
        http_response_code(400);
        echo json_encode(['ok' => false, 'error' => 'Unsupported mode']);
        exit;
    }

    if ($mode === 'copilot' && empty($cfg['enable_copilot_panel'])) {
        http_response_code(503);
        echo json_encode(['ok' => false, 'error' => 'Copilot panel is disabled']);
        exit;
    }
    if ($mode === 'draft' && empty($cfg['enable_shared_draft'])) {
        http_response_code(503);
        echo json_encode(['ok' => false, 'error' => 'Shared draft mode is disabled']);
        exit;
    }

    $ticketId = (int) ($_POST['ticket_id'] ?? 0);
    $rawPrompt = is_string($_POST['prompt'] ?? null) ? trim($_POST['prompt']) : '';
    if ($ticketId <= 0 || $rawPrompt === '') {
        http_response_code(400);
        echo json_encode(['ok' => false, 'error' => 'ticket_id and prompt are required']);
        exit;
    }

    // Verify caller can read the target ticket when running inside GLPI.
    if (class_exists(\Ticket::class)) {
        $ticket = new \Ticket();
        if (!$ticket->getFromDB($ticketId) || !$ticket->can($ticketId, \READ)) {
            http_response_code(403);
            echo json_encode(['ok' => false, 'error' => 'Ticket access denied']);
            exit;
        }
    }

    $isPrivate = !empty($_POST['is_private']);
    $sensitivity = ($isPrivate && !empty($cfg['require_local_for_private']))
        ? 'restricted'
        : 'internal';

    // Always compute scope from GLPI session — never trust client POST fields.
    $callerScope = Access::buildCallerScope();
    $redaction = CopilotPresenter::inspectAndRedact($rawPrompt);
    $itemtype = CopilotPresenter::normalizeItemtype((string) ($_POST['itemtype'] ?? 'Ticket'));
    $templateId = is_string($_POST['template_id'] ?? null) ? trim($_POST['template_id']) : '';
    if ($templateId !== '' && !PromptCatalog::hasTemplate($templateId)) {
        $templateId = '';
    }
    $jobId = bin2hex(random_bytes(16));
    $jobType = $mode === 'draft' ? 'ticket.draft' : 'ticket.copilot';

    $payload = [
        'itemtype'   => $itemtype,
        'ticket_id'  => $ticketId,
        'is_private' => $isPrivate,
        'prompt'     => $redaction['text'],
    ];
    if ($templateId !== '') {
        $payload['template_id'] = $templateId;
    }

    $queued = JobQueue::fromConfig()->enqueue(
        $jobType,
        $callerScope,
        $payload,
        $sensitivity,
        'high',
        $jobId
    );

    if (!$queued) {
        http_response_code(503);
        echo json_encode([
            'ok'    => false,
            'error' => 'AI queue is currently unavailable (fail-open)',
        ]);
        exit;
    }

    echo json_encode([
        'ok'              => true,
        'job_id'          => $jobId,
        'job_type'        => $jobType,
        'redacted'        => $redaction['redacted'],
        'redaction_count' => $redaction['redaction_count'],
    ]);
} catch (\Throwable $e) {
    error_log('[glpi-hive] ajax/ask.php failed open: ' . $e->getMessage());
    http_response_code(503);
    echo json_encode([
        'ok'    => false,
        'error' => 'AI service temporarily unavailable',
    ]);
}
