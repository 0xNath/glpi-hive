<?php

/**
 * Self-service ticket deflection endpoint (`ajax/deflect.php`).
 *
 * Searches only public KB and authorized entity SharePoint chunks BEFORE ticket creation:
 * - Enforces GLPI login + CSRF.
 * - Forces `is_technician = false` and `can_see_private = false` so internal/private
 *   knowledge can NEVER leak to self-service requesters.
 * - Redacts secrets from the user's draft query and fails open on Valkey/server error.
 *
 * @license GPL-3.0-or-later
 */

declare(strict_types=1);

use GlpiPlugin\Hive\Access;
use GlpiPlugin\Hive\JobQueue;
use GlpiPlugin\Hive\MentionHook;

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

    $rawQuery = is_string($_POST['query'] ?? null) ? trim($_POST['query']) : '';
    if ($rawQuery === '') {
        http_response_code(400);
        echo json_encode(['ok' => false, 'error' => 'query is required']);
        exit;
    }

    // Derive authorized entities from GLPI session, then force public-only requester scope.
    $scope = Access::buildCallerScope();
    $scope['is_technician'] = false;
    $scope['can_see_private'] = false;

    $safeQuery = MentionHook::redactText($rawQuery);
    $jobId = bin2hex(random_bytes(16));

    $queued = JobQueue::fromConfig()->enqueue(
        'ticket.deflect',
        $scope,
        [
            'prompt' => $safeQuery,
        ],
        'public',
        'high',
        $jobId
    );

    if (!$queued) {
        http_response_code(503);
        echo json_encode([
            'ok'          => false,
            'suggestions' => [],
            'error'       => 'Deflection service temporarily unavailable (fail-open)',
        ]);
        exit;
    }

    echo json_encode([
        'ok'       => true,
        'job_id'   => $jobId,
        'job_type' => 'ticket.deflect',
    ]);
} catch (\Throwable $e) {
    error_log('[glpi-hive] ajax/deflect.php failed open: ' . $e->getMessage());
    http_response_code(503);
    echo json_encode([
        'ok'          => false,
        'suggestions' => [],
        'error'       => 'Deflection service temporarily unavailable',
    ]);
}
