<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\Hive\Access;
use GlpiPlugin\Hive\CopilotPresenter;

$tests = [
    'normalizeItemtype supports Ticket, Change, Problem and defaults safely' => static function (): void {
        assertSame('Ticket', CopilotPresenter::normalizeItemtype('Ticket'));
        assertSame('Change', CopilotPresenter::normalizeItemtype('Change'));
        assertSame('Problem', CopilotPresenter::normalizeItemtype('Problem'));
        assertSame('Ticket', CopilotPresenter::normalizeItemtype('User'));
        assertSame('Ticket', CopilotPresenter::normalizeItemtype(''));
    },

    'quickActions exposes all five v0.2.0 Copilot toolbar actions' => static function (): void {
        $actions = CopilotPresenter::quickActions();
        assertSame(5, count($actions));
        $labels = array_column($actions, 'label');
        assertTrue(in_array('Summarize Thread', $labels, true));
        assertTrue(in_array('Draft Technician Reply', $labels, true));
        assertTrue(in_array('Auto-Triage (Category/Urgency/Group)', $labels, true));
        assertTrue(in_array('Correlate Dynatrace Problems', $labels, true));
        assertTrue(in_array('Generate KB Draft', $labels, true));
    },

    'formatCitations enforces ACL-before-display and sanitizes unsafe URLs' => static function (): void {
        $scope = [
            'user_id'         => 10,
            'entities'        => [1, 2],
            'groups'          => [5],
            'can_see_private' => false,
            'is_technician'   => true,
        ];

        $citations = [
            [
                'title'       => 'VPN Reset Guide',
                'source'      => 'kb',
                'url'         => '/front/knowbaseitem.form.php?id=12',
                'confidence'  => 0.92,
                'entities_id' => 1,
                'visibility'  => 'public',
            ],
            [
                'title'       => 'Other Entity Secret',
                'source'      => 'smb',
                'url'         => 'https://intranet.local/doc.pdf',
                'confidence'  => 0.99,
                'entities_id' => 99,
                'visibility'  => 'public',
            ],
            [
                'title'       => 'Private Tech Runbook',
                'source'      => 'sharepoint',
                'url'         => 'https://contoso.sharepoint.com/runbook',
                'confidence'  => 0.85,
                'entities_id' => 1,
                'visibility'  => 'private',
            ],
            [
                'title'       => 'Wrong Group Doc',
                'source'      => 'smb',
                'url'         => 'https://intranet.local/grp.pdf',
                'confidence'  => 0.75,
                'entities_id' => 2,
                'groups'      => [999],
                'visibility'  => 'public',
            ],
            [
                'title'       => 'SharePoint SOP',
                'source'      => 'sharepoint',
                'url'         => 'javascript:alert(1)',
                'confidence'  => 0.62,
                'entities_id' => 2,
                'groups'      => [5],
                'visibility'  => 'public',
            ],
        ];

        $formatted = CopilotPresenter::formatCitations($citations, $scope);
        assertSame(2, count($formatted));
        assertSame('VPN Reset Guide', $formatted[0]['title']);
        assertSame('bg-green-lt text-green', $formatted[0]['badge_class']);
        assertSame('/front/knowbaseitem.form.php?id=12', $formatted[0]['url']);

        assertSame('SharePoint SOP', $formatted[1]['title']);
        assertSame('bg-yellow-lt text-yellow', $formatted[1]['badge_class']);
        assertSame('', $formatted[1]['url'], 'javascript: URL must be stripped');
    },

    'buildApprovalCard enforces allowlist, HITL auto_execute=false, redaction, and rights' => static function (): void {
        $allowlist = ['n8n.restart_service', 'dynatrace.get_problems'];

        // Non-allowlisted tool is rejected
        $denied = CopilotPresenter::buildApprovalCard(
            ['tool_name' => 'n8n.drop_database', 'ticket_id' => 42],
            $allowlist
        );
        assertSame(null, $denied);

        $approverSession = [
            'glpiID'            => 7,
            'glpiactiveprofile' => [
                'interface'       => 'central',
                Access::RIGHTNAME => Access::RIGHT_USE_COPILOT | Access::RIGHT_APPROVE_ACTION,
            ],
        ];
        $viewerSession = [
            'glpiID'            => 8,
            'glpiactiveprofile' => [
                'interface'       => 'central',
                Access::RIGHTNAME => Access::RIGHT_USE_COPILOT,
            ],
        ];

        $card = CopilotPresenter::buildApprovalCard(
            [
                'tool_name'  => 'n8n.restart_service',
                'ticket_id'  => 42,
                'risk'       => 'action',
                'summary'    => 'Restart nginx with token=ghp_1234567890abcdef',
                'parameters' => ['service' => 'nginx', 'auth' => 'Bearer secret_xyz_12345'],
            ],
            $allowlist,
            $approverSession
        );

        assertTrue(is_array($card));
        assertSame(false, $card['auto_execute'], 'Mutations must NEVER auto-execute');
        assertSame(true, $card['can_approve']);
        assertTrue(!str_contains($card['summary'], 'ghp_1234567890abcdef'));
        assertTrue(!str_contains($card['parameters']['auth'], 'secret_xyz_12345'));
        assertSame(64, strlen($card['args_sha256']));
        assertSame(64, strlen($card['approval_token']));

        // Deterministic canonical hash regardless of key order
        $h1 = CopilotPresenter::canonicalArgsHash(['b' => 2, 'a' => 1]);
        $h2 = CopilotPresenter::canonicalArgsHash(['a' => 1, 'b' => 2]);
        assertSame($h1, $h2);

        // User without RIGHT_APPROVE_ACTION cannot approve
        $viewerCard = CopilotPresenter::buildApprovalCard(
            ['tool_name' => 'n8n.restart_service', 'ticket_id' => 42, 'parameters' => ['service' => 'nginx']],
            $allowlist,
            $viewerSession
        );
        assertTrue(is_array($viewerCard));
        assertSame(false, $viewerCard['can_approve']);
    },

    'inspectAndRedact reports redaction count and markers' => static function (): void {
        $res = CopilotPresenter::inspectAndRedact('Connect with password=MySecret99 and key sk-1234567890abcdef');
        assertSame(true, $res['redacted']);
        assertSame(2, $res['redaction_count']);
        assertTrue(!str_contains($res['text'], 'MySecret99'));
        assertTrue(!str_contains($res['text'], 'sk-1234567890abcdef'));

        $clean = CopilotPresenter::inspectAndRedact('Printer is out of paper on floor 2.');
        assertSame(false, $clean['redacted']);
        assertSame(0, $clean['redaction_count']);
    },

    'renderPanel outputs strict-CSP Tabler HTML with zero inline scripts, styles, or handlers' => static function (): void {
        $html = CopilotPresenter::renderPanel([
            'itemtype'         => 'Change',
            'items_id'         => 108,
            'csrf_token'       => 'tok123',
            'can_approve'      => true,
            'redaction_active' => true,
            'citations'        => [
                [
                    'title'          => 'Change SOP',
                    'source_label'   => 'KB Article',
                    'icon'           => 'ti ti-book',
                    'url'            => '/front/knowbaseitem.form.php?id=5',
                    'confidence_pct' => 91,
                    'badge_class'    => 'bg-green-lt text-green',
                ],
            ],
            'pending_approval' => [
                'tool_name'      => 'n8n.restart_service',
                'risk_label'     => 'Action (HITL Required)',
                'risk_badge'     => 'bg-danger-lt text-danger',
                'approval_token' => 'abc123',
                'args_sha256'    => 'def456',
                'can_approve'    => true,
                'parameters'     => ['service' => 'nginx'],
            ],
        ]);

        assertTrue(str_contains($html, 'Change #108'));
        assertTrue(str_contains($html, 'Summarize Thread'));
        assertTrue(str_contains($html, 'Approve &amp; Execute'));
        assertTrue(str_contains($html, 'Secrets redacted'));
        assertTrue(preg_match('/<script\b/i', $html) === 0, 'Inline <script> forbidden');
        assertTrue(preg_match('/<style\b/i', $html) === 0, 'Inline <style> forbidden');
        assertTrue(preg_match('/\bon[a-z]+\s*=/i', $html) === 0, 'Inline event handlers forbidden');
        assertTrue(preg_match('/\bstyle\s*=/i', $html) === 0, 'Inline style attributes forbidden');
    },
];

$passed = 0;
foreach ($tests as $name => $fn) {
    $fn();
    $passed++;
    echo "PASS: {$name}\n";
}

echo "\nAll {$passed} PHP CopilotPresenter tests passed.\n";
