<?php

/**
 * Native GLPI 11/12 Tabler AI Copilot presenter for glpi-hive (`v0.2.0`).
 *
 * Enforces strict ACL-before-display on RAG citations, secret redaction indicators
 * (`glpi-documentaliste` fail-open + built-in fallback), and mandatory Human-in-the-Loop
 * (HITL) `ApprovalToken` confirmation cards for n8n operational workflows.
 *
 * Strict CSP compliant: emits zero inline `<script>`, `<style>`, `style=`, or `on*=` handlers.
 *
 * @license GPL-3.0-or-later
 */

declare(strict_types=1);

namespace GlpiPlugin\Hive;

final class CopilotPresenter
{
    /** @var list<string> */
    public const SUPPORTED_ITEMTYPES = ['Ticket', 'Change', 'Problem'];

    /** @var list<string> */
    public const CITATION_SOURCES = ['kb', 'smb', 'sharepoint'];

    /**
     * Normalize and validate the target GLPI ITIL itemtype.
     */
    public static function normalizeItemtype(string $itemtype): string
    {
        $clean = trim($itemtype);
        if (in_array($clean, self::SUPPORTED_ITEMTYPES, true)) {
            return $clean;
        }
        return 'Ticket';
    }

    /**
     * Quick-action toolbar definitions for the Copilot panel.
     *
     * @return list<array{
     *   id: string,
     *   template_id: string,
     *   label: string,
     *   icon: string,
     *   mode: string,
     *   description: string
     * }>
     */
    public static function quickActions(): array
    {
        return [
            [
                'id'          => 'summarize',
                'template_id' => PromptCatalog::TEMPLATE_SUMMARIZE,
                'label'       => 'Summarize Thread',
                'icon'        => 'ti ti-file-text',
                'mode'        => 'copilot',
                'description' => 'Condense timeline status, key events, and next action',
            ],
            [
                'id'          => 'reply_draft',
                'template_id' => PromptCatalog::TEMPLATE_REPLY_DRAFT,
                'label'       => 'Draft Technician Reply',
                'icon'        => 'ti ti-message-plus',
                'mode'        => 'draft',
                'description' => 'Stream a reviewable reply draft without sending',
            ],
            [
                'id'          => 'triage',
                'template_id' => PromptCatalog::TEMPLATE_TRIAGE,
                'label'       => 'Auto-Triage (Category/Urgency/Group)',
                'icon'        => 'ti ti-adjustments-alt',
                'mode'        => 'copilot',
                'description' => 'Suggest ITIL category, urgency, impact, and group',
            ],
            [
                'id'          => 'dynatrace_correlate',
                'template_id' => PromptCatalog::TEMPLATE_STORM_SUMMARY,
                'label'       => 'Correlate Dynatrace Problems',
                'icon'        => 'ti ti-activity-heartbeat',
                'mode'        => 'copilot',
                'description' => 'Correlate active read-only Dynatrace problems and storms',
            ],
            [
                'id'          => 'kb_draft',
                'template_id' => PromptCatalog::TEMPLATE_KB_DRAFT,
                'label'       => 'Generate KB Draft',
                'icon'        => 'ti ti-book-2',
                'mode'        => 'copilot',
                'description' => 'Produce a redacted KnowbaseItem draft from resolution',
            ],
        ];
    }

    /**
     * Redact secrets using `MentionHook::redactText()` (`glpi-documentaliste` fail-open
     * + built-in fallback) and return metadata for the redaction indicator badge.
     *
     * @param (callable(string): string)|null $documentalisteRedactor
     * @return array{text: string, redacted: bool, redaction_count: int, markers: list<string>}
     */
    public static function inspectAndRedact(string $text, ?callable $documentalisteRedactor = null): array
    {
        $redacted = MentionHook::redactText($text, $documentalisteRedactor);
        $wasRedacted = $redacted !== $text;

        $markers = [];
        $count = 0;
        if (preg_match_all('/\[REDACTED(?::[A-Z0-9_]+)?\]/', $redacted, $matches) > 0) {
            $count = count($matches[0]);
            $markers = array_values(array_unique($matches[0]));
        } elseif ($wasRedacted) {
            $count = 1;
            $markers = ['[REDACTED]'];
        }

        return [
            'text'            => $redacted,
            'redacted'        => $wasRedacted,
            'redaction_count' => $count,
            'markers'         => $markers,
        ];
    }

    /**
     * Validate a citation URL so only safe HTTP(S) or GLPI-relative paths are rendered.
     */
    public static function sanitizeCitationUrl(string $url): string
    {
        $trimmed = trim($url);
        if ($trimmed === '') {
            return '';
        }
        if (str_starts_with($trimmed, '/') && !str_starts_with($trimmed, '//')) {
            return $trimmed;
        }
        $scheme = strtolower((string) parse_url($trimmed, PHP_URL_SCHEME));
        if ($scheme === 'https' || $scheme === 'http') {
            return $trimmed;
        }
        return '';
    }

    /**
     * Filter and format RAG citations strictly against the GLPI caller scope (ACL-before-LLM
     * defense in depth). Citations outside the caller's entities, groups, or private-view
     * rights are dropped before rendering.
     *
     * @param list<array<string, mixed>> $citations
     * @param array<string, mixed> $callerScope From `Access::buildCallerScope()`
     * @return list<array{
     *   title: string,
     *   source: string,
     *   source_label: string,
     *   icon: string,
     *   url: string,
     *   confidence: float,
     *   confidence_pct: int,
     *   badge_class: string
     * }>
     */
    public static function formatCitations(array $citations, array $callerScope): array
    {
        $allowedEntities = array_map('intval', is_array($callerScope['entities'] ?? null) ? $callerScope['entities'] : []);
        $allowedGroups = array_map('intval', is_array($callerScope['groups'] ?? null) ? $callerScope['groups'] : []);
        $canSeePrivate = (bool) ($callerScope['can_see_private'] ?? false);

        $out = [];
        foreach ($citations as $citation) {
            if (!is_array($citation)) {
                continue;
            }

            // Entity ACL check (when citation carries an entity restriction).
            if (isset($citation['entities_id']) && $citation['entities_id'] !== null) {
                $entityId = (int) $citation['entities_id'];
                if ($allowedEntities !== [] && !in_array($entityId, $allowedEntities, true)) {
                    continue;
                }
            }

            // Visibility ACL check: private/restricted docs require `can_see_private`.
            $visibility = strtolower((string) ($citation['visibility'] ?? 'public'));
            if (in_array($visibility, ['private', 'restricted'], true) && !$canSeePrivate) {
                continue;
            }

            // Group ACL check: when citation restricts to specific groups, caller must intersect.
            $docGroups = is_array($citation['groups'] ?? null)
                ? array_map('intval', $citation['groups'])
                : [];
            if ($docGroups !== [] && array_intersect($docGroups, $allowedGroups) === []) {
                continue;
            }

            $source = strtolower(trim((string) ($citation['source'] ?? 'kb')));
            if (!in_array($source, self::CITATION_SOURCES, true)) {
                $source = 'kb';
            }

            $meta = match ($source) {
                'smb'        => ['label' => 'SMB Doc', 'icon' => 'ti ti-folder'],
                'sharepoint' => ['label' => 'SharePoint', 'icon' => 'ti ti-cloud'],
                default      => ['label' => 'KB Article', 'icon' => 'ti ti-book'],
            };

            $confidence = max(0.0, min(1.0, (float) ($citation['confidence'] ?? 0.0)));
            $confidencePct = (int) round($confidence * 100);
            $badgeClass = $confidence >= 0.8
                ? 'bg-green-lt text-green'
                : ($confidence >= 0.5 ? 'bg-yellow-lt text-yellow' : 'bg-secondary-lt text-secondary');

            $title = trim((string) ($citation['title'] ?? 'Untitled Source'));
            $url = self::sanitizeCitationUrl((string) ($citation['url'] ?? ''));

            $out[] = [
                'title'          => $title !== '' ? $title : 'Untitled Source',
                'source'         => $source,
                'source_label'   => $meta['label'],
                'icon'           => $meta['icon'],
                'url'            => $url,
                'confidence'     => round($confidence, 3),
                'confidence_pct' => $confidencePct,
                'badge_class'    => $badgeClass,
            ];
        }

        return $out;
    }

    /**
     * Compute a deterministic canonical SHA-256 hash over tool arguments so an
     * `ApprovalToken` is cryptographically bound to `(ticket_id, tool_name, canonical_args)`.
     *
     * @param array<string, mixed> $args
     */
    public static function canonicalArgsHash(array $args): string
    {
        $sorted = self::sortRecursive($args);
        $json = json_encode($sorted, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        return hash('sha256', $json);
    }

    /**
     * Build a Human-in-the-Loop (HITL) n8n tool-call confirmation card model.
     *
     * Security invariants:
     * - Tool MUST be in the explicit allowlist.
     * - Parameters are recursively secret-redacted before presentation.
     * - `auto_execute` is ALWAYS `false`: mutations never auto-execute.
     * - `can_approve` is true only when caller holds `Access::RIGHT_APPROVE_ACTION`.
     *
     * @param array<string, mixed> $toolCall
     * @param list<string> $allowlist Allowed tool names
     * @param array<string, mixed>|null $session Optional session for `Access::canApproveActions()`
     * @param (callable(string): string)|null $documentalisteRedactor
     * @return array<string, mixed>|null Null when tool is not allowlisted or invalid
     */
    public static function buildApprovalCard(
        array $toolCall,
        array $allowlist,
        ?array $session = null,
        ?callable $documentalisteRedactor = null
    ): ?array {
        $toolName = trim((string) ($toolCall['tool_name'] ?? ''));
        $ticketId = (int) ($toolCall['ticket_id'] ?? 0);
        if ($toolName === '' || $ticketId <= 0) {
            return null;
        }
        if (!in_array($toolName, $allowlist, true)) {
            return null;
        }

        $risk = strtolower(trim((string) ($toolCall['risk'] ?? 'action')));
        if (!in_array($risk, ['action', 'read_only'], true)) {
            $risk = 'action';
        }

        $rawParams = is_array($toolCall['parameters'] ?? null) ? $toolCall['parameters'] : [];
        $sanitizedParams = self::sanitizeParameters($rawParams, $documentalisteRedactor);
        $argsSha256 = self::canonicalArgsHash($sanitizedParams);

        $approvalToken = trim((string) ($toolCall['approval_token'] ?? ''));
        if ($approvalToken === '') {
            $approvalToken = hash('sha256', $ticketId . ':' . $toolName . ':' . $argsSha256);
        }

        $canApprove = Access::canApproveActions($session);

        return [
            'tool_name'      => $toolName,
            'ticket_id'      => $ticketId,
            'risk'           => $risk,
            'risk_label'     => $risk === 'action' ? 'Action (HITL Required)' : 'Read-Only',
            'risk_badge'     => $risk === 'action' ? 'bg-danger-lt text-danger' : 'bg-azure-lt text-azure',
            'parameters'     => $sanitizedParams,
            'args_sha256'    => $argsSha256,
            'approval_token' => $approvalToken,
            'auto_execute'   => false,
            'can_approve'    => $canApprove,
            'summary'        => MentionHook::redactText(
                trim((string) ($toolCall['summary'] ?? '')),
                $documentalisteRedactor
            ),
        ];
    }

    /**
     * Render the native GLPI Tabler AI Copilot panel HTML (strict CSP: zero inline
     * scripts, zero inline styles, zero inline event handlers).
     *
     * @param array{
     *   itemtype: string,
     *   items_id: int,
     *   ask_endpoint?: string,
     *   stream_endpoint?: string,
     *   approve_endpoint?: string,
     *   csrf_token?: string,
     *   can_approve?: bool,
     *   redaction_active?: bool,
     *   citations?: list<array<string, mixed>>,
     *   pending_approval?: array<string, mixed>|null
     * } $context
     */
    public static function renderPanel(array $context): string
    {
        $esc = static fn (mixed $v): string => htmlspecialchars((string) $v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');

        $itemtype = self::normalizeItemtype((string) ($context['itemtype'] ?? 'Ticket'));
        $itemsId = max(0, (int) ($context['items_id'] ?? 0));
        $askEndpoint = (string) ($context['ask_endpoint'] ?? '../ajax/ask.php');
        $streamEndpoint = (string) ($context['stream_endpoint'] ?? '');
        $approveEndpoint = (string) ($context['approve_endpoint'] ?? '../ajax/ask.php');
        $csrfToken = (string) ($context['csrf_token'] ?? '');
        $canApprove = !empty($context['can_approve']);
        $redactionActive = !empty($context['redaction_active']);
        $citations = is_array($context['citations'] ?? null) ? $context['citations'] : [];
        $pendingApproval = is_array($context['pending_approval'] ?? null) ? $context['pending_approval'] : null;

        $html = '<section class="card hive-copilot-card"'
            . ' data-hive-copilot="1"'
            . ' data-itemtype="' . $esc($itemtype) . '"'
            . ' data-items-id="' . $esc($itemsId) . '"'
            . ' data-ask-endpoint="' . $esc($askEndpoint) . '"'
            . ' data-stream-endpoint="' . $esc($streamEndpoint) . '"'
            . ' data-approve-endpoint="' . $esc($approveEndpoint) . '"'
            . ' data-csrf-token="' . $esc($csrfToken) . '"'
            . ' data-can-approve="' . ($canApprove ? '1' : '0') . '">';

        // Card header
        $html .= '<div class="card-header d-flex align-items-center justify-content-between flex-wrap gap-2">';
        $html .= '<div class="d-flex align-items-center gap-2">';
        $html .= '<i class="ti ti-sparkles text-primary" aria-hidden="true"></i>';
        $html .= '<h3 class="card-title mb-0">Hive AI Copilot</h3>';
        $html .= '<span class="badge bg-azure-lt text-azure">' . $esc($itemtype . ' #' . $itemsId) . '</span>';
        $html .= '</div>';

        // Status & Secret-Redaction indicator badge
        $html .= '<div class="d-flex align-items-center gap-2">';
        $redactionClass = $redactionActive ? 'badge bg-warning-lt text-warning' : 'badge bg-green-lt text-green d-none';
        $html .= '<span class="' . $redactionClass . '" data-hive-redaction-badge="1" title="Sensitive credentials or PII scrubbed before LLM call">';
        $html .= '<i class="ti ti-shield-lock me-1" aria-hidden="true"></i>';
        $html .= '<span data-hive-redaction-label="1">Secrets redacted</span>';
        $html .= '</span>';
        $html .= '<span class="badge bg-secondary-lt text-secondary" data-hive-status="1">Ready</span>';
        $html .= '</div>';
        $html .= '</div>';

        // Quick-action toolbar
        $html .= '<div class="card-body border-bottom py-2">';
        $html .= '<div class="btn-list" role="toolbar" aria-label="Copilot quick actions">';
        foreach (self::quickActions() as $action) {
            $html .= '<button type="button" class="btn btn-sm btn-outline-primary"'
                . ' data-hive-action="' . $esc($action['id']) . '"'
                . ' data-hive-template="' . $esc($action['template_id']) . '"'
                . ' data-hive-mode="' . $esc($action['mode']) . '"'
                . ' title="' . $esc($action['description']) . '">';
            $html .= '<i class="' . $esc($action['icon']) . ' me-1" aria-hidden="true"></i>';
            $html .= $esc($action['label']);
            $html .= '</button>';
        }
        $html .= '</div>';
        $html .= '</div>';

        // Streaming response output area
        $html .= '<div class="card-body hive-copilot-body">';
        $html .= '<div class="hive-copilot-output" data-hive-output="1" role="log" aria-live="polite">';
        $html .= '<p class="text-muted mb-0">Select a quick action or ask a question about this ' . $esc(strtolower($itemtype)) . '. All RAG sources are filtered by your GLPI ACLs before reaching the LLM.</p>';
        $html .= '</div>';

        // Citations container
        $citationsHidden = $citations === [] ? ' d-none' : '';
        $html .= '<div class="mt-3' . $citationsHidden . '" data-hive-citations-wrap="1">';
        $html .= '<div class="text-muted small fw-semibold mb-1"><i class="ti ti-shield-check me-1" aria-hidden="true"></i>ACL-Verified Citations</div>';
        $html .= '<div class="d-flex flex-wrap gap-2" data-hive-citations="1">';
        foreach ($citations as $cit) {
            $html .= self::renderCitationBadge($cit);
        }
        $html .= '</div>';
        $html .= '</div>';

        // HITL n8n Tool-Call Approval Card container
        $approvalHidden = $pendingApproval === null ? ' d-none' : '';
        $html .= '<div class="mt-3' . $approvalHidden . '" data-hive-approval-wrap="1">';
        if ($pendingApproval !== null) {
            $html .= self::renderApprovalCardHtml($pendingApproval);
        }
        $html .= '</div>';

        $html .= '</div>';

        // Prompt input & Abort/Retry controls
        $html .= '<div class="card-footer">';
        $html .= '<form class="hive-copilot-form" data-hive-form="1">';
        $html .= '<div class="input-group">';
        $html .= '<label class="visually-hidden" for="hive-copilot-prompt-' . $esc($itemsId) . '">Ask Hive AI Copilot</label>';
        $html .= '<input id="hive-copilot-prompt-' . $esc($itemsId) . '" type="text" class="form-control" name="prompt" placeholder="Ask Copilot (secrets are automatically redacted)..." autocomplete="off" data-hive-input="1">';
        $html .= '<button type="submit" class="btn btn-primary" data-hive-send="1"><i class="ti ti-send me-1" aria-hidden="true"></i>Ask</button>';
        $html .= '<button type="button" class="btn btn-outline-danger d-none" data-hive-abort="1"><i class="ti ti-player-stop me-1" aria-hidden="true"></i>Abort</button>';
        $html .= '<button type="button" class="btn btn-outline-secondary d-none" data-hive-retry="1"><i class="ti ti-refresh me-1" aria-hidden="true"></i>Retry</button>';
        $html .= '</div>';
        $html .= '<div class="form-check form-check-inline mt-2 mb-0">';
        $html .= '<input id="hive-copilot-private-' . $esc($itemsId) . '" class="form-check-input" type="checkbox" name="is_private" value="1" checked data-hive-private="1">';
        $html .= '<label class="form-check-label small text-muted" for="hive-copilot-private-' . $esc($itemsId) . '">Private context (force local LLM routing)</label>';
        $html .= '</div>';
        $html .= '</form>';
        $html .= '</div>';

        $html .= '</section>';

        return $html;
    }

    /**
     * Render a single citation badge (internal helper).
     *
     * @param array<string, mixed> $cit
     */
    private static function renderCitationBadge(array $cit): string
    {
        $esc = static fn (mixed $v): string => htmlspecialchars((string) $v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $title = (string) ($cit['title'] ?? 'Source');
        $sourceLabel = (string) ($cit['source_label'] ?? 'KB Article');
        $icon = (string) ($cit['icon'] ?? 'ti ti-book');
        $url = self::sanitizeCitationUrl((string) ($cit['url'] ?? ''));
        $pct = (int) ($cit['confidence_pct'] ?? 0);
        $badgeClass = (string) ($cit['badge_class'] ?? 'bg-secondary-lt text-secondary');

        $inner = '<i class="' . $esc($icon) . ' me-1" aria-hidden="true"></i>'
            . '<span class="fw-medium">' . $esc($sourceLabel) . ':</span> '
            . $esc($title)
            . ' <span class="badge ms-1 ' . $esc($badgeClass) . '">' . $esc($pct) . '%</span>';

        if ($url !== '') {
            return '<a class="badge hive-citation-badge text-decoration-none" href="' . $esc($url) . '" target="_blank" rel="noopener noreferrer">' . $inner . '</a>';
        }
        return '<span class="badge hive-citation-badge">' . $inner . '</span>';
    }

    /**
     * Render an explicit Human-in-the-Loop (HITL) n8n confirmation card.
     *
     * @param array<string, mixed> $card Output of `buildApprovalCard()`
     */
    public static function renderApprovalCardHtml(array $card): string
    {
        $esc = static fn (mixed $v): string => htmlspecialchars((string) $v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');

        $toolName = (string) ($card['tool_name'] ?? '');
        $riskLabel = (string) ($card['risk_label'] ?? 'Action (HITL Required)');
        $riskBadge = (string) ($card['risk_badge'] ?? 'bg-danger-lt text-danger');
        $token = (string) ($card['approval_token'] ?? '');
        $argsHash = (string) ($card['args_sha256'] ?? '');
        $canApprove = !empty($card['can_approve']);
        $params = is_array($card['parameters'] ?? null) ? $card['parameters'] : [];
        $paramsJson = json_encode($params, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) ?: '{}';

        $html = '<div class="card border-warning hive-hitl-card"'
            . ' data-hive-approval-card="1"'
            . ' data-tool-name="' . $esc($toolName) . '"'
            . ' data-approval-token="' . $esc($token) . '"'
            . ' data-args-sha256="' . $esc($argsHash) . '">';
        $html .= '<div class="card-header d-flex align-items-center justify-content-between">';
        $html .= '<div><i class="ti ti-shield-exclamation text-warning me-1" aria-hidden="true"></i><strong>Tool Approval Required:</strong> <code>' . $esc($toolName) . '</code></div>';
        $html .= '<span class="badge ' . $esc($riskBadge) . '">' . $esc($riskLabel) . '</span>';
        $html .= '</div>';
        $html .= '<div class="card-body">';
        if (!empty($card['summary'])) {
            $html .= '<p class="mb-2">' . $esc($card['summary']) . '</p>';
        }
        $html .= '<div class="small text-muted mb-1">Sanitized Parameters (bound to ApprovalToken):</div>';
        $html .= '<pre class="hive-code-block mb-2"><code>' . $esc($paramsJson) . '</code></pre>';
        $html .= '<div class="d-flex align-items-center gap-2 flex-wrap">';
        if ($canApprove) {
            $html .= '<button type="button" class="btn btn-sm btn-warning" data-hive-approve-btn="1"><i class="ti ti-check me-1" aria-hidden="true"></i>Approve &amp; Execute</button>';
        } else {
            $html .= '<span class="badge bg-secondary-lt text-secondary"><i class="ti ti-lock me-1" aria-hidden="true"></i>Requires HITL Approve Right</span>';
        }
        $html .= '<button type="button" class="btn btn-sm btn-outline-danger" data-hive-reject-btn="1"><i class="ti ti-x me-1" aria-hidden="true"></i>Reject</button>';
        $html .= '</div>';
        $html .= '</div>';
        $html .= '</div>';

        return $html;
    }

    /**
     * Recursively sort associative arrays by key for deterministic canonical JSON hashing.
     *
     * @param mixed $value
     * @return mixed
     */
    private static function sortRecursive(mixed $value): mixed
    {
        if (!is_array($value)) {
            return $value;
        }
        if (!array_is_list($value)) {
            ksort($value);
        }
        foreach ($value as $k => $v) {
            $value[$k] = self::sortRecursive($v);
        }
        return $value;
    }

    /**
     * Recursively redact secret strings inside tool parameters.
     *
     * @param array<string, mixed> $params
     * @param (callable(string): string)|null $documentalisteRedactor
     * @return array<string, mixed>
     */
    private static function sanitizeParameters(array $params, ?callable $documentalisteRedactor = null): array
    {
        $out = [];
        foreach ($params as $key => $value) {
            if (is_string($value)) {
                $out[$key] = MentionHook::redactText($value, $documentalisteRedactor);
            } elseif (is_array($value)) {
                $out[$key] = self::sanitizeParameters($value, $documentalisteRedactor);
            } else {
                $out[$key] = $value;
            }
        }
        return $out;
    }
}
