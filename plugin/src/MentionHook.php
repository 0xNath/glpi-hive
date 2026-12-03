<?php

/**
 * `@IA` mention detection and secret redaction hook for ticket followups.
 *
 * When `glpi-documentaliste` is installed, delegates to
 * `GlpiPlugin\Documentaliste\SensitiveContentDetector::redact()` before applying
 * built-in defense-in-depth redaction. Always fails open.
 *
 * @license GPL-3.0-or-later
 */

declare(strict_types=1);

namespace GlpiPlugin\Hive;

final class MentionHook
{
    /**
     * Return true iff `$text` contains a standalone `@IA` mention (case-insensitive),
     * ignoring HTML tags and email addresses like `user@ia.example.com`.
     */
    public static function containsMention(string $text): bool
    {
        $plain = self::toPlainText($text);
        return preg_match('/(?<![A-Za-z0-9._%+-])@ia\b/i', $plain) === 1;
    }

    /**
     * Strip HTML tags and normalize whitespace.
     */
    public static function toPlainText(string $text): string
    {
        $decoded = html_entity_decode(strip_tags($text), ENT_QUOTES | ENT_HTML5, 'UTF-8');
        $normalized = preg_replace('/[ \t]+/', ' ', $decoded);
        return trim($normalized ?? $decoded);
    }

    /**
     * Redact secrets via `glpi-documentaliste`'s `SensitiveContentDetector::redact()`
     * when installed (or an injected redactor in tests), followed by built-in fallback
     * redaction for common credential patterns.
     *
     * @param (callable(string): string)|null $documentalisteRedactor
     */
    public static function redactText(string $text, ?callable $documentalisteRedactor = null): string
    {
        $redacted = $text;

        if ($documentalisteRedactor !== null) {
            $redacted = (string) $documentalisteRedactor($redacted);
        } elseif (class_exists(\GlpiPlugin\Documentaliste\SensitiveContentDetector::class)) {
            try {
                $detector = new \GlpiPlugin\Documentaliste\SensitiveContentDetector();
                if (method_exists($detector, 'redact')) {
                    $redacted = (string) $detector->redact($redacted);
                }
            } catch (\Throwable $e) {
                error_log('[glpi-hive] documentaliste redact fallback: ' . $e->getMessage());
            }
        }

        return self::builtinRedact($redacted);
    }

    /**
     * Built-in fallback secret redaction for PEM keys, bearer tokens, API keys, and
     * inline password/secret assignments.
     */
    public static function builtinRedact(string $text): string
    {
        $patterns = [
            '/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----/s' => '[REDACTED:PRIVATE_KEY]',
            '/\b(Bearer)\s+[A-Za-z0-9._\-~+\/]+=*/i'                                         => '$1 [REDACTED:TOKEN]',
            '/\b(?:sk-|ghp_|gho_|github_pat_|dt0c01\.|AKIA|glpat-)[A-Za-z0-9._\-]{8,}\b/'     => '[REDACTED:TOKEN]',
            '/\b(password|passwd|pwd|secret|api_key|apikey|token|access_token|client_secret)\s*([=:])\s*([^\s"\',;]+)/i'
                                                                                             => '$1$2[REDACTED:SECRET]',
        ];

        $result = $text;
        foreach ($patterns as $regex => $replacement) {
            $updated = preg_replace($regex, $replacement, $result);
            if ($updated !== null) {
                $result = $updated;
            }
        }
        return $result;
    }

    /**
     * Extract and redact the user question from a followup containing `@IA`.
     *
     * @param (callable(string): string)|null $documentalisteRedactor
     */
    public static function extractPrompt(string $rawContent, ?callable $documentalisteRedactor = null): string
    {
        $plain = self::toPlainText($rawContent);
        $withoutMention = preg_replace('/(?<![A-Za-z0-9._%+-])@ia\b[:\s,-]*/i', '', $plain) ?? $plain;
        return trim(self::redactText($withoutMention, $documentalisteRedactor));
    }

    /**
     * Handle an `ITILFollowup` `item_add` event: detect `@IA`, redact secrets,
     * enforce GLPI caller scope, and enqueue a `ticket.mention` job (fail-open).
     *
     * @param mixed $item
     * @param array<string, mixed>|null $session
     * @param (callable(string): string)|null $documentalisteRedactor
     */
    public static function handleFollowup(
        mixed $item,
        ?JobQueue $queue = null,
        ?array $session = null,
        ?callable $documentalisteRedactor = null
    ): bool {
        try {
            $cfg = Config::all();
            if (empty($cfg['enable_ia_mention'])) {
                return false;
            }

            if (!is_object($item) || !isset($item->fields) || !is_array($item->fields)) {
                return false;
            }

            $fields = $item->fields;
            $itemtype = (string) ($fields['itemtype'] ?? 'Ticket');
            if ($itemtype !== 'Ticket') {
                return false;
            }

            $ticketId = (int) ($fields['items_id'] ?? 0);
            $followupId = (int) ($fields['id'] ?? 0);
            $authorId = (int) ($fields['users_id'] ?? 0);
            $content = (string) ($fields['content'] ?? '');
            $isPrivate = !empty($fields['is_private']);

            // Loop guard: never trigger on followups authored by the AI bot itself.
            $botUserId = (int) ($cfg['bot_user_id'] ?? 0);
            if ($botUserId > 0 && $authorId === $botUserId) {
                return false;
            }

            if ($ticketId <= 0 || !self::containsMention($content)) {
                return false;
            }

            $scope = Access::buildCallerScope($session);
            if ($scope['user_id'] <= 0 && $authorId > 0) {
                $scope['user_id'] = $authorId;
            }

            $prompt = self::extractPrompt($content, $documentalisteRedactor);
            $sensitivity = ($isPrivate && !empty($cfg['require_local_for_private']))
                ? 'restricted'
                : 'internal';

            $activeQueue = $queue ?? JobQueue::fromConfig();
            return $activeQueue->enqueue(
                'ticket.mention',
                $scope,
                [
                    'ticket_id'   => $ticketId,
                    'followup_id' => $followupId,
                    'is_private'  => $isPrivate,
                    'prompt'      => $prompt,
                ],
                $sensitivity,
                'default'
            );
        } catch (\Throwable $e) {
            error_log('[glpi-hive] MentionHook::handleFollowup failed open: ' . $e->getMessage());
            return false;
        }
    }
}
