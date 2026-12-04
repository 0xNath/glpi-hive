<?php

/**
 * Administrator configuration page for glpi-hive (Hooks::CONFIG_PAGE).
 *
 * Secrets (valkey_password) are encrypted at rest by GLPI via Hooks::SECURED_CONFIGS
 * and never echoed back into the HTML form.
 *
 * @license GPL-3.0-or-later
 */

declare(strict_types=1);

use GlpiPlugin\Hive\Config;

if (is_file(__DIR__ . '/../../../inc/includes.php')) {
    require_once __DIR__ . '/../../../inc/includes.php';
}

\Session::checkRight('config', \UPDATE);

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['update'])) {
    if ((!defined('GLPI_VERSION') || version_compare((string) GLPI_VERSION, '12.0.0', '<')) && method_exists(\Session::class, 'checkCSRF')) {
        \Session::checkCSRF($_POST);
    }
    Config::save($_POST);
    \Session::addMessageAfterRedirect('Hive configuration updated.', false, \INFO);
    \Html::back();
}

$cfg = Config::all();
$esc = static fn (mixed $v): string => htmlspecialchars((string) $v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');

\Html::header('Hive AI Configuration', $_SERVER['PHP_SELF'] ?? '', 'config', 'plugins');
?>
<div class="container-fluid">
    <form method="post" action="<?= $esc($_SERVER['PHP_SELF'] ?? '') ?>">
        <div class="card">
            <div class="card-header">
                <h3>glpi-hive Configuration</h3>
            </div>
            <div class="card-body">
                <div class="mb-3">
                    <label class="form-label" for="hive_valkey_dsn">Valkey DSN</label>
                    <input id="hive_valkey_dsn" class="form-control" type="text" name="valkey_dsn" value="<?= $esc($cfg['valkey_dsn']) ?>">
                </div>
                <div class="mb-3">
                    <label class="form-label" for="hive_valkey_db">Valkey DB (0-15)</label>
                    <input id="hive_valkey_db" class="form-control" type="number" min="0" max="15" name="valkey_db" value="<?= $esc($cfg['valkey_db']) ?>">
                </div>
                <div class="mb-3">
                    <label class="form-label" for="hive_valkey_username">Valkey ACL Username (rt-ai)</label>
                    <input id="hive_valkey_username" class="form-control" type="text" name="valkey_username" value="<?= $esc($cfg['valkey_username']) ?>">
                </div>
                <div class="mb-3">
                    <label class="form-label" for="hive_valkey_password">Valkey ACL Password (leave empty to keep current)</label>
                    <input id="hive_valkey_password" class="form-control" type="password" name="valkey_password" value="" autocomplete="new-password">
                </div>
                <div class="mb-3">
                    <label class="form-label" for="hive_queue_key">Queue Key (must start with ai:)</label>
                    <input id="hive_queue_key" class="form-control" type="text" name="queue_key" value="<?= $esc($cfg['queue_key']) ?>">
                </div>
                <div class="mb-3">
                    <label class="form-label" for="hive_queue_timeout_ms">Queue Timeout (ms)</label>
                    <input id="hive_queue_timeout_ms" class="form-control" type="number" min="50" max="5000" name="queue_timeout_ms" value="<?= $esc($cfg['queue_timeout_ms']) ?>">
                </div>
                <div class="mb-3">
                    <label class="form-label" for="hive_bot_user_id">AI Bot User ID (loop guard)</label>
                    <input id="hive_bot_user_id" class="form-control" type="number" min="0" name="bot_user_id" value="<?= $esc($cfg['bot_user_id']) ?>">
                </div>
                <div class="mb-3">
                    <label class="form-label" for="hive_default_chat_profile">Default LLM Profile</label>
                    <input id="hive_default_chat_profile" class="form-control" type="text" name="default_chat_profile" value="<?= $esc($cfg['default_chat_profile']) ?>">
                </div>
                <div class="form-check mb-2">
                    <input type="hidden" name="enable_ia_mention" value="0">
                    <input id="hive_enable_ia_mention" class="form-check-input" type="checkbox" name="enable_ia_mention" value="1" <?= !empty($cfg['enable_ia_mention']) ? 'checked' : '' ?>>
                    <label class="form-check-label" for="hive_enable_ia_mention">Enable @IA private followup mode</label>
                </div>
                <div class="form-check mb-2">
                    <input type="hidden" name="enable_shared_draft" value="0">
                    <input id="hive_enable_shared_draft" class="form-check-input" type="checkbox" name="enable_shared_draft" value="1" <?= !empty($cfg['enable_shared_draft']) ? 'checked' : '' ?>>
                    <label class="form-check-label" for="hive_enable_shared_draft">Enable glpi-realtime shared draft streaming</label>
                </div>
                <div class="form-check mb-2">
                    <input type="hidden" name="enable_copilot_panel" value="0">
                    <input id="hive_enable_copilot_panel" class="form-check-input" type="checkbox" name="enable_copilot_panel" value="1" <?= !empty($cfg['enable_copilot_panel']) ? 'checked' : '' ?>>
                    <label class="form-check-label" for="hive_enable_copilot_panel">Enable copilot side panel</label>
                </div>
                <div class="form-check mb-2">
                    <input type="hidden" name="require_local_for_private" value="0">
                    <input id="hive_require_local_for_private" class="form-check-input" type="checkbox" name="require_local_for_private" value="1" <?= !empty($cfg['require_local_for_private']) ? 'checked' : '' ?>>
                    <label class="form-check-label" for="hive_require_local_for_private">Force local LLM for private/restricted tickets</label>
                </div>
            </div>
            <div class="card-footer">
                <?php if (defined('GLPI_VERSION') && version_compare((string) GLPI_VERSION, '12.0.0', '<') && method_exists(\Session::class, 'getNewCSRFToken')) : ?>
                    <input type="hidden" name="_glpi_csrf_token" value="<?= $esc(\Session::getNewCSRFToken()) ?>">
                <?php endif; ?>
                <button type="submit" name="update" value="1" class="btn btn-primary">Save</button>
            </div>
        </div>
    </form>
</div>
<?php
\Html::footer();
