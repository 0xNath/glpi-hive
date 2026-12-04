/**
 * glpi-hive Native GLPI Tabler AI Copilot client (v0.2.0).
 *
 * - Strict CSP compliant (external script only, zero inline eval/styles/handlers).
 * - Streaming SSE (EventSource) with graceful fallback to JSON polling.
 * - Clean Abort & Retry controls.
 * - Client-side pre-flight secret redaction indicator (mirrors server SecretRedactor).
 * - Verifiable ACL-filtered citation badges & explicit HITL ApprovalToken confirmation cards.
 *
 * @license GPL-3.0-or-later
 */
(function () {
  'use strict';

  var SECRET_PATTERNS = [
    /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    /\b(Bearer)\s+[A-Za-z0-9._\-~+/]+=*/gi,
    /\b(?:sk-|ghp_|gho_|github_pat_|dt0c01\.|AKIA|glpat-)[A-Za-z0-9._\-]{8,}\b/g,
    /\b(password|passwd|pwd|secret|api_key|apikey|token|access_token|client_secret)\s*([=:])\s*([^\s"',;]+)/gi
  ];

  var ACTION_PROMPTS = {
    summarize: 'Summarize this ticket thread: current status, timeline highlights, open questions, and next step.',
    reply_draft: 'Draft a clear, empathetic technician reply based on the ticket history and authorized documentation.',
    triage: 'Auto-triage this item: suggest ITIL category, urgency (1-5), impact (1-5), and target technician group.',
    dynatrace_correlate: 'Correlate active read-only Dynatrace problems and recent incident storms related to this item.',
    kb_draft: 'Generate a redacted Knowledge Base article draft (Symptoms, Root Cause, Resolution, Verification).'
  };

  function redactClientSecrets(text) {
    var result = String(text || '');
    var count = 0;

    result = result.replace(SECRET_PATTERNS[0], function () {
      count += 1;
      return '[REDACTED:PRIVATE_KEY]';
    });
    result = result.replace(SECRET_PATTERNS[1], function (_m, p1) {
      count += 1;
      return p1 + ' [REDACTED:TOKEN]';
    });
    result = result.replace(SECRET_PATTERNS[2], function () {
      count += 1;
      return '[REDACTED:TOKEN]';
    });
    result = result.replace(SECRET_PATTERNS[3], function (_m, p1, p2) {
      count += 1;
      return p1 + p2 + '[REDACTED:SECRET]';
    });

    return { text: result, redacted: count > 0, count: count };
  }

  function isSafeUrl(url) {
    if (typeof url !== 'string') {
      return false;
    }
    var trimmed = url.trim();
    if (trimmed === '') {
      return false;
    }
    if (trimmed.indexOf('/') === 0 && trimmed.indexOf('//') !== 0) {
      return true;
    }
    return /^https?:\/\//i.test(trimmed);
  }

  function initCopilotPanel(root) {
    var itemtype = root.getAttribute('data-itemtype') || 'Ticket';
    var itemsId = parseInt(root.getAttribute('data-items-id') || '0', 10) || 0;
    var askEndpoint = root.getAttribute('data-ask-endpoint') || '../ajax/ask.php';
    var streamEndpoint = root.getAttribute('data-stream-endpoint') || '';
    var approveEndpoint = root.getAttribute('data-approve-endpoint') || '../ajax/ask.php';
    var csrfToken = root.getAttribute('data-csrf-token') || '';
    var canApprove = root.getAttribute('data-can-approve') === '1';

    var statusEl = root.querySelector('[data-hive-status="1"]');
    var outputEl = root.querySelector('[data-hive-output="1"]');
    var redactionBadge = root.querySelector('[data-hive-redaction-badge="1"]');
    var redactionLabel = root.querySelector('[data-hive-redaction-label="1"]');
    var citationsWrap = root.querySelector('[data-hive-citations-wrap="1"]');
    var citationsEl = root.querySelector('[data-hive-citations="1"]');
    var approvalWrap = root.querySelector('[data-hive-approval-wrap="1"]');
    var formEl = root.querySelector('[data-hive-form="1"]');
    var inputEl = root.querySelector('[data-hive-input="1"]');
    var privateEl = root.querySelector('[data-hive-private="1"]');
    var sendBtn = root.querySelector('[data-hive-send="1"]');
    var abortBtn = root.querySelector('[data-hive-abort="1"]');
    var retryBtn = root.querySelector('[data-hive-retry="1"]');

    var activeEventSource = null;
    var activeAbortController = null;
    var activePollTimer = null;
    var lastRequest = null;

    function setStatus(label, badgeClass) {
      if (!statusEl) {
        return;
      }
      statusEl.textContent = label;
      statusEl.className = 'badge ' + (badgeClass || 'bg-secondary-lt text-secondary');
    }

    function setStreamingUi(isRunning) {
      if (sendBtn) {
        sendBtn.disabled = isRunning;
      }
      if (abortBtn) {
        abortBtn.classList.toggle('d-none', !isRunning);
      }
      if (retryBtn && isRunning) {
        retryBtn.classList.add('d-none');
      }
    }

    function showRedactionIndicator(count, sourceLabel) {
      if (!redactionBadge || !redactionLabel) {
        return;
      }
      redactionBadge.classList.remove('d-none');
      redactionBadge.className = 'badge bg-warning-lt text-warning';
      redactionLabel.textContent = count > 1
        ? count + ' secrets redacted (' + sourceLabel + ')'
        : 'Secrets redacted (' + sourceLabel + ')';
    }

    function stopActiveTransport() {
      if (activeEventSource) {
        activeEventSource.close();
        activeEventSource = null;
      }
      if (activeAbortController) {
        activeAbortController.abort();
        activeAbortController = null;
      }
      if (activePollTimer) {
        window.clearTimeout(activePollTimer);
        activePollTimer = null;
      }
      setStreamingUi(false);
    }

    function renderCitations(citations) {
      if (!citationsWrap || !citationsEl) {
        return;
      }
      while (citationsEl.firstChild) {
        citationsEl.removeChild(citationsEl.firstChild);
      }
      if (!Array.isArray(citations) || citations.length === 0) {
        citationsWrap.classList.add('d-none');
        return;
      }
      citationsWrap.classList.remove('d-none');
      citations.forEach(function (cit) {
        var safeUrl = isSafeUrl(cit.url) ? cit.url : '';
        var el = document.createElement(safeUrl ? 'a' : 'span');
        el.className = 'badge hive-citation-badge text-decoration-none';
        if (safeUrl) {
          el.setAttribute('href', safeUrl);
          el.setAttribute('target', '_blank');
          el.setAttribute('rel', 'noopener noreferrer');
        }
        var icon = document.createElement('i');
        icon.className = (cit.icon || 'ti ti-book') + ' me-1';
        icon.setAttribute('aria-hidden', 'true');
        el.appendChild(icon);

        var srcSpan = document.createElement('span');
        srcSpan.className = 'fw-medium';
        srcSpan.textContent = (cit.source_label || 'KB Article') + ': ';
        el.appendChild(srcSpan);

        el.appendChild(document.createTextNode(String(cit.title || 'Source') + ' '));

        var confBadge = document.createElement('span');
        confBadge.className = 'badge ms-1 ' + (cit.badge_class || 'bg-secondary-lt text-secondary');
        confBadge.textContent = String(cit.confidence_pct || 0) + '%';
        el.appendChild(confBadge);

        citationsEl.appendChild(el);
      });
    }

    function renderApprovalCard(card) {
      if (!approvalWrap) {
        return;
      }
      while (approvalWrap.firstChild) {
        approvalWrap.removeChild(approvalWrap.firstChild);
      }
      if (!card || !card.tool_name || !card.approval_token) {
        approvalWrap.classList.add('d-none');
        return;
      }
      approvalWrap.classList.remove('d-none');

      var wrapper = document.createElement('div');
      wrapper.className = 'card border-warning hive-hitl-card';
      wrapper.setAttribute('data-hive-approval-card', '1');
      wrapper.setAttribute('data-tool-name', String(card.tool_name));
      wrapper.setAttribute('data-approval-token', String(card.approval_token));

      var header = document.createElement('div');
      header.className = 'card-header d-flex align-items-center justify-content-between';
      var titleDiv = document.createElement('div');
      var warnIcon = document.createElement('i');
      warnIcon.className = 'ti ti-shield-exclamation text-warning me-1';
      warnIcon.setAttribute('aria-hidden', 'true');
      titleDiv.appendChild(warnIcon);
      var strong = document.createElement('strong');
      strong.textContent = 'Tool Approval Required: ';
      titleDiv.appendChild(strong);
      var code = document.createElement('code');
      code.textContent = String(card.tool_name);
      titleDiv.appendChild(code);
      header.appendChild(titleDiv);

      var riskBadge = document.createElement('span');
      riskBadge.className = 'badge ' + (card.risk_badge || 'bg-danger-lt text-danger');
      riskBadge.textContent = String(card.risk_label || 'Action (HITL Required)');
      header.appendChild(riskBadge);
      wrapper.appendChild(header);

      var body = document.createElement('div');
      body.className = 'card-body';
      if (card.summary) {
        var summaryP = document.createElement('p');
        summaryP.className = 'mb-2';
        summaryP.textContent = String(card.summary);
        body.appendChild(summaryP);
      }

      var pre = document.createElement('pre');
      pre.className = 'hive-code-block mb-2';
      var preCode = document.createElement('code');
      preCode.textContent = JSON.stringify(card.parameters || {}, null, 2);
      pre.appendChild(preCode);
      body.appendChild(pre);

      var actionsDiv = document.createElement('div');
      actionsDiv.className = 'd-flex align-items-center gap-2 flex-wrap';

      if (canApprove && card.can_approve !== false) {
        var approveBtn = document.createElement('button');
        approveBtn.type = 'button';
        approveBtn.className = 'btn btn-sm btn-warning';
        approveBtn.setAttribute('data-hive-approve-btn', '1');
        approveBtn.textContent = 'Approve & Execute';
        approveBtn.addEventListener('click', function () {
          submitApprovalDecision(card, 'approve', wrapper);
        });
        actionsDiv.appendChild(approveBtn);
      } else {
        var lockBadge = document.createElement('span');
        lockBadge.className = 'badge bg-secondary-lt text-secondary';
        lockBadge.textContent = 'Requires HITL Approve Right';
        actionsDiv.appendChild(lockBadge);
      }

      var rejectBtn = document.createElement('button');
      rejectBtn.type = 'button';
      rejectBtn.className = 'btn btn-sm btn-outline-danger';
      rejectBtn.setAttribute('data-hive-reject-btn', '1');
      rejectBtn.textContent = 'Reject';
      rejectBtn.addEventListener('click', function () {
        submitApprovalDecision(card, 'reject', wrapper);
      });
      actionsDiv.appendChild(rejectBtn);

      body.appendChild(actionsDiv);
      wrapper.appendChild(body);
      approvalWrap.appendChild(wrapper);
    }

    function submitApprovalDecision(card, decision, cardEl) {
      var body = new URLSearchParams();
      body.set('mode', 'approval');
      body.set('decision', decision);
      body.set('ticket_id', String(itemsId));
      body.set('tool_name', String(card.tool_name));
      body.set('approval_token', String(card.approval_token));
      if (csrfToken) {
        body.set('_glpi_csrf_token', csrfToken);
      }

      setStatus(decision === 'approve' ? 'Executing approved tool...' : 'Rejecting tool...', 'bg-warning-lt text-warning');

      fetch(approveEndpoint, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8' },
        body: body.toString()
      })
        .then(function (res) { return res.json(); })
        .then(function (data) {
          if (decision === 'reject') {
            setStatus('Tool rejected', 'bg-secondary-lt text-secondary');
            cardEl.classList.add('opacity-50');
          } else if (data && data.ok) {
            setStatus('Tool approved', 'bg-green-lt text-green');
          } else {
            setStatus('Approval failed (fail-open)', 'bg-danger-lt text-danger');
          }
        })
        .catch(function () {
          setStatus('Approval request failed', 'bg-danger-lt text-danger');
        });
    }

    function startPollingFallback(jobId, attempt) {
      if (!streamEndpoint || attempt > 20) {
        setStreamingUi(false);
        setStatus('Queued (#' + jobId.slice(0, 8) + ')', 'bg-azure-lt text-azure');
        return;
      }

      activeAbortController = new AbortController();
      var pollUrl = streamEndpoint + (streamEndpoint.indexOf('?') === -1 ? '?' : '&')
        + 'job_id=' + encodeURIComponent(jobId) + '&format=json';

      fetch(pollUrl, {
        credentials: 'same-origin',
        signal: activeAbortController.signal
      })
        .then(function (res) { return res.json(); })
        .then(function (data) {
          if (data && data.redacted) {
            showRedactionIndicator(data.redaction_count || 1, 'server');
          }
          if (data && typeof data.content === 'string' && outputEl) {
            outputEl.textContent = data.content;
          }
          if (data && Array.isArray(data.citations)) {
            renderCitations(data.citations);
          }
          if (data && data.pending_approval) {
            renderApprovalCard(data.pending_approval);
          }
          if (data && data.done) {
            stopActiveTransport();
            setStatus('Completed', 'bg-green-lt text-green');
            return;
          }
          activePollTimer = window.setTimeout(function () {
            startPollingFallback(jobId, attempt + 1);
          }, 1200);
        })
        .catch(function (err) {
          if (err && err.name === 'AbortError') {
            return;
          }
          stopActiveTransport();
          setStatus('Disconnected', 'bg-warning-lt text-warning');
          if (retryBtn) {
            retryBtn.classList.remove('d-none');
          }
        });
    }

    function startStream(jobId) {
      if (!streamEndpoint) {
        setStreamingUi(false);
        setStatus('Queued (#' + jobId.slice(0, 8) + ')', 'bg-azure-lt text-azure');
        if (outputEl) {
          outputEl.textContent = 'Job ' + jobId + ' enqueued for Hive AI server. Results will appear as soon as the worker responds.';
        }
        return;
      }

      if (typeof window.EventSource === 'undefined') {
        startPollingFallback(jobId, 0);
        return;
      }

      var url = streamEndpoint + (streamEndpoint.indexOf('?') === -1 ? '?' : '&')
        + 'job_id=' + encodeURIComponent(jobId);
      activeEventSource = new window.EventSource(url, { withCredentials: true });
      setStatus('Streaming...', 'bg-primary-lt text-primary');
      if (outputEl) {
        outputEl.textContent = '';
      }

      activeEventSource.addEventListener('token', function (ev) {
        if (outputEl) {
          outputEl.textContent += ev.data;
        }
      });

      activeEventSource.addEventListener('meta', function (ev) {
        try {
          var meta = JSON.parse(ev.data);
          if (meta.redacted) {
            showRedactionIndicator(meta.redaction_count || 1, 'server');
          }
          if (Array.isArray(meta.citations)) {
            renderCitations(meta.citations);
          }
          if (meta.pending_approval) {
            renderApprovalCard(meta.pending_approval);
          }
        } catch (_e) {
          // Ignore malformed metadata frame.
        }
      });

      activeEventSource.addEventListener('done', function () {
        stopActiveTransport();
        setStatus('Completed', 'bg-green-lt text-green');
      });

      activeEventSource.onerror = function () {
        if (activeEventSource) {
          activeEventSource.close();
          activeEventSource = null;
        }
        setStatus('Switching to polling...', 'bg-yellow-lt text-yellow');
        startPollingFallback(jobId, 0);
      };
    }

    function sendPrompt(rawPrompt, mode, templateId) {
      var trimmed = String(rawPrompt || '').trim();
      if (!trimmed) {
        return;
      }

      stopActiveTransport();
      lastRequest = { prompt: trimmed, mode: mode || 'copilot', templateId: templateId || '' };

      var clientCheck = redactClientSecrets(trimmed);
      if (clientCheck.redacted) {
        showRedactionIndicator(clientCheck.count, 'client');
      }

      setStreamingUi(true);
      setStatus('Enqueueing...', 'bg-primary-lt text-primary');

      var payload = new URLSearchParams();
      payload.set('ticket_id', String(itemsId));
      payload.set('itemtype', itemtype);
      payload.set('mode', mode || 'copilot');
      payload.set('prompt', clientCheck.text);
      payload.set('is_private', privateEl && privateEl.checked ? '1' : '0');
      if (templateId) {
        payload.set('template_id', templateId);
      }
      if (csrfToken) {
        payload.set('_glpi_csrf_token', csrfToken);
      }

      activeAbortController = new AbortController();
      fetch(askEndpoint, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8' },
        body: payload.toString(),
        signal: activeAbortController.signal
      })
        .then(function (res) { return res.json(); })
        .then(function (data) {
          if (!data || !data.ok) {
            stopActiveTransport();
            setStatus((data && data.error) ? data.error : 'Unavailable', 'bg-danger-lt text-danger');
            if (retryBtn) {
              retryBtn.classList.remove('d-none');
            }
            return;
          }
          if (data.redacted) {
            showRedactionIndicator(data.redaction_count || 1, 'server');
          }
          startStream(String(data.job_id || ''));
        })
        .catch(function (err) {
          if (err && err.name === 'AbortError') {
            setStatus('Aborted', 'bg-secondary-lt text-secondary');
            return;
          }
          stopActiveTransport();
          setStatus('AI service unavailable', 'bg-danger-lt text-danger');
          if (retryBtn) {
            retryBtn.classList.remove('d-none');
          }
        });
    }

    // Wire quick-action buttons
    var actionBtns = root.querySelectorAll('[data-hive-action]');
    actionBtns.forEach(function (btn) {
      btn.addEventListener('click', function () {
        var actionId = btn.getAttribute('data-hive-action') || '';
        var mode = btn.getAttribute('data-hive-mode') || 'copilot';
        var templateId = btn.getAttribute('data-hive-template') || '';
        var promptText = ACTION_PROMPTS[actionId] || btn.textContent || '';
        sendPrompt(promptText, mode, templateId);
      });
    });

    // Wire server-rendered HITL approval buttons if present on initial load
    var initialApprovalCard = root.querySelector('[data-hive-approval-card="1"]');
    if (initialApprovalCard) {
      var initialCardData = {
        tool_name: initialApprovalCard.getAttribute('data-tool-name') || '',
        approval_token: initialApprovalCard.getAttribute('data-approval-token') || ''
      };
      var initApprove = initialApprovalCard.querySelector('[data-hive-approve-btn="1"]');
      var initReject = initialApprovalCard.querySelector('[data-hive-reject-btn="1"]');
      if (initApprove) {
        initApprove.addEventListener('click', function () {
          submitApprovalDecision(initialCardData, 'approve', initialApprovalCard);
        });
      }
      if (initReject) {
        initReject.addEventListener('click', function () {
          submitApprovalDecision(initialCardData, 'reject', initialApprovalCard);
        });
      }
    }

    if (formEl) {
      formEl.addEventListener('submit', function (ev) {
        ev.preventDefault();
        if (!inputEl) {
          return;
        }
        var value = inputEl.value;
        inputEl.value = '';
        sendPrompt(value, 'copilot', '');
      });
    }

    if (abortBtn) {
      abortBtn.addEventListener('click', function () {
        stopActiveTransport();
        setStatus('Aborted', 'bg-secondary-lt text-secondary');
        if (retryBtn && lastRequest) {
          retryBtn.classList.remove('d-none');
        }
      });
    }

    if (retryBtn) {
      retryBtn.addEventListener('click', function () {
        if (lastRequest) {
          sendPrompt(lastRequest.prompt, lastRequest.mode, lastRequest.templateId);
        }
      });
    }
  }

  function boot() {
    var panels = document.querySelectorAll('[data-hive-copilot="1"]');
    panels.forEach(initCopilotPanel);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }
})();
