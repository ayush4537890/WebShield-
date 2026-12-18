/* WebShield v2.0 — Progressive Live SSE & Single-Request Streaming Console */

(function () {
  'use strict';

  if (typeof window.fetch !== 'function') {
    return;
  }

  const scanForm = document.getElementById('scan-form');
  const targetInput = document.getElementById('target-url-input');
  const authCheckbox = document.getElementById('authorized-checkbox');
  const submitBtn = document.getElementById('run-audit-btn');
  const feedbackEl = document.getElementById('form-feedback');

  const liveConsole = document.getElementById('live-console');
  const statusTag = document.getElementById('live-status-tag');
  const targetDisplay = document.getElementById('live-target-display');
  const counterEl = document.getElementById('live-counter');
  const logPane = document.getElementById('live-log-pane');
  const jumpLatestBtn = document.getElementById('jump-latest-btn');
  const liveAnnouncer = document.getElementById('live-announcer');
  const statusBanner = document.getElementById('live-status-banner');
  const statusBannerText = document.getElementById('live-status-banner-text');
  const statusBannerAction = document.getElementById('live-status-banner-action');
  const holdBtn = document.getElementById('live-hold-btn');

  if (!scanForm || !targetInput || !authCheckbox || !liveConsole || !logPane) {
    return;
  }

  const isServerless = scanForm.dataset.serverless === '1';
  const canStreamFetch =
    typeof window.ReadableStream === 'function' && typeof window.TextDecoder === 'function';

  if (isServerless && !canStreamFetch) {
    return;
  }
  if (!isServerless && typeof window.EventSource !== 'function') {
    return;
  }

  scanForm.dataset.liveEnhanced = '1';

  const MAX_LOG_LINES = 500;
  const STATE_LABELS = {
    pending: '[..]',
    running: '[~~]',
    PASS: '[ok]',
    WARN: '[!!]',
    FAIL: '[xx]',
    INFO: '[ii]',
    ERROR: '[er]',
  };

  let activeSource = null;
  let elapsedTimer = null;
  let startedAtMs = 0;
  let completedCount = 0;
  let totalCount = 7;
  let requestsUsed = 0;
  let userScrolledUp = false;
  let terminalReached = false;
  let holdOnConsole = false;

  if (holdBtn) {
    holdBtn.addEventListener('click', function () {
      holdOnConsole = !holdOnConsole;
      holdBtn.classList.toggle('is-active', holdOnConsole);
      holdBtn.textContent = holdOnConsole ? '[pinned: stay here]' : '[pin console]';
      holdBtn.setAttribute('aria-pressed', holdOnConsole ? 'true' : 'false');
    });
  }

  function setFeedback(msg) {
    if (feedbackEl) {
      feedbackEl.textContent = msg || '';
    }
  }

  const protocolPill = document.getElementById('protocol-status-pill');
  const heroSplit = document.querySelector('.hero-scan-section') || document.querySelector('.hero-split');
  const urlInputWrap = document.getElementById('url-input-wrap');
  const heroVisualFrame = document.getElementById('hero-visual-frame');
  const heroReticle = document.getElementById('hero-reticle');
  const heroReticleHost = document.getElementById('hero-reticle-host');

  function updateProtocolIndicator() {
    if (!targetInput) {
      return;
    }
    const val = targetInput.value.trim();
    const lowered = val.toLowerCase();
    targetInput.classList.remove('url-input--https', 'url-input--http');
    if (urlInputWrap) {
      urlInputWrap.classList.remove('url-input-wrap--https', 'url-input-wrap--http');
    }

    if (!protocolPill) {
      return;
    }
    if (lowered.startsWith('https://') && val.length > 8) {
      protocolPill.hidden = false;
      protocolPill.textContent = '[HTTPS LOCKED]';
      protocolPill.className = 'protocol-pill protocol-pill--https';
      targetInput.classList.add('url-input--https');
      if (urlInputWrap) {
        urlInputWrap.classList.add('url-input-wrap--https');
      }
    } else if (lowered.startsWith('http://') && val.length > 7) {
      protocolPill.hidden = false;
      protocolPill.textContent = '[HTTP · CHECKS REDIRECT]';
      protocolPill.className = 'protocol-pill protocol-pill--http';
      targetInput.classList.add('url-input--http');
      if (urlInputWrap) {
        urlInputWrap.classList.add('url-input-wrap--http');
      }
    } else {
      protocolPill.hidden = true;
      protocolPill.textContent = '';
      protocolPill.className = 'protocol-pill';
    }
  }

  function setScanningVisualState(active, urlStr) {
    if (heroSplit) {
      heroSplit.classList.toggle('is-scanning', !!active);
    }
    if (heroVisualFrame) {
      heroVisualFrame.classList.toggle('is-scanning', !!active);
    }
    if (liveConsole) {
      liveConsole.classList.toggle('is-active-scan', !!active);
    }
    if (heroReticle) {
      heroReticle.hidden = !active;
      if (active && heroReticleHost) {
        let label = 'TARGET LOCKED';
        try {
          if (urlStr) {
            label = 'LOCKED: ' + (new window.URL(urlStr).hostname || urlStr).slice(0, 28);
          }
        } catch (_) {}
        heroReticleHost.textContent = label;
      }
    }
  }

  if (targetInput) {
    targetInput.addEventListener('input', updateProtocolIndicator);
    targetInput.addEventListener('focus', function () {
      if (heroVisualFrame) {
        heroVisualFrame.classList.add('is-aiming');
      }
      updateProtocolIndicator();
    });
    targetInput.addEventListener('blur', function () {
      if (heroVisualFrame) {
        heroVisualFrame.classList.remove('is-aiming');
      }
    });
    updateProtocolIndicator();
  }

  function setBtnLabel(text, loading) {
    if (!submitBtn) return;
    submitBtn.classList.toggle('is-loading', !!loading);
    const lbl = submitBtn.querySelector('.btn-label');
    if (lbl) {
      lbl.textContent = text;
    } else {
      submitBtn.textContent = text;
    }
  }

  function resetSubmitButton() {
    if (submitBtn) {
      submitBtn.disabled = false;
      setBtnLabel('run security audit', false);
    }
  }

  function formatElapsed(ms) {
    const totalTenths = Math.max(0, Math.floor(ms / 100));
    const tenths = totalTenths % 10;
    const totalSecs = Math.floor(totalTenths / 10);
    const secs = totalSecs % 60;
    const mins = Math.floor(totalSecs / 60);
    const mm = String(mins).padStart(2, '0');
    const ss = String(secs).padStart(2, '0');
    return mm + ':' + ss + '.' + tenths;
  }

  function updateCounter() {
    if (!counterEl) {
      return;
    }
    const pct = totalCount > 0 ? Math.round((completedCount / totalCount) * 100) : 0;
    const elapsedStr = startedAtMs ? formatElapsed(Date.now() - startedAtMs) : '00:00.0';
    counterEl.textContent =
      completedCount + '/' + totalCount + ' checks · ' + pct + '% · requests ' +
      requestsUsed + '/20 · ' + elapsedStr;

    const budgetLabel = document.getElementById('live-budget-label');
    const budgetFill = document.getElementById('live-budget-fill');
    if (budgetLabel) {
      budgetLabel.textContent = requestsUsed + ' / 20 requests';
    }
    if (budgetFill) {
      const capPct = Math.min(100, Math.round((requestsUsed / 20) * 100));
      budgetFill.style.width = capPct + '%';
    }
  }

  function updateSegment(moduleId, stateKey, cssModifier) {
    const seg = liveConsole.querySelector('[data-segment="' + moduleId + '"]');
    if (seg) {
      seg.className = 'segment-item' + (cssModifier ? ' segment-item--' + cssModifier : '');
      const stateEl = seg.querySelector('.segment-item__state');
      if (stateEl) {
        stateEl.textContent = STATE_LABELS[stateKey] || '[..]';
      }
    }
    const pipeNode = liveConsole.querySelector('[data-pipeline="' + moduleId + '"]');
    if (pipeNode) {
      pipeNode.className = 'pipeline-node' + (cssModifier ? ' pipeline-node--' + cssModifier : '');
    }
  }

  function resetConsole(targetUrl) {
    if (activeSource) {
      activeSource.close();
      activeSource = null;
    }
    if (elapsedTimer) {
      window.clearInterval(elapsedTimer);
      elapsedTimer = null;
    }
    terminalReached = false;
    userScrolledUp = false;
    holdOnConsole = false;
    completedCount = 0;
    totalCount = 7;
    requestsUsed = 0;
    startedAtMs = Date.now();

    liveConsole.hidden = false;
    if (holdBtn) {
      holdBtn.hidden = false;
      holdBtn.classList.remove('is-active');
      holdBtn.textContent = '[pin console]';
      holdBtn.setAttribute('aria-pressed', 'false');
    }
    if (typeof liveConsole.scrollIntoView === 'function') {
      liveConsole.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }
    if (statusTag) {
      statusTag.textContent = '[RUNNING]';
      statusTag.className = 'pill-tag pill-tag--warn';
    }
    if (targetDisplay) {
      targetDisplay.textContent = '> target: ' + targetUrl;
    }
    if (statusBanner) {
      statusBanner.hidden = true;
      statusBanner.className = 'live-status-banner';
    }
    if (jumpLatestBtn) {
      jumpLatestBtn.hidden = true;
    }
    logPane.textContent = '';

    const segments = liveConsole.querySelectorAll('[data-segment]');
    segments.forEach(function (seg) {
      const modId = seg.getAttribute('data-segment');
      updateSegment(modId, 'pending', '');
    });

    updateCounter();
    elapsedTimer = window.setInterval(updateCounter, 100);
  }

  function appendLog(level, message) {
    const line = document.createElement('div');
    line.className = 'live-log__line';

    const tsSpan = document.createElement('span');
    tsSpan.className = 'live-log__ts';
    tsSpan.textContent = '[' + formatElapsed(Date.now() - startedAtMs) + ']';

    const lvlSpan = document.createElement('span');
    const normLevel = level === 'warn' || level === 'error' ? level : 'info';
    lvlSpan.className = 'live-log__lvl live-log__lvl--' + normLevel;
    lvlSpan.textContent = normLevel === 'error' ? 'ERR' : normLevel.toUpperCase();

    const msgSpan = document.createElement('span');
    msgSpan.textContent = '> ' + message;

    line.appendChild(tsSpan);
    line.appendChild(lvlSpan);
    line.appendChild(msgSpan);
    logPane.appendChild(line);

    while (logPane.children.length > MAX_LOG_LINES) {
      logPane.removeChild(logPane.firstElementChild);
    }

    if (!userScrolledUp) {
      logPane.scrollTop = logPane.scrollHeight;
    }
  }

  logPane.addEventListener('scroll', function () {
    const distanceFromBottom = logPane.scrollHeight - logPane.scrollTop - logPane.clientHeight;
    userScrolledUp = distanceFromBottom > 24;
    if (jumpLatestBtn) {
      jumpLatestBtn.hidden = !userScrolledUp;
    }
  });

  if (jumpLatestBtn) {
    jumpLatestBtn.addEventListener('click', function () {
      userScrolledUp = false;
      logPane.scrollTop = logPane.scrollHeight;
      jumpLatestBtn.hidden = true;
    });
  }

  function stopTimersAndSource() {
    if (activeSource) {
      activeSource.close();
      activeSource = null;
    }
    if (elapsedTimer) {
      window.clearInterval(elapsedTimer);
      elapsedTimer = null;
    }
  }

  function showBannerError(message, actionLabel, onClickFn, hrefUrl) {
    if (!statusBanner || !statusBannerText || !statusBannerAction) {
      return;
    }
    statusBanner.hidden = false;
    statusBanner.className = 'live-status-banner live-status-banner--error';
    statusBannerText.textContent = message;
    statusBannerAction.textContent = '';

    if (hrefUrl) {
      const link = document.createElement('a');
      link.className = 'btn btn--secondary';
      link.href = hrefUrl;
      link.textContent = actionLabel;
      statusBannerAction.appendChild(link);
    } else if (onClickFn) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'btn btn--secondary';
      btn.textContent = actionLabel;
      btn.addEventListener('click', onClickFn);
      statusBannerAction.appendChild(btn);
    }
  }

  function handleConnectionDrop() {
    setScanningVisualState(false, '');
    stopTimersAndSource();
    resetSubmitButton();
    if (statusTag) {
      statusTag.textContent = '[FAILED]';
      statusTag.className = 'pill-tag pill-tag--fail';
    }
    appendLog('warn', 'connection lost before stream completed; check history for saved scan.');
    showBannerError(
      '> connection lost — the scan may still finish and save.',
      'view history',
      null,
      '/history'
    );
  }

  function handleLiveEvent(eventName, data) {
    if (!data || eventName === 'ping') {
      return;
    }

    if (eventName === 'scan_started') {
      if (Array.isArray(data.modules) && data.modules.length > 0) {
        totalCount = data.modules.length;
      }
      appendLog('info', 'audit session started for ' + (data.target_url || 'target'));
      updateCounter();
      return;
    }

    if (eventName === 'module_started') {
      updateSegment(data.module_id, 'running', 'running');
      appendLog('info', 'starting check ' + data.index + '/' + data.total + ': ' + data.module_name);
      return;
    }

    if (eventName === 'log') {
      appendLog(data.level || 'info', data.message || '');
      return;
    }

    if (eventName === 'module_finished') {
      completedCount = Math.max(completedCount, Number(data.index || 0));
      requestsUsed = Number(data.requests_used || requestsUsed);
      const status = String(data.status || 'INFO').toUpperCase();
      updateSegment(data.module_id, status, status.toLowerCase());
      updateCounter();

      if (liveAnnouncer) {
        liveAnnouncer.textContent =
          'Check ' + data.index + ' of ' + data.total + ' finished: ' +
          data.module_id.replace(/_/g, ' ') + ', ' + status.toLowerCase();
      }
      return;
    }

    if (eventName === 'scan_finished') {
      terminalReached = true;
      setScanningVisualState(false, '');
      requestsUsed = Number(data.requests_used || requestsUsed);
      stopTimersAndSource();
      updateCounter();

      if (statusTag) {
        statusTag.textContent = '[DONE]';
        statusTag.className = 'pill-tag pill-tag--pass';
      }

      const msg =
        '> done: grade ' + data.grade + ' (' + data.score + '/100) - opening results...';
      appendLog('info', msg.slice(2));

      if (statusBanner && statusBannerText && statusBannerAction) {
        statusBanner.hidden = false;
        statusBanner.className = 'live-status-banner';
        statusBannerText.textContent = msg;
        statusBannerAction.textContent = '';

        const gradePill = document.createElement('span');
        const g = String(data.grade || 'F').toUpperCase();
        gradePill.className = 'live-grade-chip pill-tag ' + (g === 'A' || g === 'B' ? 'pill-tag--pass' : g === 'C' || g === 'D' ? 'pill-tag--warn' : 'pill-tag--fail');
        gradePill.textContent = 'GRADE ' + g + ' · ' + data.score + '/100';
        statusBannerAction.appendChild(gradePill);

        const openLink = document.createElement('a');
        openLink.className = 'btn btn--primary';
        openLink.href = data.result_url;
        openLink.textContent = 'open results now';
        statusBannerAction.appendChild(openLink);
      }

      const reduceMotion =
        window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
      if (holdOnConsole) {
        appendLog('info', 'terminal pinned — click "open results now" when ready to inspect full report.');
      } else if (reduceMotion) {
        window.location.assign(data.result_url);
      } else {
        window.setTimeout(function () {
          if (!holdOnConsole) {
            window.location.assign(data.result_url);
          }
        }, 1400);
      }
      return;
    }

    if (eventName === 'scan_error') {
      terminalReached = true;
      setScanningVisualState(false, '');
      stopTimersAndSource();
      resetSubmitButton();

      if (statusTag) {
        statusTag.textContent = '[FAILED]';
        statusTag.className = 'pill-tag pill-tag--fail';
      }

      const errText = data.message || 'Audit could not be completed.';
      appendLog('error', errText);
      showBannerError('> error: ' + errText, 'try again', function () {
        liveConsole.hidden = true;
        targetInput.focus();
      });
    }
  }

  function connectStream(streamUrl) {
    const source = new window.EventSource(streamUrl);
    activeSource = source;

    [
      'scan_started',
      'module_started',
      'log',
      'module_finished',
      'scan_finished',
      'scan_error',
    ].forEach(function (evName) {
      source.addEventListener(evName, function (evt) {
        handleLiveEvent(evName, JSON.parse(evt.data));
      });
    });

    source.onerror = function () {
      if (terminalReached) {
        return;
      }
      if (source.readyState === window.EventSource.CONNECTING) {
        return;
      }
      if (source.readyState === window.EventSource.CLOSED) {
        handleConnectionDrop();
      }
    };
  }

  function runSingleRequestStream(rawUrl) {
    resetConsole(rawUrl);
    appendLog('info', 'connecting to WebShield live audit stream...');
    if (submitBtn) {
      setBtnLabel('running live checks...', true);
    }

    window
      .fetch('/scan/stream', {
        method: 'POST',
        body: new window.FormData(scanForm),
      })
      .then(function (resp) {
        if (!resp.ok) {
          return resp
            .json()
            .catch(function () {
              return { error: 'Audit request rejected (HTTP ' + resp.status + ').' };
            })
            .then(function (errBody) {
              stopTimersAndSource();
              liveConsole.hidden = true;
              resetSubmitButton();
              setFeedback('> error: ' + ((errBody && errBody.error) || 'unable to start scan.'));
            });
        }

        if (!resp.body || typeof resp.body.getReader !== 'function') {
          handleConnectionDrop();
          return null;
        }

        const reader = resp.body.getReader();
        const decoder = new window.TextDecoder();
        let buffer = '';

        function pump() {
          return reader.read().then(function (chunk) {
            if (chunk.value) {
              buffer += decoder.decode(chunk.value, { stream: !chunk.done });
              const lines = buffer.split('\n');
              buffer = lines.pop() || '';
              lines.forEach(function (line) {
                const trimmed = line.trim();
                if (!trimmed) {
                  return;
                }
                try {
                  const parsed = JSON.parse(trimmed);
                  handleLiveEvent(parsed.event, parsed.data);
                } catch (_) {
                  // Ignore partial or malformed keepalive lines
                }
              });
            }

            if (chunk.done) {
              const tail = buffer.trim();
              if (tail) {
                try {
                  const parsedTail = JSON.parse(tail);
                  handleLiveEvent(parsedTail.event, parsedTail.data);
                } catch (_) {
                  // Ignore trailing noise
                }
              }
              if (!terminalReached) {
                handleConnectionDrop();
              }
              return null;
            }

            return pump();
          });
        }

        return pump();
      })
      .catch(function () {
        if (!terminalReached) {
          handleConnectionDrop();
        }
      });
  }

  scanForm.addEventListener('submit', function (event) {
    event.preventDefault();

    const rawUrl = targetInput.value.trim();
    if (!rawUrl) {
      setFeedback('> error: please enter an http:// or https:// target URL.');
      targetInput.focus();
      return;
    }
    if (!/^https?:\/\//i.test(rawUrl)) {
      setFeedback('> error: URL must begin with http:// or https://.');
      targetInput.focus();
      return;
    }
    if (!authCheckbox.checked) {
      setFeedback('> error: confirm authorization checkbox before running an audit.');
      authCheckbox.focus();
      return;
    }

    setFeedback('');
    updateProtocolIndicator();
    setScanningVisualState(true, rawUrl);
    if (submitBtn) {
      submitBtn.disabled = true;
      setBtnLabel('starting live audit...', true);
    }

    if (isServerless) {
      runSingleRequestStream(rawUrl);
      return;
    }

    window
      .fetch('/scan/start', {
        method: 'POST',
        body: new window.FormData(scanForm),
      })
      .then(function (resp) {
        return resp.json().then(function (body) {
          return { status: resp.status, body: body };
        });
      })
      .then(function (res) {
        if (!res.body || !res.body.ok) {
          setScanningVisualState(false, '');
          resetSubmitButton();
          setFeedback('> error: ' + ((res.body && res.body.error) || 'unable to start scan.'));
          return;
        }
        if (submitBtn) {
          setBtnLabel('running live checks...', true);
        }
        resetConsole(rawUrl);
        connectStream(res.body.stream_url);
      })
      .catch(function () {
        setScanningVisualState(false, '');
        resetSubmitButton();
        setFeedback('> error: network error starting audit stream.');
      });
  });
})();
