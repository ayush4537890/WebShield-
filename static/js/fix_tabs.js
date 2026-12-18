/* WebShield v2.0 — Results Progressive UI, Card Mode Tabs, Stack Sync & Clipboard Copy */

(function () {
  'use strict';

  const STORAGE_KEY = 'webshield_preferred_stack';
  const resultsPage = document.querySelector('.results-page');
  const controlsBar = document.getElementById('results-controls');
  const globalStackTip = document.getElementById('global-stack-tip');
  const globalStackBtns = document.querySelectorAll('[data-global-stack]');
  const filterBtns = document.querySelectorAll('[data-filter-mode]');
  const packNodes = document.querySelectorAll('[data-fix-pack]');
  const liveRegion = document.getElementById('copy-live-region');

  let stackGuides = {};
  if (globalStackTip) {
    try {
      stackGuides = JSON.parse(globalStackTip.getAttribute('data-stack-guides') || '{}');
    } catch (_) {
      stackGuides = {};
    }
  }

  function announce(message) {
    if (liveRegion) {
      liveRegion.textContent = message;
    }
  }

  function getStoredStack() {
    try {
      return window.localStorage.getItem(STORAGE_KEY) || '';
    } catch (_) {
      return '';
    }
  }

  function setStoredStack(stack) {
    try {
      window.localStorage.setItem(STORAGE_KEY, stack);
    } catch (_) {
      // Ignore storage blocks
    }
  }

  function updateGlobalStackBar(stackName) {
    globalStackBtns.forEach(function (btn) {
      const active = btn.getAttribute('data-global-stack') === stackName;
      btn.classList.toggle('is-active', active);
      btn.setAttribute('aria-pressed', active ? 'true' : 'false');
    });

    if (globalStackTip && stackGuides[stackName]) {
      const labelMap = {
        nginx: 'Nginx',
        apache: 'Apache',
        express: 'Express.js',
        flask: 'Flask',
      };
      const g = stackGuides[stackName];
      const title = labelMap[stackName] || stackName;
      const filePart = g.file ? ' [File: ' + g.file + ']' : '';
      globalStackTip.textContent = title + ' (' + g.role + ')' + filePart + ' — ' + g.where;
    }
  }

  function activateStack(stackName, focusPackEl) {
    updateGlobalStackBar(stackName);

    packNodes.forEach(function (pack) {
      const tabs = pack.querySelectorAll('[role="tab"]');
      const panels = pack.querySelectorAll('[role="tabpanel"]');

      tabs.forEach(function (tab) {
        const isActive = tab.getAttribute('data-stack') === stackName;
        tab.setAttribute('aria-selected', isActive ? 'true' : 'false');
        tab.setAttribute('tabindex', isActive ? '0' : '-1');
        if (isActive && pack === focusPackEl) {
          tab.focus();
        }
      });

      panels.forEach(function (panel) {
        const isMatch = panel.getAttribute('data-stack-panel') === stackName;
        panel.hidden = !isMatch;
      });
    });
  }

  // 1. Progressive enhancement for Results cards + 4-Tab Workspace Navigation
  if (resultsPage) {
    resultsPage.classList.add('js-results-enhanced');
  }
  if (controlsBar) {
    controlsBar.classList.add('is-enhanced');
  }

  const wsTabs = Array.from(document.querySelectorAll('[data-ws-tab]'));
  const wsPanes = Array.from(document.querySelectorAll('[data-ws-pane]'));
  const overviewRadarSlot = document.getElementById('overview-radar-slot');
  const simulateRadarSlot = document.getElementById('simulate-radar-slot');
  const sharedRadarNode = document.querySelector('[data-radar-interactive="1"]');
  const VALID_WS_TABS = ['overview', 'checks', 'fix', 'qa'];

  function activateWorkspaceTab(tabName, focusTabBtn) {
    if (wsPanes.length === 0) {
      return;
    }
    const cleanTab = VALID_WS_TABS.indexOf(tabName) !== -1 ? tabName : 'overview';
    wsTabs.forEach(function (btn) {
      const isActive = btn.getAttribute('data-ws-tab') === cleanTab;
      btn.classList.toggle('is-active', isActive);
      btn.setAttribute('aria-selected', isActive ? 'true' : 'false');
      btn.setAttribute('tabindex', isActive ? '0' : '-1');
      if (isActive && focusTabBtn) {
        btn.focus();
      }
    });
    wsPanes.forEach(function (pane) {
      pane.hidden = pane.getAttribute('data-ws-pane') !== cleanTab;
    });
    if (sharedRadarNode) {
      if (cleanTab === 'fix' && simulateRadarSlot) {
        simulateRadarSlot.appendChild(sharedRadarNode);
      } else if (overviewRadarSlot) {
        overviewRadarSlot.appendChild(sharedRadarNode);
      }
    }
  }

  wsTabs.forEach(function (tabBtn, idx) {
    tabBtn.addEventListener('click', function () {
      const targetTab = tabBtn.getAttribute('data-ws-tab');
      if (targetTab) {
        activateWorkspaceTab(targetTab, false);
      }
    });
    tabBtn.addEventListener('keydown', function (ev) {
      let nextIdx = -1;
      if (ev.key === 'ArrowRight') nextIdx = (idx + 1) % wsTabs.length;
      else if (ev.key === 'ArrowLeft') nextIdx = (idx - 1 + wsTabs.length) % wsTabs.length;
      if (nextIdx !== -1 && wsTabs[nextIdx]) {
        ev.preventDefault();
        const t = wsTabs[nextIdx].getAttribute('data-ws-tab');
        if (t) activateWorkspaceTab(t, true);
      }
    });
  });

  function switchCardMode(card, targetMode, focusTab) {
    const modeTabs = card.querySelectorAll('[data-card-tab]');
    const panes = card.querySelectorAll('[data-card-pane]');

    modeTabs.forEach(function (tab) {
      const active = tab.getAttribute('data-card-tab') === targetMode;
      tab.setAttribute('aria-selected', active ? 'true' : 'false');
      tab.setAttribute('tabindex', active ? '0' : '-1');
      if (active && focusTab) {
        tab.focus();
      }
    });

    panes.forEach(function (pane) {
      const match = pane.getAttribute('data-card-pane') === targetMode;
      pane.hidden = !match;
      if (match && targetMode === 'fix') {
        const det = pane.querySelector('details[data-fix-pack]');
        if (det) {
          det.open = true;
        }
      }
      if (match && targetMode === 'learn') {
        const det = pane.querySelector('details.concept-panel');
        if (det) {
          det.open = true;
        }
      }
    });
  }

  function setCardExpanded(card, expanded) {
    const toggleBtn = card.querySelector('[data-card-toggle]');
    const collapsedStrip = card.querySelector('.card-collapsed-strip');
    card.classList.toggle('is-collapsed', !expanded);
    if (toggleBtn) {
      toggleBtn.setAttribute('aria-expanded', expanded ? 'true' : 'false');
    }
    if (collapsedStrip) {
      collapsedStrip.hidden = expanded;
    }
  }

  document.querySelectorAll('.audit-card').forEach(function (card, cardIdx) {
    const tablist = card.querySelector('.card-mode-tabs');
    if (tablist) {
      tablist.hidden = false;
      const tabs = Array.from(tablist.querySelectorAll('[data-card-tab]'));
      tabs.forEach(function (tab, idx) {
        tab.addEventListener('click', function () {
          const mode = tab.getAttribute('data-card-tab');
          if (mode) {
            switchCardMode(card, mode, false);
          }
        });
        tab.addEventListener('keydown', function (event) {
          let nextIdx = -1;
          if (event.key === 'ArrowRight') {
            nextIdx = (idx + 1) % tabs.length;
          } else if (event.key === 'ArrowLeft') {
            nextIdx = (idx - 1 + tabs.length) % tabs.length;
          } else if (event.key === 'Home') {
            nextIdx = 0;
          } else if (event.key === 'End') {
            nextIdx = tabs.length - 1;
          }
          if (nextIdx !== -1) {
            event.preventDefault();
            const mode = tabs[nextIdx].getAttribute('data-card-tab');
            if (mode) {
              switchCardMode(card, mode, true);
            }
          }
        });
      });
      switchCardMode(card, 'findings', false);
    }

    const toggleBtn = card.querySelector('[data-card-toggle]');
    const collapsedStrip = card.querySelector('.card-collapsed-strip');
    if (toggleBtn) {
      toggleBtn.addEventListener('click', function () {
        const isCollapsed = card.classList.contains('is-collapsed');
        setCardExpanded(card, isCollapsed);
      });
    }
    if (collapsedStrip) {
      collapsedStrip.addEventListener('click', function () {
        setCardExpanded(card, true);
      });
    }
    // Expand #1 top card initially; collapse remaining cards behind clickable triangles
    setCardExpanded(card, cardIdx === 0);
  });

  const expandAllBtn = document.getElementById('expand-all-cards-btn');
  const collapseAllBtn = document.getElementById('collapse-all-cards-btn');
  if (expandAllBtn) {
    expandAllBtn.hidden = false;
    expandAllBtn.addEventListener('click', function () {
      document.querySelectorAll('.audit-card').forEach(function (card) {
        if (!card.hidden) {
          setCardExpanded(card, true);
        }
      });
    });
  }
  if (collapseAllBtn) {
    collapseAllBtn.hidden = false;
    collapseAllBtn.addEventListener('click', function () {
      document.querySelectorAll('.audit-card').forEach(function (card) {
        if (!card.hidden) {
          setCardExpanded(card, false);
        }
      });
    });
  }

  function applyFilterMode(mode) {
    filterBtns.forEach(function (btn) {
      btn.classList.toggle('is-active', btn.getAttribute('data-filter-mode') === mode);
    });
    document.querySelectorAll('.audit-card').forEach(function (card) {
      const status = card.getAttribute('data-audit-status');
      card.hidden = mode === 'issues' && status === 'PASS';
    });
  }

  filterBtns.forEach(function (btn) {
    btn.addEventListener('click', function () {
      const mode = btn.getAttribute('data-filter-mode') || 'all';
      applyFilterMode(mode);
    });
  });

  // Scorecard, Priority, Quadrant, Triage Pills, & Rail anchor links switch cleanly to Tab 2 & expand target
  document.querySelectorAll('.scorecard-link, .priorities-link, .severity-rail__link, .quadrant-node, .triage-chip').forEach(function (link) {
    link.addEventListener('click', function (ev) {
      const href = link.getAttribute('href') || '';
      if (!href.startsWith('#card-')) {
        return;
      }
      const targetCard = document.getElementById(href.slice(1));
      if (!targetCard) {
        return;
      }
      ev.preventDefault();
      activateWorkspaceTab('checks', false);
      if (targetCard.hidden) {
        applyFilterMode('all');
      }
      setCardExpanded(targetCard, true);
      targetCard.classList.add('is-jump-highlight');
      window.setTimeout(function () {
        targetCard.classList.remove('is-jump-highlight');
      }, 1200);
      window.requestAnimationFrame(function () {
        targetCard.scrollIntoView({ behavior: 'smooth', block: 'start' });
      });
    });
  });

  // 2. Global stack switcher & 4-stack ARIA tabs inside Fix Packs
  let defaultStack = 'nginx';
  if (packNodes.length > 0) {
    const firstTab = packNodes[0].querySelector('[role="tab"]');
    if (firstTab) {
      defaultStack = firstTab.getAttribute('data-stack') || 'nginx';
    }
  } else if (globalStackBtns.length > 0) {
    defaultStack = globalStackBtns[0].getAttribute('data-global-stack') || 'nginx';
  }

  const saved = getStoredStack();
  const validStacks = Array.from(globalStackBtns).map(function (b) {
    return b.getAttribute('data-global-stack');
  });
  const initialStack = validStacks.indexOf(saved) !== -1 ? saved : defaultStack;

  globalStackBtns.forEach(function (btn) {
    btn.addEventListener('click', function () {
      const stack = btn.getAttribute('data-global-stack');
      if (!stack) {
        return;
      }
      setStoredStack(stack);
      activateStack(stack, null);
    });
  });

  if (packNodes.length > 0) {
    packNodes.forEach(function (pack) {
      pack.classList.add('js-tabs');
      const tabs = Array.from(pack.querySelectorAll('[role="tab"]'));

      tabs.forEach(function (tab, idx) {
        tab.addEventListener('click', function () {
          const stack = tab.getAttribute('data-stack');
          if (!stack) {
            return;
          }
          setStoredStack(stack);
          activateStack(stack, null);
        });

        tab.addEventListener('keydown', function (event) {
          let nextIdx = -1;
          if (event.key === 'ArrowRight') {
            nextIdx = (idx + 1) % tabs.length;
          } else if (event.key === 'ArrowLeft') {
            nextIdx = (idx - 1 + tabs.length) % tabs.length;
          } else if (event.key === 'Home') {
            nextIdx = 0;
          } else if (event.key === 'End') {
            nextIdx = tabs.length - 1;
          }

          if (nextIdx !== -1) {
            event.preventDefault();
            const targetStack = tabs[nextIdx].getAttribute('data-stack');
            if (targetStack) {
              setStoredStack(targetStack);
              activateStack(targetStack, pack);
            }
          }
        });
      });
    });
  }

  activateStack(initialStack, null);

  // 3. Clipboard copy handlers
  function fallbackCopy(text, codeEl) {
    const textarea = document.createElement('textarea');
    textarea.value = text;
    textarea.setAttribute('readonly', '');
    textarea.style.position = 'fixed';
    textarea.style.top = '-9999px';
    document.body.appendChild(textarea);
    textarea.select();
    let ok = false;
    try {
      ok = document.execCommand('copy');
    } catch (_) {
      ok = false;
    }
    document.body.removeChild(textarea);

    if (!ok && codeEl && window.getSelection) {
      const range = document.createRange();
      range.selectNodeContents(codeEl);
      const sel = window.getSelection();
      sel.removeAllRanges();
      sel.addRange(range);
    }
    return ok;
  }

  function setButtonFlash(button, label, announceMsg) {
    const lbl = button.querySelector('.btn-label') || button;
    const orig = lbl.getAttribute('data-orig-label') || lbl.textContent;
    lbl.setAttribute('data-orig-label', orig);
    lbl.textContent = label;
    button.classList.add('is-copied');
    announce(announceMsg);
    if (typeof window.showWebShieldToast === 'function') {
      window.showWebShieldToast(announceMsg || 'Copied to clipboard.');
    }
    window.setTimeout(function () {
      lbl.textContent = orig;
      button.classList.remove('is-copied');
    }, 1500);
  }

  function copyTextToClipboard(text, button, codeEl, successMessage) {
    if (!text) {
      return;
    }
    const failMessage = codeEl
      ? 'Clipboard unavailable; text selected, press Ctrl+C.'
      : 'Clipboard unavailable; open preview and press Ctrl+C.';

    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      navigator.clipboard
        .writeText(text)
        .then(function () {
          setButtonFlash(button, '[copied]', successMessage);
        })
        .catch(function () {
          if (fallbackCopy(text, codeEl)) {
            setButtonFlash(button, '[copied]', successMessage);
          } else {
            setButtonFlash(button, '[press ctrl+c]', failMessage);
          }
        });
    } else if (fallbackCopy(text, codeEl)) {
      setButtonFlash(button, '[copied]', successMessage);
    } else {
      setButtonFlash(button, '[press ctrl+c]', failMessage);
    }
  }

  document.querySelectorAll('[data-copy-target]').forEach(function (button) {
    button.addEventListener('click', function () {
      const targetId = button.getAttribute('data-copy-target');
      const codeEl = targetId ? document.getElementById(targetId) : null;
      const text = codeEl ? codeEl.textContent : '';
      copyTextToClipboard(text, button, codeEl, 'Copied to clipboard.');
    });
  });

  document.querySelectorAll('[data-copy-text], [data-copy-all]').forEach(function (button) {
    button.addEventListener('click', function () {
      const text =
        button.getAttribute('data-copy-text') || button.getAttribute('data-copy-all') || '';
      copyTextToClipboard(text, button, null, 'Copied to clipboard.');
    });
  });

  // 4. Non-Technical View vs Technical View (and Terminal View shortcut -> Tab 4)
  const audienceBtns = document.querySelectorAll('[data-audience-mode]');
  const terminalCliView = document.getElementById('terminal-cli-view');
  const AUDIENCE_STORAGE_KEY = 'webshield_audience_mode';
  const CHECK_VIEW_MODES = ['simple', 'technical'];

  function applyAudienceMode(mode) {
    const cleanMode = CHECK_VIEW_MODES.indexOf(mode) !== -1 ? mode : 'technical';
    if (resultsPage) {
      resultsPage.classList.toggle('is-simple-view', cleanMode === 'simple');
    }
    audienceBtns.forEach(function (btn) {
      const active = btn.getAttribute('data-audience-mode') === cleanMode;
      btn.classList.toggle('is-active', active);
      btn.setAttribute('aria-pressed', active ? 'true' : 'false');
    });
  }

  let savedAudience = 'technical';
  try {
    const storedMode = window.localStorage.getItem(AUDIENCE_STORAGE_KEY);
    if (CHECK_VIEW_MODES.indexOf(storedMode) !== -1) {
      savedAudience = storedMode;
    }
  } catch (_) {}
  applyAudienceMode(savedAudience);

  audienceBtns.forEach(function (btn) {
    btn.addEventListener('click', function () {
      const raw = btn.getAttribute('data-audience-mode') || 'technical';
      if (raw === 'terminal') {
        activateWorkspaceTab('qa', false);
        if (terminalCliView && typeof terminalCliView.scrollIntoView === 'function') {
          window.requestAnimationFrame(function () {
            terminalCliView.scrollIntoView({ behavior: 'smooth', block: 'start' });
          });
        }
        return;
      }
      const mode = raw === 'simple' ? 'simple' : 'technical';
      try {
        window.localStorage.setItem(AUDIENCE_STORAGE_KEY, mode);
      } catch (_) {}
      applyAudienceMode(mode);
    });
  });

  // 5. Sticky mini summary bar on scroll
  const summarySection = document.getElementById('results-summary-section');
  const stickyBar = document.getElementById('results-sticky-bar');
  const stickyIssuesBtn = document.querySelector('[data-sticky-issues-btn]');
  if (summarySection && stickyBar && typeof window.IntersectionObserver === 'function') {
    const obs = new window.IntersectionObserver(
      function (entries) {
        entries.forEach(function (entry) {
          stickyBar.hidden = entry.isIntersecting;
        });
      },
      { threshold: 0.05 }
    );
    obs.observe(summarySection);
  }
  if (stickyIssuesBtn) {
    stickyIssuesBtn.addEventListener('click', function () {
      activateWorkspaceTab('checks', false);
      applyFilterMode('issues');
      if (controlsBar && typeof controlsBar.scrollIntoView === 'function') {
        window.requestAnimationFrame(function () {
          controlsBar.scrollIntoView({ behavior: 'smooth', block: 'start' });
        });
      }
    });
  }

  // 6. Safe DOM-only syntax highlighting on stack snippets (preserves textContent for copy)
  const TOKEN_REGEX = /("[^"\n]*"|'[^'\n]*'|\b(?:add_header|Header|always|set|unset|location|server_tokens|return|def|function|const|let|import|from|res\.setHeader|response\.headers|app\.after_request|after_request|app\.use|helmet|Strict-Transport-Security|Content-Security-Policy|X-Frame-Options|X-Content-Type-Options|Referrer-Policy|Permissions-Policy|HttpOnly|Secure|SameSite|deny)\b)/g;

  function appendHighlightedLine(parent, lineText) {
    const trimmed = lineText.trimStart();
    if (trimmed.startsWith('#') || trimmed.startsWith('//')) {
      const commentSpan = document.createElement('span');
      commentSpan.className = 'tok-comment';
      commentSpan.textContent = lineText;
      parent.appendChild(commentSpan);
      return;
    }

    let lastIdx = 0;
    TOKEN_REGEX.lastIndex = 0;
    let match = TOKEN_REGEX.exec(lineText);
    while (match !== null) {
      if (match.index > lastIdx) {
        parent.appendChild(document.createTextNode(lineText.slice(lastIdx, match.index)));
      }
      const token = match[0];
      const span = document.createElement('span');
      span.className =
        token.startsWith('"') || token.startsWith("'") ? 'tok-str' : 'tok-kw';
      span.textContent = token;
      parent.appendChild(span);
      lastIdx = match.index + token.length;
      match = TOKEN_REGEX.exec(lineText);
    }
    if (lastIdx < lineText.length) {
      parent.appendChild(document.createTextNode(lineText.slice(lastIdx)));
    }
  }

  // 7. Penalty-Aware What-If Fix Simulator, Live Radar Morph & Print Viva Button
  const reduceMotionPref =
    window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const whatIfBody = document.querySelector('#whatif-simulator .whatif-box__body');
  const whatIfScoreEl = document.getElementById('whatif-score');
  const whatIfGradeEl = document.getElementById('whatif-grade');
  const whatIfDebtNote = document.getElementById('whatif-debt-note');
  const whatIfRadarTag = document.querySelector('[data-whatif-radar-tag]');
  const whatIfChecks = Array.from(document.querySelectorAll('[data-whatif-check]'));

  const radarCard = document.querySelector('[data-radar-interactive="1"]');
  const radarPoly = radarCard ? radarCard.querySelector('polygon.radar-poly--main') : null;
  const radarSimTag = radarCard ? radarCard.querySelector('[data-radar-sim-tag]') : null;
  const radarVertices = radarCard
    ? Array.from(radarCard.querySelectorAll('.radar-vertex[data-axis-idx]'))
    : [];
  let radarAnimId = 0;

  function renderRadarAtPcts(pcts, checkedMods) {
    if (!radarPoly || radarVertices.length === 0) {
      return;
    }
    const n = radarVertices.length;
    const pts = [];
    radarVertices.forEach(function (circle, idx) {
      const pct = Math.max(0, Math.min(100, pcts[idx] || 0));
      circle.setAttribute('data-curr-pct', pct.toFixed(1));
      const angle = -Math.PI / 2 + (2 * Math.PI * idx) / n;
      const radius = 16 + 80 * (pct / 100);
      const vx = (160 + radius * Math.cos(angle)).toFixed(1);
      const vy = (160 + radius * Math.sin(angle)).toFixed(1);
      circle.setAttribute('cx', vx);
      circle.setAttribute('cy', vy);
      pts.push(vx + ',' + vy);

      const modId = circle.getAttribute('data-module-id') || '';
      const baseSt = circle.getAttribute('data-base-status') || 'info';
      circle.classList.remove('radar-vertex--pass', 'radar-vertex--warn', 'radar-vertex--fail', 'radar-vertex--info');
      circle.classList.add('radar-vertex--' + (checkedMods.has(modId) ? 'pass' : baseSt));
    });
    radarPoly.setAttribute('points', pts.join(' '));
  }

  function morphRadar(checkedMods) {
    if (!radarPoly || radarVertices.length === 0) {
      return;
    }
    if (radarAnimId) {
      window.cancelAnimationFrame(radarAnimId);
      radarAnimId = 0;
    }
    const isSim = checkedMods.size > 0;
    if (radarSimTag) radarSimTag.hidden = !isSim;
    if (whatIfRadarTag) whatIfRadarTag.hidden = !isSim;

    const startPcts = radarVertices.map(function (c) {
      const curr = parseFloat(c.getAttribute('data-curr-pct') || '');
      const base = parseFloat(c.getAttribute('data-base-pct') || '0');
      return isNaN(curr) ? base : curr;
    });
    const targetPcts = radarVertices.map(function (c) {
      const modId = c.getAttribute('data-module-id') || '';
      const base = parseFloat(c.getAttribute('data-base-pct') || '0');
      return checkedMods.has(modId) ? 100 : base;
    });

    if (reduceMotionPref || typeof window.requestAnimationFrame !== 'function') {
      renderRadarAtPcts(targetPcts, checkedMods);
      return;
    }

    const startTs = performance.now();
    const duration = 220;
    function step(now) {
      const t = Math.min(1, (now - startTs) / duration);
      const eased = 1 - Math.pow(1 - t, 3);
      const framePcts = startPcts.map(function (s, idx) {
        return s + (targetPcts[idx] - s) * eased;
      });
      renderRadarAtPcts(framePcts, checkedMods);
      if (t < 1) {
        radarAnimId = window.requestAnimationFrame(step);
      } else {
        radarAnimId = 0;
      }
    }
    radarAnimId = window.requestAnimationFrame(step);
  }

  function mapScoreGrade(score) {
    if (score >= 90) return 'A';
    if (score >= 80) return 'B';
    if (score >= 70) return 'C';
    if (score >= 60) return 'D';
    return 'F';
  }

  function updateWhatIf() {
    if (!whatIfBody || !whatIfScoreEl || !whatIfGradeEl) {
      return;
    }
    const rawPenalty = parseInt(whatIfBody.getAttribute('data-raw-penalty') || '0', 10);
    let cleared = 0;
    const checkedMods = new Set();
    whatIfChecks.forEach(function (cb) {
      if (cb.checked) {
        cleared += parseInt(cb.getAttribute('data-deduction') || '0', 10);
        const mid = cb.getAttribute('data-module-id');
        if (mid) checkedMods.add(mid);
      }
    });
    const remainingPenalty = Math.max(0, rawPenalty - cleared);
    const simScore = Math.max(0, Math.min(100, 100 - remainingPenalty));
    const simGrade = mapScoreGrade(simScore);
    whatIfScoreEl.textContent = simScore + '/100';
    whatIfGradeEl.textContent = 'Grade ' + simGrade;
    whatIfScoreEl.classList.remove('is-pulsing');
    void whatIfScoreEl.offsetWidth;
    whatIfScoreEl.classList.add('is-pulsing');
    if (whatIfDebtNote) {
      if (remainingPenalty > 100) {
        whatIfDebtNote.textContent =
          'Penalty debt reduced to ' + remainingPenalty + ' pts (score climbs above 0 once remaining penalty < 100 pts).';
      } else if (cleared > 0) {
        whatIfDebtNote.textContent =
          'Clearing ' + cleared + ' penalty pts leaves -' + remainingPenalty + ' pts remaining.';
      } else {
        whatIfDebtNote.textContent =
          'Toggle fixes below (note: scores clamp at 0/100 whenever total penalty > 100 pts).';
      }
    }
    morphRadar(checkedMods);
  }

  whatIfChecks.forEach(function (cb) {
    cb.addEventListener('change', updateWhatIf);
  });

  const printVivaBtn = document.getElementById('print-viva-btn');
  if (printVivaBtn) {
    printVivaBtn.addEventListener('click', function () {
      window.print();
    });
  }

  // 8b. Interactive 6-Header Tile Inspector Drawer in Module 02
  const inspectorDrawer = document.getElementById('header-inspector-drawer');
  const inspectorName = document.getElementById('inspector-name');
  const inspectorStatus = document.getElementById('inspector-status');
  const inspectorDesc = document.getElementById('inspector-desc');
  const inspectorPreview = document.getElementById('inspector-preview');
  const inspectorBtns = Array.from(document.querySelectorAll('[data-header-inspect]'));
  const inspectorJumpBtn = document.querySelector('[data-inspector-jump-fix]');

  if (inspectorDrawer && inspectorBtns.length > 0) {
    inspectorBtns.forEach(function (btn) {
      btn.addEventListener('click', function () {
        const wasExpanded = btn.getAttribute('aria-expanded') === 'true';
        inspectorBtns.forEach(function (other) {
          other.setAttribute('aria-expanded', 'false');
          other.classList.remove('is-selected');
        });
        if (wasExpanded) {
          inspectorDrawer.hidden = true;
          return;
        }
        btn.setAttribute('aria-expanded', 'true');
        btn.classList.add('is-selected');
        const st = btn.getAttribute('data-header-status') || 'INFO';
        if (inspectorName) inspectorName.textContent = btn.getAttribute('data-header-name') || '';
        if (inspectorStatus) {
          inspectorStatus.textContent = '[' + st + ']';
          inspectorStatus.className =
            'pill-tag ' + (st === 'OK' ? 'pill-tag--pass' : st === 'WEAK' ? 'pill-tag--warn' : 'pill-tag--fail');
        }
        if (inspectorDesc) inspectorDesc.textContent = btn.getAttribute('data-header-desc') || '';
        if (inspectorPreview) inspectorPreview.textContent = btn.getAttribute('data-header-preview') || '';
        inspectorDrawer.hidden = false;
      });
    });
  }

  if (inspectorJumpBtn) {
    inspectorJumpBtn.addEventListener('click', function () {
      const targetMod = inspectorJumpBtn.getAttribute('data-inspector-jump-fix') || '02_http_headers';
      const card = document.getElementById('card-' + targetMod);
      if (card) {
        setCardExpanded(card, true);
        switchCardMode(card, 'fix', false);
        card.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }
    });
  }

  // 8c. README Markdown Security Badge Copy
  document.querySelectorAll('[data-copy-badge]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      const md = btn.getAttribute('data-copy-badge') || '';
      copyTextToClipboard(md, btn, null, 'Copied GitHub README Markdown badge!');
    });
  });

  // 8d. Ask About This Scan — Deterministic Offline Q&A Helper
  const qaBox = document.getElementById('scan-qa-box');
  if (qaBox) {
    let qaData = null;
    try {
      qaData = JSON.parse(qaBox.getAttribute('data-qa-json') || '{}');
    } catch (_) {
      qaData = null;
    }

    if (qaData && (Array.isArray(qaData.presets) || Array.isArray(qaData.modules))) {
      qaBox.hidden = false;
      const presetBtns = Array.from(qaBox.querySelectorAll('[data-qa-preset]'));
      const qaInput = document.getElementById('qa-question-input');
      const qaAskBtn = document.getElementById('qa-ask-btn');
      const qaAnswerBox = document.getElementById('qa-answer-box');
      const qaAnswerText = document.getElementById('qa-answer-text');
      const qaJumpBtn = document.getElementById('qa-answer-jump');

      function showQaAnswer(answerStr, moduleId) {
        if (!qaAnswerBox || !qaAnswerText) return;
        qaAnswerText.textContent = answerStr;
        qaAnswerBox.hidden = false;
        if (qaJumpBtn) {
          if (moduleId && document.getElementById('card-' + moduleId)) {
            qaJumpBtn.setAttribute('data-target-mod', moduleId);
            qaJumpBtn.hidden = false;
          } else {
            qaJumpBtn.hidden = true;
          }
        }
      }

      presetBtns.forEach(function (btn) {
        btn.addEventListener('click', function () {
          const idx = parseInt(btn.getAttribute('data-qa-preset') || '0', 10);
          const item = (qaData.presets || [])[idx];
          presetBtns.forEach(function (b) { b.classList.toggle('is-active', b === btn); });
          if (item) {
            showQaAnswer(item.answer || '', item.module_id || '');
          }
        });
      });

      function handleCustomQuestion() {
        if (!qaInput) return;
        const raw = (qaInput.value || '').trim().toLowerCase();
        presetBtns.forEach(function (b) { b.classList.remove('is-active'); });
        if (!raw) {
          showQaAnswer('Enter a keyword like TLS, CSP, HSTS, cookie, CORS, .env, banner, password, score, or AI.', '');
          return;
        }
        const tokens = raw.split(/[^a-z0-9.]+/).filter(Boolean);
        const presets = qaData.presets || [];
        if (tokens.some(function (t) { return t === 'score' || t === 'grade' || t === 'why'; }) && presets[0]) {
          showQaAnswer(presets[0].answer, presets[0].module_id || '');
          return;
        }
        if (tokens.some(function (t) { return t === 'first' || t === 'urgent' || t === 'priority'; }) && presets[1]) {
          showQaAnswer(presets[1].answer, presets[1].module_id || '');
          return;
        }
        if (tokens.some(function (t) { return t === 'ai' || t === 'chatgpt' || t === 'cursor' || t === 'flask' || t === 'nginx'; }) && presets[3]) {
          showQaAnswer(presets[3].answer, '');
          return;
        }

        let best = null;
        let bestScore = 0;
        (qaData.modules || []).forEach(function (mod) {
          const hay = [mod.keywords, mod.summary, mod.risk, mod.fix].join(' ').toLowerCase();
          let hits = 0;
          tokens.forEach(function (tok) {
            if (tok.length >= 2 && hay.indexOf(tok) !== -1) {
              hits += (mod.keywords || '').indexOf(tok) !== -1 ? 3 : 1;
            }
          });
          if (hits > bestScore) {
            bestScore = hits;
            best = mod;
          }
        });

        if (best && bestScore > 0) {
          const ptsLabel = best.deduction > 0 ? '-' + best.deduction + ' pts' : '0 pts';
          const text =
            best.plain_title + ' [' + best.status + ', ' + ptsLabel + '] — ' +
            best.summary + ' Consequence: ' + best.risk + ' Recommended action: ' + best.fix;
          showQaAnswer(text, best.module_id);
        } else {
          showQaAnswer(
            'No matching module keyword found for "' + raw + '". Try asking about TLS, HSTS, CSP, cookies, CORS, .env, server banner, password forms, score, or AI fix prompt.',
            ''
          );
        }
      }

      if (qaAskBtn) qaAskBtn.addEventListener('click', handleCustomQuestion);
      if (qaInput) {
        qaInput.addEventListener('keydown', function (ev) {
          if (ev.key === 'Enter') {
            ev.preventDefault();
            handleCustomQuestion();
          }
        });
      }
      if (qaJumpBtn) {
        qaJumpBtn.addEventListener('click', function () {
          const modId = qaJumpBtn.getAttribute('data-target-mod') || '';
          const card = document.getElementById('card-' + modId);
          if (card) {
            activateWorkspaceTab('checks', false);
            applyFilterMode('all');
            setCardExpanded(card, true);
            card.classList.add('is-jump-highlight');
            window.setTimeout(function () {
              card.classList.remove('is-jump-highlight');
            }, 1200);
            window.requestAnimationFrame(function () {
              card.scrollIntoView({ behavior: 'smooth', block: 'start' });
            });
          }
        });
      }
    }
  }

  // 8e. Tab 3 "Open Code Fix ->" jump + initial workspace tab setup
  document.querySelectorAll('[data-open-fix-mod]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      const modId = btn.getAttribute('data-open-fix-mod') || '';
      const card = document.getElementById('card-' + modId);
      if (!card) return;
      activateWorkspaceTab('checks', false);
      applyFilterMode('all');
      setCardExpanded(card, true);
      switchCardMode(card, 'fix', false);
      window.requestAnimationFrame(function () {
        card.scrollIntoView({ behavior: 'smooth', block: 'start' });
      });
    });
  });

  const initHash = window.location.hash || '';
  if (initHash.startsWith('#card-')) {
    const initCard = document.getElementById(initHash.slice(1));
    if (initCard) {
      activateWorkspaceTab('checks', false);
      setCardExpanded(initCard, true);
    } else {
      activateWorkspaceTab('overview', false);
    }
  } else {
    activateWorkspaceTab('overview', false);
  }

  // 9. Smooth Score Count-Up (respects reduced motion; skips 0/100)
  const reduceMotion =
    window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const countNodes = Array.from(document.querySelectorAll('[data-count-target]'));
  if (!reduceMotion && typeof window.requestAnimationFrame === 'function' && countNodes.length > 0) {
    countNodes.forEach(function (el) {
      const targetVal = parseInt(el.getAttribute('data-count-target') || '0', 10);
      if (!(targetVal > 0)) {
        return;
      }
      const startTs = performance.now();
      const durationMs = 600;
      function tick(now) {
        const elapsed = Math.min(1, (now - startTs) / durationMs);
        const eased = 1 - Math.pow(1 - elapsed, 3);
        const cur = Math.round(targetVal * eased);
        el.textContent = cur + '/100';
        if (elapsed < 1) {
          window.requestAnimationFrame(tick);
        } else {
          el.textContent = targetVal + '/100';
        }
      }
      window.requestAnimationFrame(tick);
    });
  }

  document.querySelectorAll('.fix-code:not(.fix-code--prompt) code').forEach(function (codeEl) {
    const rawText = codeEl.textContent || '';
    if (!rawText) {
      return;
    }
    const lines = rawText.split('\n');
    const frag = document.createDocumentFragment();
    lines.forEach(function (line, idx) {
      appendHighlightedLine(frag, line);
      if (idx < lines.length - 1) {
        frag.appendChild(document.createTextNode('\n'));
      }
    });
    codeEl.textContent = '';
    codeEl.appendChild(frag);
  });
})();
