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
      globalStackTip.textContent = title + ' (' + g.role + '): ' + g.where;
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

  // 1. Progressive enhancement for Results cards: inner mode tabs + compact PASS state + filter
  if (resultsPage) {
    resultsPage.classList.add('js-results-enhanced');
  }
  if (controlsBar) {
    controlsBar.classList.add('is-enhanced');
  }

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

  function setPassExpanded(card, expanded) {
    const toggleBtn = card.querySelector('[data-pass-toggle]');
    const summaryStrip = card.querySelector('.pass-summary-strip');
    card.classList.toggle('is-pass-collapsed', !expanded);
    if (toggleBtn) {
      toggleBtn.setAttribute('aria-expanded', expanded ? 'true' : 'false');
      toggleBtn.textContent = expanded ? '[hide]' : '[details]';
    }
    if (summaryStrip) {
      summaryStrip.hidden = expanded;
    }
  }

  document.querySelectorAll('.audit-card').forEach(function (card) {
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

    if (card.getAttribute('data-audit-status') === 'PASS') {
      const toggleBtn = card.querySelector('[data-pass-toggle]');
      if (toggleBtn) {
        toggleBtn.hidden = false;
        toggleBtn.addEventListener('click', function () {
          const isCollapsed = card.classList.contains('is-pass-collapsed');
          setPassExpanded(card, isCollapsed);
        });
      }
      setPassExpanded(card, false);
    }
  });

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

  // Scorecard & Top Priority anchor links reveal compacted/filtered cards cleanly
  document.querySelectorAll('.scorecard-link, .priorities-link').forEach(function (link) {
    link.addEventListener('click', function () {
      const href = link.getAttribute('href') || '';
      if (!href.startsWith('#card-')) {
        return;
      }
      const targetCard = document.getElementById(href.slice(1));
      if (!targetCard) {
        return;
      }
      if (targetCard.hidden) {
        applyFilterMode('all');
      }
      if (targetCard.getAttribute('data-audit-status') === 'PASS') {
        setPassExpanded(targetCard, true);
      }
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
    const orig = button.getAttribute('data-orig-label') || button.textContent;
    button.setAttribute('data-orig-label', orig);
    button.textContent = label;
    announce(announceMsg);
    window.setTimeout(function () {
      button.textContent = orig;
    }, 1500);
  }

  document.querySelectorAll('[data-copy-target]').forEach(function (button) {
    button.addEventListener('click', function () {
      const targetId = button.getAttribute('data-copy-target');
      const codeEl = targetId ? document.getElementById(targetId) : null;
      const text = codeEl ? codeEl.textContent : '';
      if (!text) {
        return;
      }

      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        navigator.clipboard
          .writeText(text)
          .then(function () {
            setButtonFlash(button, '[copied]', 'Snippet copied to clipboard.');
          })
          .catch(function () {
            if (fallbackCopy(text, codeEl)) {
              setButtonFlash(button, '[copied]', 'Snippet copied to clipboard.');
            } else {
              setButtonFlash(button, '[press ctrl+c]', 'Clipboard blocked; snippet selected, press Ctrl+C.');
            }
          });
      } else if (fallbackCopy(text, codeEl)) {
        setButtonFlash(button, '[copied]', 'Snippet copied to clipboard.');
      } else {
        setButtonFlash(button, '[press ctrl+c]', 'Clipboard unavailable; snippet selected, press Ctrl+C.');
      }
    });
  });

  document.querySelectorAll('[data-copy-all]').forEach(function (button) {
    button.addEventListener('click', function () {
      const text = button.getAttribute('data-copy-all') || '';
      if (!text) {
        return;
      }

      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        navigator.clipboard
          .writeText(text)
          .then(function () {
            setButtonFlash(button, '[copied]', 'All snippets for stack copied to clipboard.');
          })
          .catch(function () {
            if (fallbackCopy(text, null)) {
              setButtonFlash(button, '[copied]', 'All snippets for stack copied to clipboard.');
            } else {
              setButtonFlash(button, '[press ctrl+c]', 'Clipboard blocked; copy individual snippet with Ctrl+C.');
            }
          });
      } else if (fallbackCopy(text, null)) {
        setButtonFlash(button, '[copied]', 'All snippets for stack copied to clipboard.');
      } else {
        setButtonFlash(button, '[press ctrl+c]', 'Clipboard unavailable; copy individual snippet with Ctrl+C.');
      }
    });
  });
})();
