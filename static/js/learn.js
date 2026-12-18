/* WebShield v2.0 — Reading Level Toggle, Topic Spotlight Navigator & Interactive Labs on /learn */

(function () {
  'use strict';

  const STORAGE_KEY = 'webshield_learn_reviewed';

  const controls = document.getElementById('learn-mode-controls');
  const simpleBtn = document.getElementById('learn-mode-simple');
  const techBtn = document.getElementById('learn-mode-tech');
  const expandBtn = document.getElementById('learn-expand-all');
  const collapseBtn = document.getElementById('learn-collapse-all');
  const showAllBtn = document.getElementById('learn-show-all-btn');
  const searchInput = document.getElementById('learn-search-input');
  const searchEmpty = document.getElementById('learn-search-empty');
  const progressWrap = document.getElementById('learn-progress-wrap');
  const progressLabel = document.getElementById('learn-progress-label');
  const progressFill = document.getElementById('learn-progress-fill');

  const topicBtns = Array.from(document.querySelectorAll('[data-topic-focus]'));
  const navBtns = Array.from(document.querySelectorAll('[data-topic-nav]'));
  const jumpLinks = Array.from(document.querySelectorAll('.learn-jump-pills a[href^="#"]'));
  const panels = Array.from(document.querySelectorAll('.concept-panel'));
  const deepDives = Array.from(document.querySelectorAll('.tech-deep-dive'));
  const anchors = Array.from(document.querySelectorAll('.learn-module-anchor'));

  if (!controls || panels.length === 0) {
    return;
  }

  controls.hidden = false;

  const validModuleIds = new Set(anchors.map(function (a) { return a.id; }));
  const scrubTimers = new Map();

  function loadReviewed() {
    const out = new Set();
    try {
      const raw = window.localStorage.getItem(STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) {
          parsed.forEach(function (id) {
            if (validModuleIds.has(id)) {
              out.add(id);
            }
          });
        }
      }
    } catch (_) {
      /* Ignore storage blocks in private contexts */
    }
    return out;
  }

  const reviewedSet = loadReviewed();

  function persistReviewed() {
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(Array.from(reviewedSet)));
    } catch (_) {
      /* Ignore storage blocks in private contexts */
    }
  }

  function renderProgress() {
    const total = validModuleIds.size || 7;
    const count = reviewedSet.size;
    if (progressWrap) {
      progressWrap.hidden = false;
    }
    if (progressLabel) {
      progressLabel.textContent = count + ' / ' + total + ' reviewed';
    }
    if (progressFill) {
      const pct = Math.min(100, Math.round((count / total) * 100));
      progressFill.style.width = pct + '%';
    }
    document.querySelectorAll('[data-topic-done]').forEach(function (badge) {
      const modId = badge.getAttribute('data-topic-done');
      badge.hidden = !reviewedSet.has(modId);
    });
  }

  function markReviewed(moduleId) {
    if (!moduleId || !validModuleIds.has(moduleId)) {
      return;
    }
    if (!reviewedSet.has(moduleId)) {
      reviewedSet.add(moduleId);
      persistReviewed();
    }
    renderProgress();
  }

  function stopAllScrubbers() {
    scrubTimers.forEach(function (timerId, box) {
      window.clearInterval(timerId);
      const btn = box.querySelector('[data-scrub-play]');
      if (btn) {
        btn.textContent = '\u25B6 Play';
        btn.classList.remove('is-active');
      }
    });
    scrubTimers.clear();
  }

  function setMode(mode) {
    const isTechnical = mode === 'technical';
    if (simpleBtn) {
      simpleBtn.classList.toggle('is-active', !isTechnical);
      simpleBtn.setAttribute('aria-pressed', !isTechnical ? 'true' : 'false');
    }
    if (techBtn) {
      techBtn.classList.toggle('is-active', isTechnical);
      techBtn.setAttribute('aria-pressed', isTechnical ? 'true' : 'false');
    }

    panels.forEach(function (panel) {
      panel.open = true;
    });
    deepDives.forEach(function (dd) {
      dd.open = isTechnical;
    });
  }

  function showAllModules() {
    stopAllScrubbers();
    topicBtns.forEach(function (btn) {
      btn.classList.remove('is-active');
      btn.setAttribute('aria-selected', 'false');
    });
    if (showAllBtn) {
      showAllBtn.classList.add('is-active');
    }
    anchors.forEach(function (anchor) {
      anchor.hidden = false;
    });
    if (searchEmpty) {
      searchEmpty.hidden = true;
    }
  }

  function focusModule(targetId, options) {
    if (!validModuleIds.has(targetId)) {
      return;
    }
    stopAllScrubbers();
    const opts = options || {};
    if (searchInput && !opts.keepSearch) {
      searchInput.value = '';
    }
    if (showAllBtn) {
      showAllBtn.classList.remove('is-active');
    }
    topicBtns.forEach(function (btn) {
      const isActive = btn.getAttribute('data-topic-focus') === targetId;
      btn.classList.toggle('is-active', isActive);
      btn.setAttribute('aria-selected', isActive ? 'true' : 'false');
    });
    anchors.forEach(function (anchor) {
      const match = anchor.id === targetId;
      anchor.hidden = !match;
      if (match) {
        const panel = anchor.querySelector('.concept-panel');
        if (panel) {
          panel.open = true;
        }
      }
    });
    if (searchEmpty) {
      searchEmpty.hidden = true;
    }
    markReviewed(targetId);

    if (opts.scroll) {
      const targetEl = document.getElementById(targetId);
      if (targetEl && typeof targetEl.scrollIntoView === 'function') {
        targetEl.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }
    }
  }

  topicBtns.forEach(function (btn, idx) {
    btn.addEventListener('click', function () {
      const targetId = btn.getAttribute('data-topic-focus');
      if (targetId) {
        focusModule(targetId);
      }
    });

    btn.addEventListener('keydown', function (ev) {
      if (ev.key !== 'ArrowDown' && ev.key !== 'ArrowUp') {
        return;
      }
      ev.preventDefault();
      const delta = ev.key === 'ArrowDown' ? 1 : -1;
      const nextIdx = (idx + delta + topicBtns.length) % topicBtns.length;
      const nextBtn = topicBtns[nextIdx];
      if (nextBtn) {
        nextBtn.focus();
        const nextId = nextBtn.getAttribute('data-topic-focus');
        if (nextId) {
          focusModule(nextId);
        }
      }
    });
  });

  navBtns.forEach(function (btn) {
    btn.addEventListener('click', function () {
      const targetId = btn.getAttribute('data-topic-nav');
      if (targetId) {
        focusModule(targetId, { scroll: true });
      }
    });
  });

  jumpLinks.forEach(function (link) {
    link.addEventListener('click', function () {
      const href = link.getAttribute('href') || '';
      const targetId = href.charAt(0) === '#' ? href.slice(1) : '';
      if (validModuleIds.has(targetId)) {
        focusModule(targetId, { scroll: true });
      }
    });
  });

  if (showAllBtn) {
    showAllBtn.addEventListener('click', function () {
      if (searchInput) {
        searchInput.value = '';
      }
      showAllModules();
    });
  }

  if (simpleBtn) {
    simpleBtn.addEventListener('click', function () {
      setMode('simple');
    });
  }

  if (techBtn) {
    techBtn.addEventListener('click', function () {
      setMode('technical');
    });
  }

  if (expandBtn) {
    expandBtn.addEventListener('click', function () {
      showAllModules();
      panels.forEach(function (panel) {
        panel.open = true;
      });
    });
  }

  if (collapseBtn) {
    collapseBtn.addEventListener('click', function () {
      showAllModules();
      panels.forEach(function (panel) {
        panel.open = false;
      });
    });
  }

  if (searchInput && anchors.length > 0) {
    searchInput.addEventListener('input', function () {
      stopAllScrubbers();
      const q = (searchInput.value || '').trim().toLowerCase();
      topicBtns.forEach(function (btn) {
        btn.classList.remove('is-active');
        btn.setAttribute('aria-selected', 'false');
      });
      if (showAllBtn) {
        showAllBtn.classList.toggle('is-active', !q);
      }

      let visibleCount = 0;
      anchors.forEach(function (anchor) {
        const panel = anchor.querySelector('.concept-panel');
        const haystack = (anchor.textContent || '').toLowerCase();
        const matches = !q || haystack.indexOf(q) !== -1;
        anchor.hidden = !matches;
        if (matches) {
          visibleCount += 1;
          if (q && panel) {
            panel.open = true;
          }
        }
      });

      if (searchEmpty) {
        searchEmpty.hidden = visibleCount > 0;
      }
    });
  }

  /* 1. Playable 3-Step Packet Scrubber */
  document.querySelectorAll('[data-scrubber]').forEach(function (box) {
    const stepBtns = Array.from(box.querySelectorAll('[data-scrub-step]'));
    const playBtn = box.querySelector('[data-scrub-play]');
    const svgEl = box.querySelector('[data-svg-stage]');
    const output = box.querySelector('[data-scrub-output]');
    let activeStep = 1;

    function setStep(stepNum) {
      activeStep = stepNum;
      if (svgEl) {
        svgEl.setAttribute('data-svg-stage', String(stepNum));
      }
      stepBtns.forEach(function (b) {
        const num = parseInt(b.getAttribute('data-scrub-step') || '1', 10);
        const match = num === stepNum;
        b.classList.toggle('is-active', match);
        b.setAttribute('aria-pressed', match ? 'true' : 'false');
        if (match && output) {
          output.textContent = b.getAttribute('data-scrub-caption') || '';
        }
      });
    }

    function stopBoxTimer() {
      const existing = scrubTimers.get(box);
      if (existing) {
        window.clearInterval(existing);
        scrubTimers.delete(box);
      }
      if (playBtn) {
        playBtn.textContent = '\u25B6 Play';
        playBtn.classList.remove('is-active');
      }
    }

    stepBtns.forEach(function (btn) {
      btn.addEventListener('click', function () {
        stopBoxTimer();
        const num = parseInt(btn.getAttribute('data-scrub-step') || '1', 10);
        setStep(num);
      });
    });

    if (playBtn) {
      playBtn.addEventListener('click', function () {
        if (scrubTimers.has(box)) {
          stopBoxTimer();
          return;
        }
        stopAllScrubbers();
        if (activeStep >= stepBtns.length) {
          setStep(1);
        } else {
          setStep(activeStep + 1);
        }
        playBtn.textContent = '\u23F8 Pause';
        playBtn.classList.add('is-active');

        const timerId = window.setInterval(function () {
          if (activeStep >= stepBtns.length) {
            stopBoxTimer();
            return;
          }
          setStep(activeStep + 1);
        }, 1400);
        scrubTimers.set(box, timerId);
      });
    }
  });

  /* 2. Before / After Wipe Comparison Slider */
  document.querySelectorAll('[data-wipe-lab]').forEach(function (box) {
    const stage = box.querySelector('.wipe-stage');
    const slider = box.querySelector('[data-wipe-slider]');
    const pctLabel = box.querySelector('[data-wipe-pct]');
    if (!stage || !slider) {
      return;
    }

    function updateWipe() {
      const raw = parseInt(slider.value || '50', 10);
      const val = Math.max(0, Math.min(100, isNaN(raw) ? 50 : raw));
      stage.style.setProperty('--wipe', val + '%');
      const badAlpha = val < 50 ? 0.38 + (val / 50) * 0.62 : 1;
      const safeAlpha = val > 50 ? 0.38 + ((100 - val) / 50) * 0.62 : 1;
      stage.style.setProperty('--bad-alpha', badAlpha.toFixed(2));
      stage.style.setProperty('--safe-alpha', safeAlpha.toFixed(2));
      if (pctLabel) {
        if (val <= 15) {
          pctLabel.textContent = val + '% · Hardened view';
        } else if (val >= 85) {
          pctLabel.textContent = val + '% · Unsafe view';
        } else {
          pctLabel.textContent = val + '% split';
        }
      }
    }

    slider.addEventListener('input', updateWipe);
    slider.addEventListener('change', updateWipe);
    updateWipe();
  });

  /* 3. Stripe-Style Live Toggle -> HTTP Response Playground */
  document.querySelectorAll('[data-playground]').forEach(function (box) {
    const maxPts = parseInt(box.getAttribute('data-pg-max') || '0', 10);
    const badge = box.querySelector('[data-pg-badge]');
    const checks = Array.from(box.querySelectorAll('[data-pg-check]'));
    const output = box.querySelector('[data-pg-output]');
    if (!output) {
      return;
    }

    function updatePlayground() {
      let earned = 0;
      const activeLines = [];

      checks.forEach(function (chk) {
        if (chk.checked) {
          const pts = parseInt(chk.getAttribute('data-pg-pts') || '0', 10);
          earned += isNaN(pts) ? 0 : pts;
          const line = chk.getAttribute('data-pg-line');
          if (line) {
            activeLines.push(line);
          }
        }
      });

      const missing = Math.max(0, maxPts - earned);
      if (badge) {
        badge.classList.remove('pill-tag--fail', 'pill-tag--warn', 'pill-tag--pass');
        if (missing === 0) {
          badge.classList.add('pill-tag--pass');
          badge.textContent = '[PASS 0 penalty]';
        } else if (earned > 0) {
          badge.classList.add('pill-tag--warn');
          badge.textContent = '[PARTIAL -' + missing + ' pts]';
        } else {
          badge.classList.add('pill-tag--fail');
          badge.textContent = '[FAIL -' + maxPts + ' pts]';
        }
      }

      while (output.firstChild) {
        output.removeChild(output.firstChild);
      }

      if (activeLines.length === 0) {
        const muted = document.createElement('span');
        muted.className = 'pg-muted';
        muted.textContent = '# Toggle switches on the left to harden this response.';
        output.appendChild(muted);
        return;
      }

      activeLines.forEach(function (lineText) {
        const lineEl = document.createElement('div');
        lineEl.className = 'pg-line';
        lineEl.textContent = lineText;
        output.appendChild(lineEl);
      });
    }

    checks.forEach(function (chk) {
      chk.addEventListener('change', updatePlayground);
    });
    updatePlayground();
  });

  /* Default Calm Spotlight Initialization */
  const hashId = window.location.hash ? window.location.hash.slice(1) : '';
  const initialId = validModuleIds.has(hashId)
    ? hashId
    : (anchors[0] ? anchors[0].id : '');

  renderProgress();
  if (initialId) {
    focusModule(initialId, { keepSearch: true });
  }
})();
