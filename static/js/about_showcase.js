/* WebShield v2.0 — /about Interactive 3D Showcase, Packet Trace & Explorers */

(function () {
  'use strict';

  const showcaseRoot = document.querySelector('.about-showcase');
  if (!showcaseRoot) {
    return;
  }

  const reduceMotion =
    window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const finePointer =
    window.matchMedia && window.matchMedia('(pointer: fine)').matches;

  showcaseRoot.classList.add('js-about-enhanced');

  // 1. Scroll-Reveal & Number Count-Up
  const revealNodes = Array.from(document.querySelectorAll('.reveal-on-scroll'));
  const countNodes = Array.from(document.querySelectorAll('[data-count-num]'));
  let countAnimated = false;

  function runCountUps() {
    if (countAnimated || reduceMotion || typeof window.requestAnimationFrame !== 'function') {
      return;
    }
    countAnimated = true;
    countNodes.forEach(function (el) {
      const target = parseInt(el.getAttribute('data-count-num') || '0', 10);
      if (!(target > 0)) return;
      const start = performance.now();
      const duration = 650;
      function step(now) {
        const p = Math.min(1, (now - start) / duration);
        const eased = 1 - Math.pow(1 - p, 3);
        el.textContent = String(Math.round(target * eased));
        if (p < 1) {
          window.requestAnimationFrame(step);
        } else {
          el.textContent = String(target);
        }
      }
      window.requestAnimationFrame(step);
    });
  }

  if ('IntersectionObserver' in window && !reduceMotion) {
    const obs = new IntersectionObserver(
      function (entries) {
        entries.forEach(function (entry) {
          if (entry.isIntersecting) {
            entry.target.classList.add('is-visible');
            if (entry.target.classList.contains('about-bento-grid')) {
              runCountUps();
            }
          }
        });
      },
      { threshold: 0.12 }
    );
    revealNodes.forEach(function (node, idx) {
      if (idx === 0) {
        node.classList.add('is-visible');
      }
      obs.observe(node);
    });
  } else {
    revealNodes.forEach(function (n) { n.classList.add('is-visible'); });
  }

  // 2. Hero Multi-Plane 3D Mouse Parallax Tilt
  const heroStage = document.getElementById('hero-3d-stage');
  const heroCard = heroStage ? heroStage.querySelector('.hero-3d-card') : null;
  if (heroStage && heroCard && finePointer && !reduceMotion) {
    heroStage.addEventListener('mousemove', function (ev) {
      const rect = heroStage.getBoundingClientRect();
      const px = (ev.clientX - rect.left) / rect.width - 0.5;
      const py = (ev.clientY - rect.top) / rect.height - 0.5;
      heroCard.style.setProperty('--rx', (py * -9).toFixed(2) + 'deg');
      heroCard.style.setProperty('--ry', (px * 9).toFixed(2) + 'deg');
    });
    heroStage.addEventListener('mouseleave', function () {
      heroCard.style.setProperty('--rx', '0deg');
      heroCard.style.setProperty('--ry', '0deg');
    });
  }

  // 3. Bento Cursor Spotlight Tracking
  document.querySelectorAll('.about-bento-card').forEach(function (card) {
    card.addEventListener('mousemove', function (ev) {
      const rect = card.getBoundingClientRect();
      card.style.setProperty('--mouse-x', (ev.clientX - rect.left).toFixed(0) + 'px');
      card.style.setProperty('--mouse-y', (ev.clientY - rect.top).toFixed(0) + 'px');
    });
  });

  // 4. Interactive Dual-Engine Pipeline & Packet-Trace Playback
  const modeBtns = Array.from(document.querySelectorAll('[data-pipe-mode]'));
  const pipePanels = Array.from(document.querySelectorAll('[data-pipe-panel]'));
  const traceOutput = document.getElementById('pipe-trace-output');
  const traceToggleBtn = document.getElementById('pipe-trace-toggle');

  let activeMode = 'website';
  let activeStepIdx = 0;
  let playbackTimer = 0;

  function getActiveStepCards() {
    const activePanel = pipePanels.find(function (p) {
      return p.getAttribute('data-pipe-panel') === activeMode;
    });
    return activePanel ? Array.from(activePanel.querySelectorAll('.pipe-step-card')) : [];
  }

  function highlightPipelineStep(idx) {
    const cards = getActiveStepCards();
    if (cards.length === 0) return;
    activeStepIdx = ((idx % cards.length) + cards.length) % cards.length;
    cards.forEach(function (card, i) {
      card.classList.toggle('is-active', i === activeStepIdx);
    });
    const chosen = cards[activeStepIdx];
    if (traceOutput && chosen) {
      traceOutput.textContent = chosen.getAttribute('data-pipe-trace') || '';
    }
  }

  function switchPipelineMode(mode) {
    activeMode = mode;
    modeBtns.forEach(function (btn) {
      const isMatch = btn.getAttribute('data-pipe-mode') === mode;
      btn.classList.toggle('is-active', isMatch);
      btn.setAttribute('aria-selected', isMatch ? 'true' : 'false');
    });
    pipePanels.forEach(function (panel) {
      panel.hidden = panel.getAttribute('data-pipe-panel') !== mode;
    });
    highlightPipelineStep(0);
  }

  modeBtns.forEach(function (btn) {
    btn.addEventListener('click', function () {
      const mode = btn.getAttribute('data-pipe-mode');
      if (mode) switchPipelineMode(mode);
    });
  });

  pipePanels.forEach(function (panel) {
    panel.querySelectorAll('.pipe-step-card').forEach(function (card) {
      card.addEventListener('click', function () {
        stopPlayback();
        const idx = parseInt(card.getAttribute('data-pipe-step-idx') || '0', 10);
        highlightPipelineStep(idx);
      });
    });
  });

  function stopPlayback() {
    if (playbackTimer) {
      window.clearInterval(playbackTimer);
      playbackTimer = 0;
    }
    if (traceToggleBtn) {
      traceToggleBtn.textContent = '\u25B6 Play Packet Trace';
      traceToggleBtn.classList.remove('is-playing');
    }
  }

  function startPlayback() {
    stopPlayback();
    if (traceToggleBtn) {
      traceToggleBtn.textContent = '\u23F8 Pause Trace';
      traceToggleBtn.classList.add('is-playing');
    }
    highlightPipelineStep(activeStepIdx + 1);
    playbackTimer = window.setInterval(function () {
      highlightPipelineStep(activeStepIdx + 1);
    }, 1500);
  }

  if (traceToggleBtn) {
    traceToggleBtn.addEventListener('click', function () {
      if (playbackTimer) {
        stopPlayback();
      } else {
        startPlayback();
      }
    });
  }

  // 5. Click-to-Inspect 7-Module Console
  const modTiles = Array.from(document.querySelectorAll('[data-mod-tile]'));
  const inspModTag = document.getElementById('insp-mod-tag');
  const inspModRules = document.getElementById('insp-mod-rules');
  const inspModDed = document.getElementById('insp-mod-ded');
  const inspModTitle = document.getElementById('insp-mod-title');
  const inspModDesc = document.getElementById('insp-mod-desc');
  const inspModLearn = document.getElementById('insp-mod-learn-link');

  function activateModuleTile(tileBtn, focusBtn) {
    modTiles.forEach(function (t) {
      const match = t === tileBtn;
      t.classList.toggle('is-active', match);
      t.setAttribute('aria-selected', match ? 'true' : 'false');
    });
    if (focusBtn) tileBtn.focus();

    const num = tileBtn.getAttribute('data-mod-num') || '';
    const owaspFull = tileBtn.getAttribute('data-mod-owasp') || '';
    const shortOwasp = owaspFull.split(' - ')[0] || owaspFull;
    const rules = tileBtn.getAttribute('data-mod-rules') || '0';
    const ded = tileBtn.getAttribute('data-mod-deduction') || '20';

    if (inspModTag) inspModTag.textContent = num + ' \u00B7 ' + shortOwasp;
    if (inspModRules) inspModRules.textContent = rules + ' rules';
    if (inspModDed) inspModDed.textContent = 'Max -' + ded + ' pts';
    if (inspModTitle) inspModTitle.textContent = tileBtn.getAttribute('data-mod-name') || '';
    if (inspModDesc) inspModDesc.textContent = tileBtn.getAttribute('data-mod-desc') || '';
    if (inspModLearn) {
      inspModLearn.setAttribute('href', tileBtn.getAttribute('data-mod-learn-url') || '/learn');
    }
  }

  modTiles.forEach(function (tile, idx) {
    tile.addEventListener('click', function () {
      activateModuleTile(tile, false);
    });
    tile.addEventListener('keydown', function (ev) {
      let next = -1;
      if (ev.key === 'ArrowRight') next = (idx + 1) % modTiles.length;
      else if (ev.key === 'ArrowLeft') next = (idx - 1 + modTiles.length) % modTiles.length;
      if (next !== -1 && modTiles[next]) {
        ev.preventDefault();
        activateModuleTile(modTiles[next], true);
      }
    });
  });

  // 6. OWASP 10-Tile Visual Heatmap Filter & Click Inspector
  const owaspFilterBtns = Array.from(document.querySelectorAll('[data-owasp-filter]'));
  const owaspTiles = Array.from(document.querySelectorAll('[data-owasp-tile]'));
  const inspOwaspTitle = document.getElementById('insp-owasp-title');
  const inspOwaspNote = document.getElementById('insp-owasp-note');

  function selectOwaspTile(tile) {
    owaspTiles.forEach(function (t) {
      t.classList.toggle('is-selected', t === tile);
    });
    const code = tile.getAttribute('data-owasp-code') || '';
    const name = tile.getAttribute('data-owasp-name') || '';
    const note = tile.getAttribute('data-owasp-note') || '';
    if (inspOwaspTitle) inspOwaspTitle.textContent = code + ' \u2014 ' + name;
    if (inspOwaspNote) inspOwaspNote.textContent = note;
  }

  owaspTiles.forEach(function (tile) {
    tile.addEventListener('click', function () {
      selectOwaspTile(tile);
    });
  });

  owaspFilterBtns.forEach(function (btn) {
    btn.addEventListener('click', function () {
      const mode = btn.getAttribute('data-owasp-filter') || 'all';
      owaspFilterBtns.forEach(function (b) {
        b.classList.toggle('is-active', b === btn);
      });
      let firstVisible = null;
      owaspTiles.forEach(function (tile) {
        const st = tile.getAttribute('data-owasp-state');
        const show = mode === 'all' || st === mode;
        tile.hidden = !show;
        if (show && !firstVisible) firstVisible = tile;
      });
      if (firstVisible) selectOwaspTile(firstVisible);
    });
  });
})();
