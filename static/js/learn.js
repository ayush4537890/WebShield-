/* WebShield v2.0 — Plain-English vs Technical Reading Level Toggle on /learn */

(function () {
  'use strict';

  const controls = document.getElementById('learn-mode-controls');
  const simpleBtn = document.getElementById('learn-mode-simple');
  const techBtn = document.getElementById('learn-mode-tech');
  const expandBtn = document.getElementById('learn-expand-all');
  const collapseBtn = document.getElementById('learn-collapse-all');

  const panels = document.querySelectorAll('.concept-panel');
  const deepDives = document.querySelectorAll('.tech-deep-dive');

  if (!controls || panels.length === 0) {
    return;
  }

  controls.hidden = false;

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
      panels.forEach(function (panel) {
        panel.open = true;
      });
    });
  }

  if (collapseBtn) {
    collapseBtn.addEventListener('click', function () {
      panels.forEach(function (panel) {
        panel.open = false;
      });
    });
  }
})();
