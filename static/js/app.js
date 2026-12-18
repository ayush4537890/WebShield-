/* WebShield v2.0 — Client Interaction Helpers */

(function () {
  'use strict';

  // 1. Dismissible top announcement bar
  const noticeBar = document.getElementById('notice-bar');
  const closeNoticeBtn = document.getElementById('notice-close-btn');
  const NOTICE_STORAGE_KEY = 'webshield_notice_dismissed';

  if (noticeBar) {
    try {
      if (window.sessionStorage.getItem(NOTICE_STORAGE_KEY) === '1') {
        noticeBar.classList.add('is-hidden');
      }
    } catch (_) {
      // Ignore storage restrictions
    }

    if (closeNoticeBtn) {
      closeNoticeBtn.addEventListener('click', function () {
        noticeBar.classList.add('is-hidden');
        try {
          window.sessionStorage.setItem(NOTICE_STORAGE_KEY, '1');
        } catch (_) {
          // Ignore storage restrictions
        }
      });
    }
  }

  // 2. Scan form validation, loading state, and 1-click offline demo triggers
  const scanForm = document.getElementById('scan-form');
  const targetInput = document.getElementById('target-url-input');
  const authCheckbox = document.getElementById('authorized-checkbox');
  const submitBtn = document.getElementById('run-audit-btn');
  const feedbackEl = document.getElementById('form-feedback');

  function setFeedback(message) {
    if (feedbackEl) {
      feedbackEl.textContent = message || '';
    }
  }

  function setLoadingState() {
    if (submitBtn) {
      submitBtn.disabled = true;
      submitBtn.classList.add('is-loading');
      const lbl = submitBtn.querySelector('.btn-label');
      if (lbl) {
        lbl.textContent = 'running 7 security checks...';
      } else {
        submitBtn.textContent = 'running 7 security checks...';
      }
    }
  }

  if (scanForm && targetInput && authCheckbox) {
    scanForm.addEventListener('submit', function (event) {
      // When live_scan.js handles submission, let live_scan.js validate and stream
      if (scanForm.dataset.liveEnhanced === '1') {
        return;
      }

      const rawUrl = targetInput.value.trim();
      if (!rawUrl) {
        event.preventDefault();
        setFeedback('> error: please enter an http:// or https:// target URL.');
        targetInput.focus();
        return;
      }

      if (!/^https?:\/\//i.test(rawUrl)) {
        event.preventDefault();
        setFeedback('> error: URL must begin with http:// or https://.');
        targetInput.focus();
        return;
      }

      if (!authCheckbox.checked) {
        event.preventDefault();
        setFeedback('> error: confirm authorization checkbox before running an audit.');
        authCheckbox.focus();
        return;
      }

      setFeedback('');
      setLoadingState();
    });
  }

  const demoButtons = document.querySelectorAll('[data-demo-path]');
  demoButtons.forEach(function (button) {
    button.addEventListener('click', function () {
      const demoPath = button.getAttribute('data-demo-path');
      if (!demoPath || !scanForm || !targetInput || !authCheckbox) {
        return;
      }
      targetInput.value = window.location.origin + demoPath;
      authCheckbox.checked = true;
      setFeedback('');
      if (typeof scanForm.requestSubmit === 'function') {
        scanForm.requestSubmit();
      } else {
        setLoadingState();
        scanForm.submit();
      }
    });
  });

  // 2b. Clear buttons and trim-on-blur for URL inputs (/ and /repo-audit)
  document.querySelectorAll('[data-clear-input]').forEach(function (clearBtn) {
    const inputId = clearBtn.getAttribute('data-clear-input');
    const inp = inputId ? document.getElementById(inputId) : null;
    if (!inp) return;

    function syncClearVisibility() {
      clearBtn.hidden = !inp.value.trim();
    }

    inp.addEventListener('input', syncClearVisibility);
    inp.addEventListener('blur', function () {
      if (inp.value && inp.value !== inp.value.trim()) {
        inp.value = inp.value.trim();
      }
      syncClearVisibility();
    });
    clearBtn.addEventListener('click', function () {
      inp.value = '';
      syncClearVisibility();
      inp.focus();
      inp.dispatchEvent(new Event('input', { bubbles: true }));
    });
    syncClearVisibility();
  });

  // 3. Open matching concept panel on /learn when URL hash is provided (IDs start with digits)
  if (window.location.hash && window.location.hash.length > 1) {
    const targetId = decodeURIComponent(window.location.hash.slice(1));
    const el = document.getElementById(targetId);
    if (el && el.tagName === 'DETAILS') {
      el.open = true;
      el.scrollIntoView({ behavior: 'auto', block: 'start' });
      el.classList.add('is-jump-highlight');
      window.setTimeout(function () {
        el.classList.remove('is-jump-highlight');
      }, 1200);
    }
  }

  // 4. Scroll-to-top button + Scroll-aware sticky header depth
  const scrollBtn = document.getElementById('scroll-top-btn');
  const siteHeader = document.querySelector('.site-header');
  function syncScrollUi() {
    const y = window.scrollY || 0;
    if (scrollBtn) {
      scrollBtn.classList.toggle('is-visible', y > 240);
    }
    if (siteHeader) {
      siteHeader.classList.toggle('is-scrolled', y > 16);
    }
  }
  window.addEventListener('scroll', syncScrollUi, { passive: true });
  syncScrollUi();

  if (scrollBtn) {
    scrollBtn.addEventListener('click', function () {
      const reduceMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
      window.scrollTo({ top: 0, behavior: reduceMotion ? 'auto' : 'smooth' });
    });
  }

  // 5. Quick '/' keyboard shortcut to focus search or URL bar
  document.addEventListener('keydown', function (ev) {
    if (ev.key !== '/' || ev.ctrlKey || ev.metaKey || ev.altKey) {
      return;
    }
    const active = document.activeElement;
    if (
      active &&
      (active.tagName === 'INPUT' ||
        active.tagName === 'TEXTAREA' ||
        active.tagName === 'SELECT' ||
        active.isContentEditable)
    ) {
      return;
    }
    const targetField =
      document.getElementById('learn-search-input') ||
      document.getElementById('history-q') ||
      document.getElementById('target-url-input') ||
      document.getElementById('repo-url-input');
    if (targetField) {
      ev.preventDefault();
      targetField.focus();
      if (typeof targetField.select === 'function') {
        targetField.select();
      }
    }
  });

  // 6. Scanner Homepage First-Impression 3D Tilt & Bento Spotlight Glow
  const reduceMotionPref =
    window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const finePointerPref =
    window.matchMedia && window.matchMedia('(pointer: fine)').matches;

  const homeVisual = document.getElementById('hero-visual-frame');
  if (homeVisual && finePointerPref && !reduceMotionPref) {
    homeVisual.addEventListener('mousemove', function (ev) {
      const r = homeVisual.getBoundingClientRect();
      const x = (ev.clientX - r.left) / r.width - 0.5;
      const y = (ev.clientY - r.top) / r.height - 0.5;
      homeVisual.style.setProperty('--hx', (y * -7).toFixed(2) + 'deg');
      homeVisual.style.setProperty('--hy', (x * 7).toFixed(2) + 'deg');
    });
    homeVisual.addEventListener('mouseleave', function () {
      homeVisual.style.setProperty('--hx', '0deg');
      homeVisual.style.setProperty('--hy', '0deg');
    });
  }

  document.querySelectorAll('.bento-card').forEach(function (card) {
    card.addEventListener('mousemove', function (ev) {
      const r = card.getBoundingClientRect();
      card.style.setProperty('--mouse-x', (ev.clientX - r.left).toFixed(0) + 'px');
      card.style.setProperty('--mouse-y', (ev.clientY - r.top).toFixed(0) + 'px');
    });
  });
})();
