/* WebShield v1.0 Phase 1 — Client Interaction Helpers */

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
      submitBtn.textContent = 'running 7 security checks...';
    }
  }

  if (scanForm && targetInput && authCheckbox) {
    scanForm.addEventListener('submit', function (event) {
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
      setLoadingState();
      scanForm.submit();
    });
  });

  // 3. Scroll-to-top button
  const scrollBtn = document.getElementById('scroll-top-btn');
  if (scrollBtn) {
    window.addEventListener(
      'scroll',
      function () {
        if (window.scrollY > 240) {
          scrollBtn.classList.add('is-visible');
        } else {
          scrollBtn.classList.remove('is-visible');
        }
      },
      { passive: true }
    );

    scrollBtn.addEventListener('click', function () {
      window.scrollTo({ top: 0, behavior: 'smooth' });
    });
  }
})();
