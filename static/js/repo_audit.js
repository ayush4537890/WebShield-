/* WebShield v2.0 — GitHub Repo Secret Checker UI Validation & Safe Clipboard Copy */

(function () {
  'use strict';

  const form = document.getElementById('repo-audit-form');
  const urlInput = document.getElementById('repo-url-input');
  const authCheck = document.getElementById('repo-authorized-checkbox');
  const submitBtn = document.getElementById('run-repo-audit-btn');
  const feedbackEl = document.getElementById('repo-form-feedback');

  function setFeedback(msg) {
    if (feedbackEl) {
      feedbackEl.textContent = msg || '';
    }
  }

  if (form && urlInput && authCheck) {
    form.addEventListener('submit', function (ev) {
      const val = urlInput.value.trim();
      if (!val) {
        ev.preventDefault();
        setFeedback('> error: please enter a public https://github.com/<owner>/<repo> URL.');
        urlInput.focus();
        return;
      }
      if (!/^https:\/\/(?:www\.)?github\.com\/[^/\s]+\/[^/\s]+/i.test(val)) {
        ev.preventDefault();
        setFeedback('> error: URL must start with https://github.com/<owner>/<repo>.');
        urlInput.focus();
        return;
      }
      if (!authCheck.checked) {
        ev.preventDefault();
        setFeedback('> error: confirm authorization before inspecting the public repository.');
        authCheck.focus();
        return;
      }
      setFeedback('');
      if (submitBtn) {
        submitBtn.disabled = true;
        submitBtn.classList.add('is-loading');
        const lbl = submitBtn.querySelector('.btn-label');
        if (lbl) {
          lbl.textContent = 'scanning public repo...';
        } else {
          submitBtn.textContent = 'scanning public repo...';
        }
      }
    });
  }

  function flashButton(btn, label, toastMsg) {
    const lbl = btn.querySelector('.btn-label') || btn;
    const orig = lbl.getAttribute('data-orig-label') || lbl.textContent;
    lbl.setAttribute('data-orig-label', orig);
    lbl.textContent = label;
    btn.classList.add('is-copied');
    if (typeof window.showWebShieldToast === 'function') {
      window.showWebShieldToast(toastMsg || 'Copied to clipboard.');
    }
    window.setTimeout(function () {
      lbl.textContent = orig;
      btn.classList.remove('is-copied');
    }, 1500);
  }

  function fallbackCopy(text) {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.top = '-9999px';
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try {
      ok = document.execCommand('copy');
    } catch (_) {
      ok = false;
    }
    document.body.removeChild(ta);
    return ok;
  }

  document.querySelectorAll('[data-copy-target]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      const targetId = btn.getAttribute('data-copy-target');
      const el = targetId ? document.getElementById(targetId) : null;
      const text = el ? el.textContent : '';
      if (!text) return;

      const msg = btn.getAttribute('data-copy-label') || 'Copied prompt to clipboard!';
      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        navigator.clipboard
          .writeText(text)
          .then(function () {
            flashButton(btn, '[copied]', msg);
          })
          .catch(function () {
            flashButton(btn, fallbackCopy(text) ? '[copied]' : '[press ctrl+c]', msg);
          });
      } else {
        flashButton(btn, fallbackCopy(text) ? '[copied]' : '[press ctrl+c]', msg);
      }
    });
  });
})();
