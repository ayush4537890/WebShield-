/* WebShield v2.0 — Theme Toggle (localStorage only), Mobile Drawer & Toast Notifications */

(function () {
  'use strict';

  var THEME_KEY = 'webshield_theme';
  var root = document.documentElement;
  var toastTimer = null;

  function readSavedTheme() {
    try {
      return window.localStorage.getItem(THEME_KEY) === 'light' ? 'light' : 'dark';
    } catch (e) {
      return 'dark';
    }
  }

  function applyTheme(theme) {
    if (theme === 'light') {
      root.setAttribute('data-theme', 'light');
    } else {
      root.removeAttribute('data-theme');
    }
    var btn = document.getElementById('theme-toggle-btn');
    if (btn) {
      var isLight = theme === 'light';
      var nextLabel = isLight ? 'Dark Mode' : 'Light Mode';
      var labelEl = btn.querySelector('.theme-toggle-label');
      if (labelEl) {
        labelEl.textContent = nextLabel;
      } else {
        btn.textContent = nextLabel;
      }
      btn.setAttribute('aria-pressed', isLight ? 'true' : 'false');
      btn.setAttribute('aria-label', 'Switch to ' + nextLabel);
      btn.setAttribute('title', 'Switch to ' + nextLabel);
    }
  }

  // Apply immediately before first paint to prevent theme flash.
  applyTheme(readSavedTheme());

  window.showWebShieldToast = function (message) {
    var region = document.getElementById('toast-region');
    if (!region || !message) {
      return;
    }
    region.textContent = String(message);
    region.hidden = false;
    region.classList.add('is-visible');
    if (toastTimer) {
      window.clearTimeout(toastTimer);
    }
    toastTimer = window.setTimeout(function () {
      region.classList.remove('is-visible');
      region.hidden = true;
    }, 2400);
  };

  document.addEventListener('DOMContentLoaded', function () {
    applyTheme(readSavedTheme());

    var themeBtn = document.getElementById('theme-toggle-btn');
    if (themeBtn) {
      themeBtn.addEventListener('click', function () {
        var next = root.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
        try {
          window.localStorage.setItem(THEME_KEY, next);
        } catch (e) {
          // Ignore storage quota / privacy-mode errors.
        }
        applyTheme(next);
      });
    }

    var navBtn = document.getElementById('nav-toggle-btn');
    var nav = document.getElementById('primary-site-nav');
    if (navBtn && nav) {
      navBtn.addEventListener('click', function () {
        var open = nav.classList.toggle('is-open');
        navBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
      });
    }
  });
})();
