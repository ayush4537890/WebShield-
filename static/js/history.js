/* WebShield v2.0 — History Delete Confirmation */

(function () {
  'use strict';

  document.querySelectorAll('[data-delete-form]').forEach(function (form) {
    form.addEventListener('submit', function (event) {
      const targetUrl = form.getAttribute('data-target-url') || 'this scan';
      const confirmed = window.confirm('Delete audit record for ' + targetUrl + '?');
      if (!confirmed) {
        event.preventDefault();
      }
    });
  });
})();
