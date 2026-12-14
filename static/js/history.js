/* WebShield v2.0 — History Compare Selector & Accessible Dialog Delete Confirmation */

(function () {
  'use strict';

  // 1. Accessible <dialog> delete confirmation (fallback to window.confirm)
  const dialog = document.getElementById('delete-confirm-dialog');
  const dialogUrl = document.getElementById('delete-dialog-url');
  const dialogCancel = document.getElementById('delete-dialog-cancel');
  const dialogConfirm = document.getElementById('delete-dialog-confirm');
  let pendingDeleteForm = null;

  if (dialog && dialogCancel && dialogConfirm) {
    dialogCancel.addEventListener('click', function () {
      pendingDeleteForm = null;
      dialog.close();
    });
    dialogConfirm.addEventListener('click', function () {
      const formToSubmit = pendingDeleteForm;
      pendingDeleteForm = null;
      dialog.close();
      if (formToSubmit) {
        formToSubmit.submit();
      }
    });
  }

  document.querySelectorAll('[data-delete-form]').forEach(function (form) {
    form.addEventListener('submit', function (event) {
      const targetUrl = form.getAttribute('data-target-url') || 'this scan';
      if (dialog && typeof dialog.showModal === 'function') {
        event.preventDefault();
        pendingDeleteForm = form;
        if (dialogUrl) {
          dialogUrl.textContent = targetUrl;
        }
        dialog.showModal();
        return;
      }
      const confirmed = window.confirm('Delete audit record for ' + targetUrl + '?');
      if (!confirmed) {
        event.preventDefault();
      }
    });
  });

  // 2. Two-scan side-by-side comparison selector
  const compareToolbar = document.getElementById('compare-toolbar');
  const compareCountLabel = document.getElementById('compare-count-label');
  const compareGoBtn = document.getElementById('compare-go-btn');
  const checks = Array.from(document.querySelectorAll('[data-compare-check]'));
  const selectedIds = [];

  function syncCompareUI() {
    if (compareCountLabel) {
      compareCountLabel.textContent =
        selectedIds.length === 2
          ? 'Ready to compare #' + selectedIds[0] + ' and #' + selectedIds[1]
          : 'Select 2 scans to compare (' + selectedIds.length + '/2)';
    }
    if (compareGoBtn) {
      compareGoBtn.disabled = selectedIds.length !== 2;
    }
  }

  if (compareToolbar && checks.length >= 2) {
    compareToolbar.hidden = false;
    checks.forEach(function (box) {
      box.addEventListener('change', function () {
        const val = box.value;
        const idx = selectedIds.indexOf(val);
        if (box.checked) {
          if (idx === -1) {
            if (selectedIds.length >= 2) {
              const dropped = selectedIds.shift();
              const droppedBox = checks.find(function (c) {
                return c.value === dropped;
              });
              if (droppedBox) {
                droppedBox.checked = false;
              }
            }
            selectedIds.push(val);
          }
        } else if (idx !== -1) {
          selectedIds.splice(idx, 1);
        }
        syncCompareUI();
      });
    });

    if (compareGoBtn) {
      compareGoBtn.addEventListener('click', function () {
        if (selectedIds.length !== 2) {
          return;
        }
        const sorted = selectedIds
          .map(function (n) {
            return parseInt(n, 10);
          })
          .sort(function (x, y) {
            return x - y;
          });
        window.location.href = '/history/compare?a=' + sorted[0] + '&b=' + sorted[1];
      });
    }

    syncCompareUI();
  }
})();
