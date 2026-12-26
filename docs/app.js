'use strict';

(function () {
  var toggle = document.getElementById('nav-toggle');
  var nav = document.getElementById('primary-nav');

  if (toggle && nav) {
    toggle.addEventListener('click', function () {
      var expanded = toggle.getAttribute('aria-expanded') === 'true';
      toggle.setAttribute('aria-expanded', expanded ? 'false' : 'true');
      nav.classList.toggle('is-open', !expanded);
    });

    nav.querySelectorAll('a').forEach(function (link) {
      link.addEventListener('click', function () {
        if (nav.classList.contains('is-open')) {
          nav.classList.remove('is-open');
          toggle.setAttribute('aria-expanded', 'false');
        }
      });
    });
  }

  var liveStatus = document.getElementById('copy-live-status');

  function announce(message) {
    if (liveStatus) {
      liveStatus.textContent = message;
    }
  }

  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text);
    }
    return new Promise(function (resolve, reject) {
      try {
        var area = document.createElement('textarea');
        area.value = text;
        area.setAttribute('readonly', '');
        area.className = 'sr-only';
        document.body.appendChild(area);
        area.select();
        var ok = document.execCommand('copy');
        document.body.removeChild(area);
        if (ok) {
          resolve();
        } else {
          reject(new Error('Clipboard copy unavailable'));
        }
      } catch (err) {
        reject(err);
      }
    });
  }

  document.querySelectorAll('.copy-btn').forEach(function (button) {
    button.addEventListener('click', function () {
      var targetId = button.getAttribute('data-copy-target');
      if (!targetId) return;
      var target = document.getElementById(targetId);
      if (!target) return;
      var text = (target.textContent || '').trim();
      var originalLabel = button.getAttribute('data-label') || button.textContent || 'Copy';

      copyText(text)
        .then(function () {
          button.textContent = 'Copied!';
          announce('Copied ' + text + ' to clipboard.');
          window.setTimeout(function () {
            button.textContent = originalLabel;
          }, 1800);
        })
        .catch(function () {
          button.textContent = 'Select & Copy';
          announce('Clipboard access blocked. Please copy manually.');
        });
    });
  });

  var previewBox = document.getElementById('workflow-preview');
  var previewTitle = document.getElementById('workflow-preview-title');
  var previewCode = document.getElementById('workflow-preview-code');
  var previewClose = document.getElementById('workflow-preview-close');

  if (previewBox && previewTitle && previewCode) {
    document.querySelectorAll('.preview-workflow-btn').forEach(function (button) {
      button.addEventListener('click', function () {
        var filePath = button.getAttribute('data-workflow-src');
        var fileLabel = button.getAttribute('data-workflow-label') || filePath;
        if (!filePath) return;

        previewTitle.textContent = 'Loading ' + fileLabel + '...';
        previewCode.textContent = '';
        previewBox.hidden = false;

        fetch(filePath)
          .then(function (response) {
            if (!response.ok) {
              throw new Error('HTTP ' + response.status);
            }
            return response.text();
          })
          .then(function (rawJson) {
            var formatted = rawJson;
            try {
              formatted = JSON.stringify(JSON.parse(rawJson), null, 2);
            } catch (_err) {
              formatted = rawJson;
            }
            previewTitle.textContent = fileLabel;
            previewCode.textContent = formatted;
            previewBox.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
          })
          .catch(function () {
            previewTitle.textContent = fileLabel + ' — Preview unavailable';
            previewCode.textContent = 'Use the Download JSON button to save this workflow template locally.';
          });
      });
    });

    if (previewClose) {
      previewClose.addEventListener('click', function () {
        previewBox.hidden = true;
        previewCode.textContent = '';
      });
    }
  }
})();
