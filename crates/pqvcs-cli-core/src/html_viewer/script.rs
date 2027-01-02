//! Shared client-side JavaScript helpers for offline proof and provenance
//! HTML viewers (theme toggle, clipboard copy, and polite ARIA announcements).

/// Shared inline JavaScript providing theme toggling, copy-to-clipboard, and
/// live-region status announcements with zero external dependencies.
pub const BASE_JS: &str = r#"
(function () {
  var statusEl = document.getElementById('viewer-status');
  function ordAnnounce(message) {
    if (!statusEl) return;
    statusEl.textContent = '';
    setTimeout(function () {
      statusEl.textContent = message;
    }, 10);
  }
  function ordCopyText(text, btn) {
    function markCopied() {
      if (!btn) return;
      var orig = btn.getAttribute('data-orig-label') || btn.textContent;
      btn.setAttribute('data-orig-label', orig);
      btn.textContent = 'Copied';
      btn.classList.add('copied');
      ordAnnounce('Copied command to clipboard');
      setTimeout(function () {
        btn.textContent = orig;
        btn.classList.remove('copied');
      }, 1500);
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(markCopied, function () {
        fallbackCopy(text, markCopied);
      });
    } else {
      fallbackCopy(text, markCopied);
    }
  }
  function fallbackCopy(text, onDone) {
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.left = '-9999px';
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand('copy');
      onDone();
    } catch (_e) {
      ordAnnounce('Copy unavailable; select text manually');
    }
    document.body.removeChild(ta);
  }
  var themes = ['auto', 'light', 'dark'];
  var themeIndex = 0;
  var themeBtn = document.getElementById('theme-toggle');
  function applyTheme(mode) {
    if (mode === 'auto') {
      document.documentElement.removeAttribute('data-theme');
    } else {
      document.documentElement.setAttribute('data-theme', mode);
    }
    if (themeBtn) {
      var label = mode.charAt(0).toUpperCase() + mode.slice(1);
      themeBtn.textContent = 'Theme: ' + label;
      themeBtn.setAttribute('aria-label', 'Theme: ' + label);
    }
    ordAnnounce('Theme set to ' + mode);
  }
  if (themeBtn) {
    themeBtn.addEventListener('click', function () {
      themeIndex = (themeIndex + 1) % themes.length;
      applyTheme(themes[themeIndex]);
    });
  }
  var headerCopy = document.getElementById('copy-cli-btn');
  var cliCmd = document.getElementById('cli-command');
  if (headerCopy && cliCmd) {
    headerCopy.addEventListener('click', function () {
      ordCopyText(cliCmd.textContent || '', headerCopy);
    });
  }
  document.addEventListener('click', function (ev) {
    var target = ev.target;
    if (target && target.classList && target.classList.contains('js-copy-cmd')) {
      var cmd = target.getAttribute('data-cmd') || '';
      ordCopyText(cmd, target);
    }
  });
  window.ordViewer = {
    announce: ordAnnounce,
    copyText: ordCopyText
  };
})();
"#;
