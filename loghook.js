/* loghook.js -- mirror everything printed on screen to a server-side log file.
 *
 * Loaded by jb.html and probe.html before the run scripts. Two sources are
 * captured into one line stream:
 *   - console.log/info/warn/error/debug
 *   - the on-screen log containers (#out, #console, #log, #scr, #early),
 *     diffed by text so appended lines are forwarded once
 *
 * The stream is POSTed in small batches to /log, which serve.sh appends to
 * logs/console-<session>.log on the machine hosting this folder. Hosted on a
 * plain static server (GitHub Pages) the POSTs 404, and after four failures
 * the transport parks itself and a "save console log" blob link appears
 * instead.
 */
(function () {
  if (window.__loghook) return;
  window.__loghook = true;

  var POST_URL = (typeof window !== 'undefined' && window.LOG_SINK) ? window.LOG_SINK : '/log';
  var FLUSH_MS = 400;
  var MAX_FAILS = 4;
  var TARGETS = ['out', 'console', 'log', 'scr', 'early'];

  var queue = [];
  var all = [];
  var fails = 0;
  var dead = false;
  var lastLine = '';
  var lastLineAt = 0;
  var downloadReady = false;

  function stamp() {
    var d = new Date();
    function p(n) { return (n < 10 ? '0' : '') + n; }
    return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) +
      ' ' + p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds());
  }

  function push(line, src) {
    line = String(line == null ? '' : line);
    if (!line.length) return;
    var now = Date.now();
    if (line === lastLine && now - lastLineAt < 2000) return;
    lastLine = line;
    lastLineAt = now;
    queue.push(line);
    all.push(line);
    if (all.length > 40000) all.splice(0, all.length - 40000);
  }

  // ---- on-screen containers ------------------------------------------------
  var lastSeen = {};

  function harvest(id) {
    var el = document.getElementById(id);
    if (!el) return;
    var txt = el.textContent || '';
    var prev = lastSeen[id] || '';
    if (txt === prev) return;
    var add = '';
    if (prev && txt.indexOf(prev) === 0) {
      add = txt.slice(prev.length);
    } else if (prev && txt.length > prev.length && txt.lastIndexOf(prev) === txt.length - prev.length) {
      add = txt.slice(0, txt.length - prev.length);
    } else if (!prev) {
      add = txt;
    } else {
      push('--- redraw ' + id + ' ---', 'dom');
      add = txt;
    }
    lastSeen[id] = txt;
    var lines = add.split('\n');
    for (var i = 0; i < lines.length; i++) push(lines[i], 'dom');
  }

  function harvestAll() {
    for (var i = 0; i < TARGETS.length; i++) harvest(TARGETS[i]);
  }

  function observe() {
    for (var i = 0; i < TARGETS.length; i++) {
      var el = document.getElementById(TARGETS[i]);
      if (!el) continue;
      lastSeen[TARGETS[i]] = el.textContent || '';
      try {
        new MutationObserver(harvestAll).observe(el, {
          childList: true, characterData: true, subtree: true,
        });
      } catch (e) {}
    }
    // containers that appear later (jb-g creates #out content lazily)
    try {
      new MutationObserver(function () { harvestAll(); }).observe(
        document.body || document.documentElement, { childList: true, subtree: true });
    } catch (e) {}
  }

  // ---- console -------------------------------------------------------------
  var con = window.console || (window.console = {});
  ['log', 'info', 'warn', 'error', 'debug'].forEach(function (m) {
    var orig = con[m];
    con[m] = function () {
      try {
        var parts = [];
        for (var i = 0; i < arguments.length; i++) {
          var a = arguments[i];
          parts.push(typeof a === 'string' ? a : (a && a.stack) ? a.stack : String(a));
        }
        push('console.' + m + ': ' + parts.join(' '), 'console');
      } catch (e) {}
      if (orig) try { orig.apply(con, arguments); } catch (e) {}
    };
  });

  window.addEventListener('error', function (e) {
    push('window.onerror: ' + (e && e.message ? e.message : e) +
      (e && e.filename ? ' @ ' + e.filename + ':' + e.lineno : ''), 'err');
  });
  window.addEventListener('unhandledrejection', function (e) {
    var r = e && e.reason;
    push('unhandledrejection: ' + (r && r.message ? r.message : r), 'err');
  });

  // ---- transport -----------------------------------------------------------
  function saveLink() {
    if (downloadReady) return;
    downloadReady = true;
    try {
      var blob = new Blob([all.join('\n') + '\n'], { type: 'text/plain' });
      var a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = 'console.log';
      a.textContent = 'save console log';
      a.style.cssText = 'position:fixed;right:10px;bottom:10px;z-index:99999;' +
        'background:#111;color:#7df3ff;padding:8px 12px;border:1px solid #0a4a5e;' +
        'border-radius:6px;font:12px monospace;text-decoration:none';
      (document.body || document.documentElement).appendChild(a);
    } catch (e) {}
  }

  function flush() {
    if (dead) { saveLink(); return; }
    if (!queue.length) return;
    var body = queue.join('\n') + '\n';
    queue = [];
    var ctrl = ('AbortController' in window) ? new AbortController() : null;
    var opts = {
      method: 'POST',
      headers: { 'Content-Type': 'text/plain;charset=utf-8' },
      body: body,
      keepalive: true,
    };
    if (ctrl) opts.signal = ctrl.signal;
    try {
      fetch(POST_URL, opts).then(function (res) {
        if (res && (res.status === 204 || res.status === 200 || res.ok)) { fails = 0; }
        else { fails++; }
        if (fails >= MAX_FAILS) { dead = true; saveLink(); }
      }).catch(function () {
        fails++;
        if (fails >= MAX_FAILS) { dead = true; saveLink(); }
      });
    } catch (e) {
      fails++;
      if (fails >= MAX_FAILS) { dead = true; saveLink(); }
    }
  }

  function boot() {
    push('--- loghook start ' + stamp() + ' ---', 'boot');
    push('url: ' + location.href, 'boot');
    push('ua: ' + (navigator.userAgent || ''), 'boot');
    observe();
    harvestAll();
    setInterval(function () { harvestAll(); flush(); }, FLUSH_MS);
    window.addEventListener('pagehide', function () { harvestAll(); flush(); });
    window.addEventListener('beforeunload', function () { harvestAll(); flush(); });
    try {
      var k = window.__loghookLocal;
      if (k) localStorage.setItem('loghook_ring', all.slice(-3000).join('\n'));
      setInterval(function () {
        try { localStorage.setItem('loghook_ring', all.slice(-3000).join('\n')); } catch (e) {}
      }, 5000);
    } catch (e) {}
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }
})();
