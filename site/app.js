(function () {
  'use strict';

  var body = document.body;
  var page = body.getAttribute('data-page');

  var reduceMotion = false;
  try {
    reduceMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  } catch (e) {}

  /* ----------------------------- preferences ----------------------------- */

  var PREF_KEY = 'tessera.prefs';
  var prefs = { scan: true, sound: false, verbose: false, plan: false };

  function loadPrefs() {
    try {
      var raw = localStorage.getItem(PREF_KEY);
      if (!raw) return;
      var o = JSON.parse(raw);
      if (!o) return;
      if (o.hasOwnProperty('scan')) prefs.scan = !!o.scan;
      if (o.hasOwnProperty('sound')) prefs.sound = !!o.sound;
      if (o.hasOwnProperty('verbose')) prefs.verbose = !!o.verbose;
      if (o.hasOwnProperty('plan')) prefs.plan = !!o.plan;
    } catch (e) {}
  }

  function savePrefs() {
    try { localStorage.setItem(PREF_KEY, JSON.stringify(prefs)); } catch (e) {}
  }

  var actx = null;
  function tone(freq, dur) {
    if (!prefs.sound) return;
    try {
      if (!actx) {
        var Ctx = window.AudioContext || window.webkitAudioContext;
        if (!Ctx) return;
        actx = new Ctx();
      }
      if (actx.state === 'suspended' && actx.resume) actx.resume();
      var o = actx.createOscillator();
      var g = actx.createGain();
      o.type = 'square';
      o.frequency.value = freq;
      var t = actx.currentTime;
      g.gain.setValueAtTime(0.018, t);
      g.gain.exponentialRampToValueAtTime(0.0001, t + (dur || 0.045));
      o.connect(g);
      g.connect(actx.destination);
      o.start(t);
      o.stop(t + (dur || 0.045));
    } catch (e) {}
  }

  /* ------------------------------- helpers ------------------------------- */

  function el(id) { return document.getElementById(id); }

  function make(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.appendChild(document.createTextNode(text));
    return n;
  }

  function copyText(text, done) {
    function fallback() {
      var t = document.createElement('textarea');
      t.value = text;
      t.setAttribute('readonly', 'readonly');
      t.style.position = 'absolute';
      t.style.left = '-9999px';
      document.body.appendChild(t);
      t.select();
      var ok = false;
      try { ok = document.execCommand('copy'); } catch (e) {}
      document.body.removeChild(t);
      done(ok);
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () { done(true); }, fallback);
    } else {
      fallback();
    }
  }

  /* -------------------------------- gate --------------------------------- */

  if (page === 'gate') {
    var gateForm = el('gate-form');
    var gateKey = el('key');
    var gateError = el('gate-error');

    try {
      var saved = sessionStorage.getItem('tessera.key');
      if (saved) gateKey.value = saved;
    } catch (e) {}

    gateKey.addEventListener('input', function () {
      gateError.textContent = '';
      var v = gateKey.value.replace(/[^0-9a-fA-F]/g, '').toLowerCase();
      if (v !== gateKey.value) gateKey.value = v;
    });

    gateForm.addEventListener('submit', function (ev) {
      ev.preventDefault();
      var key = gateKey.value.trim().toLowerCase();
      if (!/^[a-f0-9]{32}$/.test(key)) {
        gateError.textContent = 'That key is not 32 hex characters.';
        gateKey.focus();
        tone(220, 0.08);
        return;
      }
      if (location.protocol === 'file:') {
        gateError.textContent = 'Open this from the Tessera host, not a file.';
        return;
      }
      try { sessionStorage.setItem('tessera.key', key); } catch (e) {}
      tone(660, 0.06);
      location.href = '/b/' + key + '/';
    });
    return;
  }

  if (page !== 'console') return;

  /* ------------------------------- console ------------------------------- */

  loadPrefs();

  var term = el('term');
  var statusText = el('status-text');
  var led = el('led');
  var runBtn = el('run');
  var keyChip = el('key-chip');

  var brandKey = '';
  var m = location.pathname.match(/\/b\/([a-f0-9]{32})\//i);
  if (m) brandKey = m[1].toLowerCase();
  keyChip.textContent = brandKey ? brandKey.slice(0, 4) + '\u2026' + brandKey.slice(-4) : 'local';

  function setStatus(text, kind) {
    statusText.textContent = text;
    led.className = 'led' + (kind ? ' is-' + kind : '');
    runBtn.className = 'run' + (kind === 'busy' ? ' is-busy' : '');
  }

  function appendLine(time, kind, text, cls) {
    var line = make('span', 'line');
    if (time) line.appendChild(make('span', 't', time));
    line.appendChild(make('span', 'k' + (kind ? ' ' + kind : ''), kind || ''));
    var msg = make('span', cls || '', text);
    line.appendChild(msg);
    term.appendChild(line);
    term.scrollTop = term.scrollHeight;
    return line;
  }

  function appendRaw(text, cls) {
    var line = make('span', 'line');
    line.appendChild(make('span', cls || 'raw', text));
    term.appendChild(line);
    term.scrollTop = term.scrollHeight;
  }

  function addWideReadout() {
    if (!window.innerWidth || window.innerWidth < 900) return;
    var rows = [
      '',
      'install plan',
      '  stage0    dpkg + bash               11.5 MB   if needed',
      '  apt7      0.7.25.3-9                 268 KB',
      '  apt7-lib  0.7.25.3-14                466 KB',
      '  apt7-key  0.7.25.3-3                   3 KB',
      '  bdb       4.6.21-5                   483 KB',
      '  gnupg     1.4.8-4                    471 KB',
      '  uikittools 1.1.12                     32 KB',
      '  breakfast 1.1.0                      646 KB',
      '  procyon   1.0 + stages              6.3 MB',
      '',
      'payload',
      '  fetched                               20,146,778 B',
      '  stage0                                11,510,784 B',
      '  packages                              7 debs + procyon',
      '  verify                                sha-256 pinned',
      '',
      'notes',
      '  safari must stay open during the handoff',
      '  a panic reboots into procyon; rerun',
      '  stage0 runs only when dpkg is missing',
      '  no cydia, no ssh, no apple id',
      '',
      'device',
      '  iPhone5,1 / N41AP',
      '  iOS 10.3.3 / 14G60',
      '  kernel xnu-3789.70.16~4',
      '',
      'commands   help  status  plan  run  clear  retry'
    ];
    for (var i = 0; i < rows.length; i++) appendRaw(rows[i], (rows[i] === 'install plan' || rows[i] === 'payload' || rows[i] === 'notes' || rows[i] === 'device' || rows[i] === 'commands') ? 'head' : 'raw');
  }

  function bootLines() {
    var lines = [
      ['00:00', '', 'tessera 0.9 / armv7'],
      ['00:00', '', 'target iPhone5,1 \u00b7 10.3.3'],
      ['00:01', 'ok', 'webcontent handoff ready'],
      ['00:01', '', 'payload 20.1 MB \u00b7 9 files'],
      ['00:02', 'warn', 'stage0 11.5 MB \u00b7 if needed'],
      ['00:02', 'warn', 'v0rtex \u00b7 nondeterministic']
    ];
    if (prefs.verbose) {
      lines.push(['00:02', '', 'chain 7117 \u2192 v0rtex \u2192 tfp0']);
      lines.push(['00:02', '', 'iosurface root reachable']);
    }
    lines.push(['00:03', 'ok', 'ready \u00b7 type help']);
    return lines;
  }

  function boot() {
    var lines = bootLines();
    term.innerHTML = '';
    if (reduceMotion) {
      for (var i = 0; i < lines.length; i++) appendLine(lines[i][0], lines[i][1], lines[i][2]);
      addWideReadout();
      term.scrollTop = 0;
      setStatus('ready');
      return;
    }
    var i = 0;
    function next() {
      if (i >= lines.length) { addWideReadout(); if (term.scrollHeight <= term.clientHeight) term.scrollTop = 0; setStatus('ready'); return; }
      appendLine(lines[i][0], lines[i][1], lines[i][2]);
      i++;
      setTimeout(next, 140);
    }
    setTimeout(next, 180);
  }

  /* options */
  var optScan = el('opt-scan');
  var optSound = el('opt-sound');
  var optVerbose = el('opt-verbose');
  var optPlan = el('opt-plan');

  optScan.checked = prefs.scan;
  optSound.checked = prefs.sound;
  optVerbose.checked = prefs.verbose;
  optPlan.checked = prefs.plan;

  function reflectPrefs() {
    if (prefs.scan) body.classList.add('scan');
    else body.classList.remove('scan');
  }

  optScan.addEventListener('change', function () { prefs.scan = optScan.checked; savePrefs(); reflectPrefs(); tone(520, 0.04); });
  optSound.addEventListener('change', function () { prefs.sound = optSound.checked; savePrefs(); tone(660, 0.06); });
  optVerbose.addEventListener('change', function () { prefs.verbose = optVerbose.checked; savePrefs(); boot(); tone(580, 0.04); });
  optPlan.addEventListener('change', function () { prefs.plan = optPlan.checked; savePrefs(); tone(600, 0.04); });

  reflectPrefs();

  /* sheets */
  var confirmWrap = el('confirm-wrap');
  var planWrap = el('plan-wrap');
  var hold = el('hold');
  var holdFill = el('hold-fill');
  var lastFocus = null;
  var sheetTimer = null;

  function openSheet(wrap, focusEl, label) {
    lastFocus = document.activeElement;
    wrap.hidden = false;
    if (sheetTimer) { clearTimeout(sheetTimer); sheetTimer = null; }
    sheetTimer = setTimeout(function () { wrap.classList.add('open'); }, 12);
    setTimeout(function () { if (focusEl && focusEl.focus) focusEl.focus(); }, 60);
    setStatus(label || 'confirm', 'busy');
    tone(440, 0.05);
  }

  function closeSheet(wrap) {
    wrap.classList.remove('open');
    sheetTimer = setTimeout(function () { wrap.hidden = true; }, 190);
    if (lastFocus && lastFocus.focus) lastFocus.focus();
    setStatus('ready');
  }

  var confirmClose = el('confirm-close');
  var confirmCancel = el('confirm-cancel');
  var planClose = el('plan-close');
  var planOpen = el('plan-open');

  confirmClose.addEventListener('click', function () { closeSheet(confirmWrap); });
  confirmCancel.addEventListener('click', function () { closeSheet(confirmWrap); });
  planClose.addEventListener('click', function () { closeSheet(planWrap); });
  planOpen.addEventListener('click', function () { openSheet(planWrap, planWrap.querySelector('.sheet'), 'plan'); });

  confirmWrap.addEventListener('click', function (e) { if (e.target === confirmWrap) closeSheet(confirmWrap); });
  planWrap.addEventListener('click', function (e) { if (e.target === planWrap) closeSheet(planWrap); });

  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape' || e.keyCode === 27) {
      if (!confirmWrap.hidden) closeSheet(confirmWrap);
      else if (!planWrap.hidden) closeSheet(planWrap);
    }
  });

  /* run */
  runBtn.addEventListener('click', function () {
    tone(520, 0.05);
    if (prefs.plan) { openSheet(planWrap, planWrap.querySelector('.sheet'), 'plan'); return; }
    openSheet(confirmWrap, confirmWrap.querySelector('.sheet'));
  });

  var holding = false;
  var holdDone = false;
  var holdStart = 0;
  var holdTimer = null;
  var holdRaf = null;

  function holdTick() {
    if (!holding) return;
    var p = (Date.now() - holdStart) / 1100;
    if (p > 1) p = 1;
    holdFill.style.width = (p * 100) + '%';
    if (p < 1) holdRaf = requestAnimationFrame(holdTick);
  }

  function beginHold(e) {
    if (e) e.preventDefault();
    if (holding) return;
    holding = true;
    holdDone = false;
    holdStart = Date.now();
    holdFill.style.width = '0%';
    holdTick();
    holdTimer = setTimeout(completeHold, 1100);
  }

  function endHold() {
    if (!holding) return;
    holding = false;
    if (holdTimer) { clearTimeout(holdTimer); holdTimer = null; }
    if (holdRaf) { cancelAnimationFrame(holdRaf); holdRaf = null; }
    if (!holdDone) holdFill.style.width = '0%';
  }

  function completeHold() {
    if (holdDone) return;
    holdDone = true;
    holding = false;
    holdFill.style.width = '100%';
    tone(760, 0.09);
    closeSheet(confirmWrap);
    setStatus('handoff', 'busy');
    appendLine(nowStamp(), 'ok', 'handoff \u2192 run.html');
    setTimeout(function () { location.href = 'run.html'; }, 700);
  }

  function nowStamp() {
    var d = new Date();
    function p(n) { return (n < 10 ? '0' : '') + n; }
    return p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds());
  }

  hold.addEventListener('mousedown', beginHold);
  hold.addEventListener('touchstart', beginHold, false);
  document.addEventListener('mouseup', endHold);
  document.addEventListener('touchend', endHold);
  document.addEventListener('touchcancel', endHold);

  hold.addEventListener('keydown', function (e) {
    if ((e.key === ' ' || e.key === 'Enter' || e.keyCode === 32 || e.keyCode === 13) && !e.repeat) {
      beginHold(e);
    }
  });
  hold.addEventListener('keyup', function (e) {
    if (e.key === ' ' || e.key === 'Enter' || e.keyCode === 32 || e.keyCode === 13) endHold();
  });

  /* retry + copy */
  el('retry').addEventListener('click', function () { location.reload(); });

  el('copy').addEventListener('click', function () {
    var base = location.origin + location.pathname.replace(/[^/]*$/, '');
    var cmd = 'TESSERA_URL=' + base + 'run.html ./bootstrap/retry.sh 8';
    var btn = this;
    copyText(cmd, function (ok) {
      btn.textContent = ok ? 'Copied' : 'Copy failed';
      tone(ok ? 700 : 240, 0.06);
      setTimeout(function () { btn.textContent = 'Copy retry command'; }, 1400);
    });
  });

  /* prompt */
  var promptForm = el('prompt-form');
  var promptInput = el('prompt-input');

  function out(text, cls) { appendLine(nowStamp(), '', text, cls || 'out'); }

  promptForm.addEventListener('submit', function (e) {
    e.preventDefault();
    var raw = promptInput.value;
    var cmd = raw.replace(/^\s+|\s+$/g, '').toLowerCase();
    if (!cmd) return;
    promptInput.value = '';
    appendLine(nowStamp(), '', 'tessera \u203a ' + raw, 'cmd');
    tone(540, 0.035);

    if (cmd === 'help') {
      out('help \u00b7 status \u00b7 plan \u00b7 run \u00b7 clear \u00b7 retry');
    } else if (cmd === 'status') {
      out('target iPhone5,1 \u00b7 iOS 10.3.3 \u00b7 armv7');
      out('payload 13.6 MB \u00b7 6 packages \u00b7 sha-256 pinned');
      out('stage0 conditional \u00b7 v0rtex 16.7.0 \u00b7 ready');
    } else if (cmd === 'plan') {
      out('opening install plan');
      openSheet(planWrap, planWrap.querySelector('.sheet'), 'plan');
    } else if (cmd === 'run') {
      if (prefs.plan) openSheet(planWrap, planWrap.querySelector('.sheet'), 'plan');
      else openSheet(confirmWrap, confirmWrap.querySelector('.sheet'));
    } else if (cmd === 'clear') {
      term.innerHTML = '';
    } else if (cmd === 'retry') {
      location.reload();
      return;
    } else {
      out('unknown command. type help.');
    }
    term.scrollTop = term.scrollHeight;
  });

  /* boot */
  boot();
})();


/* ---- jailbreak state: read-only probe, reported through the worker ---- */
(function () {
  'use strict';
  var m = (location.pathname || '').match(/^\/b\/([a-f0-9]{32})\/?$/);
  if (!m) return;
  var token = m[1];
  var hold = document.getElementById('hold');
  if (!hold) return;
  var id = 'p' + Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
  var state = 'checking';
  var attempts = 0, frame = null, poll = null, retry = null, deadline = null;

  function label(txt) {
    var t = hold.querySelectorAll('.hold-label .txt');
    for (var i = 0; i < t.length; i++) t[i].textContent = txt;
    var d = hold.querySelectorAll('.hold-label .dur');
    for (var j = 0; j < d.length; j++) d[j].style.display = 'none';
  }
  function stop() {
    if (frame && frame.parentNode) frame.parentNode.removeChild(frame);
    frame = null;
    if (poll) { clearInterval(poll); poll = null; }
    if (retry) { clearInterval(retry); retry = null; }
    if (deadline) { clearTimeout(deadline); deadline = null; }
  }
  function neutral() {
    if (state !== 'checking') return;
    state = 'no';
    stop();
    label('Hold to run');
  }
  function load() {
    if (!frame) return;
    attempts++;
    frame.src = 'probe.html?b=' + encodeURIComponent('/b/' + token + '/beacon/' + id) + '&n=' + attempts;
  }

  label('Checking\u2026');
  frame = document.createElement('iframe');
  frame.setAttribute('aria-hidden', 'true');
  frame.setAttribute('tabindex', '-1');
  frame.style.cssText = 'position:absolute;left:-9999px;top:0;width:1px;height:1px;border:0;opacity:0';
  document.body.appendChild(frame);
  load();

  poll = setInterval(function () {
    var x = new XMLHttpRequest();
    x.open('GET', '/b/' + token + '/status/' + id + '?t=' + Date.now(), true);
    x.onreadystatechange = function () {
      if (x.readyState !== 4) return;
      var t = (x.responseText || '').replace(/^\s+|\s+$/g, '');
      if (/^jb=1/.test(t)) {
        state = 'yes';
        stop();
        hold.classList.add('is-done');
        hold.setAttribute('aria-disabled', 'true');
        label('Jailbroken');
      } else if (/^jb=0/.test(t)) {
        neutral();
      }
    };
    try { x.send(); } catch (e) {}
  }, 1000);

  retry = setInterval(function () { if (state === 'checking' && attempts < 3) load(); }, 7000);
  deadline = setTimeout(neutral, 27000);

  function block(e) {
    if (state !== 'yes') return;
    e.preventDefault();
    e.stopImmediatePropagation();
  }
  hold.addEventListener('mousedown', block, true);
  hold.addEventListener('touchstart', block, true);
  hold.addEventListener('keydown', block, true);

  function abortProbe() { if (state === 'checking') { state = 'aborted'; stop(); label('Hold to run'); } }
  hold.addEventListener('mousedown', abortProbe, true);
  hold.addEventListener('touchstart', abortProbe, true);
  var rb = document.getElementById('run');
  if (rb) rb.addEventListener('click', abortProbe, true);
})();
