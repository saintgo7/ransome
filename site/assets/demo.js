/* 모의 시연 화면. 계산은 score.js, 글은 모두 HTML 의 data- 속성에서 읽는다. 이 기기의 파일에는 손대지 않는다 */
(function () {
  'use strict';
  var app = document.getElementById('demo-app'), S = window.RansomScore;
  if (!app || !S || !('classList' in app) || !document.createElementNS) return;

  function $(id) { return document.getElementById(id); }
  function say(key, values) {
    return app.getAttribute('data-' + key).replace(/\{(\w+)\}/g, function (all, k) { return values && k in values ? values[k] : all; });
  }
  function show(el, on) { el.hidden = !on; }

  var LEVELS = say('levels').split('|'), FOLDERS = say('folders').split('|');
  var DELAY = { slow: 650 }, scene, files, buttons, queue, events, track, dirs, clock, count, level, warnedAt, timer, over, started, current = 0;
  var famRows = app.querySelectorAll('[data-fam]'), folders = $('folders');

  var NS = 'http://www.w3.org/2000/svg';
  function path(d, cls) {
    var p = document.createElementNS(NS, 'path');
    p.setAttribute('d', d);
    p.setAttribute('class', cls);
    return p;
  }
  function scramble(seed) {
    var d = '', y, x;
    for (y = 0; y < 6; y++) for (x = 0; x < 5; x++) {
      seed = (seed * 73 + 41) % 251;
      if (seed % 5 > 1) d += 'M' + (4 + x * 3.4) + ' ' + (9 + y * 3.2) + 'h' + (1.6 + seed % 3 * 0.8) + 'v2h-' + (1.6 + seed % 3 * 0.8) + 'z';
    }
    return d;
  }
  function icon(file) {
    var svg = document.createElementNS(NS, 'svg');
    svg.setAttribute('viewBox', '0 0 24 30');
    svg.setAttribute('aria-hidden', 'true');
    svg.setAttribute('focusable', 'false');
    svg.appendChild(path('M1.5 1.5h14l7 7v20h-21z', 'sheet-shape'));
    svg.appendChild(path('M6 12h12M6 17h12M6 22h8', 'sheet-text'));
    svg.appendChild(path(scramble(file.id + 3), 'sheet-noise'));
    return svg;
  }
  function label(file) {
    var state = file.state ? say(file.state) : say('ok');
    buttons[file.id].setAttribute('aria-label', say('file', { dir: FOLDERS[file.dir], n: file.id % S.PER_DIR + 1, ext: file.shown }) +
      (file.bait ? ', ' + say('baitword') : '') + ', ' + state);
  }

  /* 평소 하는 일은 미끼를 건드리지 않는다 */
  function untouched(file) { return file.bait && S.isNormal(scene); }

  function build() {
    folders.textContent = '';
    buttons = [];
    for (var d = 0; d < S.DIRS; d++) {
      var box = document.createElement('div'), name = document.createElement('p'), grid = document.createElement('div');
      box.className = 'folder';
      name.className = 'folder-name';
      name.textContent = FOLDERS[d];
      grid.className = 'grid';
      files.slice(d * S.PER_DIR, (d + 1) * S.PER_DIR).forEach(function (file) {
        var b = document.createElement('button'), ext = document.createElement('span');
        b.type = 'button';
        b.className = 'file' + (file.bait ? ' is-bait' : '');
        b.tabIndex = file.id === current ? 0 : -1;
        ext.className = 'ext';
        ext.textContent = file.bait ? say('baitword') : file.ext;
        b.appendChild(icon(file));
        b.appendChild(ext);
        b.addEventListener('click', function () { focusFile(file.id, true); touch(file.id); });
        buttons.push(b);
        file.shown = file.ext;
        if (untouched(file)) b.setAttribute('aria-disabled', 'true');
        label(file);
        grid.appendChild(b);
      });
      box.appendChild(name);
      box.appendChild(grid);
      folders.appendChild(box);
    }
  }

  function focusFile(id, quiet) {
    buttons[current].tabIndex = -1;
    current = id;
    buttons[id].tabIndex = 0;
    if (!quiet) buttons[id].focus();
  }
  folders.addEventListener('keydown', function (e) {
    var here = buttons.indexOf(document.activeElement), step, to;
    if (here < 0) return;
    if (e.key === 'ArrowRight') to = here + 1;
    else if (e.key === 'ArrowLeft') to = here - 1;
    else if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      step = e.key === 'ArrowDown' ? 1 : -1;
      to = nearest(here, step);
    } else if (e.key === 'Home') to = 0;
    else if (e.key === 'End') to = buttons.length - 1;
    else return;
    e.preventDefault();
    if (to >= 0 && to < buttons.length) focusFile(to);
  });
  /* 위아래 이동: 화면에서 바로 위아래 줄의 가장 가까운 파일 */
  function nearest(here, step) {
    var from = buttons[here].getBoundingClientRect(), best = -1, score = Infinity;
    buttons.forEach(function (b, i) {
      var r = b.getBoundingClientRect(), dy = (r.top - from.top) * step, s = dy * 4 + Math.abs(r.left - from.left);
      if (dy > 4 && s < score) { score = s; best = i; }
    });
    return best;
  }

  function reset() {
    stopTimer();
    scene = $('scene').value;
    files = S.makeFiles($('bait').checked);
    queue = S.order().filter(function (id) { return !(S.isNormal(scene) && files[id].bait); });
    events = []; track = S.tracker(); dirs = {}; clock = 0; count = 0; level = 0; warnedAt = 0; over = false; started = false; current = 0;
    build();
    ['ask', 'alarm', 'mini', 'result', 'ask-after'].forEach(function (id) { show($(id), false); });
    show($('ask-q'), true);
    show($('ask-btns'), true);
    show($('hint'), true);
    $('say').textContent = '';
    $('all').textContent = S.FILES;
    $('run').disabled = $('one').disabled = false;
    paint(S.score({}));
  }

  function time(ms) {
    var s = Math.floor(ms / 1000), m = Math.floor(s / 60), h = Math.floor(m / 60);
    function two(n) { return n < 10 ? '0' + n : n; }
    return h ? h + ':' + two(m % 60) + ':' + two(s % 60) : m + ':' + two(s % 60);
  }
  function paint(v) {
    for (var i = 0; i < famRows.length; i++) {
      var row = famRows[i], pts = v.fam[i], cap = parseInt(row.querySelector('.cap').textContent.replace(/\D/g, ''), 10);
      row.querySelector('b').textContent = pts;
      row.querySelector('i').style.width = Math.round(pts / cap * 100) + '%';
      row.className = (i > 4 ? 'minor' : '') + (pts ? ' on' : '');
    }
    $('total').textContent = v.total;
    $('level').textContent = LEVELS[level];
    $('now').className = 'now at' + level;
    $('needle').style.width = Math.min(100, v.total / 1.4) + '%';
    $('lost').textContent = S.isNormal(scene) ? 0 : count;
    $('clock').textContent = time(clock);
    $('alarm-w').textContent = say('why', { n: count });
  }

  function touch(id) {
    var file = files[id], v, next, b = buttons[id];
    if (over || file.state || untouched(file)) return;
    started = true;
    queue.splice(queue.indexOf(id), queue.indexOf(id) < 0 ? 0 : 1);
    clock += S.STEP[scene];
    count++;
    events = events.concat(S.touch(scene, file, clock, !dirs[file.dir]));
    if (scene === 'rename' && !dirs[file.dir]) addNote(file.dir);
    dirs[file.dir] = 1;
    file.state = scene === 'backup' ? 'copied' : scene === 'resave' ? 'done' : 'bad';
    file.shown = scene === 'rename' ? 'locked' : scene === 'copy' ? 'enc' : file.ext;
    b.className += file.state === 'bad' ? ' is-bad' : ' is-fine';
    if (!file.bait || file.shown !== file.ext) b.querySelector('.ext').textContent = file.shown;
    label(file);
    v = S.score(S.features(events, clock));
    next = track(clock, v);
    if (next > level) raise(next, v);
    paint(v);
    if (!queue.length) finish();
  }
  function addNote(dir) {
    var n = document.createElement('span');
    n.className = 'note';
    n.textContent = say('noteword');
    folders.children[dir].querySelector('.folder-name').appendChild(n);
  }

  function raise(next, v) {
    var first = level < 2 && next >= 2;
    level = next;
    $('say').textContent = say('say', { n: count, level: LEVELS[level], total: v.total });
    if (level === 1) show($('ask'), true);
    if (level < 2) return;
    show($('ask'), false);
    $('alarm').className = 'alarm lv' + level;
    $('alarm-t').textContent = say('title' + level);
    $('mini').className = 'mini lv' + level;
    if (first) {
      warnedAt = count;
      openAlarm(true);
    }
  }
  function openAlarm(on) {
    var inside = app.contains(document.activeElement);
    show($('alarm'), on);
    show($('mini'), !on);
    show($('hint'), false);
    folders.style.visibility = on ? 'hidden' : '';
    if (inside) focus(on ? $('stop') : $('show'));
  }
  function focus(el) { try { el.focus({ preventScroll: true }); } catch (e) { el.focus(); } }

  function stopTimer() {
    clearInterval(timer);
    timer = 0;
    $('run').textContent = say(started && !over ? 'resume' : 'start');
  }
  function finish(byHand) {
    var a, b, values = { a: warnedAt, b: count, c: S.FILES - count, d: count - warnedAt, total: $('total').textContent };
    over = true;
    stopTimer();
    if (S.isNormal(scene)) { a = say('quiet', values); b = say('quiet-' + scene, values); }
    else if (!byHand) { a = say('lost', values); b = say('lost-more', values); }
    else { a = say('stopped', values); b = say(values.d ? 'stopped-more' : 'stopped-fast', values); }
    ['ask', 'alarm', 'mini'].forEach(function (id) { show($(id), false); });
    folders.style.visibility = '';
    $('result-a').textContent = a;
    $('result-b').textContent = b;
    $('run').disabled = $('one').disabled = true;
    show($('result'), true);
    show($('hint'), false);
    if (app.contains(document.activeElement) || document.activeElement === document.body) focus($('result'));
    $('say').textContent = a + ' ' + b;
  }

  $('run').addEventListener('click', function () {
    if (timer) return stopTimer();
    timer = setInterval(function () { if (queue.length) touch(queue[0]); }, DELAY[scene] || S.STEP[scene]);
    $('run').textContent = say('pause');
    if (queue.length) touch(queue[0]);
  });
  $('one').addEventListener('click', function () { stopTimer(); if (queue.length) touch(queue[0]); if (!over) $('run').textContent = say('resume'); });
  $('reset').addEventListener('click', reset);
  $('scene').addEventListener('change', reset);
  $('bait').addEventListener('change', reset);
  $('stop').addEventListener('click', function () { finish(true); });
  $('stop2').addEventListener('click', function () { finish(true); });
  $('hide').addEventListener('click', function () { openAlarm(false); });
  $('show').addEventListener('click', function () { openAlarm(true); });
  $('yes').addEventListener('click', function () {
    events.push({ t: clock, kind: 'ACK' });
    show($('ask'), false);
    focus($('run'));
  });
  $('no').addEventListener('click', function () {
    show($('ask-q'), false);
    show($('ask-btns'), false);
    show($('ask-after'), true);
    focus($('run'));
  });

  $('demo-table').open = false;
  reset();
  show(app, true);
})();
