/* 시연용 점수 계산. 특징은 C2, 점수와 단계는 C2b 의 표를 그대로 옮긴다. 화면과 무관한 순수 함수만 둔다. */
(function (root, make) {
  if (typeof module === 'object' && module.exports) module.exports = make();
  else root.RansomScore = make();
})(this, function () {
  'use strict';

  var HOLD_MS = 600000;

  function most(list) {
    var m = 0;
    for (var i = 0; i < list.length; i++) if (list[i] > m) m = list[i];
    return m;
  }
  function size(set) { return Object.keys(set).length; }

  /* 창은 C2 의 칸 규칙을 따른다: 60초 = 1초 칸 60개, 600초 = 1분 칸 10개, 24시간 = 1시간 칸 24개(모두 현재 칸 포함) */
  function within(t, now, cell, cells) {
    return t <= now && Math.floor(now / cell) - Math.floor(t / cell) < cells;
  }

  /* 사건: {t, kind, doc, bad, pre, dbl, unk, canary, canaryBad, note, lowEnt, tailBad, dir, name, stem} */
  function features(events, now) {
    var f = {
      mod_doc_60: 0, dirs_60: 0, overflow_60: 0, mm_60: 0, mm_600: 0, mm_d24: 0, hient_low_60: 0,
      preexist_60: 0, preexist_permille_60: 0, tail_bad_60: 0, dblext_60: 0, newext_top_60: 0,
      ren_doc2unk_60: 0, cdpair_60: 0, canary_hit_600: 0, canary_del_600: 0, note_max_60: 0,
      note_dirs_600: 0, inhibit_600: 0, script_host_60: 0, llm_ind_600: 0, susp_wr_kbps: 0,
      susp_age_s: 0, susp_loc: 0, ack_age_s: 86400, tamper_600: 0
    };
    var dirs = {}, exts = {}, notes = {}, made = {}, touched = 0;
    events.forEach(function (e) {
      var w60 = within(e.t, now, 1000, 60), w600 = within(e.t, now, 60000, 10);
      var writes = e.kind === 'CREATE' || e.kind === 'MODIFY' || e.kind === 'RENAME';
      var changes = e.kind === 'MODIFY' || e.kind === 'DELETE' || e.kind === 'RENAME';
      if (e.t > now) return;
      if (e.kind === 'ACK') { f.ack_age_s = Math.floor((now - e.t) / 1000); return; }
      if (e.bad && writes) {
        if (w60) f.mm_60++;
        if (w600) f.mm_600++;
        if (within(e.t, now, 3600000, 24)) f.mm_d24++;
      }
      if (w600) {
        if (e.canary && ((e.kind === 'MODIFY' && e.canaryBad) || e.kind === 'RENAME')) f.canary_hit_600++;
        if (e.canary && e.kind === 'DELETE') f.canary_del_600++;
        if (e.kind === 'CREATE' && e.note >= 40) { notes[e.name] = notes[e.name] || {}; notes[e.name][e.dir] = 1; }
        if (e.kind === 'CMD_INHIBIT') f.inhibit_600++;
        if (e.kind === 'NET_LLM') f.llm_ind_600++;
        if (e.kind === 'SELF_TAMPER') f.tamper_600++;
      }
      if (e.kind === 'CREATE' && (e.unk || e.dbl)) made[e.dir + '/' + e.stem] = e.t;
      if (!w60) return;
      if (e.kind === 'OVERFLOW') f.overflow_60++;
      if (e.kind === 'MODIFY' && e.doc) f.mod_doc_60++;
      if (changes && e.doc) {
        touched++;
        dirs[e.dir] = 1;
        if (e.pre) f.preexist_60++;
      }
      if (e.lowEnt) f.hient_low_60++;
      if (e.tailBad) f.tail_bad_60++;
      if (e.dbl && (e.kind === 'CREATE' || e.kind === 'RENAME')) f.dblext_60++;
      if (e.unk && (e.kind === 'CREATE' || e.kind === 'RENAME')) exts[e.unk] = (exts[e.unk] || 0) + 1;
      if (e.unk && e.kind === 'RENAME' && e.doc) f.ren_doc2unk_60++;
      if (e.note > f.note_max_60 && (e.kind === 'CREATE' || e.kind === 'MODIFY')) f.note_max_60 = e.note;
      if (e.kind === 'DELETE' && e.doc) {
        var t = made[e.dir + '/' + e.name];
        if (t !== undefined && e.t - t <= 60000) f.cdpair_60++;
      }
    });
    f.dirs_60 = size(dirs);
    f.newext_top_60 = most(Object.keys(exts).map(function (k) { return exts[k]; }));
    f.note_dirs_600 = most(Object.keys(notes).map(function (k) { return size(notes[k]); }));
    f.preexist_permille_60 = Math.floor(1000 * f.preexist_60 / Math.max(1, touched));
    return f;
  }

  /* C2b 의 표. 빠진 특징은 0 으로 보되 ack_age_s 만 "누른 적 없음"(86400)으로 본다. modelQ16 이 없으면 F9 는 0 */
  function score(input, modelQ16) {
    function v(k) { return input[k] === undefined ? (k === 'ack_age_s' ? 86400 : 0) : input[k]; }
    function on(cond, pts) { return cond ? pts : 0; }
    var acked = v('ack_age_s') < 1800;
    var fam = [
      most([
        on(v('mm_60') >= 1, 15), on(v('mm_60') >= 3, 35), on(v('mm_60') >= 8, 50), on(v('mm_600') >= 5, 40),
        on(v('mm_d24') >= 3, 30), on(v('mm_d24') >= 10, 60),
        on(v('hient_low_60') >= 3, 30), on(v('hient_low_60') >= 8, 45), on(v('tail_bad_60') >= 5, 25)
      ]),
      Math.min(55, most([on(v('canary_hit_600') >= 1, 45), on(v('canary_hit_600') >= 2, 55)]) + on(v('canary_del_600') >= 1, 10)),
      on(v('note_max_60') >= 70 && v('note_dirs_600') >= 3, 50) ||
        most([on(v('note_max_60') >= 70, 30), on(v('note_dirs_600') >= 3, 25)]),
      most([
        on(v('dblext_60') >= 5 && v('preexist_60') >= 5, 25), on(v('dblext_60') >= 20 && v('preexist_60') >= 5, 40),
        on(v('newext_top_60') >= 5 && v('preexist_60') >= 5, 25), on(v('newext_top_60') >= 20 && v('preexist_60') >= 5, 40),
        on(v('ren_doc2unk_60') >= 5, 30), on(v('cdpair_60') >= 5, 30)
      ]),
      on(v('inhibit_600') >= 1, 40)
    ];
    var strong5 = 0; /* F7 의 스크립트 10점은 주요 흔적(F1~F5 가운데 25점 이상)이 있을 때만 */
    for (var j = 0; j < 5; j++) if (fam[j] >= 25) strong5++;
    fam = fam.concat([
      acked ? 0 : most([
        on(v('mod_doc_60') >= 30 && v('dirs_60') >= 3 && v('preexist_permille_60') >= 500, 20),
        on(v('overflow_60') >= 1 && v('preexist_60') >= 10, 10)
      ]),
      most([
        on(v('susp_loc') >= 4 && v('susp_loc') <= 6 && v('susp_age_s') < 600 && v('susp_wr_kbps') >= 256, 15),
        on(strong5 >= 1 && v('script_host_60') >= 1 && v('mod_doc_60') >= 30, 10)
      ]),
      on(v('llm_ind_600') >= 1, 5),
      acked || modelQ16 === undefined || modelQ16 === null ? 0
        : most([on(modelQ16 >= 0, 10), on(modelQ16 >= 90852, 20), on(modelQ16 >= 192967, 30)])
    ]);
    var total = 0, strong = 0, level = 0;
    for (var i = 0; i < 9; i++) {
      total += fam[i];
      if (i < 5 && fam[i] >= 25) strong++;
    }
    if (total >= 100 && strong >= 2) level = 3;
    else if (total >= 60 && strong >= 1) level = 2;
    else if (total >= 25 || v('tamper_600') >= 1) level = 1;
    return { fam: fam, total: total, strong: strong, level: level };
  }

  /* 단계 유지: 최근 600초 최고 단계 아래로 내려가지 않고, 3단계는 다시 켤 때까지 그대로 */
  function tracker() {
    var seen = [], locked = false;
    return function (now, verdict) {
      if (verdict.level === 3) locked = true;
      seen.push({ t: now, level: verdict.level });
      seen = seen.filter(function (s) { return now - s.t < HOLD_MS; });
      return locked ? 3 : most(seen.map(function (s) { return s.level; }));
    };
  }

  /* ---- 시연 장면 ---- */
  var DIRS = 4, PER_DIR = 16, FILES = DIRS * PER_DIR;
  var EXTS = ['docx', 'xlsx', 'hwp', 'jpg', 'pdf', 'xls', 'png', 'txt'];
  var STEP = { rename: 400, head: 400, copy: 400, slow: 60000, backup: 400, resave: 400 };

  /* 폴더 네 개에 문서 64개. 미끼 두 개는 이름순 맨 앞과 맨 뒤 */
  function makeFiles(bait) {
    var files = [];
    for (var i = 0; i < FILES; i++) {
      files.push({ id: i, dir: Math.floor(i / PER_DIR), ext: EXTS[(i * 5 + Math.floor(i / PER_DIR)) % 8], name: 'f' + i, bait: false });
    }
    if (bait) {
      files[0].bait = true; files[0].ext = 'xlsx';
      files[FILES - 1].bait = true; files[FILES - 1].ext = 'docx';
    }
    return files;
  }
  /* 늘 같은 순서로 섞는다: 37 은 64 와 서로소라 모든 파일을 한 번씩 지난다 */
  function order() {
    var out = [];
    for (var i = 0; i < FILES; i++) out.push((7 + i * 37) % FILES);
    return out;
  }
  function isNormal(scene) { return scene === 'backup' || scene === 'resave'; }

  /* 파일 하나를 건드릴 때 생기는 사건들. firstInDir 는 그 폴더에서 처음인지 */
  function touch(scene, file, t, firstInDir) {
    var name = file.name + '.' + file.ext, out = [];
    /* txt 는 정해진 머리가 없어 머리 검사 대신 내용이 뒤섞였는지로 센다 */
    var bad = file.ext === 'txt' ? 0 : 1, lowEnt = 1 - bad;
    function ev(kind, more) {
      var e = { t: t, kind: kind, dir: file.dir, name: name, doc: 1, pre: 1 }, k;
      for (k in more) e[k] = more[k];
      out.push(e);
    }
    function note() { out.push({ t: t, kind: 'CREATE', dir: file.dir, name: 'note.txt', doc: 1, note: 90 }); }
    if (scene === 'backup') ev('CREATE', { pre: 0, dir: 100 + file.dir });
    else if (scene === 'resave') ev('MODIFY', {});
    else if (scene === 'rename') {
      ev('MODIFY', { bad: bad, lowEnt: lowEnt, canary: file.bait, canaryBad: file.bait });
      ev('RENAME', { name: name + '.locked', stem: name, dbl: 1, unk: 'locked', canary: file.bait });
      if (firstInDir) note();
    } else if (scene === 'copy') {
      ev('CREATE', { name: name + '.enc', stem: name, dbl: 1, unk: 'enc', bad: bad, lowEnt: lowEnt, pre: 0 });
      ev('DELETE', { canary: file.bait });
    } else ev('MODIFY', { bad: bad, lowEnt: lowEnt, canary: file.bait, canaryBad: file.bait });
    return out;
  }

  /* 장면을 끝까지 돌려 단계마다 몇 번째 파일에서 올랐는지 센다(화면 없이 쓰는 요약) */
  function rehearse(scene, bait) {
    var files = makeFiles(bait), track = tracker(), events = [], dirs = {}, at = [0, 0, 0, 0], n = 0, top = 0, now = 0, last;
    order().forEach(function (id) {
      var file = files[id], level;
      if (isNormal(scene) && file.bait) return;
      now += STEP[scene];
      n++;
      events = events.concat(touch(scene, file, now, !dirs[file.dir]));
      dirs[file.dir] = 1;
      last = score(features(events, now));
      level = track(now, last);
      while (top < level) at[++top] = n;
    });
    return { level: top, at: at, total: last.total, files: n, ms: now };
  }

  return {
    features: features, score: score, tracker: tracker, makeFiles: makeFiles, order: order,
    touch: touch, isNormal: isNormal, rehearse: rehearse, STEP: STEP, DIRS: DIRS, PER_DIR: PER_DIR, FILES: FILES
  };
});
