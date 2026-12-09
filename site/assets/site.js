/* 검증 상태와 내려받기 목록을 JSON 에서 읽는다. 읽지 못하거나 값이 null 이면 HTML 에 적힌 "측정 전"·"준비 중"이 그대로 남는다 */
(function () {
  'use strict';
  var lang = document.documentElement.lang === 'en' ? 'en' : 'ko';

  function load(box, use) {
    var r = new XMLHttpRequest();
    r.open('GET', box.getAttribute('data-src'));
    r.onload = function () {
      var data = null;
      if (r.status === 200) try { data = JSON.parse(r.responseText); } catch (e) { data = null; }
      if (data) use(data);
    };
    r.send();
  }
  /* 값은 글자·수, 또는 {"ko": …, "en": …} */
  function text(v) {
    if (v && typeof v === 'object') v = v[lang];
    return v === null || v === undefined || v === '' ? null : String(v);
  }

  var status = document.querySelector('.status');
  if (status) load(status, function (data) {
    var cells = status.querySelectorAll('[data-status]'), when = text(data.updated), i, key, v;
    for (i = 0; i < cells.length; i++) {
      key = cells[i].getAttribute('data-status').split('.');
      v = text((data[key[0]] || {})[key[1]]);
      if (v !== null) { cells[i].textContent = v; cells[i].className = 'has'; }
    }
    if (when) {
      status.querySelector('.updated span').textContent = when;
      status.querySelector('.updated').hidden = false;
    }
  });

  var release = document.getElementById('release');
  if (release) load(release, function (data) {
    /* 같은 폴더 안의 파일 이름만 받는다 */
    var files = (data.files || []).filter(function (f) { return /^[\w.\-]+$/.test(f.name) && /^[0-9a-f]{64}$/i.test(f.sha256); });
    var list = release.querySelector('.files'), version = text(data.version);
    if (!version || !files.length) return;
    release.querySelector('.release-state').textContent = release.getAttribute('data-ver').replace('{v}', version) + (text(data.date) ? ' (' + text(data.date) + ')' : '');
    release.querySelector('.release-text').textContent = text(data.notes) || '';
    files.forEach(function (f) {
      var li = document.createElement('li'), a = document.createElement('a'), what = document.createElement('p'), sum = document.createElement('p'), code = document.createElement('code');
      a.className = 'btn';
      a.href = (lang === 'en' ? '../../download/' : '') + f.name;
      a.setAttribute('download', '');
      a.textContent = f.name;
      what.textContent = [text(f.note), text(f.size) && release.getAttribute('data-size') + ' ' + text(f.size)].filter(Boolean).join(', ');
      sum.textContent = release.getAttribute('data-sum') + ' ';
      code.textContent = f.sha256;
      sum.appendChild(code);
      li.appendChild(a); li.appendChild(what); li.appendChild(sum);
      list.appendChild(li);
    });
    list.hidden = false;
  });
})();
