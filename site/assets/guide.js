/* 조치 안내를 이 기기에 저장해 인터넷 없이도 열리게 하고, 인쇄 단추를 켠다 */
(function () {
  'use strict';
  var print = document.getElementById('print'), saved = document.getElementById('saved');
  if (print && window.print && print.addEventListener) {
    print.hidden = false;
    print.addEventListener('click', function () { window.print(); });
  }
  if (!('serviceWorker' in navigator)) return;
  var root = document.documentElement.lang === 'en' ? '../../' : '../';
  navigator.serviceWorker.register(root + 'sw.js', { scope: './' }).then(function () {
    return navigator.serviceWorker.ready;
  }).then(function () { if (saved) saved.hidden = false; }, function () { /* 저장하지 못해도 안내는 그대로 읽힌다 */ });
})();
