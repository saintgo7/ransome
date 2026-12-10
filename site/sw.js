/* 조치 안내(/guide/, /en/guide/)만 맡는다. 저장본을 먼저 보여 주고, 인터넷이 되면 뒤에서 새로 받아 둔다.
   내려받기·검증 상태(data/)는 낡은 값이 남지 않게 저장하지 않는다. */
var CACHE = 'guide-2';
var FILES = [
  'guide/index.html', 'guide/print.html', 'en/guide/index.html', 'en/guide/print.html',
  'assets/site.css', 'assets/guide.js', 'assets/icon.svg',
  'assets/step-stop.svg', 'assets/step-unplug.svg', 'assets/step-call.svg'
];
var URLS = FILES.map(function (f) { return new URL(f, self.location).href; });

self.addEventListener('install', function (e) {
  e.waitUntil(caches.open(CACHE).then(function (c) {
    return c.addAll(URLS.map(function (u) { return new Request(u, { cache: 'reload' }); }));
  }).then(function () { return self.skipWaiting(); }));
});
self.addEventListener('activate', function (e) {
  e.waitUntil(caches.keys().then(function (keys) {
    return Promise.all(keys.map(function (k) { return k === CACHE ? null : caches.delete(k); }));
  }).then(function () { return self.clients.claim(); }));
});
self.addEventListener('fetch', function (e) {
  var u = e.request.url.split(/[?#]/)[0];
  u = u.replace(/\/guide\/$/, '/guide/index.html');
  if (e.request.method !== 'GET' || URLS.indexOf(u) < 0) return;
  var fresh = fetch(u, { cache: 'no-cache' }).then(function (r) {
    if (!r.ok || r.redirected) return r;
    var copy = r.clone();
    return caches.open(CACHE).then(function (c) { return c.put(u, copy); }).then(function () { return r; });
  });
  e.waitUntil(fresh.catch(function () {}));
  e.respondWith(caches.match(u).then(function (hit) { return hit || fresh; }));
});
