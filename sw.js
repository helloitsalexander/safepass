// Offline support: SafePass keeps working with no connection once it has been opened once.
// The cache version and file list below are filled in by build.mjs.
const CACHE = 'safepass-c497c7fc1a12';
const FILES = [
  "./",
  "./app-180.png",
  "./app-192.png",
  "./app-512.png",
  "./app.css",
  "./app.js",
  "./crypto.js",
  "./csv.js",
  "./generator.js",
  "./health.js",
  "./icon-128.png",
  "./icon-16.png",
  "./icon-32.png",
  "./icon-48.png",
  "./icons.js",
  "./index.html",
  "./logo-square.svg",
  "./logo.svg",
  "./manifest.webmanifest",
  "./platform.js",
  "./store.js",
  "./totp.js",
  "./ui.js",
  "./vault.js",
  "./words.js"
];

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(FILES)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', (e) => {
  e.waitUntil(caches.keys()
    .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
    .then(() => self.clients.claim()));
});

self.addEventListener('fetch', (e) => {
  const url = new URL(e.request.url);
  if (e.request.method !== 'GET' || url.origin !== location.origin) return; // breach check etc. go straight to the network
  e.respondWith(
    caches.match(e.request, { ignoreSearch: true }).then((hit) => hit || fetch(e.request).catch(() => caches.match('./index.html'))),
  );
});
