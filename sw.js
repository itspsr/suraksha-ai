/*
 * SurakshaAI service worker — v0.4.0
 * Caches the app shell so the scam checker, guides and emergency
 * section keep working offline. No tracking, no data collection:
 * only same-origin GET requests for our own static files are cached.
 */
var CACHE = "suraksha-ai-v0.4.0";
var APP_SHELL = [
  ".",
  "index.html",
  "support.html",
  "privacy.html",
  "style.css",
  "checker.js",
  "tools-scam-ai.js",
  "i18n.js",
  "extras.js",
  "pwa.js",
  "manifest.webmanifest",
  "demo.gif",
  "icons/icon-192.png",
  "icons/icon-512.png",
  "icons/maskable-192.png",
  "icons/maskable-512.png",
  "icons/apple-touch-icon.png"
];

self.addEventListener("install", function (event) {
  event.waitUntil(
    caches.open(CACHE).then(function (cache) {
      // addAll is all-or-nothing; cache individually so one missing
      // optional asset never blocks offline mode.
      return Promise.all(APP_SHELL.map(function (url) {
        return cache.add(url).catch(function () { /* optional asset */ });
      }));
    }).then(function () { return self.skipWaiting(); })
  );
});

self.addEventListener("activate", function (event) {
  event.waitUntil(
    caches.keys().then(function (keys) {
      return Promise.all(keys.map(function (key) {
        if (key !== CACHE) return caches.delete(key);
      }));
    }).then(function () { return self.clients.claim(); })
  );
});

self.addEventListener("fetch", function (event) {
  var req = event.request;
  if (req.method !== "GET") return;
  var url = new URL(req.url);
  if (url.origin !== self.location.origin) return; // never intercept external

  // Page navigations (incl. share-target ?text=...): network first,
  // fall back to the cached page so the checker opens offline.
  if (req.mode === "navigate") {
    event.respondWith(
      fetch(req).then(function (res) {
        var copy = res.clone();
        caches.open(CACHE).then(function (cache) { cache.put("index.html", copy); });
        return res;
      }).catch(function () {
        return caches.match("index.html", { ignoreSearch: true });
      })
    );
    return;
  }

  // Static assets: cache first, then network (and refresh cache).
  event.respondWith(
    caches.match(req, { ignoreSearch: true }).then(function (cached) {
      var network = fetch(req).then(function (res) {
        if (res && res.ok) {
          var copy = res.clone();
          caches.open(CACHE).then(function (cache) { cache.put(req, copy); });
        }
        return res;
      }).catch(function () { return cached; });
      return cached || network;
    })
  );
});
