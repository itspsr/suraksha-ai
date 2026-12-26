/*
 * SurakshaAI PWA glue: service-worker registration + install prompt.
 * The Install button stays hidden until the browser actually offers
 * installation (beforeinstallprompt). iOS Safari has no such event,
 * so iOS visitors get the manual "Add to Home Screen" steps instead.
 */
(function () {
  "use strict";
  if (typeof window === "undefined" || typeof document === "undefined") return;

  if ("serviceWorker" in navigator) {
    window.addEventListener("load", function () {
      navigator.serviceWorker.register("sw.js").catch(function () {
        /* offline mode is a bonus; the site works without it */
      });
    });
  }

  var deferredPrompt = null;

  function installButtons() {
    return document.querySelectorAll(".install-btn");
  }

  window.addEventListener("beforeinstallprompt", function (event) {
    event.preventDefault();
    deferredPrompt = event;
    installButtons().forEach(function (btn) { btn.hidden = false; });
  });

  window.addEventListener("appinstalled", function () {
    deferredPrompt = null;
    installButtons().forEach(function (btn) { btn.hidden = true; });
  });

  function init() {
    installButtons().forEach(function (btn) {
      btn.addEventListener("click", function () {
        if (!deferredPrompt) return;
        deferredPrompt.prompt();
        deferredPrompt.userChoice.then(function () {
          deferredPrompt = null;
          installButtons().forEach(function (b) { b.hidden = true; });
        });
      });
    });

    // iOS: no install prompt exists — show the manual steps.
    var ua = navigator.userAgent || "";
    var isIOS = /iPad|iPhone|iPod/.test(ua) ||
      (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
    var standalone = window.navigator.standalone === true ||
      (window.matchMedia && window.matchMedia("(display-mode: standalone)").matches);
    if (isIOS && !standalone) {
      document.querySelectorAll(".ios-install-note").forEach(function (el) {
        el.hidden = false;
      });
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
