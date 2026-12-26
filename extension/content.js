/**
 * SurakshaAI content script: local look-alike/IP/punycode/no-HTTPS-bank
 * warning interstitial. Runs rules.js on location.href only — page content
 * is never read, stored, or sent anywhere.
 */
(function () {
  "use strict";
  if (!globalThis.SurakshaRules) return;
  var check = globalThis.SurakshaRules.shouldWarnPage(location.href);
  if (!check.warn) return;

  var dismissKey = "suraksha-dismissed:" + location.hostname;
  try {
    if (sessionStorage.getItem(dismissKey)) return; // user already chose, this tab session
  } catch (e) { /* storage unavailable: still warn */ }

  function build() {
    if (document.getElementById("suraksha-warning")) return;
    var overlay = document.createElement("div");
    overlay.id = "suraksha-warning";
    overlay.setAttribute("role", "alertdialog");
    overlay.setAttribute("aria-label", "SurakshaAI warning");
    overlay.style.cssText =
      "position:fixed;inset:0;z-index:2147483647;background:rgba(20,8,8,.96);color:#fff;" +
      "font-family:system-ui,sans-serif;display:flex;align-items:center;justify-content:center;padding:24px;";

    var box = document.createElement("div");
    box.style.cssText = "max-width:520px;width:100%;background:#2a1212;border:2px solid #e5484d;border-radius:16px;padding:28px;";

    var title = document.createElement("h1");
    title.textContent = "⚠ Ruko! Ye site nakli ho sakti hai";
    title.style.cssText = "font-size:22px;margin:0 0 8px;";

    var hostLine = document.createElement("p");
    hostLine.textContent = "Site: " + location.hostname + "  •  Risk score: " + check.result.score + "/100 (" + check.result.verdict + ")";
    hostLine.style.cssText = "opacity:.85;margin:0 0 16px;word-break:break-all;";

    var list = document.createElement("ul");
    list.style.cssText = "margin:0 0 20px;padding-left:20px;line-height:1.6;";
    check.result.reasons.forEach(function (reason) {
      var li = document.createElement("li");
      li.textContent = reason; // textContent only: page data is never injected as HTML
      list.appendChild(li);
    });

    var advice = document.createElement("p");
    advice.textContent = "Password, OTP ya UPI PIN yahan bilkul mat dalo. Bank ki official app/website khud type karke kholo.";
    advice.style.cssText = "margin:0 0 20px;line-height:1.5;";

    var back = document.createElement("button");
    back.textContent = "Wapas jao (safe)";
    back.style.cssText = "background:#2f9e44;color:#fff;border:0;border-radius:10px;padding:12px 20px;font-size:16px;cursor:pointer;margin-right:12px;";
    back.addEventListener("click", function () {
      if (history.length > 1) history.back();
      else location.href = "about:blank";
    });

    var proceed = document.createElement("button");
    proceed.textContent = "Risk samajh kar aage badho";
    proceed.style.cssText = "background:transparent;color:#ffb3b5;border:1px solid #e5484d;border-radius:10px;padding:12px 20px;font-size:14px;cursor:pointer;";
    proceed.addEventListener("click", function () {
      try { sessionStorage.setItem(dismissKey, "1"); } catch (e) { /* ignore */ }
      overlay.remove();
    });

    box.appendChild(title);
    box.appendChild(hostLine);
    box.appendChild(list);
    box.appendChild(advice);
    box.appendChild(back);
    box.appendChild(proceed);
    overlay.appendChild(box);
    (document.body || document.documentElement).appendChild(overlay);
    back.focus();
  }

  if (document.body) build();
  else document.addEventListener("DOMContentLoaded", build);
})();
