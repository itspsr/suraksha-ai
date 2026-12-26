/** SurakshaAI popup: paste-a-link/message/UPI checker + current-tab check. */
(function () {
  "use strict";
  var input = document.getElementById("input");
  var resultBox = document.getElementById("result");

  function render(title, check) {
    resultBox.textContent = "";
    var head = document.createElement("div");
    head.className = "verdict " + check.result.verdict;
    head.textContent = title + check.result.verdict + " — score " + check.result.score + "/100";
    resultBox.appendChild(head);

    if (check.kind === "upi" && check.upi) {
      var meta = document.createElement("div");
      meta.className = "meta";
      var parts = [];
      if (check.upi.payeeName) parts.push("Naam: " + check.upi.payeeName);
      if (check.upi.payeeVpa) parts.push("UPI ID: " + check.upi.payeeVpa);
      if (check.upi.amount) parts.push("Amount: ₹" + check.upi.amount);
      meta.textContent = parts.join(" · ");
      resultBox.appendChild(meta);
    }

    var reasons = check.result.reasons.length
      ? check.result.reasons
      : ["Koi risk signal nahi mila is local check me. Phir bhi OTP/PIN kisi ko mat do."];
    var ul = document.createElement("ul");
    reasons.forEach(function (r) {
      var li = document.createElement("li");
      li.textContent = r;
      ul.appendChild(li);
    });
    resultBox.appendChild(ul);
  }

  function runCheck() {
    var text = input.value.trim();
    if (!text) {
      resultBox.textContent = "Pehle link, message ya UPI text paste karo.";
      return;
    }
    render("", globalThis.SurakshaRules.checkAny(text));
  }

  document.getElementById("check").addEventListener("click", runCheck);
  input.addEventListener("keydown", function (e) {
    if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) runCheck();
  });

  // Pre-check the current tab (activeTab permission; URL only, no page content).
  if (globalThis.chrome && chrome.tabs && chrome.tabs.query) {
    chrome.tabs.query({ active: true, currentWindow: true }, function (tabs) {
      var url = tabs && tabs[0] && tabs[0].url;
      if (url && /^https?:\/\//.test(url)) {
        input.value = url;
        render("Is page ke liye: ", { kind: "url", result: globalThis.SurakshaRules.checkUrl(url) });
      }
    });
  }
})();
