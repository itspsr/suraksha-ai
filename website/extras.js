/*
 * SurakshaAI website extras (v0.4.0) — all 100% on-device:
 *  - Fake payment-screenshot metadata detector (no OCR, no upload)
 *  - Call-scam script checker + live-call guide hooks
 *  - Digital-arrest / courier interactive guide
 *  - Emergency checklist (localStorage) + complaint draft generator
 *  - Install-guide tabs
 * Pure logic is exported for Node tests; DOM wiring is guarded.
 */
(function () {
  "use strict";

  /* ---------- Fake payment screenshot: metadata analysis ---------- */
  var EDITING_SOFTWARE = [
    "photoshop", "adobe", "gimp", "canva", "picsart", "snapseed",
    "lightroom", "pixelmator", "figma", "paint.net", "pixlr",
    "inshot", "capcut", "fotor", "photopea", "affinity"
  ];
  // Common real phone screenshot resolutions (portrait w x h).
  var PHONE_SIZES = [
    [720, 1280], [720, 1600], [1080, 1920], [1080, 2340], [1080, 2400],
    [1080, 2412], [1080, 2460], [1170, 2532], [1179, 2556], [1242, 2688],
    [1284, 2778], [1290, 2796], [1440, 2560], [1440, 3120], [750, 1334],
    [828, 1792], [1125, 2436]
  ];

  function bytesToLatin1(bytes, limit) {
    var n = Math.min(bytes.length, limit || 262144);
    var s = "";
    for (var i = 0; i < n; i += 8192) {
      var chunk = bytes.subarray(i, Math.min(i + 8192, n));
      s += String.fromCharCode.apply(null, chunk);
    }
    return s;
  }

  function pngChunks(bytes) {
    var chunks = [];
    if (bytes.length < 8) return chunks;
    var sig = [137, 80, 78, 71, 13, 10, 26, 10];
    for (var i = 0; i < 8; i++) if (bytes[i] !== sig[i]) return chunks;
    var off = 8;
    while (off + 12 <= bytes.length && chunks.length < 64) {
      var len = (bytes[off] << 24 | bytes[off + 1] << 16 |
                 bytes[off + 2] << 8 | bytes[off + 3]) >>> 0;
      var type = String.fromCharCode(bytes[off + 4], bytes[off + 5],
                                     bytes[off + 6], bytes[off + 7]);
      chunks.push(type);
      if (type === "IEND") break;
      off += 12 + len;
    }
    return chunks;
  }

  /*
   * info: { name, type, size, width, height, bytes (Uint8Array) }
   * Returns { level: "dangerous"|"suspicious"|"unknown", signals: [..], facts: [..] }
   * Honest limits: metadata can be stripped by WhatsApp etc. Absence of
   * signals NEVER proves a screenshot is genuine — only the bank/UPI
   * app history or SMS from your bank proves payment.
   */
  function analyzeScreenshot(info) {
    var signals = [], facts = [];
    var name = (info.name || "").toLowerCase();
    var bytes = info.bytes || new Uint8Array(0);
    var text = bytesToLatin1(bytes).toLowerCase();

    var found = EDITING_SOFTWARE.filter(function (s) {
      return text.indexOf(s) !== -1;
    });
    if (found.length) {
      signals.push({
        kind: "editing_software", weight: 3,
        text: "Photo-editing software was found in the file metadata: " +
              found.join(", ") + ". A genuine payment screenshot does not normally contain this."
      });
    }

    var chunks = pngChunks(bytes);
    if (chunks.length) {
      facts.push("PNG file; chunks: " + chunks.join(", "));
      var textChunks = chunks.filter(function (c) {
        return c === "tEXt" || c === "iTXt" || c === "zTXt";
      });
      if (textChunks.length && !found.length) {
        signals.push({
          kind: "png_text_chunk", weight: 1,
          text: "The PNG contains a text/metadata chunk (" + textChunks.join(", ") +
                ") — some editing tools leave this behind, though some genuine apps do too."
        });
      }
      if (chunks.indexOf("tIME") !== -1) {
        facts.push("The PNG contains a tIME (last-modified) chunk.");
      }
    }

    var isJpeg = bytes.length > 3 && bytes[0] === 0xFF && bytes[1] === 0xD8;
    if (isJpeg) {
      facts.push("JPEG file.");
      if (text.indexOf("exif") !== -1) facts.push("EXIF metadata is present.");
      if (text.indexOf("screenshot") === -1 && text.indexOf("android") === -1 &&
          text.indexOf("apple") === -1 && !found.length) {
        signals.push({
          kind: "jpeg_no_origin", weight: 1,
          text: "No phone/app-identifying metadata was found in the JPEG — this also happens with photos received via WhatsApp, so it is not proof on its own."
        });
      }
    }

    if (info.width && info.height) {
      facts.push("Size: " + info.width + "×" + info.height + " px, " +
                 Math.max(1, Math.round((info.size || 0) / 1024)) + " KB");
      var w = Math.min(info.width, info.height);
      var h = Math.max(info.width, info.height);
      var isPhone = PHONE_SIZES.some(function (p) { return p[0] === w && p[1] === h; });
      if (!isPhone && w < 2000) {
        signals.push({
          kind: "odd_dimensions", weight: 1,
          text: "The dimensions (" + info.width + "×" + info.height +
                ") do not match a common phone screenshot size — the image may have been cropped or edited."
        });
      }
      if (info.width > info.height) {
        signals.push({
          kind: "landscape", weight: 1,
          text: "The image is landscape (wide) — payment app screenshots are normally portrait (tall)."
        });
      }
    }

    if (/(edited|edit|fake|template|canva|picsart|photoshop)/.test(name)) {
      signals.push({
        kind: "filename", weight: 2,
        text: "The file name itself hints at editing: \"" + info.name + "\"."
      });
    }
    if (/whatsapp|wa\d{4}/.test(name)) {
      facts.push("The name suggests the file came via WhatsApp — WhatsApp strips metadata, so the metadata check is weaker here.");
    }
    if (info.size && info.size < 15000) {
      signals.push({
        kind: "tiny_file", weight: 1,
        text: "The file is very small (" + Math.round(info.size / 1024) +
              " KB) — a genuine full-screen screenshot is usually larger."
      });
    }

    var weight = signals.reduce(function (a, s) { return a + s.weight; }, 0);
    var level = weight >= 3 ? "dangerous" : weight >= 1 ? "suspicious" : "unknown";
    return { level: level, weight: weight, signals: signals, facts: facts };
  }

  /* ---------- Call-scam script checker ---------- */
  var CALL_PATTERNS = [
    { re: /(digital arrest|video call (par|pe) (raho|rehna|bana)|camera (on|band mat)|skype|whatsapp video)/i,
      text: "A “digital arrest” / attempt to keep you on a video call — real police/CBI officers never arrest anyone this way. This is a definite scam pattern." },
    { re: /\b(cbi|narcotics|customs|enforcement directorate|\bed\b|crime branch|cyber cell|trai|telecom department)\b/i,
      text: "The caller claims to be from the CBI, customs, police or TRAI — real agencies never ask for money or an OTP over the phone." },
    { re: /(parcel|courier|package).{0,60}(drugs|mdma|illegal|passport|aadhaar|sim card)/i,
      text: "A story about drugs or illegal items in a courier parcel — the classic FedEx/customs scam script." },
    { re: /(money laundering|kala dhan|hawala|account.{0,30}(illegal|fraud|freeze|band ho jayega))/i,
      text: "You are being frightened with money-laundering or account-freeze threats." },
    { re: /(kisi ko (mat|nahi) bata|ghar walo ko mat|secret|gupt|confidential rakh)/i,
      text: "“Tell no one” — pressure for secrecy is the biggest tell of a scammer. Tell someone you trust immediately." },
    { re: /(safe account|surakshit account|dusre account me (transfer|bhejo)|rbi account|verification ke liye (paise|transfer))/i,
      text: "You are being asked to transfer money to a “safe account” — no such official process exists." },
    { re: /(anydesk|teamviewer|quicksupport|screen share|app download karo)/i,
      text: "A remote-access app / screen share is being requested — that gives complete control of the phone." },
    { re: /\b(otp|pin|cvv|password)\b.{0,30}(bata|share|bhejo|do|enter)/i,
      text: "An OTP/PIN is being requested — banks and police never ask for one." },
    { re: /(warrant|giraftari|arrest ho jayega|jail|case darj|fir ho)/i,
      text: "Arrest/warrant threats — creating fear to force an instant decision is a scam technique." },
    { re: /(gift card|google play|itunes|bitcoin|crypto).{0,40}(kharid|bhejo|pay)/i,
      text: "Payment by gift card or crypto — no government agency accepts payment this way." }
  ];

  function checkCallScript(text) {
    var t = String(text || "");
    var hits = CALL_PATTERNS.filter(function (p) { return p.re.test(t); })
                            .map(function (p) { return p.text; });
    // Merge the general scam-text engine when available (browser).
    var base = null;
    if (typeof window !== "undefined" && window.SurakshaChecker) {
      base = window.SurakshaChecker.checkScamText(t);
      base.reasons.forEach(function (r) {
        if (hits.indexOf(r) === -1 && base.score > 0) hits.push(r);
      });
    }
    var score = Math.min(100, hits.length * 30 + (base ? Math.round(base.score / 3) : 0));
    if (hits.length >= 3) score = Math.max(score, 90);
    else if (hits.length === 2) score = Math.max(score, 70);
    else if (hits.length === 1) score = Math.max(score, 45);
    var verdict = score >= 70 ? "Dangerous" : score >= 30 ? "Suspicious" : "Safe";
    return { score: score, verdict: verdict, reasons: hits };
  }

  /* ---------- Complaint draft generator ---------- */
  function buildComplaintDraft(f) {
    f = f || {};
    var lines = [
      "Cyber Fraud Complaint — Draft (for cybercrime.gov.in / 1930)",
      "--------------------------------------------------------------",
      "Name: " + (f.name || "—"),
      "Mobile: " + (f.mobile || "—"),
      "Bank / UPI app: " + (f.bank || "—"),
      "Date and time of fraud: " + (f.when || "—"),
      "Amount lost (₹): " + (f.amount || "—"),
      "Scammer's number / UPI ID / link: " + (f.suspect || "—"),
      "Transaction ID / UTR (if available): " + (f.utr || "—"),
      "",
      "What happened (description of the incident):",
      f.story || "—",
      "",
      "I have informed my bank and requested that the account/UPI be blocked.",
      "Please help freeze the amount and investigate this matter.",
      "",
      "Note: This draft was generated on-device on the SurakshaAI website. Please",
      "verify all details yourself before submitting. Never share an OTP or PIN."
    ];
    return lines.join("\n");
  }

  /* ---------- Digital arrest / courier guide data ---------- */
  var GUIDES = {
    "digital-arrest": {
      title: "🚨 Receiving a “digital arrest” call?",
      steps: [
        "First: hang up. Real police/CBI officers never conduct a “digital arrest” over a video call — no such law exists.",
        "Give nothing: no money, no OTP, no Aadhaar number. Absolutely no screen sharing or AnyDesk.",
        "Tell a family member immediately. The scammer says “tell no one” precisely so that you stay frightened and alone.",
        "Block the number, note it down or screenshot it, and report it on Chakshu (sancharsaathi.gov.in).",
        "If money has already gone: call 1930 immediately and ask your bank to freeze the account — the first hour matters most."
      ],
      script: "If you say anything, say only this: “I will first speak to my bank and my family. Send me your name, police station and case number in writing.” A real officer will not refuse; a scammer will get angry — that is the tell."
    },
    "courier": {
      title: "📦 Courier / parcel scam (the FedEx-customs script)",
      steps: [
        "“Drugs or a passport were found in your parcel” — this is a scripted scam. Hang up.",
        "No genuine courier company demands money by linking you to the police, and customs never collects a fine over UPI on a phone call.",
        "If you need parcel information, check the tracking ID yourself on the courier's official website or app — never via the caller's number or link.",
        "Block the number and report it on Chakshu.",
        "If you have paid anything, call 1930 immediately and ask your bank for a freeze."
      ],
      script: "“I have not sent any parcel. I will verify this myself by calling the courier company's official number.”"
    },
    "bank-kyc": {
      title: "🏦 Bank KYC / account-closure call",
      steps: [
        "Banks never call to ask for an OTP, PIN, CVV or screen sharing. Hang up.",
        "To check whether KYC is genuinely pending, open the bank's official app yourself or visit a branch. Never click a link the caller sent.",
        "If an SMS link looks like “sbi-kyc-verify”, run it through the Scam Checker above.",
        "Block the number and report it on Chakshu.",
        "If money has been debited, call 1930 immediately and ask the bank to block your UPI/account."
      ],
      script: "“I will get my KYC done at the bank branch myself. I will not share an OTP over the phone.”"
    },
    "family-emergency": {
      title: "👨‍👩‍👧 “Mum/Dad, I am in trouble” — AI voice-clone call",
      steps: [
        "Pause. Cloning a voice with AI is easy today — never trust the voice alone.",
        "Hang up and call that family member yourself on their real, saved number to confirm.",
        "Agree on a secret family code word that only the household knows — ask for it first on any emergency call.",
        "Before sending money, confirm with another family member as well.",
        "If money has already gone, call 1930 immediately and ask the bank for a freeze."
      ],
      script: "“First tell me our code word, then we will talk.” If they cannot say it, hang up."
    }
  };

  var api = {
    analyzeScreenshot: analyzeScreenshot,
    pngChunks: pngChunks,
    checkCallScript: checkCallScript,
    buildComplaintDraft: buildComplaintDraft,
    GUIDES: GUIDES
  };
  if (typeof window !== "undefined") window.SurakshaExtras = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;

  /* ================= DOM wiring ================= */
  if (typeof document === "undefined") return;

  function el(id) { return document.getElementById(id); }
  function esc(s) {
    var d = document.createElement("div"); d.textContent = s; return d.innerHTML;
  }
  function showResult(box, cls, html) {
    if (!box) return;
    box.className = "result-box show " + cls;
    box.innerHTML = html;
  }

  function initTabs() {
    document.querySelectorAll("[data-tabs]").forEach(function (group) {
      var btns = group.querySelectorAll(".tab-btn");
      btns.forEach(function (btn) {
        btn.addEventListener("click", function () {
          btns.forEach(function (b) { b.setAttribute("aria-selected", "false"); });
          btn.setAttribute("aria-selected", "true");
          var target = btn.getAttribute("data-tab");
          document.querySelectorAll(".tab-panel").forEach(function (p) {
            p.classList.toggle("active", p.id === target);
          });
        });
      });
    });
  }

  function initScreenshot() {
    var input = el("shot-file"), btn = el("shot-btn"), box = el("shot-result");
    if (!input || !btn) return;
    btn.addEventListener("click", function () {
      var file = input.files && input.files[0];
      var manual = [];
      document.querySelectorAll(".shot-manual:checked").forEach(function (c) {
        manual.push(c.getAttribute("data-label"));
      });
      if (!file) {
        showResult(box, "suspicious",
          "<strong>Please choose a screenshot first</strong> — the file never leaves your phone or PC; the check happens right here in your browser.");
        return;
      }
      file.arrayBuffer().then(function (buf) {
        var bytes = new Uint8Array(buf);
        var url = URL.createObjectURL(file);
        var img = new Image();
        img.onload = function () {
          URL.revokeObjectURL(url);
          var r = analyzeScreenshot({
            name: file.name, type: file.type, size: file.size,
            width: img.naturalWidth, height: img.naturalHeight, bytes: bytes
          });
          renderShot(r, manual);
        };
        img.onerror = function () {
          URL.revokeObjectURL(url);
          var r = analyzeScreenshot({
            name: file.name, type: file.type, size: file.size, bytes: bytes
          });
          renderShot(r, manual);
        };
        img.src = url;
      });
    });

    function renderShot(r, manual) {
      var cls = r.level === "dangerous" || manual.length >= 2 ? "dangerous"
              : r.level === "suspicious" || manual.length === 1 ? "suspicious"
              : "suspicious"; // never green: absence of metadata != genuine
      var head = cls === "dangerous"
        ? "🔴 Strong signs that this screenshot is fake"
        : "🟠 Cannot be confirmed — verify it yourself";
      var html = "<div class=\"verdict\">" + head + "</div>";
      if (r.signals.length) {
        html += "<ul>" + r.signals.map(function (s) {
          return "<li>" + esc(s.text) + "</li>";
        }).join("") + "</ul>";
      } else {
        html += "<ul><li>No sign of editing was found in the metadata — but apps like WhatsApp strip metadata, so this is <strong>not</strong> proof that the screenshot is genuine.</li></ul>";
      }
      if (manual.length) {
        html += "<p style=\"margin-top:10px\"><strong>You noticed these warning signs yourself:</strong></p><ul>" +
          manual.map(function (m) { return "<li>" + esc(m) + "</li>"; }).join("") + "</ul>";
      }
      if (r.facts.length) {
        html += "<p style=\"margin-top:10px;color:var(--faint);font-size:.88rem\">" +
          r.facts.map(esc).join(" · ") + "</p>";
      }
      html += "<p class=\"advice\">There is only one reliable proof of payment: check your own bank/UPI app history or an SMS from your bank. Never hand over goods or money based on a screenshot. This tool does not read the text inside the image (no OCR) and offers no guarantee.</p>";
      showResult(box, cls, html);
    }
  }

  function initCallChecker() {
    var input = el("call-text"), btn = el("call-btn"), box = el("call-result");
    if (!input || !btn) return;
    btn.addEventListener("click", function () {
      var v = (input.value || "").trim();
      if (!v) { input.focus(); return; }
      var r = checkCallScript(v);
      var cls = r.verdict === "Dangerous" ? "dangerous"
              : r.verdict === "Suspicious" ? "suspicious" : "safe";
      var label = r.verdict === "Dangerous" ? "🔴 Dangerous — this looks like a scam script"
                : r.verdict === "Suspicious" ? "🟠 Suspicious — stay alert"
                : "🟢 No known scam pattern found";
      var html = "<div class=\"score-row\"><span class=\"score-num\">" + r.score +
        "<small>/100</small></span><span class=\"verdict\">" + label + "</span></div>" +
        "<div class=\"score-bar\"><div class=\"score-fill\" style=\"width:" + r.score + "%\"></div></div>";
      if (r.reasons.length) {
        html += "<ul>" + r.reasons.map(function (x) {
          return "<li>" + esc(x) + "</li>";
        }).join("") + "</ul>";
      }
      html += "<p class=\"advice\">If the call is still going on, hang up now. If money has gone, call <a href=\"tel:1930\">1930</a> immediately. This is a rules-based check, not a guarantee.</p>";
      showResult(box, cls, html);
    });
  }

  function initGuide() {
    var picker = el("guide-picker"), out = el("guide-out");
    if (!picker || !out) return;
    function render(key) {
      var g = GUIDES[key];
      if (!g) return;
      out.innerHTML = "<h3>" + esc(g.title) + "</h3><ol>" +
        g.steps.map(function (s) { return "<li>" + esc(s) + "</li>"; }).join("") +
        "</ol><div class=\"script\"><strong>Say this to the caller:</strong><br>" +
        esc(g.script) + "</div>" +
        "<p><a class=\"btn btn-emergency\" style=\"font-size:1.05rem;padding:14px\" href=\"tel:1930\">📞 Money gone? Call 1930 immediately</a></p>";
    }
    picker.querySelectorAll("button[data-guide]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        picker.querySelectorAll("button").forEach(function (b) {
          b.setAttribute("aria-pressed", "false");
        });
        btn.setAttribute("aria-pressed", "true");
        render(btn.getAttribute("data-guide"));
      });
    });
    render("digital-arrest");
  }

  function initEmergency() {
    var boxes = document.querySelectorAll(".emg-check");
    var fill = el("emg-progress-fill"), label = el("emg-progress-label");
    var KEY = "suraksha-emergency-v1";
    var saved = {};
    try { saved = JSON.parse(localStorage.getItem(KEY) || "{}"); } catch (e) { saved = {}; }
    function update() {
      var done = 0;
      boxes.forEach(function (b) { if (b.checked) done++; });
      var pct = boxes.length ? Math.round(done * 100 / boxes.length) : 0;
      if (fill) fill.style.width = pct + "%";
      if (label) label.textContent = done + " / " + boxes.length + " steps completed" +
        (done === boxes.length && boxes.length ? " — well done, now keep following up on the complaint. 💪" : "");
    }
    boxes.forEach(function (b) {
      if (saved[b.id]) b.checked = true;
      b.addEventListener("change", function () {
        saved[b.id] = b.checked;
        try { localStorage.setItem(KEY, JSON.stringify(saved)); } catch (e) {}
        update();
      });
    });
    update();

    var genBtn = el("draft-btn"), out = el("draft-out");
    if (genBtn && out) {
      genBtn.addEventListener("click", function () {
        out.value = buildComplaintDraft({
          name: (el("draft-name") || {}).value,
          mobile: (el("draft-mobile") || {}).value,
          bank: (el("draft-bank") || {}).value,
          when: (el("draft-when") || {}).value,
          amount: (el("draft-amount") || {}).value,
          suspect: (el("draft-suspect") || {}).value,
          utr: (el("draft-utr") || {}).value,
          story: (el("draft-story") || {}).value
        });
        out.hidden = false;
        var row = el("draft-actions");
        if (row) row.hidden = false;
      });
    }
    var copyBtn = el("draft-copy");
    if (copyBtn && out) {
      copyBtn.addEventListener("click", function () {
        out.select();
        var done = function () { copyBtn.textContent = "✅ Copied"; };
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(out.value).then(done, function () {
            document.execCommand("copy"); done();
          });
        } else { document.execCommand("copy"); done(); }
      });
    }
    var shareBtn = el("draft-share");
    if (shareBtn && out) {
      shareBtn.addEventListener("click", function () {
        if (navigator.share) {
          navigator.share({ title: "Cyber fraud complaint draft", text: out.value })
            .catch(function () {});
        } else if (navigator.clipboard) {
          navigator.clipboard.writeText(out.value);
          shareBtn.textContent = "✅ Copied — paste it wherever you need";
        }
      });
    }
  }


  /* ================= v0.4.0 site wiring ================= */
  function initTheme() {
    var btn = el("theme-toggle");
    function paint() {
      var light = document.documentElement.getAttribute("data-theme") === "light";
      if (btn) { btn.textContent = light ? "☀️" : "🌙"; btn.setAttribute("aria-label", light ? "Switch to dark theme" : "Switch to light theme"); }
    }
    paint();
    if (!btn) return;
    btn.addEventListener("click", function () {
      var next = document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light";
      document.documentElement.setAttribute("data-theme", next);
      try { localStorage.setItem("suraksha-theme", next); } catch (e) {}
      paint();
    });
  }

  function initNav() {
    var btn = el("nav-toggle"), links = el("nav-links");
    if (!btn || !links) return;
    btn.addEventListener("click", function () {
      var open = links.classList.toggle("open");
      btn.setAttribute("aria-expanded", open ? "true" : "false");
      btn.setAttribute("aria-label", open ? "Close menu" : "Open menu");
    });
    links.querySelectorAll("a").forEach(function (a) {
      a.addEventListener("click", function () {
        links.classList.remove("open");
        btn.setAttribute("aria-expanded", "false");
      });
    });
  }

  function initReveal() {
    var items = document.querySelectorAll(".reveal");
    if (!("IntersectionObserver" in window)) {
      items.forEach(function (i) { i.classList.add("in"); });
      return;
    }
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (en) {
        if (en.isIntersecting) { en.target.classList.add("in"); io.unobserve(en.target); }
      });
    }, { threshold: 0.08 });
    items.forEach(function (i) { io.observe(i); });
  }

  function initCopyButtons() {
    document.querySelectorAll("[data-copy]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var target = el(btn.getAttribute("data-copy"));
        if (!target) return;
        var text = target.textContent;
        function done() {
          var old = btn.textContent;
          btn.textContent = "✅ Copied";
          setTimeout(function () { btn.textContent = old; }, 1800);
        }
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text).then(done, function () {});
        }
      });
    });
  }

  function initTop50() {
    var grid = el("top50-grid"), search = el("top50-search"), empty = el("top50-empty");
    if (!grid) return;
    var cards = Array.prototype.slice.call(grid.querySelectorAll(".feature-card"));
    var filter = "all";
    function apply() {
      var q = search ? search.value.trim().toLowerCase() : "";
      var visible = 0;
      cards.forEach(function (card) {
        var okStatus = filter === "all" || card.getAttribute("data-status") === filter;
        var okSearch = !q || (card.getAttribute("data-search") || "").indexOf(q) !== -1 ||
          card.textContent.toLowerCase().indexOf(q) !== -1;
        var show = okStatus && okSearch;
        card.hidden = !show;
        if (show) visible++;
      });
      if (empty) empty.hidden = visible !== 0;
    }
    document.querySelectorAll("[data-filter]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        filter = btn.getAttribute("data-filter");
        document.querySelectorAll("[data-filter]").forEach(function (b) {
          b.setAttribute("aria-pressed", b === btn ? "true" : "false");
        });
        apply();
      });
    });
    if (search) search.addEventListener("input", apply);
    apply();
  }

  function initI18n() {
    if (typeof window === "undefined" || !window.SurakshaI18n) return;
    var saved = null;
    try { saved = localStorage.getItem("suraksha-lang"); } catch (e) {}
    // Default visible copy is English unless the visitor previously chose
    // another language in the switcher.
    window.SurakshaI18n.buildSwitcher(document);
    window.SurakshaI18n.apply(document, saved || "en");
  }

  function verdictClass(v) {
    return v === "Dangerous" ? "dangerous" : v === "Suspicious" ? "suspicious" : "safe";
  }
  function verdictLabel(v) {
    return v === "Dangerous" ? "🔴 Dangerous — likely a scam"
      : v === "Suspicious" ? "🟠 Suspicious — be careful"
      : "🟢 No risk signals found";
  }
  function renderAssessment(box, assessment, extraHtml, notes) {
    if (!box || !assessment) return;
    var html = "<div class=\"score-row\"><span class=\"score-num\">" + assessment.score +
      "<small>/100</small></span><span class=\"verdict\">" + verdictLabel(assessment.verdict) + "</span></div>" +
      "<div class=\"score-bar\"><div class=\"score-fill\" style=\"width:" + assessment.score + "%\"></div></div>";
    if (extraHtml) html += extraHtml;
    if (assessment.reasons && assessment.reasons.length) {
      html += "<ul>" + assessment.reasons.map(function (r) {
        return "<li>" + esc(r) + "</li>";
      }).join("") + "</ul>";
    }
    if (notes && notes.length) {
      html += notes.map(function (n) {
        return "<p class=\"meta\">" + esc(n) + "</p>";
      }).join("");
    }
    html += "<p class=\"advice\">Rules-based check, not a guarantee. Verify through official apps, websites and numbers.</p>";
    showResult(box, verdictClass(assessment.verdict), html);
  }
  function needValue(input) {
    if (!input || !input.value.trim()) { if (input) input.focus(); return null; }
    return input.value.trim();
  }

  function initTools() {
    var T = (typeof window !== "undefined") ? window.SurakshaTools : null;
    if (!T) return;

    // Daily scam alert
    var alertTitle = el("tool-alert-title"), alertTip = el("tool-alert-tip"), alertBtn = el("tool-alert-btn");
    function showAlert() {
      var a = T.getDailyScamAlert(new Date());
      if (alertTitle) alertTitle.textContent = a.title;
      if (alertTip) alertTip.textContent = a.tip;
    }
    if (alertBtn) alertBtn.addEventListener("click", showAlert);
    showAlert();

    // Scam number checker
    var numBtn = el("tool-number-btn");
    if (numBtn) numBtn.addEventListener("click", function () {
      var v = needValue(el("tool-number")); if (v === null) return;
      var ctx = (el("tool-number-context") || {}).value || "";
      var r = T.checkScamNumber(v, { context: ctx });
      var meta = "<p class=\"meta\">Number: <strong>" + esc(r.normalized || v) + "</strong> · Type: " + esc(r.kind) + "</p>";
      renderAssessment(el("tool-number-result"), r.assessment, meta, r.notes);
    });

    // Fake app detector
    var appBtn = el("tool-app-btn");
    if (appBtn) appBtn.addEventListener("click", function () {
      var name = needValue(el("tool-app-name")); if (name === null) return;
      var r = T.checkFakeApp({
        name: name,
        packageId: (el("tool-app-package") || {}).value || "",
        developer: (el("tool-app-developer") || {}).value || "",
        source: (el("tool-app-source") || {}).value || "store"
      });
      var meta = r.matchedBrand
        ? "<p class=\"meta\">Matched brand: <strong>" + esc(r.matchedBrand) + "</strong>" +
          (r.officialPackage ? " · official package" : " · package is NOT the official one") + "</p>"
        : "";
      renderAssessment(el("tool-app-result"), r.assessment, meta, r.notes);
    });

    // Investment / job offer calculator
    var invBtn = el("tool-inv-btn");
    if (invBtn) invBtn.addEventListener("click", function () {
      var r = T.assessInvestmentOffer({
        amountInr: Number((el("tool-inv-amount") || {}).value),
        promisedTotalInr: Number((el("tool-inv-promised") || {}).value),
        days: Number((el("tool-inv-days") || {}).value),
        upfrontFeeInr: Number((el("tool-inv-fee") || {}).value) || 0,
        guaranteed: !!(el("tool-inv-guaranteed") || {}).checked,
        viaTelegramOrWhatsappGroup: !!(el("tool-inv-group") || {}).checked
      });
      var box = el("tool-inv-result");
      if (!r.valid) {
        showResult(box, "suspicious", "<div class=\"verdict\">Please enter all three numbers</div><p class=\"advice\">" + esc(r.verdict) + "</p>");
        return;
      }
      var extra = "<p class=\"meta\">Promised profit: <strong>₹" + Math.round(r.profitInr).toLocaleString("en-IN") +
        "</strong> (" + r.returnPercent.toFixed(1) + "% for the period) · Annualised: <strong>~" +
        Math.round(r.annualisedSimplePercent).toLocaleString("en-IN") + "% per year</strong></p>" +
        "<p class=\"advice\">" + esc(r.verdict) + "</p>";
      renderAssessment(box, r.assessment, extra, r.redFlags);
    });

    // Courier / customs checker
    var courierBtn = el("tool-courier-btn");
    if (courierBtn) courierBtn.addEventListener("click", function () {
      var v = needValue(el("tool-courier-text")); if (v === null) return;
      var r = T.checkCourierScam(v);
      var extra = (r.matchedPatterns && r.matchedPatterns.length)
        ? "<p class=\"meta\">Matched patterns: " + r.matchedPatterns.map(esc).join(" · ") + "</p>" : "";
      renderAssessment(el("tool-courier-result"), r.assessment, extra, [r.advice]);
    });

    // UPI ID verifier
    var upiBtn = el("tool-upi-btn");
    if (upiBtn) upiBtn.addEventListener("click", function () {
      var v = needValue(el("tool-upi-id")); if (v === null) return;
      var r = T.verifyUpiId(v, (el("tool-upi-name") || {}).value || "");
      var checks = "<ul>" + (r.checklist || []).map(function (c) {
        var mark = c.ok === true ? "✅" : c.ok === false ? "❌" : "👉";
        return "<li>" + mark + " " + esc(c.label) + "</li>";
      }).join("") + "</ul>";
      renderAssessment(el("tool-upi-result"), r.assessment, checks, r.notes);
    });

    // QR unmasker
    var qrBtn = el("tool-qr-btn");
    if (qrBtn) qrBtn.addEventListener("click", function () {
      var v = needValue(el("tool-qr-text")); if (v === null) return;
      var r = T.unmaskQrPayload(v);
      var details = Object.keys(r.details || {}).map(function (k) {
        return "<p class=\"meta\">" + esc(k) + ": <strong>" + esc(String(r.details[k])) + "</strong></p>";
      }).join("");
      var extra = "<p class=\"advice\">" + esc(r.summary) + "</p>" + details;
      renderAssessment(el("tool-qr-result"), r.assessment, extra, []);
    });

    // Offline assistant (+ Hindi voice)
    var askBtn = el("tool-assistant-btn"), speakBtn = el("tool-assistant-speak");
    var lastAnswer = "";
    function ask() {
      var q = needValue(el("tool-assistant-q")); if (q === null) return;
      var r = T.askAssistant(q);
      lastAnswer = r.answer;
      showResult(el("tool-assistant-result"), "safe",
        "<p class=\"advice\" style=\"margin-top:0\">" + esc(r.answer) + "</p>" +
        "<p class=\"meta\">" + esc(r.disclaimer) + "</p>");
    }
    if (askBtn) askBtn.addEventListener("click", ask);
    var qInput = el("tool-assistant-q");
    if (qInput) qInput.addEventListener("keydown", function (e) { if (e.key === "Enter") ask(); });
    if (speakBtn) speakBtn.addEventListener("click", function () {
      if (!lastAnswer) { ask(); if (!lastAnswer) return; }
      var r = T.speakHindi(lastAnswer);
      if (!r.spoken && r.reason) {
        showResult(el("tool-assistant-result"), "suspicious",
          "<p class=\"advice\" style=\"margin-top:0\">" + esc(lastAnswer) + "</p><p class=\"meta\">" + esc(r.reason) + "</p>");
      }
    });

    initSimulator(T);
  }

  function initSimulator(T) {
    var meta = el("sim-meta"), msg = el("sim-message"), opts = el("sim-options"),
        box = el("sim-result"), nextBtn = el("sim-next"), restartBtn = el("sim-restart");
    if (!meta || !msg || !opts || !T.SCAM_SIMULATOR_SCENARIOS) return;
    var scenarios = T.SCAM_SIMULATOR_SCENARIOS;
    var idx = 0, answers = [];
    function render() {
      var sc = scenarios[idx];
      meta.textContent = "Scenario " + (idx + 1) + " of " + scenarios.length + " · " + sc.channel;
      msg.textContent = sc.message;
      opts.innerHTML = "";
      box.className = "result-box"; box.innerHTML = "";
      if (nextBtn) nextBtn.hidden = true;
      if (restartBtn) restartBtn.hidden = true;
      sc.options.forEach(function (opt, i) {
        var b = document.createElement("button");
        b.type = "button";
        b.textContent = opt;
        b.addEventListener("click", function () { choose(i, b); });
        opts.appendChild(b);
      });
    }
    function choose(i, btn) {
      var sc = scenarios[idx];
      answers[idx] = i;
      var correct = i === sc.correctIndex;
      Array.prototype.forEach.call(opts.children, function (b, j) {
        b.disabled = true;
        if (j === sc.correctIndex) b.classList.add("correct");
        else if (j === i) b.classList.add("wrong");
      });
      showResult(box, correct ? "safe" : "dangerous",
        "<div class=\"verdict\">" + (correct ? "✅ Safest choice" : "🔴 That is the trap") + "</div>" +
        "<p class=\"advice\">" + esc(sc.explanation) + "</p>");
      if (idx < scenarios.length - 1) { if (nextBtn) nextBtn.hidden = false; }
      else {
        var score = T.scoreSimulator(answers);
        meta.textContent = "Finished · " + score.correct + " / " + score.total + " correct (" + score.percent + "%)";
        showResult(box, score.percent >= 70 ? "safe" : score.percent >= 50 ? "suspicious" : "dangerous",
          "<div class=\"verdict\">" + (correct ? "✅ Safest choice" : "🔴 That is the trap") + "</div>" +
          "<p class=\"advice\">" + esc(sc.explanation) + "</p>" +
          "<p class=\"advice\">Your score: " + score.correct + "/" + score.total + " (" + score.percent + "%). " + esc(score.grade) + "</p>");
        if (restartBtn) restartBtn.hidden = false;
      }
    }
    if (nextBtn) nextBtn.addEventListener("click", function () { idx++; render(); });
    if (restartBtn) restartBtn.addEventListener("click", function () { idx = 0; answers = []; render(); });
    render();
  }

  function init() {
    initTheme(); initNav(); initReveal(); initCopyButtons(); initTop50();
    initI18n(); initTools();
    initTabs(); initScreenshot(); initCallChecker(); initGuide(); initEmergency();
  }
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else { init(); }
})();
