/*
 * SurakshaAI website extras (v0.3.0) — all 100% on-device:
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
        text: "File ke metadata me photo-editing software ka naam mila: " +
              found.join(", ") + ". Asli payment screenshot me ye aam taur par nahi hota."
      });
    }

    var chunks = pngChunks(bytes);
    if (chunks.length) {
      facts.push("PNG file hai; chunks: " + chunks.join(", "));
      var textChunks = chunks.filter(function (c) {
        return c === "tEXt" || c === "iTXt" || c === "zTXt";
      });
      if (textChunks.length && !found.length) {
        signals.push({
          kind: "png_text_chunk", weight: 1,
          text: "PNG me text/metadata chunk (" + textChunks.join(", ") +
                ") hai — kuch editing tools ye chhodte hain, lekin kuch asli apps bhi."
        });
      }
      if (chunks.indexOf("tIME") !== -1) {
        facts.push("PNG me tIME (last-modified) chunk hai.");
      }
    }

    var isJpeg = bytes.length > 3 && bytes[0] === 0xFF && bytes[1] === 0xD8;
    if (isJpeg) {
      facts.push("JPEG file hai.");
      if (text.indexOf("exif") !== -1) facts.push("EXIF metadata maujud hai.");
      if (text.indexOf("screenshot") === -1 && text.indexOf("android") === -1 &&
          text.indexOf("apple") === -1 && !found.length) {
        signals.push({
          kind: "jpeg_no_origin", weight: 1,
          text: "JPEG me phone/app ka koi pehchan-wala metadata nahi mila — WhatsApp se aayi photo me bhi aisa hota hai, isliye ye akela saboot nahi hai."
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
          text: "Dimensions (" + info.width + "×" + info.height +
                ") kisi aam phone screenshot size se match nahi karte — crop/edit ki gayi image ho sakti hai."
        });
      }
      if (info.width > info.height) {
        signals.push({
          kind: "landscape", weight: 1,
          text: "Image landscape (chaudi) hai — payment app screenshots aam taur par portrait (lambe) hote hain."
        });
      }
    }

    if (/(edited|edit|fake|template|canva|picsart|photoshop)/.test(name)) {
      signals.push({
        kind: "filename", weight: 2,
        text: "File ke naam me hi editing ka sanket hai: \"" + info.name + "\"."
      });
    }
    if (/whatsapp|wa\d{4}/.test(name)) {
      facts.push("Naam se lagta hai file WhatsApp se aayi hai — WhatsApp metadata hata deta hai, isliye metadata check yahan kamzor pad jata hai.");
    }
    if (info.size && info.size < 15000) {
      signals.push({
        kind: "tiny_file", weight: 1,
        text: "File bahut chhoti hai (" + Math.round(info.size / 1024) +
              " KB) — asli full-screen screenshot aam taur par isse bada hota hai."
      });
    }

    var weight = signals.reduce(function (a, s) { return a + s.weight; }, 0);
    var level = weight >= 3 ? "dangerous" : weight >= 1 ? "suspicious" : "unknown";
    return { level: level, weight: weight, signals: signals, facts: facts };
  }

  /* ---------- Call-scam script checker ---------- */
  var CALL_PATTERNS = [
    { re: /(digital arrest|video call (par|pe) (raho|rehna|bana)|camera (on|band mat)|skype|whatsapp video)/i,
      text: "“Digital arrest” / video call par rokne ki koshish — asli police/CBI aise video call par arrest nahi karti. Ye pakka scam pattern hai." },
    { re: /\b(cbi|narcotics|customs|enforcement directorate|\bed\b|crime branch|cyber cell|trai|telecom department)\b/i,
      text: "Caller khud ko CBI/customs/police/TRAI bata raha hai — asli agency phone par paise ya OTP kabhi nahi maangti." },
    { re: /(parcel|courier|package).{0,60}(drugs|mdma|illegal|passport|aadhaar|sim card)/i,
      text: "Courier/parcel me drugs ya illegal cheez ki kahani — classic FedEx/customs scam script hai." },
    { re: /(money laundering|kala dhan|hawala|account.{0,30}(illegal|fraud|freeze|band ho jayega))/i,
      text: "Money-laundering / account freeze ki dhamki dekar daraya ja raha hai." },
    { re: /(kisi ko (mat|nahi) bata|ghar walo ko mat|secret|gupt|confidential rakh)/i,
      text: "“Kisi ko mat batana” — secrecy ka pressure scammer ki sabse badi pehchan hai. Turant kisi apne ko batao." },
    { re: /(safe account|surakshit account|dusre account me (transfer|bhejo)|rbi account|verification ke liye (paise|transfer))/i,
      text: "Paise “safe account” me transfer karne ko kaha ja raha hai — aisa koi official process nahi hota." },
    { re: /(anydesk|teamviewer|quicksupport|screen share|app download karo)/i,
      text: "Remote-access app / screen-share maanga ja raha hai — isse phone ka pura control mil jata hai." },
    { re: /\b(otp|pin|cvv|password)\b.{0,30}(bata|share|bhejo|do|enter)/i,
      text: "OTP/PIN maanga ja raha hai — bank ya police kabhi nahi maangti." },
    { re: /(warrant|giraftari|arrest ho jayega|jail|case darj|fir ho)/i,
      text: "Giraftari/warrant ki dhamki — dar paida karke turant faisla karwana scam technique hai." },
    { re: /(gift card|google play|itunes|bitcoin|crypto).{0,40}(kharid|bhejo|pay)/i,
      text: "Gift card/crypto se payment — koi sarkari agency aise payment nahi leti." }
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
      "Cyber Fraud Complaint — Draft (cybercrime.gov.in / 1930 ke liye)",
      "--------------------------------------------------------------",
      "Naam: " + (f.name || "—"),
      "Mobile: " + (f.mobile || "—"),
      "Bank / UPI app: " + (f.bank || "—"),
      "Fraud ki date & time: " + (f.when || "—"),
      "Nuksan ki rakam (₹): " + (f.amount || "—"),
      "Scammer ka number / UPI ID / link: " + (f.suspect || "—"),
      "Transaction ID / UTR (agar hai): " + (f.utr || "—"),
      "",
      "Kya hua (ghatna ka vivaran):",
      f.story || "—",
      "",
      "Maine bank ko suchit karke account/UPI block karne ka anurodh kiya hai.",
      "Kripya rakam freeze karne aur jaanch me madad karein.",
      "",
      "Note: Ye draft SurakshaAI website par on-device bana hai. Submit karne",
      "se pehle saari jaankari khud check kar lein. OTP/PIN kabhi share na karein."
    ];
    return lines.join("\n");
  }

  /* ---------- Digital arrest / courier guide data ---------- */
  var GUIDES = {
    "digital-arrest": {
      title: "🚨 “Digital Arrest” call aa rahi hai?",
      steps: [
        "Sabse pehle: call kaat do. Asli police/CBI video call par “digital arrest” nahi karti — aisa koi kanoon hi nahi hai.",
        "Paise, OTP, Aadhaar number — kuch mat do. Screen share / AnyDesk bilkul nahi.",
        "Ghar me kisi apne ko turant batao. Scammer “kisi ko mat batao” isiliye kehta hai taaki tum akele daro.",
        "Number block karo, screenshot/number note karo, aur Chakshu (sancharsaathi.gov.in) par report karo.",
        "Agar paise chale gaye hain: turant 1930 par call karo aur bank ko bolkar account freeze karwao — pehla ghanta sabse important hai."
      ],
      script: "Bolna hai toh bas itna bolo: “Main pehle apne bank aur parivaar se baat karunga. Aap apna naam, thana aur case number likh kar bhejo.” Asli officer mana nahi karega; scammer gussa hoga — wahi pehchan hai."
    },
    "courier": {
      title: "📦 Courier / parcel scam (FedEx-customs wala)",
      steps: [
        "“Aapke parcel me drugs/passport mila” — ye scripted scam hai. Call kaat do.",
        "Koi asli courier company police se jodkar paise nahi maangti, aur customs phone par fine UPI se nahi leta.",
        "Parcel ki jaankari chahiye toh khud official courier website/app par tracking ID check karo — caller ke diye number/link par nahi.",
        "Number block + Chakshu par report karo.",
        "Paise diye hain toh turant 1930 + bank freeze."
      ],
      script: "“Maine koi parcel bheja hi nahi. Main khud courier company ke official number par call karke verify karunga.”"
    },
    "bank-kyc": {
      title: "🏦 Bank KYC / account band hone ki call",
      steps: [
        "Bank kabhi call karke OTP, PIN, CVV ya screen-share nahi maangta. Call kaat do.",
        "KYC sach me pending hai ya nahi — khud bank ki official app kholo ya branch jao. Caller ke bheje link par click mat karo.",
        "SMS me aaya link “sbi-kyc-verify” jaisa hai toh upar wale Scam Checker me daalkar check karo.",
        "Number block karo, Chakshu par report karo.",
        "Paise kate hain toh turant 1930 + bank ko call karke UPI/account block karwao."
      ],
      script: "“Main khud bank branch jaakar KYC karwa lunga. Phone par OTP nahi dunga.”"
    },
    "family-emergency": {
      title: "👨‍👩‍👧 “Mummy/Papa, main musibat me hoon” — AI voice-clone call",
      steps: [
        "Ruko. AI se awaaz ki nakal aaj aasan hai — sirf awaaz par bharosa mat karo.",
        "Call kaatkar usi apne ke asli saved number par khud call karo aur confirm karo.",
        "Parivaar ke saath ek secret code-word rakho jo sirf ghar wale jaante hon — emergency call par pehle wahi poochho.",
        "Paise bhejne se pehle dusre parivaar wale se bhi confirm karo.",
        "Paise chale gaye toh turant 1930 + bank freeze."
      ],
      script: "“Beta, pehle hamara code-word batao, phir baat karte hain.” Code-word na bata paye = call kaat do."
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
          "<strong>Pehle screenshot choose karo</strong> — file tumhare phone/PC se bahar nahi jayegi, check yahin browser me hota hai.");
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
        ? "🔴 Nakli hone ke strong sanket mile"
        : "🟠 Pakka nahi kaha ja sakta — khud verify karo";
      var html = "<div class=\"verdict\">" + head + "</div>";
      if (r.signals.length) {
        html += "<ul>" + r.signals.map(function (s) {
          return "<li>" + esc(s.text) + "</li>";
        }).join("") + "</ul>";
      } else {
        html += "<ul><li>Metadata me editing ka koi sanket nahi mila — lekin WhatsApp jaise apps metadata hata dete hain, isliye ye screenshot ke asli hone ka saboot <strong>nahi</strong> hai.</li></ul>";
      }
      if (manual.length) {
        html += "<p style=\"margin-top:10px\"><strong>Tumne khud ye gadbad dekhi:</strong></p><ul>" +
          manual.map(function (m) { return "<li>" + esc(m) + "</li>"; }).join("") + "</ul>";
      }
      if (r.facts.length) {
        html += "<p style=\"margin-top:10px;color:var(--faint);font-size:.88rem\">" +
          r.facts.map(esc).join(" · ") + "</p>";
      }
      html += "<p class=\"advice\">Payment ka ek hi pakka saboot hai: apne bank/UPI app ki history ya bank ka SMS khud check karo. Screenshot dekhkar samaan/paise kabhi mat chhodo. Ye tool image ke andar ka text (OCR) nahi padhta aur koi guarantee nahi deta.</p>";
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
      var label = r.verdict === "Dangerous" ? "🔴 Dangerous — ye scam script lagti hai"
                : r.verdict === "Suspicious" ? "🟠 Suspicious — savdhaan raho"
                : "🟢 Koi known scam pattern nahi mila";
      var html = "<div class=\"score-row\"><span class=\"score-num\">" + r.score +
        "<small>/100</small></span><span class=\"verdict\">" + label + "</span></div>" +
        "<div class=\"score-bar\"><div class=\"score-fill\" style=\"width:" + r.score + "%\"></div></div>";
      if (r.reasons.length) {
        html += "<ul>" + r.reasons.map(function (x) {
          return "<li>" + esc(x) + "</li>";
        }).join("") + "</ul>";
      }
      html += "<p class=\"advice\">Call chal rahi hai toh abhi kaat do. Paise gaye hain toh turant <a href=\"tel:1930\">1930</a> par call karo. Ye rules-based check hai, guarantee nahi.</p>";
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
        "</ol><div class=\"script\"><strong>Caller ko ye bolo:</strong><br>" +
        esc(g.script) + "</div>" +
        "<p><a class=\"btn btn-emergency\" style=\"font-size:1.05rem;padding:14px\" href=\"tel:1930\">📞 Paise gaye? Turant 1930 call karo</a></p>";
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
      if (label) label.textContent = done + " / " + boxes.length + " steps ho gaye" +
        (done === boxes.length && boxes.length ? " — bahut badhiya, ab complaint ka follow-up rakho. 💪" : "");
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
        var done = function () { copyBtn.textContent = "✅ Copy ho gaya"; };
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
          shareBtn.textContent = "✅ Copy ho gaya — jahan chaho paste karo";
        }
      });
    }
  }

  function init() {
    initTabs(); initScreenshot(); initCallChecker(); initGuide(); initEmergency();
  }
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else { init(); }
})();
