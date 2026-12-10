// The opener: fixed and generic. It fetches the sealed payload, asks for the password once, opens the payload in this
// browser with Web Crypto, and hands it to the viewer that the payload itself carries, or, in app mode, to the app it
// carries (its Home Screen name and icon, window.MC_ASSETS, then app.css and app.js as blobs). Nothing about a design
// is here.
"use strict";
(function () {
  var MAGIC = new TextEncoder().encode("SEALED01");
  var MIN_ROUNDS = 600000, DAYS = 365;
  // Each site keeps its key under its own names: every GitHub Pages site of one owner shares one origin, so the names
  // carry the site's folder (such as /name/), and two sites never overwrite each other's key (decision P37).
  var SITE = location.pathname.replace(/[^\/]*$/, "");
  var DB = "sealed-preview:" + SITE, STORE = "keys", ID = "device", LS = "sealed-preview-key:" + SITE;
  var OLD_DB = "sealed-preview", OLD_LS = "sealed-preview-key";  // the one slot of every site before P37: emptied
  var subtle = window.crypto && window.crypto.subtle;
  var seal = null, payload = null;

  function $(id) { return document.getElementById(id); }
  function say(text) { $("say").textContent = text; }
  function b64(bytes) { var s = ""; for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]); return btoa(s); }
  function unb64(text) { var s = atob(text), out = new Uint8Array(s.length); for (var i = 0; i < s.length; i++) out[i] = s.charCodeAt(i); return out; }

  function idb(mode, act) {
    return new Promise(function (resolve, reject) {
      if (!window.indexedDB) return reject(new Error("no IndexedDB"));
      var req = indexedDB.open(DB, 1);
      req.onupgradeneeded = function () { req.result.createObjectStore(STORE); };
      req.onerror = function () { reject(req.error); };
      req.onsuccess = function () {
        var db = req.result, tx = db.transaction(STORE, mode), r = act(tx.objectStore(STORE));
        tx.oncomplete = function () { db.close(); resolve(r && r.result); };
        tx.onerror = tx.onabort = function () { db.close(); reject(tx.error); };
      };
    });
  }

  function importRaw(bits) { return subtle.importKey("raw", bits, { name: "AES-GCM" }, false, ["decrypt"]); }

  async function forgetStored() {
    try { localStorage.removeItem(LS); } catch (e) { /* storage off: nothing kept */ }
    try { await idb("readwrite", function (s) { return s.delete(ID); }); } catch (e) { /* no IndexedDB: nothing kept */ }
  }

  // A key that an older opener kept in the shared slot opens nothing here and is readable from any page of the origin.
  function forgetOldSlot() {
    try { localStorage.removeItem(OLD_LS); } catch (e) { /* storage off: nothing kept */ }
    try { if (window.indexedDB) indexedDB.deleteDatabase(OLD_DB); } catch (e) { /* no IndexedDB: nothing kept */ }
  }

  async function remembered() {
    var rec = null;
    try { rec = await idb("readonly", function (s) { return s.get(ID); }); } catch (e) { rec = null; }
    if (!rec) { try { rec = JSON.parse(localStorage.getItem(LS) || "null"); } catch (e) { rec = null; } }
    if (!rec) return null;
    if (rec.salt !== seal.salt || !(rec.expires > Date.now())) { await forgetStored(); return null; }
    if (rec.key) return rec.key;
    return rec.raw ? importRaw(unb64(rec.raw)) : null;
  }

  async function remember(bits) {
    var expires = Date.now() + DAYS * 864e5;
    try {
      var key = await importRaw(bits);
      await idb("readwrite", function (s) { return s.put({ key: key, salt: seal.salt, expires: expires }, ID); });
      var back = await idb("readonly", function (s) { return s.get(ID); });
      if (back && back.key && back.key.type === "secret") return;
    } catch (e) { /* this browser cannot keep a key in IndexedDB: the raw key goes to localStorage */ }
    try { localStorage.setItem(LS, JSON.stringify({ raw: b64(bits), salt: seal.salt, expires: expires })); } catch (e) { /* not kept */ }
  }

  async function derive(password) {
    var base = await subtle.importKey("raw", new TextEncoder().encode(password.normalize("NFC")), "PBKDF2", false, ["deriveBits"]);
    var bits = await subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: unb64(seal.salt), iterations: seal.rounds }, base, 256);
    return new Uint8Array(bits);
  }

  async function open(key) {
    var plain = await subtle.decrypt({ name: "AES-GCM", iv: payload.subarray(8, 20), additionalData: MAGIC }, key, payload.subarray(20));
    return new Uint8Array(plain);
  }

  function blobUrl(bytes, type) { return URL.createObjectURL(new Blob([bytes], { type: type })); }

  // The safe areas (the strip under the status bar of a Home Screen app, and the notch's side), read through a probe
  // whose style is set in code (the page's policy allows that) and overrides the app's own rules.
  function insets() {
    var p = document.createElement("mc-inset"), s = p.style;
    s.position = "fixed"; s.left = "0"; s.top = "0"; s.margin = "0"; s.padding = "0"; s.border = "0";
    s.minWidth = "0"; s.minHeight = "0"; s.maxWidth = "none"; s.maxHeight = "none"; s.visibility = "hidden";
    s.width = "env(safe-area-inset-left, 0px)"; s.height = "env(safe-area-inset-top, 0px)";
    document.documentElement.appendChild(p);
    var r = p.getBoundingClientRect();
    p.remove();
    return { left: r.width, top: r.height };
  }

  // App mode: hold the top-left corner just below the status bar (a square of CORNER px under the top safe area) for
  // HOLD ms, then the browser's own confirm, which an app can neither cover nor restyle. Listened to on window in the
  // capture phase, before the app's code exists.
  var CORNER = 100, HOLD = 2000, MOVE = 12;
  function forgetOnHold() {
    var timer = 0, x0 = 0, y0 = 0;
    function stop() { if (timer) clearTimeout(timer); timer = 0; }
    function moved(x, y) { if (timer && Math.abs(x - x0) + Math.abs(y - y0) > MOVE) stop(); }
    window.addEventListener("pointerdown", function (e) {
      stop();
      if (!e.isPrimary) return;
      var a = insets();
      if (e.clientX > a.left + CORNER || e.clientY < a.top || e.clientY > a.top + CORNER) return;
      x0 = e.clientX; y0 = e.clientY;
      timer = setTimeout(function () {
        timer = 0;
        if (window.confirm("Forget this device? The next visit asks for the password again.")) {
          forgetStored().then(function () { location.reload(); });
        }
      }, HOLD);
    }, true);
    // pointercancel does not stop it: Safari's own long press on text or a picture sends one. Lifting or moving does.
    window.addEventListener("pointermove", function (e) { moved(e.clientX, e.clientY); }, true);
    window.addEventListener("touchmove", function (e) { var t = e.touches[0]; if (t) moved(t.clientX, t.clientY); }, { capture: true, passive: true });
    ["pointerup", "touchend"].forEach(function (t) { window.addEventListener(t, stop, true); });
  }

  function meta(name, content) {
    var m = document.querySelector('meta[name="' + name + '"]');
    if (!m) { m = document.createElement("meta"); m.name = name; document.head.appendChild(m); }
    m.content = content;
  }

  // The app's name and icon for the Home Screen, and its colours, from the sealed app.json: set only after the
  // password, so they never stand in the clear on the server. iOS reads them when the page is added to the Home Screen.
  // The icon is a blob address: the page's policy (img-src blob:) refuses a data: one, as browsers load the
  // touch icon under it (decision P26). A touch icon that the page already links is the icon in the clear on the
  // server (publish.py --icon-in-clear, decision P32): that link stays as it is.
  function setHome(home, icon) {
    document.title = home.name;
    meta("apple-mobile-web-app-title", home.name);
    meta("theme-color", home.theme_color);
    if (!document.querySelector('link[rel="apple-touch-icon"]')) {
      var link = document.createElement("link");
      link.rel = "apple-touch-icon";
      link.href = blobUrl(icon, "image/png");
      document.head.appendChild(link);
    }
    document.documentElement.style.backgroundColor = home.background_color;  // until the app's own style is in
  }

  function startApp(app, part) {
    if (app.home && app.assets[app.home.icon]) setHome(app.home, part(app.assets[app.home.icon].range));
    var assets = {};
    Object.keys(app.assets).sort().forEach(function (p) { assets[p] = blobUrl(part(app.assets[p].range), app.assets[p].type); });
    window.MC_ASSETS = Object.freeze(assets);
    // url(assets/...) in the app's style sheet points at the same blob addresses (the policy allows only blob: pictures).
    var cssText = new TextDecoder().decode(part(app.css)).replace(/url\(\s*(["']?)assets\/(.*?)\1\s*\)/g, function (m, q, p) {
      return assets[p] ? 'url("' + assets[p] + '")' : m;
    });
    // A clean page for the app: the opener's own screen and style go first.
    while (document.body.firstChild) document.body.removeChild(document.body.firstChild);
    var own = document.querySelector('link[href="opener.css"]');
    if (own) own.remove();
    forgetOnHold();
    var css = document.createElement("link"), js = document.createElement("script");
    css.rel = "stylesheet"; css.href = blobUrl(new TextEncoder().encode(cssText), "text/css");
    js.src = blobUrl(part(app.js), "text/javascript");
    css.onload = css.onerror = function () {  // the app starts once its style is in
      document.documentElement.style.removeProperty("background-color");
      document.body.appendChild(js);
    };
    document.head.appendChild(css);
  }

  function start(plain) {
    var head = new TextDecoder().decode(plain.subarray(0, 4));
    if (head !== "BND1") throw new Error("This preview was made by a newer tool. Reload the page.");
    var len = new DataView(plain.buffer, plain.byteOffset, plain.byteLength).getUint32(4);
    var manifest = JSON.parse(new TextDecoder().decode(plain.subarray(8, 8 + len)));
    var base = 8 + len;
    function part(range) { return plain.subarray(base + range[0], base + range[0] + range[1]); }
    if (manifest.app) { startApp(manifest.app, part); return; }
    $("gate").remove(); $("wait").remove();
    var css = document.createElement("link");
    css.rel = "stylesheet"; css.href = blobUrl(part(manifest.viewer.css), "text/css");
    document.head.appendChild(css);
    var js = document.createElement("script");
    js.src = blobUrl(part(manifest.viewer.js), "text/javascript");
    js.onload = function () {
      window.SealedViewer.start({ manifest: manifest, part: part, blobUrl: blobUrl,
        forget: function () { forgetStored().then(function () { location.reload(); }); } });
    };
    document.body.appendChild(js);
  }

  function showGate() {
    $("wait").hidden = true; $("gate").hidden = false;
    $("form").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      var field = $("password"), button = $("open");
      if (!field.value) { say("Type the password first."); return; }
      button.disabled = true; button.textContent = "Opening…"; say("");
      var bits = null, plain = null;
      try {
        bits = await derive(field.value);
        plain = await open(await importRaw(bits));
      } catch (e) { plain = null; }
      if (!plain) {
        if (bits) bits.fill(0);
        button.disabled = false; button.textContent = "Open";
        say("That password is not right. Try again."); field.select();
        return;
      }
      field.value = "";
      await remember(bits);
      bits.fill(0);
      start(plain);
    });
    $("password").focus();
  }

  async function main() {
    if (!subtle) { $("wait").textContent = "This browser cannot open the preview. Open it in Safari or Chrome."; return; }
    try {
      var r = await Promise.all([fetch("seal.json", { cache: "no-cache" }), fetch("payload.bin", { cache: "no-cache" })]);
      if (!r[0].ok || !r[1].ok) throw new Error("missing");
      seal = await r[0].json();
      payload = new Uint8Array(await r[1].arrayBuffer());
    } catch (e) { $("wait").textContent = "The preview could not be loaded. Check the connection, then reload."; return; }
    var magicOk = payload.length > 36 && MAGIC.every(function (b, i) { return payload[i] === b; });
    if (!magicOk || !(seal.rounds >= MIN_ROUNDS) || seal.kdf !== "PBKDF2" || seal.cipher !== "AES-256-GCM") {
      $("wait").textContent = "This preview is damaged. Ask for it to be published again."; return;
    }
    forgetOldSlot();
    var key = await remembered();
    if (key) {
      try { start(await open(key)); return; } catch (e) { await forgetStored(); }
    }
    showGate();
  }

  main();
})();
