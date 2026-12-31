(() => {
  "use strict";

  // Salted PBKDF2-HMAC-SHA256 access verifier (independent frontend salt;
  // never stores plaintext passwords or reusable credentials in browser storage)
  const AUTH_PBKDF2_SALT_HEX = "ecb369761372ea5d7b3389a6e1f30f66";
  const AUTH_PBKDF2_ITERATIONS = 210000;
  const EXPECTED_AUTH_PBKDF2_DIGEST =
    "954e0b0dcf02575ee5183a035b05af17fd811875fbfa71690fab894532ea65b5";

  const LEGACY_DIGEST_KEY = "pkmsi_auth_digest_v1";
  const STORAGE_KEYS = {
    UNLOCKED: "pkmsi_unlocked_v1",
    BRIDGE_TOKEN: "pkmsi_bridge_token_v1",
    LAN_TOKEN: "pkmsi_lan_token_v1",
    CONN_SETTINGS: "pkmsi_conn_settings_v1",
    STUDIO_PREFS: "pkmsi_studio_prefs_v1"
  };

  // Curated Fire TV apps (exact package names synced with Fire TV 4K Max device scan)
  const CURATED_FAVORITES = [
    {
      name: "Jellyfin",
      pkg: "org.jellyfin.androidtv",
      category: "Media Server",
      badge: "Jellyfin",
      bg: "linear-gradient(135deg, #3b0764 0%, #6d28d9 52%, #0284c7 100%)",
      glow: "rgba(139, 92, 246, 0.55)"
    },
    {
      name: "Plex",
      pkg: "com.plexapp.android",
      category: "Media Server",
      badge: "plex ›",
      bg: "linear-gradient(135deg, #18181b 0%, #27272a 58%, #78350f 100%)",
      glow: "rgba(245, 158, 11, 0.50)"
    },
    {
      name: "Netflix",
      pkg: "com.netflix.ninja",
      category: "Streaming · 4K DV",
      badge: "NETFLIX",
      bg: "linear-gradient(145deg, #0b0b0e 0%, #450a0a 100%)",
      glow: "rgba(229, 9, 20, 0.55)"
    },
    {
      name: "Apple TV",
      pkg: "com.apple.atve.amazon.appletv",
      category: "Originals & Library",
      badge: "tv+",
      bg: "linear-gradient(145deg, #111318 0%, #272d3a 100%)",
      glow: "rgba(226, 232, 240, 0.40)"
    },
    {
      name: "Prime Video",
      pkg: "com.amazon.avod",
      category: "Prime Streaming",
      badge: "prime",
      bg: "linear-gradient(135deg, #082f49 0%, #0369a1 62%, #0284c7 100%)",
      glow: "rgba(56, 189, 248, 0.52)"
    },
    {
      name: "YouTube",
      pkg: "com.amazon.firetv.youtube",
      category: "Video · 4K HDR",
      badge: "YouTube",
      bg: "linear-gradient(145deg, #17171b 0%, #7f1d1d 100%)",
      glow: "rgba(239, 68, 68, 0.52)"
    }
  ];

  const CURATED_MORE = [
    {
      name: "JioHotstar",
      pkg: "in.startv.hotstar",
      category: "Live Sports & Shows",
      badge: "Hotstar",
      bg: "linear-gradient(135deg, #0f172a 0%, #1d4ed8 55%, #0ea5e9 100%)",
      glow: "rgba(14, 165, 233, 0.45)"
    },
    {
      name: "SonyLIV",
      pkg: "com.onemainstream.sonyliv.android",
      category: "Sports & Originals",
      badge: "SonyLIV",
      bg: "linear-gradient(135deg, #111827 0%, #374151 100%)",
      glow: "rgba(148, 163, 184, 0.35)"
    },
    {
      name: "ZEE5",
      pkg: "com.zee5.amazon",
      category: "Movies & Series",
      badge: "ZEE5",
      bg: "linear-gradient(135deg, #1e1b4b 0%, #6b21a8 100%)",
      glow: "rgba(168, 85, 247, 0.45)"
    },
    {
      name: "Discovery+",
      pkg: "com.discoveryplus.tv.fire",
      category: "Documentaries",
      badge: "discovery+",
      bg: "linear-gradient(135deg, #0c4a6e 0%, #0284c7 100%)",
      glow: "rgba(56, 189, 248, 0.42)"
    },
    {
      name: "Crunchyroll",
      pkg: "com.crunchyroll.crunchyroid",
      category: "Anime",
      badge: "Crunchyroll",
      bg: "linear-gradient(135deg, #9a3412 0%, #ea580c 100%)",
      glow: "rgba(249, 115, 22, 0.48)"
    },
    {
      name: "VLC",
      pkg: "org.videolan.vlc",
      category: "Local Media Player",
      badge: "VLC",
      bg: "linear-gradient(135deg, #7c2d12 0%, #f97316 100%)",
      glow: "rgba(234, 88, 12, 0.48)"
    },
    {
      name: "Fire Settings",
      pkg: "com.amazon.tv.settings",
      category: "Fire OS System",
      badge: "Settings",
      bg: "linear-gradient(135deg, #1f2937 0%, #374151 100%)",
      glow: "rgba(148, 163, 184, 0.35)"
    },
    {
      name: "AuraTV",
      pkg: "com.pkmsi.tvoslauncher",
      category: "Apple tvOS Launcher",
      badge: "AuraTV",
      bg: "linear-gradient(135deg, #0f172a 0%, #312e81 55%, #0284c7 100%)",
      glow: "rgba(99, 102, 241, 0.55)"
    },
    {
      name: "Projectivy",
      pkg: "com.spocky.projengmenu",
      category: "Alternate Launcher",
      badge: "Projectivy",
      bg: "linear-gradient(135deg, #1e293b 0%, #0f766e 100%)",
      glow: "rgba(20, 184, 166, 0.45)"
    }
  ];

  // Pure-JS PBKDF2-HMAC-SHA256 fallback (for non-HTTPS HTTP LAN origins where crypto.subtle is unavailable)
  const SHA256_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ]);
  const SHA256_IV = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
  ]);

  function utf8Bytes(str) {
    if (typeof TextEncoder !== "undefined") {
      return new TextEncoder().encode(str);
    }
    const encoded = unescape(encodeURIComponent(str));
    const out = new Uint8Array(encoded.length);
    for (let i = 0; i < encoded.length; i++) out[i] = encoded.charCodeAt(i) & 0xff;
    return out;
  }

  function hexToBytes(hex) {
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function wordsToBytes(words) {
    const out = new Uint8Array(words.length * 4);
    for (let i = 0; i < words.length; i++) {
      out[i * 4] = (words[i] >>> 24) & 0xff;
      out[i * 4 + 1] = (words[i] >>> 16) & 0xff;
      out[i * 4 + 2] = (words[i] >>> 8) & 0xff;
      out[i * 4 + 3] = words[i] & 0xff;
    }
    return out;
  }

  function wordsToHex(words) {
    let out = "";
    for (let i = 0; i < words.length; i++) {
      out += (words[i] >>> 0).toString(16).padStart(8, "0");
    }
    return out;
  }

  function sha256Compress(hashState, w) {
    for (let i = 16; i < 64; i++) {
      const w15 = w[i - 15];
      const w2 = w[i - 2];
      const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
      const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }
    let a = hashState[0], b = hashState[1], c = hashState[2], d = hashState[3];
    let e = hashState[4], f = hashState[5], g = hashState[6], h = hashState[7];
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) | 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) | 0;
      h = g; g = f; f = e; e = (d + temp1) | 0;
      d = c; c = b; b = a; a = (temp1 + temp2) | 0;
    }
    hashState[0] = (hashState[0] + a) | 0;
    hashState[1] = (hashState[1] + b) | 0;
    hashState[2] = (hashState[2] + c) | 0;
    hashState[3] = (hashState[3] + d) | 0;
    hashState[4] = (hashState[4] + e) | 0;
    hashState[5] = (hashState[5] + f) | 0;
    hashState[6] = (hashState[6] + g) | 0;
    hashState[7] = (hashState[7] + h) | 0;
  }

  function sha256Bytes(bytes, initialState = SHA256_IV, prefixBytes = 0) {
    const hashState = new Uint32Array(initialState);
    const w = new Uint32Array(64);
    const len = bytes.length;
    const totalBits = (prefixBytes + len) * 8;
    const paddedLen = Math.ceil((len + 9) / 64) * 64;
    const padded = new Uint8Array(paddedLen);
    padded.set(bytes, 0);
    padded[len] = 0x80;
    const hiBits = Math.floor(totalBits / 0x100000000);
    const loBits = totalBits >>> 0;
    padded[paddedLen - 8] = (hiBits >>> 24) & 0xff;
    padded[paddedLen - 7] = (hiBits >>> 16) & 0xff;
    padded[paddedLen - 6] = (hiBits >>> 8) & 0xff;
    padded[paddedLen - 5] = hiBits & 0xff;
    padded[paddedLen - 4] = (loBits >>> 24) & 0xff;
    padded[paddedLen - 3] = (loBits >>> 16) & 0xff;
    padded[paddedLen - 2] = (loBits >>> 8) & 0xff;
    padded[paddedLen - 1] = loBits & 0xff;

    for (let off = 0; off < paddedLen; off += 64) {
      for (let i = 0; i < 16; i++) {
        const idx = off + i * 4;
        w[i] =
          ((padded[idx] << 24) |
            (padded[idx + 1] << 16) |
            (padded[idx + 2] << 8) |
            padded[idx + 3]) >>>
          0;
      }
      sha256Compress(hashState, w);
    }
    return hashState;
  }

  function pbkdf2Sha256Fallback(secretStr, saltHex, iterations) {
    let keyBytes = utf8Bytes(secretStr);
    if (keyBytes.length > 64) {
      keyBytes = wordsToBytes(sha256Bytes(keyBytes));
    }
    const keyBlock = new Uint8Array(64);
    keyBlock.set(keyBytes);

    const ipad = new Uint8Array(64);
    const opad = new Uint8Array(64);
    for (let i = 0; i < 64; i++) {
      ipad[i] = keyBlock[i] ^ 0x36;
      opad[i] = keyBlock[i] ^ 0x5c;
    }

    const w = new Uint32Array(64);
    const innerMid = new Uint32Array(SHA256_IV);
    for (let i = 0; i < 16; i++) {
      w[i] =
        ((ipad[i * 4] << 24) |
          (ipad[i * 4 + 1] << 16) |
          (ipad[i * 4 + 2] << 8) |
          ipad[i * 4 + 3]) >>>
        0;
    }
    sha256Compress(innerMid, w);

    const outerMid = new Uint32Array(SHA256_IV);
    for (let i = 0; i < 16; i++) {
      w[i] =
        ((opad[i * 4] << 24) |
          (opad[i * 4 + 1] << 16) |
          (opad[i * 4 + 2] << 8) |
          opad[i * 4 + 3]) >>>
        0;
    }
    sha256Compress(outerMid, w);

    const saltBytes = hexToBytes(saltHex);
    const saltPlus1 = new Uint8Array(saltBytes.length + 4);
    saltPlus1.set(saltBytes, 0);
    saltPlus1[saltBytes.length + 3] = 1;

    const inner1 = sha256Bytes(saltPlus1, innerMid, 64);
    const u = new Uint32Array(outerMid);
    for (let i = 0; i < 8; i++) w[i] = inner1[i];
    w[8] = 0x80000000;
    w[9] = 0; w[10] = 0; w[11] = 0; w[12] = 0; w[13] = 0; w[14] = 0;
    w[15] = 768; // (64 + 32) * 8 bits
    sha256Compress(u, w);

    const acc = new Uint32Array(u);
    const st = new Uint32Array(8);

    for (let iter = 1; iter < iterations; iter++) {
      st.set(innerMid);
      for (let i = 0; i < 8; i++) w[i] = u[i];
      w[8] = 0x80000000;
      w[9] = 0; w[10] = 0; w[11] = 0; w[12] = 0; w[13] = 0; w[14] = 0;
      w[15] = 768;
      sha256Compress(st, w);

      u.set(outerMid);
      for (let i = 0; i < 8; i++) w[i] = st[i];
      w[8] = 0x80000000;
      w[9] = 0; w[10] = 0; w[11] = 0; w[12] = 0; w[13] = 0; w[14] = 0;
      w[15] = 768;
      sha256Compress(u, w);

      for (let i = 0; i < 8; i++) acc[i] ^= u[i];
    }

    return wordsToHex(acc);
  }

  async function deriveAuthDigest(secretStr) {
    if (
      typeof window !== "undefined" &&
      window.crypto &&
      window.crypto.subtle &&
      typeof window.crypto.subtle.importKey === "function" &&
      typeof window.crypto.subtle.deriveBits === "function"
    ) {
      try {
        const keyMaterial = await window.crypto.subtle.importKey(
          "raw",
          utf8Bytes(secretStr),
          "PBKDF2",
          false,
          ["deriveBits"]
        );
        const derivedBits = await window.crypto.subtle.deriveBits(
          {
            name: "PBKDF2",
            salt: hexToBytes(AUTH_PBKDF2_SALT_HEX),
            iterations: AUTH_PBKDF2_ITERATIONS,
            hash: "SHA-256"
          },
          keyMaterial,
          256
        );
        return Array.from(new Uint8Array(derivedBits))
          .map((b) => b.toString(16).padStart(2, "0"))
          .join("");
      } catch (_err) {
        return pbkdf2Sha256Fallback(secretStr, AUTH_PBKDF2_SALT_HEX, AUTH_PBKDF2_ITERATIONS);
      }
    }
    return pbkdf2Sha256Fallback(secretStr, AUTH_PBKDF2_SALT_HEX, AUTH_PBKDF2_ITERATIONS);
  }

  function constantTimeEqual(a, b) {
    if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) {
      return false;
    }
    let diff = 0;
    for (let i = 0; i < a.length; i++) {
      diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
    }
    return diff === 0;
  }

  function isLocalOrLanHost() {
    const host = window.location.hostname || "";
    return (
      host === "localhost" ||
      host === "127.0.0.1" ||
      host === "::1" ||
      /^192\.168\./.test(host) ||
      /^10\./.test(host) ||
      /^172\.(1[6-9]|2\d|3[01])\./.test(host)
    );
  }

  function getQueryParam(name) {
    try {
      return new URLSearchParams(window.location.search).get(name);
    } catch (_err) {
      return null;
    }
  }

  function sanitizeBaseUrl(url, fallback) {
    const raw = (url || "").trim().replace(/\/+$/, "");
    if (/^https?:\/\/[a-zA-Z0-9.\-:\[\]]+(\/[^\s]*)?$/.test(raw)) {
      return raw;
    }
    return fallback;
  }

  function loadJson(storage, key, fallback) {
    try {
      const val = storage.getItem(key);
      return val ? JSON.parse(val) : fallback;
    } catch (_err) {
      return fallback;
    }
  }

  // ==================== Application State ====================
  const defaultBridgeUrl =
    sanitizeBaseUrl(getQueryParam("bridge"), "") ||
    (isLocalOrLanHost() && window.location.protocol === "http:"
      ? window.location.origin
      : "http://127.0.0.1:8765");

  const savedConn = loadJson(localStorage, STORAGE_KEYS.CONN_SETTINGS, {});
  const savedStudio = loadJson(localStorage, STORAGE_KEYS.STUDIO_PREFS, {});

  // Strictly in-memory session credentials (cleared on logout, never written to storage)
  let sessionCreds = null;

  const state = {
    authenticated: false,
    rememberMe: true,
    bridgeToken: null,
    lanToken: null,
    activeTab: "remote",
    connStatus: "demo", // "bridge" | "lan" | "demo"
    connMode: savedConn.mode || "bridge",
    bridgeUrl: sanitizeBaseUrl(savedConn.bridgeUrl, defaultBridgeUrl),
    lanApiUrl: sanitizeBaseUrl(savedConn.lanApiUrl, ""),
    autoProbe:
      typeof savedConn.autoProbe === "boolean"
        ? savedConn.autoProbe
        : isLocalOrLanHost() || Boolean(getQueryParam("bridge")),
    deviceModel: "Fire TV 4K Max",
    adbConnected: false,
    scrcpyAvailable: false,
    autoRefreshTimer: null,
    screenshotObjectUrl: null,
    dynamicApps: [],
    studioTheme: savedStudio.theme || "dark",
    studioShelf: savedStudio.shelfMode || "media",
    activeLauncher: savedStudio.activeLauncher || "auratv",
    wallpaperBase64: null,
    wallpaperMime: "image/jpeg"
  };

  const $ = (id) => document.getElementById(id);

  // ==================== Toast & Clock Helpers ====================
  let toastTimer = null;
  function showToast(msg, duration = 2400) {
    const el = $("toast");
    if (!el) return;
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove("show"), duration);
  }

  function updateDemoClock() {
    const el = $("demoTvClock");
    if (!el) return;
    const now = new Date();
    el.textContent = now.toLocaleTimeString([], {
      hour: "numeric",
      minute: "2-digit"
    });
  }

  function getAuthStorage() {
    return state.rememberMe ? localStorage : sessionStorage;
  }

  function persistAuth() {
    // Scrub any legacy digest key and clear both storages before writing non-sensitive flags/tokens
    localStorage.removeItem(LEGACY_DIGEST_KEY);
    localStorage.removeItem(STORAGE_KEYS.UNLOCKED);
    localStorage.removeItem(STORAGE_KEYS.BRIDGE_TOKEN);
    localStorage.removeItem(STORAGE_KEYS.LAN_TOKEN);
    sessionStorage.removeItem(LEGACY_DIGEST_KEY);
    sessionStorage.removeItem(STORAGE_KEYS.UNLOCKED);
    sessionStorage.removeItem(STORAGE_KEYS.BRIDGE_TOKEN);
    sessionStorage.removeItem(STORAGE_KEYS.LAN_TOKEN);

    if (!state.authenticated) return;
    const store = getAuthStorage();
    store.setItem(STORAGE_KEYS.UNLOCKED, "1");
    if (state.bridgeToken) store.setItem(STORAGE_KEYS.BRIDGE_TOKEN, state.bridgeToken);
    if (state.lanToken) store.setItem(STORAGE_KEYS.LAN_TOKEN, state.lanToken);
  }

  function restoreAuth() {
    // Proactively remove legacy digest entries if present from an older version
    localStorage.removeItem(LEGACY_DIGEST_KEY);
    sessionStorage.removeItem(LEGACY_DIGEST_KEY);

    if (localStorage.getItem(STORAGE_KEYS.UNLOCKED) === "1") {
      state.authenticated = true;
      state.rememberMe = true;
      state.bridgeToken = localStorage.getItem(STORAGE_KEYS.BRIDGE_TOKEN);
      state.lanToken = localStorage.getItem(STORAGE_KEYS.LAN_TOKEN);
      return true;
    }
    if (sessionStorage.getItem(STORAGE_KEYS.UNLOCKED) === "1") {
      state.authenticated = true;
      state.rememberMe = false;
      state.bridgeToken = sessionStorage.getItem(STORAGE_KEYS.BRIDGE_TOKEN);
      state.lanToken = sessionStorage.getItem(STORAGE_KEYS.LAN_TOKEN);
      return true;
    }
    return false;
  }

  function persistConnSettings() {
    localStorage.setItem(
      STORAGE_KEYS.CONN_SETTINGS,
      JSON.stringify({
        mode: state.connMode,
        bridgeUrl: state.bridgeUrl,
        lanApiUrl: state.lanApiUrl,
        autoProbe: state.autoProbe
      })
    );
  }

  function persistStudioPrefs() {
    localStorage.setItem(
      STORAGE_KEYS.STUDIO_PREFS,
      JSON.stringify({
        theme: state.studioTheme,
        shelfMode: state.studioShelf,
        activeLauncher: state.activeLauncher,
        jellyfinUrl: $("jellyfinUrlInput")?.value.trim() || "",
        plexUrl: $("plexUrlInput")?.value.trim() || ""
      })
    );
  }

  // ==================== Fetch with Timeout ====================
  async function fetchWithTimeout(url, options = {}, timeoutMs = 4500) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      return await fetch(url, { ...options, signal: controller.signal });
    } finally {
      clearTimeout(timer);
    }
  }

  // ==================== Connection Engine ====================
  function updateConnectionUI() {
    const pill = $("connPillBtn");
    const label = $("connLabel");
    const banner = $("offlineBanner");
    const deviceLabel = $("deviceLabel");
    const scrcpyBtn = $("launchScrcpyBtn");

    pill.classList.remove("conn-live", "conn-lan", "conn-demo");
    if (state.connStatus === "bridge") {
      pill.classList.add("conn-live");
      label.textContent = "Bridge Connected";
      banner.hidden = true;
      deviceLabel.textContent = state.deviceModel || "Fire TV 4K Max · ADB";
      if (scrcpyBtn) scrcpyBtn.disabled = false;
    } else if (state.connStatus === "lan") {
      pill.classList.add("conn-lan");
      label.textContent = "AuraTV LAN Direct";
      banner.hidden = true;
      let lanHost = "AuraTV";
      try {
        if (state.lanApiUrl) lanHost = new URL(state.lanApiUrl).host;
      } catch (_err) {
        // fallback label
      }
      deviceLabel.textContent = `${lanHost} · LAN`;
      if (scrcpyBtn) scrcpyBtn.disabled = true;
    } else {
      pill.classList.add("conn-demo");
      label.textContent = "Demo · Offline";
      banner.hidden = false;
      deviceLabel.textContent = "Fire TV 4K Max";
      if (scrcpyBtn) scrcpyBtn.disabled = false;
    }
  }

  async function authenticateBridge(rawCreds = null) {
    const creds = rawCreds || sessionCreds;
    if (!creds || !creds.username || !creds.password) {
      return { ok: false, reason: "no_creds" };
    }
    const res = await fetchWithTimeout(
      `${state.bridgeUrl}/api/login`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: creds.username, password: creds.password })
      },
      3500
    );
    if (res.status === 401) {
      return { ok: false, reason: "invalid_creds" };
    }
    if (!res.ok) {
      return { ok: false, reason: "http_error" };
    }
    const data = await res.json();
    if (data && data.ok && data.token) {
      state.bridgeToken = data.token;
      persistAuth();
      return { ok: true, reason: "ok" };
    }
    return { ok: false, reason: "invalid_response" };
  }

  async function authenticateLan(rawCreds = null) {
    if (!state.lanApiUrl) {
      return { ok: false, reason: "no_url" };
    }
    const creds = rawCreds || sessionCreds;
    if (!creds || !creds.username || !creds.password) {
      return { ok: false, reason: "no_creds" };
    }
    const res = await fetchWithTimeout(
      `${state.lanApiUrl}/api/auth/login`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: creds.username, password: creds.password })
      },
      3000
    );
    if (res.status === 401) {
      return { ok: false, reason: "invalid_creds" };
    }
    if (!res.ok) {
      return { ok: false, reason: "http_error" };
    }
    const data = await res.json();
    const token = data && (data.token || data.accessToken);
    if (token) {
      state.lanToken = token;
      persistAuth();
      return { ok: true, reason: "ok" };
    }
    return { ok: false, reason: "invalid_response" };
  }

  async function connectToBackend(silent = false, rawCreds = null) {
    if (state.connMode === "demo") {
      state.connStatus = "demo";
      updateConnectionUI();
      if (!silent) showToast("Switched to Demo / Offline Mode");
      return "demo";
    }

    if (state.connMode === "bridge") {
      try {
        const health = await fetchWithTimeout(`${state.bridgeUrl}/api/health`, {}, 2200);
        if (health.ok) {
          let authed = false;
          if (state.bridgeToken && !rawCreds) {
            const check = await fetchWithTimeout(
              `${state.bridgeUrl}/api/status`,
              { headers: { Authorization: `Bearer ${state.bridgeToken}` } },
              2500
            );
            if (check.ok) {
              const statusData = await check.json();
              applyBridgeStatus(statusData);
              authed = true;
            } else if (check.status === 401) {
              state.bridgeToken = null;
              persistAuth();
            }
          }
          if (!authed) {
            const authRes = await authenticateBridge(rawCreds);
            if (authRes.ok) {
              await refreshBridgeStatus();
              authed = true;
            } else if (authRes.reason === "no_creds") {
              state.connStatus = "demo";
              updateConnectionUI();
              if (!silent) {
                openConnModal({
                  requireAuth: true,
                  message: "Bridge is online. Sign in to obtain a fresh ephemeral Bearer token."
                });
                showToast("Bridge online · Sign in inside Connect modal");
              }
              return "auth_required";
            } else if (authRes.reason === "invalid_creds") {
              state.connStatus = "demo";
              updateConnectionUI();
              if (!silent) {
                openConnModal({
                  requireAuth: true,
                  error: "Invalid username or password for this bridge."
                });
                showToast("Bridge rejected credentials");
              }
              return "auth_failed";
            }
          }
          if (authed) {
            state.connStatus = "bridge";
            updateConnectionUI();
            if (!silent) showToast("Connected to Local Windows ADB Bridge");
            if (state.adbConnected) {
              loadInstalledApps(true);
              if (state.activeTab === "remote") {
                refreshScreenshot(true);
              }
            }
            return "connected";
          }
        }
      } catch (_err) {
        // Fall through cleanly to Demo mode
      }
    }

    if (state.connMode === "lan") {
      if (!state.lanApiUrl) {
        state.connStatus = "demo";
        updateConnectionUI();
        if (!silent) {
          openConnModal({
            requireAuth: !state.lanToken && !sessionCreds,
            error: "Enter your Fire TV LAN API URL (e.g. http://192.168.1.x:8899)."
          });
          showToast("Enter your Fire TV LAN API URL to connect");
        }
        return "no_lan_url";
      }
      try {
        let authed = false;
        if (state.lanToken && !rawCreds) {
          const check = await fetchWithTimeout(
            `${state.lanApiUrl}/api/status`,
            { headers: { Authorization: `Bearer ${state.lanToken}` } },
            2500
          );
          if (check.ok) {
            authed = true;
          } else if (check.status === 401) {
            state.lanToken = null;
            persistAuth();
          }
        }
        if (!authed) {
          const authRes = await authenticateLan(rawCreds);
          if (authRes.ok) {
            authed = true;
          } else if (authRes.reason === "no_creds") {
            state.connStatus = "demo";
            updateConnectionUI();
            if (!silent) {
              openConnModal({
                requireAuth: true,
                message: "Enter credentials to obtain an ephemeral AuraTV LAN Bearer token."
              });
              showToast("Sign in to connect to AuraTV LAN API");
            }
            return "auth_required";
          } else if (authRes.reason === "invalid_creds") {
            state.connStatus = "demo";
            updateConnectionUI();
            if (!silent) {
              openConnModal({
                requireAuth: true,
                error: "Invalid username or password for AuraTV LAN API."
              });
              showToast("AuraTV LAN rejected credentials");
            }
            return "auth_failed";
          }
        }
        if (authed) {
          state.connStatus = "lan";
          updateConnectionUI();
          if (!silent) showToast("Connected directly to AuraTV LAN API");
          return "connected";
        }
      } catch (_err) {
        // Fall through cleanly
      }
    }

    state.connStatus = "demo";
    updateConnectionUI();
    if (!silent) {
      showToast("Bridge unreachable · Running in Demo Preview Mode");
    }
    return "unreachable";
  }

  function applyBridgeStatus(data) {
    if (!data) return;
    state.adbConnected = Boolean(data.adbConnected);
    if (data.device && data.device.model) {
      const adbLabel = data.adbConnected
        ? "ADB Live"
        : data.adbState === "unauthorized"
          ? "ADB Unauthorized"
          : "ADB Offline";
      state.deviceModel = `${data.device.model} · ${adbLabel}`;
    }
    const statusText = $("screenStatusText");
    if (statusText && data.target) {
      statusText.textContent = data.adbConnected
        ? `Live ADB · ${data.target}`
        : `ADB ${data.adbState || "offline"} · ${data.target}`;
    }
    state.scrcpyAvailable = Boolean(data.scrcpyAvailable);
    if (data.auraStatus) {
      const auraSettings = data.auraStatus.settings || data.auraStatus;
      const theme = auraSettings.theme || data.auraStatus.theme;
      const shelfMode = auraSettings.shelfMode || data.auraStatus.shelfMode;
      if (theme) setStudioThemeUI(theme);
      if (shelfMode) setStudioShelfUI(shelfMode);
    }
  }

  async function refreshBridgeStatus() {
    if (!state.bridgeToken) return null;
    try {
      const res = await bridgeRequest("/api/status", { method: "GET" });
      if (res && res.ok) {
        applyBridgeStatus(res);
        updateConnectionUI();
      }
      return res;
    } catch (_err) {
      return null;
    }
  }

  async function bridgeRequest(path, options = {}, timeoutMs = 8000) {
    const headers = Object.assign({}, options.headers || {});
    if (state.bridgeToken) {
      headers.Authorization = `Bearer ${state.bridgeToken}`;
    }
    if (options.body && typeof options.body === "string" && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    let res = await fetchWithTimeout(
      `${state.bridgeUrl}${path}`,
      { ...options, headers },
      timeoutMs
    );
    if (res.status === 401) {
      state.bridgeToken = null;
      persistAuth();
      if (sessionCreds) {
        const reauthed = await authenticateBridge(sessionCreds);
        if (reauthed.ok) {
          headers.Authorization = `Bearer ${state.bridgeToken}`;
          res = await fetchWithTimeout(
            `${state.bridgeUrl}${path}`,
            { ...options, headers },
            timeoutMs
          );
        }
      } else {
        openConnModal({
          requireAuth: true,
          message: "Bridge session expired. Sign in to obtain a fresh Bearer token."
        });
      }
    }
    if (!res.ok) {
      let errMsg = `HTTP ${res.status}`;
      try {
        const errBody = await res.json();
        if (errBody && errBody.error) errMsg = errBody.error;
      } catch (_e) {
        // ignore parse error
      }
      throw new Error(errMsg);
    }
    const ct = res.headers.get("Content-Type") || "";
    if (ct.includes("image/")) {
      return res.blob();
    }
    return res.json();
  }

  async function lanRequest(path, options = {}, timeoutMs = 6000) {
    const headers = Object.assign({}, options.headers || {});
    if (state.lanToken) {
      headers.Authorization = `Bearer ${state.lanToken}`;
    }
    if (options.body && typeof options.body === "string" && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    let res = await fetchWithTimeout(
      `${state.lanApiUrl}${path}`,
      { ...options, headers },
      timeoutMs
    );
    if (res.status === 401) {
      state.lanToken = null;
      persistAuth();
      if (sessionCreds) {
        const reauthed = await authenticateLan(sessionCreds);
        if (reauthed.ok) {
          headers.Authorization = `Bearer ${state.lanToken}`;
          res = await fetchWithTimeout(
            `${state.lanApiUrl}${path}`,
            { ...options, headers },
            timeoutMs
          );
        }
      } else {
        openConnModal({
          requireAuth: true,
          message: "AuraTV LAN session expired. Sign in to obtain a fresh Bearer token."
        });
      }
    }
    if (!res.ok) throw new Error(`LAN API HTTP ${res.status}`);
    return res.json();
  }

  // ==================== Remote Controls ====================
  function flashRemoteButton(keyName) {
    const btn = document.querySelector(`[data-key="${keyName}"]`);
    if (!btn) return;
    btn.classList.add("is-pressed");
    setTimeout(() => btn.classList.remove("is-pressed"), 170);
  }

  async function sendRemoteKey(keyName) {
    flashRemoteButton(keyName);
    const demoAction = $("demoTvAction");
    if (demoAction) demoAction.textContent = `Key Sent: ${keyName.replace(/_/g, " ")}`;

    if (state.connStatus === "bridge") {
      try {
        await bridgeRequest("/api/key", {
          method: "POST",
          body: JSON.stringify({ key: keyName })
        });
        showToast(`Sent ${keyName.replace(/_/g, " ")}`, 1200);
        if (!$("autoRefreshToggle").checked && !$("liveScreenImg").hidden) {
          setTimeout(() => refreshScreenshot(true), 550);
        }
      } catch (err) {
        showToast(`Key error: ${err.message}`);
      }
      return;
    }

    if (state.connStatus === "lan") {
      const actionMap = {
        HOME: "home",
        BACK: "back",
        MENU: "control_center",
        HOME_LONG: "open_settings"
      };
      const action = actionMap[keyName];
      if (!action) {
        showToast("D-pad & media keys require the Local ADB Bridge");
        return;
      }
      try {
        await lanRequest("/api/action", {
          method: "POST",
          body: JSON.stringify({ action })
        });
        showToast(`AuraTV action: ${action}`, 1400);
      } catch (err) {
        showToast(`LAN error: ${err.message}`);
      }
      return;
    }

    showToast(`Demo · Simulated ${keyName.replace(/_/g, " ")}`, 1400);
  }

  async function sendTextToTv(text, submitEnter) {
    const clean = text.trim();
    if (!clean) {
      showToast("Enter text to send to Fire TV");
      return;
    }
    if (state.connStatus === "bridge") {
      try {
        await bridgeRequest("/api/text", {
          method: "POST",
          body: JSON.stringify({ text: clean, submit: Boolean(submitEnter) })
        });
        showToast(`Typed "${clean}" on Fire TV`);
        $("tvTextInput").value = "";
      } catch (err) {
        showToast(`Text input failed: ${err.message}`);
      }
      return;
    }
    $("demoTvAction").textContent = `Typed: "${clean}"`;
    showToast(`Demo · Would type "${clean}"${submitEnter ? " + Enter" : ""}`);
    $("tvTextInput").value = "";
  }

  // ==================== Live Screen Preview & scrcpy ====================
  async function refreshScreenshot(silent = false) {
    const statusText = $("screenStatusText");
    if (state.connStatus !== "bridge") {
      if (!silent) {
        showToast("Connect to Local Windows ADB Bridge for live TV screenshots");
      }
      return;
    }
    try {
      statusText.textContent = "Capturing Fire TV frame…";
      const blob = await bridgeRequest("/api/screenshot", { method: "GET" }, 10000);
      const nextUrl = URL.createObjectURL(blob);
      const img = $("liveScreenImg");
      const prevUrl = state.screenshotObjectUrl;
      state.screenshotObjectUrl = nextUrl;
      img.src = nextUrl;
      img.hidden = false;
      $("demoScreenPlaceholder").hidden = true;
      if (prevUrl) URL.revokeObjectURL(prevUrl);
      const ts = new Date().toLocaleTimeString([], {
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit"
      });
      statusText.textContent = `Live capture · Updated ${ts}`;
    } catch (err) {
      statusText.textContent = `Capture failed · ${err.message}`;
      if (!silent) showToast(`Screenshot failed: ${err.message}`);
    }
  }

  function setAutoRefresh(enabled) {
    clearInterval(state.autoRefreshTimer);
    state.autoRefreshTimer = null;
    if (enabled) {
      if (state.connStatus !== "bridge") {
        $("autoRefreshToggle").checked = false;
        showToast("Connect Local ADB Bridge to enable 2s auto-refresh");
        return;
      }
      refreshScreenshot(true);
      state.autoRefreshTimer = setInterval(() => {
        if (state.activeTab === "remote" && state.connStatus === "bridge") {
          refreshScreenshot(true);
        }
      }, 2000);
      showToast("Live screen auto-refresh ON (2s)");
    } else {
      showToast("Live screen auto-refresh OFF", 1400);
    }
  }

  async function launchScrcpy() {
    if (state.connStatus !== "bridge") {
      openConnModal();
      showToast("Start local firetv_bridge.py to open 60 FPS scrcpy");
      return;
    }
    try {
      const res = await bridgeRequest("/api/scrcpy", { method: "POST", body: "{}" }, 8000);
      showToast(res.message || "Launched 60 FPS scrcpy window on PC");
    } catch (err) {
      showToast(`scrcpy error: ${err.message}`);
    }
  }

  // ==================== Apps Launcher ====================
  function renderAppTiles(filterText = "") {
    const q = filterText.trim().toLowerCase();
    const matches = (app) =>
      !q ||
      app.name.toLowerCase().includes(q) ||
      app.pkg.toLowerCase().includes(q) ||
      app.category.toLowerCase().includes(q);

    const buildGrid = (apps) =>
      apps
        .filter(matches)
        .map(
          (a) => `
        <button
          type="button"
          class="app-tile"
          data-launch-pkg="${a.pkg}"
          data-launch-name="${a.name}"
          style="background: ${a.bg}; --tile-glow: ${a.glow};"
        >
          <span class="app-tile-badge">${a.badge}</span>
          <span class="app-tile-meta">
            <span class="app-tile-name">${a.name}</span>
            <span class="app-tile-cat">${a.category}</span>
          </span>
        </button>
      `
        )
        .join("");

    $("curatedFavoritesGrid").innerHTML = buildGrid(CURATED_FAVORITES);
    $("curatedMoreGrid").innerHTML = buildGrid(CURATED_MORE);
    renderDynamicAppsList(q);
  }

  function renderDynamicAppsList(query = "") {
    const container = $("dynamicAppsList");
    const meta = $("installedAppsMeta");
    const q = (query || $("appSearchInput")?.value || "").trim().toLowerCase();

    if (!state.dynamicApps.length) {
      meta.textContent =
        state.connStatus === "bridge"
          ? 'Click "Refresh Installed" to scan Fire TV packages'
          : "Connect to your Windows ADB bridge to view all installed Fire TV packages";
      container.innerHTML = "";
      return;
    }

    const filtered = state.dynamicApps.filter(
      (item) =>
        !q ||
        item.package.toLowerCase().includes(q) ||
        (item.label || "").toLowerCase().includes(q)
    );
    meta.textContent = `${filtered.length} of ${state.dynamicApps.length} installed packages`;
    container.innerHTML = filtered
      .map(
        (item) => `
      <div class="dynamic-app-row">
        <div class="dynamic-app-info">
          <span class="dynamic-app-title">${escapeHtml(item.label || item.package)}</span>
          <span class="dynamic-app-pkg">${escapeHtml(item.package)}</span>
        </div>
        <button
          type="button"
          class="btn btn-ghost btn-xs"
          data-launch-pkg="${escapeHtml(item.package)}"
          data-launch-name="${escapeHtml(item.label || item.package)}"
        >Launch</button>
      </div>
    `
      )
      .join("");
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  async function loadInstalledApps(silent = false) {
    if (state.connStatus !== "bridge") {
      if (!silent) showToast("Connect Local ADB Bridge to list installed packages");
      return;
    }
    try {
      const res = await bridgeRequest("/api/apps", { method: "GET" }, 10000);
      if (res && Array.isArray(res.apps)) {
        state.dynamicApps = res.apps;
        renderDynamicAppsList();
        if (!silent) showToast(`Loaded ${res.apps.length} installed Fire TV apps`);
      }
    } catch (err) {
      if (!silent) showToast(`Failed to list apps: ${err.message}`);
    }
  }

  async function launchApp(pkg, name) {
    if (state.connStatus === "bridge") {
      try {
        await bridgeRequest("/api/launch", {
          method: "POST",
          body: JSON.stringify({ package: pkg })
        });
        showToast(`Launching ${name} on Fire TV`);
      } catch (err) {
        showToast(`Launch failed: ${err.message}`);
      }
      return;
    }

    if (state.connStatus === "lan") {
      try {
        await lanRequest("/api/launch", {
          method: "POST",
          body: JSON.stringify({ packageName: pkg })
        });
        showToast(`Launching ${name} via AuraTV LAN`);
      } catch (err) {
        showToast(`LAN launch failed: ${err.message}`);
      }
      return;
    }

    showToast(`Demo · Would launch ${name} (${pkg})`);
  }

  // ==================== AuraTV Studio & Diagnostics ====================
  function setStudioThemeUI(theme) {
    state.studioTheme = theme;
    document.querySelectorAll("[data-studio-theme]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.studioTheme === theme);
    });
  }

  function setStudioShelfUI(shelf) {
    state.studioShelf = shelf;
    document.querySelectorAll("[data-studio-shelf]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.studioShelf === shelf);
    });
  }

  function setActiveLauncherUI(launcher) {
    state.activeLauncher = launcher;
    const labels = {
      auratv: "AuraTV",
      projectivy: "Projectivy",
      stock: "Stock Fire TV"
    };
    $("activeLauncherBadge").textContent = labels[launcher] || launcher;
    document.querySelectorAll("[data-launcher]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.launcher === launcher);
    });
  }

  async function pushLauncherConfig(payload, successMsg) {
    persistStudioPrefs();
    if (state.connStatus === "bridge") {
      try {
        const res = await bridgeRequest("/api/launcher-config", {
          method: "POST",
          body: JSON.stringify(payload)
        });
        showToast(res.message || successMsg);
      } catch (err) {
        showToast(`AuraTV config error: ${err.message}`);
      }
      return;
    }
    if (state.connStatus === "lan") {
      try {
        await lanRequest("/api/settings", {
          method: "POST",
          body: JSON.stringify(payload)
        });
        showToast(successMsg);
      } catch (err) {
        showToast(`LAN config error: ${err.message}`);
      }
      return;
    }
    showToast(`Demo · ${successMsg}`);
  }

  async function switchHomeLauncher(launcher) {
    setActiveLauncherUI(launcher);
    persistStudioPrefs();
    if (state.connStatus === "bridge") {
      try {
        const res = await bridgeRequest("/api/switch-launcher", {
          method: "POST",
          body: JSON.stringify({ launcher })
        });
        showToast(res.message || `Switched Home Override to ${launcher}`);
      } catch (err) {
        showToast(`Switch failed: ${err.message}`);
      }
      return;
    }
    showToast(`Demo · Home Override set to ${launcher}`);
  }

  function processWallpaperFile(file) {
    if (!file || !file.type.startsWith("image/")) {
      showToast("Please select a valid JPEG, PNG, or WebP image");
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const img = new Image();
      img.onload = () => {
        const maxW = 1920;
        const maxH = 1080;
        const scale = Math.min(1, maxW / img.width, maxH / img.height);
        const w = Math.max(1, Math.round(img.width * scale));
        const h = Math.max(1, Math.round(img.height * scale));
        const canvas = document.createElement("canvas");
        canvas.width = w;
        canvas.height = h;
        const ctx = canvas.getContext("2d");
        ctx.drawImage(img, 0, 0, w, h);
        const dataUrl = canvas.toDataURL("image/jpeg", 0.86);
        state.wallpaperBase64 = dataUrl.split(",")[1];
        state.wallpaperMime = "image/jpeg";
        $("wallpaperPreviewImg").src = dataUrl;
        $("wallpaperPreviewImg").hidden = false;
        $("wallpaperPlaceholder").hidden = true;
        $("uploadWallpaperBtn").disabled = false;
        showToast(`Wallpaper ready (${w}×${h} JPEG)`);
      };
      img.src = reader.result;
    };
    reader.readAsDataURL(file);
  }

  async function uploadWallpaper(reset = false) {
    if (!reset && !state.wallpaperBase64) return;
    const body = reset
      ? { reset: true }
      : { imageBase64: state.wallpaperBase64, mimeType: state.wallpaperMime };

    if (state.connStatus === "bridge") {
      try {
        const res = await bridgeRequest(
          "/api/wallpaper",
          { method: "POST", body: JSON.stringify(body) },
          15000
        );
        showToast(res.message || (reset ? "Reset Aerial wallpaper" : "Wallpaper pushed to AuraTV!"));
      } catch (err) {
        showToast(`Wallpaper upload error: ${err.message}`);
      }
      return;
    }
    if (state.connStatus === "lan") {
      try {
        await lanRequest(
          "/api/wallpaper",
          { method: "POST", body: JSON.stringify(body) },
          12000
        );
        showToast(reset ? "Reset Aerial wallpaper" : "Wallpaper pushed via AuraTV LAN");
      } catch (err) {
        showToast(`LAN wallpaper error: ${err.message}`);
      }
      return;
    }
    showToast(reset ? "Demo · Reset custom wallpaper" : "Demo · Wallpaper ready for AuraTV");
  }

  async function runDiagnostics() {
    if (state.connStatus !== "bridge") {
      $("diagModel").textContent = "AFTKA · Fire OS 7.7.1.3 (Demo)";
      $("diagRam").textContent = "642 MB free / 1920 MB";
      $("diagRamFill").style.width = "66%";
      $("diagForeground").textContent = "com.pkmsi.tvoslauncher/.MainActivity";
      $("diagDns").textContent = "hostname · dns.adguard-dns.com";
      $("diagAccessibility").textContent =
        "com.pkmsi.tvoslauncher/.service.HomeInterceptorService";
      $("logcatCount").textContent = "0";
      $("diagLogcat").textContent =
        "Demo mode active. Start firetv_bridge.py to inspect live ADB diagnostics & logcat.";
      $("diagTimestamp").textContent = "Demo preview · Connect bridge for live telemetry";
      showToast("Showing sample diagnostics (Demo Mode)");
      return;
    }

    try {
      $("diagTimestamp").textContent = "Collecting Fire TV telemetry via ADB…";
      const d = await bridgeRequest("/api/diagnostics", { method: "GET" }, 12000);
      $("diagModel").textContent = `${d.model || "AFTKA"} · Fire OS / API ${d.sdk || "28"}${
        d.resolution ? ` · ${d.resolution}` : ""
      }`;
      const freeMb = d.freeRamMb ?? 0;
      const totalMb = d.totalRamMb || 1;
      const usedPct = Math.min(100, Math.max(0, Math.round(((totalMb - freeMb) / totalMb) * 100)));
      $("diagRam").textContent = `${freeMb} MB free / ${totalMb} MB`;
      $("diagRamFill").style.width = `${usedPct}%`;
      $("diagForeground").textContent = d.foregroundApp || "Unknown";
      $("diagDns").textContent = d.privateDns || "Default";
      $("diagAccessibility").textContent = d.accessibilityServices || "None";

      const errors = Array.isArray(d.logcatErrors) ? d.logcatErrors : [];
      $("logcatCount").textContent = String(errors.length);
      $("diagLogcat").textContent = errors.length
        ? errors.join("\n")
        : "Zero recent logcat error lines!";

      const svc = String(d.accessibilityServices || "");
      if (svc.includes("com.pkmsi.tvoslauncher")) setActiveLauncherUI("auratv");
      else if (svc.includes("spocky.projengmenu")) setActiveLauncherUI("projectivy");
      else setActiveLauncherUI("stock");

      $("diagTimestamp").textContent = `Live snapshot · ${new Date().toLocaleTimeString()}`;
      showToast("Fire TV diagnostics updated");
    } catch (err) {
      $("diagTimestamp").textContent = `Diagnostics failed · ${err.message}`;
      showToast(`Diagnostics error: ${err.message}`);
    }
  }

  // ==================== Navigation & Modals ====================
  function switchTab(tabName) {
    state.activeTab = tabName;
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      const active = btn.dataset.tab === tabName;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", String(active));
    });
    document.querySelectorAll(".tab-panel").forEach((panel) => {
      const active = panel.id === `tab-${tabName}`;
      panel.classList.toggle("active", active);
      panel.hidden = !active;
    });
    if (
      tabName === "apps" &&
      state.connStatus === "bridge" &&
      state.adbConnected &&
      !state.dynamicApps.length
    ) {
      loadInstalledApps(true);
    }
  }

  function updateModalAuthVisibility(options = {}) {
    const { requireAuth = false, message = "", error = "" } = options;
    const mode = $("connModeSelect").value;
    const authBox = $("modalAuthBox");
    const authTitle = $("modalAuthTitle");
    const authSub = $("modalAuthSubtitle");
    const authErr = $("modalAuthError");

    const needsBridgeAuth = mode === "bridge" && !state.bridgeToken && !sessionCreds;
    const needsLanAuth = mode === "lan" && !state.lanToken && !sessionCreds;
    const showAuth = mode !== "demo" && (requireAuth || needsBridgeAuth || needsLanAuth);

    authBox.hidden = !showAuth;
    if (showAuth) {
      authTitle.textContent =
        mode === "lan" ? "AuraTV LAN Sign-In Required" : "Bridge Sign-In Required";
      authSub.textContent =
        message ||
        "Credentials are never persisted in browser storage. Sign in to issue a fresh ephemeral Bearer token.";
    }
    if (error) {
      authErr.textContent = error;
      authErr.hidden = false;
    } else {
      authErr.textContent = "";
      authErr.hidden = true;
    }
  }

  function openConnModal(options = {}) {
    $("connModeSelect").value = state.connMode;
    $("bridgeUrlInput").value = state.bridgeUrl;
    $("lanApiUrlInput").value = state.lanApiUrl;
    $("autoProbeCheckbox").checked = state.autoProbe;
    $("modalAuthPassInput").value = "";
    updateModalAuthVisibility(options);
    $("connModalBackdrop").hidden = false;
    if (options.requireAuth) {
      const userField = $("modalAuthUserInput");
      if (userField && !userField.value.trim()) {
        userField.focus();
      } else {
        $("modalAuthPassInput")?.focus();
      }
    }
  }

  function closeConnModal() {
    $("modalAuthPassInput").value = "";
    $("modalAuthError").hidden = true;
    $("connModalBackdrop").hidden = true;
  }

  function showAuthenticatedApp(rawCreds = null) {
    $("loginView").hidden = true;
    $("appShell").hidden = false;
    updateConnectionUI();
    renderAppTiles();
    setStudioThemeUI(state.studioTheme);
    setStudioShelfUI(state.studioShelf);
    setActiveLauncherUI(state.activeLauncher);
    if (savedStudio.jellyfinUrl) $("jellyfinUrlInput").value = savedStudio.jellyfinUrl;
    if (savedStudio.plexUrl) $("plexUrlInput").value = savedStudio.plexUrl;

    if (state.autoProbe || isLocalOrLanHost()) {
      connectToBackend(true, rawCreds || sessionCreds);
    }
  }

  function showLoginGate() {
    clearInterval(state.autoRefreshTimer);
    state.autoRefreshTimer = null;
    $("appShell").hidden = true;
    $("loginView").hidden = false;
    $("passwordInput").value = "";
    $("loginError").hidden = true;
    $("usernameInput").focus();
  }

  async function handleLogout() {
    if (state.connStatus === "bridge" && state.bridgeToken) {
      try {
        await bridgeRequest("/api/logout", { method: "POST", body: "{}" }, 1500);
      } catch (_err) {
        // ignore network errors on logout
      }
    }
    state.authenticated = false;
    sessionCreds = null;
    state.bridgeToken = null;
    state.lanToken = null;
    state.connStatus = "demo";
    persistAuth();
    showLoginGate();
    showToast("Signed out cleanly");
  }

  async function copyBridgeCmd() {
    const cmd = "python firetv_bridge.py";
    try {
      await navigator.clipboard.writeText(cmd);
      showToast("Copied: python firetv_bridge.py");
    } catch (_err) {
      showToast("Command: python firetv_bridge.py");
    }
  }

  // ==================== Event Wiring ====================
  function initEvents() {
    // Login form
    async function handleLogin(e) {
      e.preventDefault();
      const user = $("usernameInput").value.trim();
      const pwd = $("passwordInput").value;
      const errEl = $("loginError");
      const submitBtn = $("loginSubmitBtn");
      errEl.hidden = true;

      if (!user || !pwd) {
        errEl.textContent = "Please enter both username and password.";
        errEl.hidden = false;
        triggerLoginShake();
        return;
      }

      if (submitBtn) submitBtn.disabled = true;
      try {
        const digest = await deriveAuthDigest(`${user}:${pwd}`);
        if (!constantTimeEqual(digest, EXPECTED_AUTH_PBKDF2_DIGEST)) {
          errEl.textContent = "Invalid username or password. Please try again.";
          errEl.hidden = false;
          triggerLoginShake();
          return;
        }

        state.authenticated = true;
        state.rememberMe = $("rememberMe").checked;
        sessionCreds = { username: user, password: pwd };
        persistAuth();
        $("passwordInput").value = "";
        showAuthenticatedApp(sessionCreds);
        showToast(`Signed in as ${user}`);
      } finally {
        if (submitBtn) submitBtn.disabled = false;
      }
    }

    $("loginForm").addEventListener("submit", handleLogin);

    function triggerLoginShake() {
      const card = $("loginCard");
      card.classList.remove("shake");
      void card.offsetWidth;
      card.classList.add("shake");
    }

    $("togglePwdBtn").addEventListener("click", () => {
      const input = $("passwordInput");
      input.type = input.type === "password" ? "text" : "password";
    });

    // Top bar & modal actions
    $("logoutBtn").addEventListener("click", handleLogout);
    $("connPillBtn").addEventListener("click", () => openConnModal());
    $("openSetupBtn").addEventListener("click", () => openConnModal());
    $("closeConnModalBtn").addEventListener("click", closeConnModal);
    $("connModalBackdrop").addEventListener("click", (e) => {
      if (e.target === $("connModalBackdrop")) closeConnModal();
    });
    $("connModeSelect").addEventListener("change", () => updateModalAuthVisibility());

    $("copyCmdBtn").addEventListener("click", copyBridgeCmd);
    $("modalCopyCmdBtn").addEventListener("click", copyBridgeCmd);
    $("connectBridgeNowBtn").addEventListener("click", async () => {
      state.connMode = "bridge";
      persistConnSettings();
      await connectToBackend(false, sessionCreds);
    });

    $("connSettingsForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      state.connMode = $("connModeSelect").value;
      state.bridgeUrl = sanitizeBaseUrl($("bridgeUrlInput").value, "http://127.0.0.1:8765");
      state.lanApiUrl = sanitizeBaseUrl($("lanApiUrlInput").value, "");
      state.autoProbe = $("autoProbeCheckbox").checked;
      persistConnSettings();

      const modalUser = $("modalAuthUserInput").value.trim();
      const modalPass = $("modalAuthPassInput").value;
      if ((modalUser && !modalPass) || (!modalUser && modalPass)) {
        updateModalAuthVisibility({
          requireAuth: true,
          error: "Enter both username and password to sign in."
        });
        return;
      }
      const modalCreds = modalUser && modalPass ? { username: modalUser, password: modalPass } : null;

      const outcome = await connectToBackend(false, modalCreds || sessionCreds);
      if (outcome === "connected") {
        if (modalCreds) {
          sessionCreds = modalCreds;
        }
        closeConnModal();
      } else if (outcome === "demo" || outcome === "unreachable") {
        closeConnModal();
      }
    });

    $("switchDemoBtn").addEventListener("click", () => {
      state.connMode = "demo";
      state.connStatus = "demo";
      persistConnSettings();
      updateConnectionUI();
      closeConnModal();
      showToast("Switched to Demo / Offline Mode");
    });

    // Tab navigation
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    // Remote buttons (delegated)
    document.addEventListener("click", (e) => {
      const keyBtn = e.target.closest("[data-key]");
      if (keyBtn && state.authenticated) {
        sendRemoteKey(keyBtn.dataset.key);
        return;
      }
      const launchBtn = e.target.closest("[data-launch-pkg]");
      if (launchBtn && state.authenticated) {
        launchApp(launchBtn.dataset.launchPkg, launchBtn.dataset.launchName || launchBtn.dataset.launchPkg);
      }
    });

    // Keyboard shortcuts for Tab 1 (Remote)
    window.addEventListener("keydown", (e) => {
      if (!state.authenticated || !$("connModalBackdrop").hidden) {
        if (e.key === "Escape" && !$("connModalBackdrop").hidden) closeConnModal();
        return;
      }
      const tag = (document.activeElement && document.activeElement.tagName) || "";
      if (["INPUT", "TEXTAREA", "SELECT"].includes(tag)) return;
      if (state.activeTab !== "remote") return;

      const map = {
        ArrowUp: "UP",
        ArrowDown: "DOWN",
        ArrowLeft: "LEFT",
        ArrowRight: "RIGHT",
        Enter: "SELECT",
        Escape: "BACK",
        Backspace: "BACK",
        " ": "PLAY_PAUSE",
        h: e.shiftKey ? "HOME_LONG" : "HOME",
        H: e.shiftKey ? "HOME_LONG" : "HOME",
        m: "MENU",
        M: "MENU",
        "+": "VOLUME_UP",
        "=": "VOLUME_UP",
        "-": "VOLUME_DOWN",
        0: "VOLUME_MUTE"
      };
      const mapped = map[e.key];
      if (!mapped) return;
      e.preventDefault();
      sendRemoteKey(mapped);
    });

    // Text input sender
    $("textSenderForm").addEventListener("submit", (e) => {
      e.preventDefault();
      sendTextToTv($("tvTextInput").value, $("sendWithEnter").checked);
    });
    $("clearTextBtn").addEventListener("click", () => {
      $("tvTextInput").value = "";
      $("tvTextInput").focus();
    });

    // Screen preview controls
    $("refreshScreenBtn").addEventListener("click", () => refreshScreenshot(false));
    $("autoRefreshToggle").addEventListener("change", (e) => setAutoRefresh(e.target.checked));
    $("launchScrcpyBtn").addEventListener("click", launchScrcpy);

    // Apps tab
    $("appSearchInput").addEventListener("input", (e) => renderAppTiles(e.target.value));
    $("refreshAppsBtn").addEventListener("click", () => loadInstalledApps(false));

    // Studio tab
    document.querySelectorAll("[data-studio-theme]").forEach((btn) => {
      btn.addEventListener("click", () => setStudioThemeUI(btn.dataset.studioTheme));
    });
    document.querySelectorAll("[data-studio-shelf]").forEach((btn) => {
      btn.addEventListener("click", () => setStudioShelfUI(btn.dataset.studioShelf));
    });
    $("applyAppearanceBtn").addEventListener("click", () => {
      pushLauncherConfig(
        { theme: state.studioTheme, shelfMode: state.studioShelf },
        `Applied ${state.studioTheme.toUpperCase()} theme & ${state.studioShelf} shelf`
      );
    });
    $("openCcOnTvBtn").addEventListener("click", () => sendRemoteKey("MENU"));

    document.querySelectorAll("[data-launcher]").forEach((btn) => {
      btn.addEventListener("click", () => switchHomeLauncher(btn.dataset.launcher));
    });

    $("mediaConfigForm").addEventListener("submit", (e) => {
      e.preventDefault();
      const payload = {
        jellyfinUrl: $("jellyfinUrlInput").value.trim(),
        jellyfinApiKey: $("jellyfinKeyInput").value.trim(),
        plexUrl: $("plexUrlInput").value.trim(),
        plexToken: $("plexTokenInput").value.trim()
      };
      pushLauncherConfig(payload, "Media server config pushed to AuraTV");
    });

    $("refreshMediaShelfBtn").addEventListener("click", () => {
      pushLauncherConfig({ refreshMedia: true }, "Triggered AuraTV Top Shelf media refresh");
    });

    // Wallpaper dropzone
    const dz = $("wallpaperDropzone");
    const fileInput = $("wallpaperFileInput");
    dz.addEventListener("click", () => fileInput.click());
    dz.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        fileInput.click();
      }
    });
    dz.addEventListener("dragover", (e) => {
      e.preventDefault();
      dz.classList.add("dragover");
    });
    dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
    dz.addEventListener("drop", (e) => {
      e.preventDefault();
      dz.classList.remove("dragover");
      if (e.dataTransfer.files && e.dataTransfer.files[0]) {
        processWallpaperFile(e.dataTransfer.files[0]);
      }
    });
    fileInput.addEventListener("change", () => {
      if (fileInput.files && fileInput.files[0]) {
        processWallpaperFile(fileInput.files[0]);
      }
    });
    $("uploadWallpaperBtn").addEventListener("click", () => uploadWallpaper(false));
    $("resetWallpaperBtn").addEventListener("click", () => {
      state.wallpaperBase64 = null;
      $("wallpaperPreviewImg").hidden = true;
      $("wallpaperPlaceholder").hidden = false;
      $("uploadWallpaperBtn").disabled = true;
      uploadWallpaper(true);
    });

    // Diagnostics
    $("refreshDiagBtn").addEventListener("click", runDiagnostics);
  }

  // ==================== Boot ====================
  function boot() {
    updateDemoClock();
    setInterval(updateDemoClock, 30000);
    initEvents();
    if (restoreAuth()) {
      showAuthenticatedApp();
    } else {
      showLoginGate();
    }
  }

  document.addEventListener("DOMContentLoaded", boot);
})();
