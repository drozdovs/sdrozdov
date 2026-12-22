/* ==========================================================================
   sdrozdov.com Admin — Cryptography, RFC 6238 TOTP, Sanitizer & GitHub API
   Zero external dependencies. Uses native Web Crypto API (crypto.subtle).
   ========================================================================== */
(function (global) {
  'use strict';

  var BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  var PBKDF2_ITERATIONS = 600000;
  var LOCKOUT_KEY = 'sd_admin_lockout_v1';
  var VAULT_KEY = 'sd_admin_vault_v1';
  var usedOtpTokens = new Set();

  var ALLOWED_ICONS = new Set([
    'camera', 'heart', 'globe', 'film', 'sparkles', 'folder', 'briefcase', 'play',
    'instagram', 'youtube', 'telegram', 'facebook', 'pinterest', 'vk',
    'x', 'tiktok', 'linkedin', 'github', 'vimeo', 'behance', 'mail', 'phone', 'link'
  ]);

  // ---------- Byte & Encoding Helpers ----------
  function bytesToBase64(bytes) {
    var bin = '';
    var chunk = 0x8000;
    for (var i = 0; i < bytes.length; i += chunk) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    return btoa(bin);
  }

  function base64ToBytes(b64) {
    var bin = atob(b64.replace(/\s+/g, ''));
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }

  function utf8ToBase64(str) {
    return bytesToBase64(new TextEncoder().encode(str));
  }

  function base64ToUtf8(b64) {
    return new TextDecoder().decode(base64ToBytes(b64));
  }

  function bytesToBase32(bytes) {
    var bits = 0;
    var value = 0;
    var output = '';
    for (var i = 0; i < bytes.length; i++) {
      value = (value << 8) | bytes[i];
      bits += 8;
      while (bits >= 5) {
        output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
        bits -= 5;
      }
    }
    if (bits > 0) {
      output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
    }
    return output;
  }

  function base32ToBytes(str) {
    var cleaned = String(str || '').toUpperCase().replace(/[^A-Z2-7]/g, '');
    var bits = 0;
    var value = 0;
    var out = [];
    for (var i = 0; i < cleaned.length; i++) {
      var idx = BASE32_ALPHABET.indexOf(cleaned[i]);
      if (idx === -1) continue;
      value = (value << 5) | idx;
      bits += 5;
      if (bits >= 8) {
        out.push((value >>> (bits - 8)) & 255);
        bits -= 8;
      }
    }
    return new Uint8Array(out);
  }

  function constantTimeEqual(a, b) {
    var sa = String(a);
    var sb = String(b);
    if (sa.length !== sb.length) return false;
    var diff = 0;
    for (var i = 0; i < sa.length; i++) {
      diff |= sa.charCodeAt(i) ^ sb.charCodeAt(i);
    }
    return diff === 0;
  }

  // ---------- RFC 6238 TOTP (HMAC-SHA1, 6 digits, 30s) ----------
  function generateTotpSecret() {
    var bytes = new Uint8Array(20); // 160-bit secret
    crypto.getRandomValues(bytes);
    return bytesToBase32(bytes);
  }

  function formatSecretGrouped(secret) {
    return String(secret || '').replace(/[^A-Z2-7]/gi, '').toUpperCase().replace(/(.{4})/g, '$1 ').trim();
  }

  function buildOtpAuthUri(secret, account, issuer) {
    var iss = issuer || 'sdrozdov.com';
    var acc = account || 'admin';
    var label = encodeURIComponent(iss) + ':' + encodeURIComponent(acc);
    return 'otpauth://totp/' + label +
      '?secret=' + encodeURIComponent(secret) +
      '&issuer=' + encodeURIComponent(iss) +
      '&algorithm=SHA1&digits=6&period=30';
  }

  async function computeTotp(secretBase32, counter) {
    var keyBytes = base32ToBytes(secretBase32);
    if (keyBytes.length < 10) {
      throw new Error('Invalid TOTP secret');
    }
    var msg = new Uint8Array(8);
    var high = Math.floor(counter / 0x100000000);
    var low = counter >>> 0;
    msg[0] = (high >>> 24) & 0xff;
    msg[1] = (high >>> 16) & 0xff;
    msg[2] = (high >>> 8) & 0xff;
    msg[3] = high & 0xff;
    msg[4] = (low >>> 24) & 0xff;
    msg[5] = (low >>> 16) & 0xff;
    msg[6] = (low >>> 8) & 0xff;
    msg[7] = low & 0xff;

    var key = await crypto.subtle.importKey(
      'raw',
      keyBytes,
      { name: 'HMAC', hash: 'SHA-1' },
      false,
      ['sign']
    );
    var sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, msg));
    var offset = sig[sig.length - 1] & 0x0f;
    var binary =
      ((sig[offset] & 0x7f) << 24) |
      ((sig[offset + 1] & 0xff) << 16) |
      ((sig[offset + 2] & 0xff) << 8) |
      (sig[offset + 3] & 0xff);
    var otp = binary % 1000000;
    return String(otp).padStart(6, '0');
  }

  async function verifyTotp(secretBase32, inputCode, options) {
    options = options || {};
    var code = String(inputCode || '').replace(/\D/g, '');
    if (!/^\d{6}$/.test(code)) return false;
    var nowSec = typeof options.timestampSec === 'number' ? options.timestampSec : Math.floor(Date.now() / 1000);
    var step = Math.floor(nowSec / 30);
    var drift = typeof options.window === 'number' ? options.window : 2;

    for (var d = -drift; d <= drift; d++) {
      var candidateCounter = step + d;
      if (candidateCounter < 0) continue;
      var expected = await computeTotp(secretBase32, candidateCounter);
      if (constantTimeEqual(expected, code)) {
        var replayKey = candidateCounter + ':' + code;
        if (!options.allowReplay && usedOtpTokens.has(replayKey)) {
          if (options.detailed) return { ok: false, reason: 'replay' };
          return false;
        }
        if (!options.allowReplay) {
          usedOtpTokens.add(replayKey);
          if (usedOtpTokens.size > 30) {
            usedOtpTokens.clear();
            usedOtpTokens.add(replayKey);
          }
        }
        if (options.detailed) return { ok: true };
        return true;
      }
    }
    if (options.detailed) return { ok: false, reason: 'mismatch' };
    return false;
  }

  // ---------- PBKDF2-SHA256 + AES-256-GCM Vault ----------
  async function deriveAesKey(password, saltBytes, iterations) {
    var baseKey = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(password),
      'PBKDF2',
      false,
      ['deriveKey']
    );
    return crypto.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt: saltBytes,
        iterations: iterations,
        hash: 'SHA-256'
      },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  async function encryptVault(payload, masterPassword) {
    if (typeof masterPassword !== 'string' || masterPassword.length < 10) {
      throw new Error('Мастер-пароль должен содержать минимум 10 символов.');
    }
    var salt = new Uint8Array(16);
    var iv = new Uint8Array(12);
    crypto.getRandomValues(salt);
    crypto.getRandomValues(iv);

    var key = await deriveAesKey(masterPassword, salt, PBKDF2_ITERATIONS);
    var encoded = new TextEncoder().encode(JSON.stringify(payload));
    var cipherBuf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, key, encoded);

    return {
      v: 1,
      kdf: 'PBKDF2-SHA256',
      iter: PBKDF2_ITERATIONS,
      salt: bytesToBase64(salt),
      iv: bytesToBase64(iv),
      ct: bytesToBase64(new Uint8Array(cipherBuf)),
      hasTotp: Boolean(payload && payload.totpSecret),
      mode: payload && payload.mode === 'github' ? 'github' : 'local',
      updatedAt: new Date().toISOString()
    };
  }

  async function decryptVault(vault, masterPassword) {
    if (!vault || vault.v !== 1 || !vault.salt || !vault.iv || !vault.ct) {
      throw new Error('Повреждённый формат хранилища.');
    }
    var iter = Number(vault.iter);
    if (!Number.isFinite(iter) || iter < 100000 || iter > 2000000) {
      throw new Error('Недопустимые параметры шифрования.');
    }
    var salt = base64ToBytes(vault.salt);
    var iv = base64ToBytes(vault.iv);
    var ct = base64ToBytes(vault.ct);

    var key = await deriveAesKey(masterPassword, salt, iter);
    var plainBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: iv }, key, ct);
    var plainStr = new TextDecoder().decode(plainBuf);
    return JSON.parse(plainStr);
  }

  function loadStoredVault() {
    try {
      var raw = localStorage.getItem(VAULT_KEY);
      if (!raw) return null;
      var parsed = JSON.parse(raw);
      if (parsed && parsed.v === 1 && parsed.salt && parsed.iv && parsed.ct) {
        return parsed;
      }
    } catch (e) {}
    return null;
  }

  function saveStoredVault(vault) {
    localStorage.setItem(VAULT_KEY, JSON.stringify(vault));
  }

  function clearStoredVault() {
    localStorage.removeItem(VAULT_KEY);
    localStorage.removeItem(LOCKOUT_KEY);
  }

  // ---------- Brute-Force Rate Limiter ----------
  function getLockoutState() {
    try {
      var raw = localStorage.getItem(LOCKOUT_KEY);
      if (!raw) return { fails: 0, until: 0 };
      var s = JSON.parse(raw);
      return {
        fails: Number(s.fails) || 0,
        until: Number(s.until) || 0
      };
    } catch (e) {
      return { fails: 0, until: 0 };
    }
  }

  function recordAuthFailure() {
    var st = getLockoutState();
    st.fails += 1;
    var delaySec = 0;
    if (st.fails === 3) delaySec = 15;
    else if (st.fails === 4) delaySec = 30;
    else if (st.fails === 5) delaySec = 60;
    else if (st.fails >= 6) delaySec = 180;
    if (delaySec > 0) {
      st.until = Date.now() + delaySec * 1000;
    }
    try { localStorage.setItem(LOCKOUT_KEY, JSON.stringify(st)); } catch (e) {}
    return st;
  }

  function resetAuthFailures() {
    try { localStorage.removeItem(LOCKOUT_KEY); } catch (e) {}
  }

  function getRemainingLockoutSec() {
    var st = getLockoutState();
    var rem = Math.ceil((st.until - Date.now()) / 1000);
    return rem > 0 ? rem : 0;
  }

  // ---------- Password Strength Estimator ----------
  function evaluatePassword(pw) {
    var s = String(pw || '');
    var classes = 0;
    if (/[a-zа-я]/.test(s)) classes++;
    if (/[A-ZА-Я]/.test(s)) classes++;
    if (/\d/.test(s)) classes++;
    if (/[^a-zA-Zа-яА-Я0-9\s]/.test(s)) classes++;

    var cloudSafe = s.length >= 14 && classes >= 3;
    if (s.length < 10) return { level: 'weak', label: 'Слишком короткий (для GitHub-синхронизации нужно 14+ символов)', pct: 18, cloudSafe: false };
    if (s.length < 14 || classes < 3) return { level: 'fair', label: 'Для облачного vault.enc.json нужно 14+ символов и 3 типа (A-z, 0-9, !@#)', pct: 55, cloudSafe: false };
    if (s.length < 18) return { level: 'good', label: 'Надёжный пароль (подходит для облачного vault.enc.json)', pct: 85, cloudSafe: cloudSafe };
    return { level: 'strong', label: 'Отличный пароль (высокая стойкость к оффлайн-подбору)', pct: 100, cloudSafe: cloudSafe };
  }

  function generateStrongPassword(length) {
    var len = length || 20;
    var sets = [
      'abcdefghijkmnopqrstuvwxyz',
      'ABCDEFGHJKLMNPQRSTUVWXYZ',
      '23456789',
      '!@#$%&*-_=+'
    ];
    var all = sets.join('');
    var chars = [];
    // Гарантируем минимум по 1 символу из каждого класса
    for (var s = 0; s < sets.length; s++) {
      chars.push(sets[s][randomInt(sets[s].length)]);
    }
    while (chars.length < len) {
      chars.push(all[randomInt(all.length)]);
    }
    // Fisher-Yates shuffle на crypto.getRandomValues
    for (var i = chars.length - 1; i > 0; i--) {
      var j = randomInt(i + 1);
      var tmp = chars[i];
      chars[i] = chars[j];
      chars[j] = tmp;
    }
    return chars.join('');
  }

  function randomInt(max) {
    var buf = new Uint32Array(1);
    var limit = Math.floor(0x100000000 / max) * max;
    do {
      crypto.getRandomValues(buf);
    } while (buf[0] >= limit);
    return buf[0] % max;
  }

  async function fetchRemoteVault() {
    if (window.location.protocol === 'file:') return null;
    try {
      var res = await fetch('./vault.enc.json?t=' + Date.now(), { cache: 'no-store' });
      if (!res.ok) return null;
      var parsed = await res.json();
      if (parsed && parsed.v === 1 && parsed.salt && parsed.iv && parsed.ct) {
        return parsed;
      }
    } catch (e) {}
    return null;
  }

  // ---------- Strict Input & Schema Sanitizer (Anti-XSS / Prototype Pollution) ----------
  function cleanText(v, maxLen) {
    if (typeof v !== 'string') return '';
    return v.replace(/[\u0000-\u001F\u007F]/g, '').trim().slice(0, maxLen || 200);
  }

  function sanitizeHttpUrl(v) {
    if (typeof v !== 'string') return '';
    var s = v.trim();
    if (!s || s.length > 500) return '';
    try {
      var u = new URL(s);
      if (u.protocol === 'https:' || u.protocol === 'http:') return u.href;
    } catch (e) {}
    return '';
  }

  function sanitizeHex(v, fallback) {
    if (typeof v === 'string' && /^#[0-9a-fA-F]{6}$/.test(v.trim())) {
      return v.trim().toLowerCase();
    }
    return fallback;
  }

  function sanitizeIcon(v, fallback) {
    var s = cleanText(v, 24).toLowerCase();
    return ALLOWED_ICONS.has(s) ? s : fallback;
  }

  function sanitizeSiteData(raw) {
    var d = (raw && typeof raw === 'object') ? raw : {};
    var p = (d.profile && typeof d.profile === 'object') ? d.profile : {};
    var sec = (d.sections && typeof d.sections === 'object') ? d.sections : {};
    var f = (d.footer && typeof d.footer === 'object') ? d.footer : {};
    var app = (d.appearance && typeof d.appearance === 'object') ? d.appearance : {};
    var seo = (d.seo && typeof d.seo === 'object') ? d.seo : {};

    var tags = [];
    if (Array.isArray(p.tags)) {
      for (var i = 0; i < Math.min(p.tags.length, 24); i++) {
        var tg = cleanText(p.tags[i], 40);
        if (tg) tags.push(tg);
      }
    }

    var projects = [];
    if (Array.isArray(d.projects)) {
      for (var j = 0; j < Math.min(d.projects.length, 24); j++) {
        var pr = d.projects[j];
        if (!pr || typeof pr !== 'object') continue;
        var title = cleanText(pr.title, 80);
        var url = sanitizeHttpUrl(pr.url);
        if (!title || !url) continue;
        projects.push({
          title: title,
          meta: cleanText(pr.meta, 80),
          url: url,
          icon: sanitizeIcon(pr.icon, 'globe')
        });
      }
    }

    var socials = [];
    if (Array.isArray(d.socials)) {
      for (var k = 0; k < Math.min(d.socials.length, 30); k++) {
        var so = d.socials[k];
        if (!so || typeof so !== 'object') continue;
        var sName = cleanText(so.name, 60);
        var sUrl = sanitizeHttpUrl(so.url);
        if (!sName || !sUrl) continue;
        socials.push({
          name: sName,
          handle: cleanText(so.handle, 80),
          url: sUrl,
          icon: sanitizeIcon(so.icon, 'link')
        });
      }
    }

    var contacts = [];
    if (Array.isArray(d.contacts)) {
      for (var m = 0; m < Math.min(d.contacts.length, 12); m++) {
        var co = d.contacts[m];
        if (!co || typeof co !== 'object') continue;
        var cType = co.type === 'email' || co.type === 'phone' || co.type === 'link' ? co.type : null;
        if (!cType) continue;
        var cVal = cleanText(co.value, 200);
        if (cType === 'email' && !/^[^\s@<>"]+@[^\s@<>"]+\.[^\s@<>"]{2,}$/.test(cVal)) continue;
        if (cType === 'phone') {
          var digits = cVal.replace(/[^0-9+]/g, '');
          if (digits.length < 5 || digits.length > 20) continue;
          cVal = digits;
        }
        if (cType === 'link') {
          cVal = sanitizeHttpUrl(cVal);
          if (!cVal) continue;
        }
        contacts.push({
          type: cType,
          label: cleanText(co.label, 80) || cVal,
          value: cVal
        });
      }
    }

    var avatar = cleanText(p.avatar, 300);
    if (!/^[a-zA-Z0-9._-]+\.(jpg|jpeg|png|webp)(\?[a-zA-Z0-9=&_-]+)?$/i.test(avatar) && !sanitizeHttpUrl(avatar)) {
      avatar = 'avatar.jpg';
    }

    var defaultTheme = (app.defaultTheme === 'dark' || app.defaultTheme === 'light' || app.defaultTheme === 'system')
      ? app.defaultTheme : 'system';
    var avatarShape = (app.avatarShape === 'circle' || app.avatarShape === 'square' || app.avatarShape === 'squircle')
      ? app.avatarShape : 'squircle';

    return {
      version: 1,
      profile: {
        name: cleanText(p.name, 80) || 'Sergey Drozdov',
        subtitle: cleanText(p.subtitle, 100),
        initials: cleanText(p.initials, 4) || 'SD',
        avatar: avatar,
        bio: cleanText(p.bio, 320),
        tags: tags,
        tagMark: cleanText(p.tagMark, 8)
      },
      sections: {
        projectsLabel: cleanText(sec.projectsLabel, 40) || 'Проекты',
        socialsLabel: cleanText(sec.socialsLabel, 40) || 'Соцсети',
        contactsLabel: cleanText(sec.contactsLabel, 40) || 'Контакты'
      },
      projects: projects,
      socials: socials,
      contacts: contacts,
      footer: {
        copyrightName: cleanText(f.copyrightName, 80) || 'Sergey Drozdov',
        domain: cleanText(f.domain, 80)
      },
      appearance: {
        defaultTheme: defaultTheme,
        avatarShape: avatarShape,
        accentDark: sanitizeHex(app.accentDark, '#7fd896'),
        accentLight: sanitizeHex(app.accentLight, '#146c43'),
        showPreloader: app.showPreloader !== false
      },
      seo: {
        title: cleanText(seo.title, 160) || 'Sergey Drozdov — Photographer & Videographer',
        description: cleanText(seo.description, 320)
      }
    };
  }

  // ---------- GitHub REST API Client (Strict Repo & File Path Allowlist) ----------
  var ALLOWED_REPO_FILES = new Set(['data.json', 'avatar.jpg', 'admin/vault.enc.json']);

  function validateRepoSlug(repo) {
    var s = String(repo || '').trim().replace(/^https?:\/\/github\.com\//i, '').replace(/\.git$/i, '').replace(/\/+$/, '');
    if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(s)) {
      throw new Error('Некорректное имя репозитория. Укажите в формате owner/repo.');
    }
    return s;
  }

  function validateBranch(branch) {
    var b = String(branch || 'main').trim();
    if (!/^[A-Za-z0-9._/-]+$/.test(b) || b.indexOf('..') !== -1 || b.startsWith('/') || b.endsWith('/')) {
      throw new Error('Некорректное имя ветки.');
    }
    return b;
  }

  function validateRepoFile(filePath) {
    if (!ALLOWED_REPO_FILES.has(filePath)) {
      throw new Error('Запрещённый путь файла.');
    }
    return filePath;
  }

  function ghHeaders(pat) {
    return {
      'Accept': 'application/vnd.github+json',
      'Authorization': 'Bearer ' + String(pat || '').trim(),
      'X-GitHub-Api-Version': '2022-11-28',
      'Content-Type': 'application/json'
    };
  }

  async function githubTestConnection(repo, branch, pat) {
    var slug = validateRepoSlug(repo);
    var br = validateBranch(branch);
    var res = await fetch('https://api.github.com/repos/' + slug + '/branches/' + encodeURIComponent(br), {
      method: 'GET',
      headers: ghHeaders(pat),
      cache: 'no-store'
    });
    if (res.status === 401) throw new Error('Токен GitHub недействителен или истёк (401).');
    if (res.status === 403) throw new Error('Недостаточно прав у токена (403). Нужны права Contents: Read & Write.');
    if (res.status === 404) throw new Error('Репозиторий или ветка не найдены (404).');
    if (!res.ok) throw new Error('Ошибка GitHub API (' + res.status + ').');
    return { repo: slug, branch: br };
  }

  async function githubGetFile(repo, branch, pat, filePath) {
    var slug = validateRepoSlug(repo);
    var br = validateBranch(branch);
    var fp = validateRepoFile(filePath);
    var url = 'https://api.github.com/repos/' + slug + '/contents/' + fp + '?ref=' + encodeURIComponent(br);
    var res = await fetch(url, {
      method: 'GET',
      headers: ghHeaders(pat),
      cache: 'no-store'
    });
    if (res.status === 404) return null;
    if (!res.ok) throw new Error('Не удалось загрузить ' + fp + ' из GitHub (' + res.status + ').');
    var data = await res.json();
    return {
      sha: data.sha,
      contentBase64: data.content || '',
      text: data.content ? base64ToUtf8(data.content) : ''
    };
  }

  async function githubPutFile(repo, branch, pat, filePath, contentBase64, commitMessage) {
    var slug = validateRepoSlug(repo);
    var br = validateBranch(branch);
    var fp = validateRepoFile(filePath);

    var existing = await githubGetFile(slug, br, pat, fp);
    var body = {
      message: cleanText(commitMessage, 120) || ('Update ' + fp),
      content: contentBase64,
      branch: br
    };
    if (existing && existing.sha) {
      body.sha = existing.sha;
    }

    var res = await fetch('https://api.github.com/repos/' + slug + '/contents/' + fp, {
      method: 'PUT',
      headers: ghHeaders(pat),
      body: JSON.stringify(body)
    });
    if (res.status === 401) throw new Error('Токен GitHub отклонён (401). Проверьте PAT в разделе «Безопасность».');
    if (res.status === 403) throw new Error('Нет прав на запись в репозиторий (403). Проверьте права Contents: Read & Write.');
    if (res.status === 409) throw new Error('Конфликт версий в GitHub (409). Обновите данные и сохраните снова.');
    if (!res.ok) {
      var errText = '';
      try {
        var j = await res.json();
        errText = j && j.message ? ' — ' + j.message : '';
      } catch (e) {}
      throw new Error('Ошибка публикации в GitHub (' + res.status + ')' + errText);
    }
    return res.json();
  }

  global.SDCrypto = {
    PBKDF2_ITERATIONS: PBKDF2_ITERATIONS,
    ALLOWED_ICONS: ALLOWED_ICONS,
    bytesToBase64: bytesToBase64,
    base64ToBytes: base64ToBytes,
    utf8ToBase64: utf8ToBase64,
    base64ToUtf8: base64ToUtf8,
    bytesToBase32: bytesToBase32,
    base32ToBytes: base32ToBytes,
    generateTotpSecret: generateTotpSecret,
    formatSecretGrouped: formatSecretGrouped,
    buildOtpAuthUri: buildOtpAuthUri,
    computeTotp: computeTotp,
    verifyTotp: verifyTotp,
    encryptVault: encryptVault,
    decryptVault: decryptVault,
    loadStoredVault: loadStoredVault,
    saveStoredVault: saveStoredVault,
    clearStoredVault: clearStoredVault,
    getLockoutState: getLockoutState,
    recordAuthFailure: recordAuthFailure,
    resetAuthFailures: resetAuthFailures,
    getRemainingLockoutSec: getRemainingLockoutSec,
    evaluatePassword: evaluatePassword,
    generateStrongPassword: generateStrongPassword,
    fetchRemoteVault: fetchRemoteVault,
    cleanText: cleanText,
    sanitizeHttpUrl: sanitizeHttpUrl,
    sanitizeHex: sanitizeHex,
    sanitizeSiteData: sanitizeSiteData,
    validateRepoSlug: validateRepoSlug,
    validateBranch: validateBranch,
    githubTestConnection: githubTestConnection,
    githubGetFile: githubGetFile,
    githubPutFile: githubPutFile
  };
})(window);
