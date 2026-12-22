/* ==========================================================================
   sdrozdov.com Admin — Security Sanitizer & GitHub REST API Client
   Zero external dependencies. Token stays strictly in RAM (never persisted).
   ========================================================================== */
(function (global) {
  'use strict';

  var LOCKOUT_KEY = 'sd_admin_lockout_v2';
  var REPO_HINT_KEY = 'sd_admin_repo_hint_v1';

  var ALLOWED_ICONS = new Set([
    'camera', 'heart', 'globe', 'film', 'sparkles', 'folder', 'briefcase', 'play',
    'instagram', 'youtube', 'telegram', 'facebook', 'pinterest', 'vk',
    'x', 'tiktok', 'linkedin', 'github', 'vimeo', 'behance', 'mail', 'phone', 'link'
  ]);

  var ALLOWED_REPO_FILES = new Set(['data.json', 'avatar.jpg']);

  // ---------- Byte & Base64 Helpers ----------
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

  // ---------- Non-sensitive Repo Hint (owner/repo + branch only, NEVER PAT) ----------
  function loadRepoHint() {
    try {
      // Очищаем устаревшие ключи старой версии, если они остались в браузере
      localStorage.removeItem('sd_admin_vault_v1');
      localStorage.removeItem('sd_admin_lockout_v1');
      var raw = localStorage.getItem(REPO_HINT_KEY);
      if (!raw) return { repo: '', branch: 'main' };
      var parsed = JSON.parse(raw);
      return {
        repo: typeof parsed.repo === 'string' ? parsed.repo : '',
        branch: typeof parsed.branch === 'string' && parsed.branch ? parsed.branch : 'main'
      };
    } catch (e) {
      return { repo: '', branch: 'main' };
    }
  }

  function saveRepoHint(repo, branch) {
    try {
      localStorage.setItem(REPO_HINT_KEY, JSON.stringify({ repo: repo, branch: branch }));
    } catch (e) {}
  }

  // ---------- Rate Limiter on Failed Login Attempts ----------
  function getLockoutState() {
    try {
      var raw = localStorage.getItem(LOCKOUT_KEY);
      if (!raw) return { fails: 0, until: 0 };
      var s = JSON.parse(raw);
      return { fails: Number(s.fails) || 0, until: Number(s.until) || 0 };
    } catch (e) {
      return { fails: 0, until: 0 };
    }
  }

  function recordAuthFailure() {
    var st = getLockoutState();
    st.fails += 1;
    var delaySec = 0;
    if (st.fails === 4) delaySec = 10;
    else if (st.fails === 5) delaySec = 25;
    else if (st.fails >= 6) delaySec = 60;
    if (delaySec > 0) st.until = Date.now() + delaySec * 1000;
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

  // ---------- GitHub REST API Client (Strict Repo, Branch, Write-Permission & File Allowlist) ----------
  function validateRepoSlug(repo) {
    var s = String(repo || '').trim().replace(/^https?:\/\/github\.com\//i, '').replace(/\.git$/i, '').replace(/\/+$/, '');
    if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(s)) {
      throw new Error('Укажите репозиторий в формате owner/repo.');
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

  async function githubVerifyWriteAccess(repo, branch, pat) {
    var slug = validateRepoSlug(repo);
    var br = validateBranch(branch);
    var token = String(pat || '').trim();
    if (!token || token.length < 10) {
      throw new Error('Введите GitHub Fine-Grained Token (PAT).');
    }

    // 1. Проверяем сам репозиторий и реальное право записи (push === true)
    var repoRes = await fetch('https://api.github.com/repos/' + slug, {
      method: 'GET',
      headers: ghHeaders(token),
      cache: 'no-store'
    });
    if (repoRes.status === 401) throw new Error('Токен GitHub недействителен или истёк (401).');
    if (repoRes.status === 403) throw new Error('Доступ запрещён (403). Проверьте права токена.');
    if (repoRes.status === 404) throw new Error('Репозиторий не найден (404). Проверьте owner/repo.');
    if (!repoRes.ok) throw new Error('Ошибка GitHub API (' + repoRes.status + ').');

    var repoData = await repoRes.json();
    if (!repoData || !repoData.permissions || repoData.permissions.push !== true) {
      throw new Error('У этого токена нет прав на запись в репозиторий. В настройках токена выдайте Contents: Read and write.');
    }

    // 2. Проверяем существование указанной ветки
    var brRes = await fetch('https://api.github.com/repos/' + slug + '/branches/' + encodeURIComponent(br), {
      method: 'GET',
      headers: ghHeaders(token),
      cache: 'no-store'
    });
    if (brRes.status === 404) {
      var defBr = repoData.default_branch || 'main';
      throw new Error('Ветка «' + br + '» не найдена. Попробуйте ветку «' + defBr + '».');
    }
    if (!brRes.ok) throw new Error('Не удалось проверить ветку (' + brRes.status + ').');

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
    if (res.status === 401) throw new Error('Токен GitHub отклонён (401). Войдите заново с актуальным токеном.');
    if (res.status === 403) throw new Error('Нет прав на запись в репозиторий (403). Проверьте Contents: Read and write.');
    if (res.status === 409) throw new Error('Конфликт версий в GitHub (409). Нажмите «Загрузить из GitHub» и сохраните снова.');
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

  global.SDAdmin = {
    ALLOWED_ICONS: ALLOWED_ICONS,
    bytesToBase64: bytesToBase64,
    base64ToBytes: base64ToBytes,
    utf8ToBase64: utf8ToBase64,
    base64ToUtf8: base64ToUtf8,
    loadRepoHint: loadRepoHint,
    saveRepoHint: saveRepoHint,
    recordAuthFailure: recordAuthFailure,
    resetAuthFailures: resetAuthFailures,
    getRemainingLockoutSec: getRemainingLockoutSec,
    cleanText: cleanText,
    sanitizeHttpUrl: sanitizeHttpUrl,
    sanitizeHex: sanitizeHex,
    sanitizeSiteData: sanitizeSiteData,
    validateRepoSlug: validateRepoSlug,
    validateBranch: validateBranch,
    githubVerifyWriteAccess: githubVerifyWriteAccess,
    githubGetFile: githubGetFile,
    githubPutFile: githubPutFile
  };
})(window);
