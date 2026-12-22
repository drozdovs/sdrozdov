/* ==========================================================================
   sdrozdov.com Admin — Application Controller (Option A: Direct GitHub PAT)
   Strict DOM construction (zero innerHTML), token strictly in RAM.
   ========================================================================== */
(function () {
  'use strict';

  var API = window.SDAdmin;
  var INACTIVITY_MS = 20 * 60 * 1000;

  var DEFAULT_DATA = {
    version: 1,
    profile: {
      name: 'Sergey Drozdov',
      subtitle: 'Digital creator',
      initials: 'SD',
      avatar: 'avatar.jpg',
      bio: 'Photographer & Videographer. Создаю контент, снимаю, пишу и записываю.',
      tags: ['#photo', '#humour', '#lifehacks', '#lifemoments', '#фото', '#юмор', '#лайфхаки'],
      tagMark: '♾️'
    },
    sections: {
      projectsLabel: 'Проекты',
      socialsLabel: 'Соцсети',
      contactsLabel: 'Контакты'
    },
    projects: [
      { title: 'Проекты', meta: 'sergeydrozdov.com', url: 'https://sergeydrozdov.com', icon: 'camera' },
      { title: 'Lovvee', meta: 'lovvee.ru', url: 'https://lovvee.ru', icon: 'heart' }
    ],
    socials: [
      { name: 'Instagram', handle: 'drozdov.dop', url: 'https://instagram.com/drozdov.dop', icon: 'instagram' },
      { name: 'YouTube', handle: 'drozdovdop', url: 'https://www.youtube.com/drozdovdop', icon: 'youtube' },
      { name: 'Telegram', handle: 'drozdows', url: 'https://t.me/drozdows', icon: 'telegram' },
      { name: 'Facebook', handle: 'sergey.drozdov.108', url: 'https://www.facebook.com/sergey.drozdov.108', icon: 'facebook' },
      { name: 'Pinterest', handle: 'drozdovdop', url: 'https://ru.pinterest.com/drozdovdop/', icon: 'pinterest' },
      { name: 'VK', handle: 'drozdows', url: 'https://vk.ru/drozdows', icon: 'vk' }
    ],
    contacts: [
      { type: 'email', label: 'me@sdrozdov.com', value: 'me@sdrozdov.com' },
      { type: 'phone', label: '+7 (993) 255-00-35', value: '+79932550035' }
    ],
    footer: {
      copyrightName: 'Sergey Drozdov',
      domain: 'sdrozdov.com'
    },
    appearance: {
      defaultTheme: 'system',
      avatarShape: 'squircle',
      accentDark: '#7fd896',
      accentLight: '#146c43',
      showPreloader: true
    },
    seo: {
      title: 'Sergey Drozdov — Photographer & Videographer',
      description: 'Photographer & Videographer. Создаю контент, снимаю, пишу и записываю. Sergey Drozdov: проекты, соцсети и контакты.'
    }
  };

  var PROJECT_ICON_OPTIONS = [
    ['camera', 'Камера'],
    ['heart', 'Сердце'],
    ['film', 'Киноплёнка'],
    ['globe', 'Сайт / Глобус'],
    ['sparkles', 'Творчество'],
    ['folder', 'Портфолио'],
    ['briefcase', 'Работа'],
    ['play', 'Видео'],
    ['link', 'Ссылка']
  ];

  var SOCIAL_ICON_OPTIONS = [
    ['instagram', 'Instagram'],
    ['youtube', 'YouTube'],
    ['telegram', 'Telegram'],
    ['facebook', 'Facebook'],
    ['pinterest', 'Pinterest'],
    ['vk', 'VK'],
    ['tiktok', 'TikTok'],
    ['x', 'X (Twitter)'],
    ['vimeo', 'Vimeo'],
    ['behance', 'Behance'],
    ['linkedin', 'LinkedIn'],
    ['github', 'GitHub'],
    ['globe', 'Сайт'],
    ['link', 'Ссылка']
  ];

  var DARK_SWATCHES = ['#7fd896', '#d4b483', '#8fb8ff', '#e09188', '#c3b1e1', '#f2f1ed'];
  var LIGHT_SWATCHES = ['#146c43', '#9a6725', '#1d4ed8', '#b4433a', '#6d4c9c', '#161513'];

  // ---------- RAM-Only Session State (wiped on lock or tab close) ----------
  var session = {
    unlocked: false,
    mode: 'local', // 'github' | 'local'
    repo: '',
    branch: 'main',
    pat: null,
    data: null,
    pendingAvatarDataUrl: null,
    pendingAvatarBase64: null,
    dirty: false,
    previewTheme: document.documentElement.getAttribute('data-theme') || 'dark',
    inactivityTimer: null,
    lockoutInterval: null
  };

  function $(id) { return document.getElementById(id); }

  function showToast(msg, kind) {
    var wrap = $('toastWrap');
    var el = document.createElement('div');
    el.className = 'toast' + (kind === 'ok' ? ' toast--ok' : kind === 'err' ? ' toast--err' : '');
    el.textContent = msg;
    wrap.appendChild(el);
    setTimeout(function () {
      if (el.parentNode) el.parentNode.removeChild(el);
    }, 3800);
  }

  function showView(name) {
    $('loginView').hidden = name !== 'login';
    $('workspaceView').hidden = name !== 'workspace';
  }

  function setDirty(flag) {
    session.dirty = Boolean(flag);
    $('dirtyPill').hidden = !session.dirty;
  }

  // ---------- Theme Toggle ----------
  function toggleTheme() {
    var root = document.documentElement;
    var next = root.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
    root.setAttribute('data-theme', next);
    try { localStorage.setItem('theme', next); } catch (e) {}
    var m = document.querySelector('meta[name="theme-color"]');
    if (m) m.setAttribute('content', next === 'light' ? '#f5f4f0' : '#0d0d0e');
  }

  document.querySelectorAll('[data-theme-toggle]').forEach(function (b) {
    b.addEventListener('click', toggleTheme);
  });

  // ---------- Inactivity Auto-Lock ----------
  function resetInactivityTimer() {
    if (!session.unlocked) return;
    clearTimeout(session.inactivityTimer);
    session.inactivityTimer = setTimeout(function () {
      lockSession('Сессия завершена после 20 минут неактивности.');
    }, INACTIVITY_MS);
  }

  ['pointerdown', 'keydown', 'scroll'].forEach(function (evt) {
    window.addEventListener(evt, resetInactivityTimer, { passive: true });
  });

  function lockSession(notice) {
    clearTimeout(session.inactivityTimer);
    session.unlocked = false;
    session.pat = null;
    session.pendingAvatarDataUrl = null;
    session.pendingAvatarBase64 = null;
    $('loginPat').value = '';
    $('loginError').hidden = true;
    showView('login');
    if (notice) showToast(notice);
  }

  // ---------- LOGIN FLOW ----------
  function updateLockoutUI() {
    var rem = API.getRemainingLockoutSec();
    var btn = $('loginSubmitBtn');
    var errEl = $('loginError');
    if (rem > 0) {
      btn.disabled = true;
      errEl.textContent = 'Слишком много неудачных попыток. Повторите через ' + rem + ' сек.';
      errEl.hidden = false;
      return true;
    }
    btn.disabled = false;
    return false;
  }

  function startLockoutTicker() {
    clearInterval(session.lockoutInterval);
    if (!updateLockoutUI()) return;
    session.lockoutInterval = setInterval(function () {
      if (!updateLockoutUI()) {
        clearInterval(session.lockoutInterval);
        $('loginError').hidden = true;
      }
    }, 500);
  }

  $('loginForm').addEventListener('submit', async function (e) {
    e.preventDefault();
    if (updateLockoutUI()) return;

    var errEl = $('loginError');
    errEl.hidden = true;
    var btn = $('loginSubmitBtn');
    var repoInput = $('loginRepo').value.trim();
    var branchInput = $('loginBranch').value.trim() || 'main';
    var patInput = $('loginPat').value.trim();

    btn.disabled = true;
    btn.textContent = 'Проверка прав в GitHub…';

    try {
      var verified = await API.githubVerifyWriteAccess(repoInput, branchInput, patInput);
      API.resetAuthFailures();
      API.saveRepoHint(verified.repo, verified.branch);

      // Не стираем сразу до навигации, чтобы менеджер паролей успел предложить сохранение,
      // но чистим поле после входа
      $('loginPat').value = '';

      await enterWorkspace({
        mode: 'github',
        repo: verified.repo,
        branch: verified.branch,
        pat: patInput
      });
      showToast('Вход выполнен — права на запись подтверждены GitHub', 'ok');
    } catch (err) {
      API.recordAuthFailure();
      errEl.textContent = err.message || 'Ошибка входа';
      errEl.hidden = false;
      startLockoutTicker();
    } finally {
      if (API.getRemainingLockoutSec() <= 0) {
        btn.disabled = false;
      }
      btn.textContent = 'Войти';
    }
  });

  $('localModeBtn').addEventListener('click', async function () {
    await enterWorkspace({ mode: 'local', repo: '', branch: 'main', pat: null });
    showToast('Открыт локальный режим — изменения скачиваются как data.json');
  });

  // ---------- WORKSPACE INITIALIZATION ----------
  async function loadInitialData(cfg) {
    if (cfg.mode === 'github' && cfg.repo && cfg.pat) {
      try {
        var ghFile = await API.githubGetFile(cfg.repo, cfg.branch, cfg.pat, 'data.json');
        if (ghFile && ghFile.text) {
          return API.sanitizeSiteData(JSON.parse(ghFile.text));
        }
      } catch (e) {
        showToast('Не удалось прочитать data.json из GitHub, загружена локальная копия', 'err');
      }
    }
    if (window.location.protocol !== 'file:') {
      try {
        var res = await fetch('../data.json?t=' + Date.now(), { cache: 'no-store' });
        if (res.ok) {
          return API.sanitizeSiteData(await res.json());
        }
      } catch (e) {}
    }
    return API.sanitizeSiteData(DEFAULT_DATA);
  }

  async function enterWorkspace(cfg) {
    session.unlocked = true;
    session.mode = cfg.mode;
    session.repo = cfg.repo || '';
    session.branch = cfg.branch || 'main';
    session.pat = cfg.pat || null;
    session.pendingAvatarDataUrl = null;
    session.pendingAvatarBase64 = null;

    session.data = await loadInitialData(cfg);
    setDirty(false);
    updateConnectionUI();
    populateAllEditors();
    showView('workspace');
    resetInactivityTimer();
    syncPreview();
  }

  function updateConnectionUI() {
    var isGh = session.mode === 'github' && Boolean(session.repo && session.pat);
    $('connStatusText').textContent = isGh ? ('GitHub: ' + session.repo) : 'Локальный режим';
    $('connStatusDot').className = 'status-dot' + (isGh ? '' : ' status-dot--warn');
    $('publishBtn').textContent = isGh ? 'Опубликовать в GitHub' : 'Скачать data.json';
    $('secAuthMode').textContent = isGh ? 'GitHub API (write check)' : 'Локальный режим';
    $('syncFromGithubBtn').disabled = !isGh;
  }

  // ---------- LIVE PREVIEW SYNC ----------
  function syncPreview() {
    var frame = $('previewFrame');
    if (!frame || !frame.contentWindow || !session.data) return;
    if (window.location.protocol === 'file:' || !window.location.origin || window.location.origin === 'null') return;

    var payload = JSON.parse(JSON.stringify(session.data));
    if (session.pendingAvatarDataUrl) {
      payload.profile.avatar = session.pendingAvatarDataUrl;
    }

    try {
      frame.contentWindow.postMessage({
        type: 'sd-preview',
        theme: session.previewTheme,
        payload: payload
      }, window.location.origin);
    } catch (e) {}
  }

  window.addEventListener('message', function (ev) {
    if (!ev || ev.origin !== window.location.origin || ev.origin === 'null') return;
    if (ev.data && ev.data.type === 'sd-preview-ready') {
      syncPreview();
    }
  });

  $('previewFrame').addEventListener('load', syncPreview);

  document.querySelectorAll('[data-pv-size]').forEach(function (b) {
    b.addEventListener('click', function () {
      var sz = b.getAttribute('data-pv-size');
      document.querySelectorAll('[data-pv-size]').forEach(function (x) {
        x.classList.toggle('is-active', x === b);
      });
      $('previewFrame').classList.toggle('is-mobile', sz === 'mobile');
    });
  });

  document.querySelectorAll('[data-pv-theme]').forEach(function (b) {
    b.addEventListener('click', function () {
      session.previewTheme = b.getAttribute('data-pv-theme');
      document.querySelectorAll('[data-pv-theme]').forEach(function (x) {
        x.classList.toggle('is-active', x === b);
      });
      syncPreview();
    });
  });

  document.querySelectorAll('[data-mobile-switch]').forEach(function (b) {
    b.addEventListener('click', function () {
      var view = b.getAttribute('data-mobile-switch');
      $('workspaceView').setAttribute('data-mobile-view', view);
      document.querySelectorAll('[data-mobile-switch]').forEach(function (x) {
        x.classList.toggle('is-active', x === b);
      });
      if (view === 'preview') syncPreview();
    });
  });

  document.querySelectorAll('[data-tab]').forEach(function (tabBtn) {
    tabBtn.addEventListener('click', function () {
      var name = tabBtn.getAttribute('data-tab');
      document.querySelectorAll('[data-tab]').forEach(function (t) {
        t.classList.toggle('is-active', t === tabBtn);
      });
      document.querySelectorAll('[data-panel]').forEach(function (p) {
        p.hidden = p.getAttribute('data-panel') !== name;
      });
    });
  });

  // ---------- EDITOR POPULATION & BINDINGS ----------
  function onDataEdited() {
    setDirty(true);
    syncPreview();
  }

  function populateAllEditors() {
    var d = session.data;
    $('fieldName').value = d.profile.name;
    $('fieldSubtitle').value = d.profile.subtitle;
    $('fieldInitials').value = d.profile.initials;
    $('fieldTagMark').value = d.profile.tagMark;
    $('fieldBio').value = d.profile.bio;
    $('editorAvatarPreview').src = session.pendingAvatarDataUrl || ('../' + d.profile.avatar);
    $('resetAvatarBtn').hidden = !session.pendingAvatarDataUrl;

    $('fieldProjectsLabel').value = d.sections.projectsLabel;
    $('fieldSocialsLabel').value = d.sections.socialsLabel;
    $('fieldContactsLabel').value = d.sections.contactsLabel;

    $('fieldFooterName').value = d.footer.copyrightName;
    $('fieldFooterDomain').value = d.footer.domain;

    $('fieldDefaultTheme').value = d.appearance.defaultTheme;
    $('fieldAvatarShape').value = d.appearance.avatarShape;
    $('fieldAccentDarkPicker').value = d.appearance.accentDark;
    $('fieldAccentDarkHex').value = d.appearance.accentDark;
    $('fieldAccentLightPicker').value = d.appearance.accentLight;
    $('fieldAccentLightHex').value = d.appearance.accentLight;
    $('fieldShowPreloader').checked = d.appearance.showPreloader !== false;

    $('fieldSeoTitle').value = d.seo.title;
    $('fieldSeoDesc').value = d.seo.description;

    renderTagsEditor();
    renderProjectsEditor();
    renderSocialsEditor();
    renderContactsEditor();
    renderSwatches();
  }

  $('fieldName').addEventListener('input', function (e) { session.data.profile.name = e.target.value; onDataEdited(); });
  $('fieldSubtitle').addEventListener('input', function (e) { session.data.profile.subtitle = e.target.value; onDataEdited(); });
  $('fieldInitials').addEventListener('input', function (e) { session.data.profile.initials = e.target.value; onDataEdited(); });
  $('fieldTagMark').addEventListener('input', function (e) { session.data.profile.tagMark = e.target.value; onDataEdited(); });
  $('fieldBio').addEventListener('input', function (e) { session.data.profile.bio = e.target.value; onDataEdited(); });

  $('fieldProjectsLabel').addEventListener('input', function (e) { session.data.sections.projectsLabel = e.target.value; onDataEdited(); });
  $('fieldSocialsLabel').addEventListener('input', function (e) { session.data.sections.socialsLabel = e.target.value; onDataEdited(); });
  $('fieldContactsLabel').addEventListener('input', function (e) { session.data.sections.contactsLabel = e.target.value; onDataEdited(); });
  $('fieldFooterName').addEventListener('input', function (e) { session.data.footer.copyrightName = e.target.value; onDataEdited(); });
  $('fieldFooterDomain').addEventListener('input', function (e) { session.data.footer.domain = e.target.value; onDataEdited(); });
  $('fieldSeoTitle').addEventListener('input', function (e) { session.data.seo.title = e.target.value; onDataEdited(); });
  $('fieldSeoDesc').addEventListener('input', function (e) { session.data.seo.description = e.target.value; onDataEdited(); });

  $('fieldDefaultTheme').addEventListener('change', function (e) { session.data.appearance.defaultTheme = e.target.value; onDataEdited(); });
  $('fieldAvatarShape').addEventListener('change', function (e) { session.data.appearance.avatarShape = e.target.value; onDataEdited(); });
  $('fieldShowPreloader').addEventListener('change', function (e) { session.data.appearance.showPreloader = e.target.checked; onDataEdited(); });

  function updateAccent(which, hex) {
    var clean = API.sanitizeHex(hex, null);
    if (!clean) return;
    if (which === 'dark') {
      session.data.appearance.accentDark = clean;
      $('fieldAccentDarkPicker').value = clean;
      $('fieldAccentDarkHex').value = clean;
    } else {
      session.data.appearance.accentLight = clean;
      $('fieldAccentLightPicker').value = clean;
      $('fieldAccentLightHex').value = clean;
    }
    renderSwatches();
    onDataEdited();
  }

  $('fieldAccentDarkPicker').addEventListener('input', function (e) { updateAccent('dark', e.target.value); });
  $('fieldAccentDarkHex').addEventListener('input', function (e) { updateAccent('dark', e.target.value); });
  $('fieldAccentLightPicker').addEventListener('input', function (e) { updateAccent('light', e.target.value); });
  $('fieldAccentLightHex').addEventListener('input', function (e) { updateAccent('light', e.target.value); });

  function renderSwatches() {
    function build(containerId, list, currentHex, which) {
      var wrap = $(containerId);
      wrap.textContent = '';
      list.forEach(function (hex) {
        var btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'swatch' + (currentHex.toLowerCase() === hex.toLowerCase() ? ' is-active' : '');
        btn.style.backgroundColor = hex;
        btn.setAttribute('aria-label', 'Выбрать цвет ' + hex);
        btn.addEventListener('click', function () { updateAccent(which, hex); });
        wrap.appendChild(btn);
      });
    }
    build('darkSwatches', DARK_SWATCHES, session.data.appearance.accentDark, 'dark');
    build('lightSwatches', LIGHT_SWATCHES, session.data.appearance.accentLight, 'light');
  }

  // ---------- Avatar Upload (Canvas 512x512 JPEG — strips EXIF/GPS) ----------
  $('uploadAvatarBtn').addEventListener('click', function () { $('avatarFileInput').click(); });

  $('resetAvatarBtn').addEventListener('click', function () {
    session.pendingAvatarDataUrl = null;
    session.pendingAvatarBase64 = null;
    $('editorAvatarPreview').src = '../' + session.data.profile.avatar;
    $('resetAvatarBtn').hidden = true;
    syncPreview();
    showToast('Замена фото отменена');
  });

  $('avatarFileInput').addEventListener('change', function (e) {
    var file = e.target.files && e.target.files[0];
    e.target.value = '';
    if (!file) return;
    if (!/^image\/(jpeg|png|webp)$/.test(file.type)) {
      showToast('Поддерживаются только JPG, PNG и WebP', 'err');
      return;
    }
    if (file.size > 12 * 1024 * 1024) {
      showToast('Файл слишком большой (максимум 12 МБ)', 'err');
      return;
    }

    var imgUrl = URL.createObjectURL(file);
    var img = new Image();
    img.onload = function () {
      try {
        var size = 512;
        var canvas = document.createElement('canvas');
        canvas.width = size;
        canvas.height = size;
        var ctx = canvas.getContext('2d');
        var side = Math.min(img.width, img.height);
        var sx = Math.floor((img.width - side) / 2);
        var sy = Math.floor((img.height - side) / 2);
        ctx.drawImage(img, sx, sy, side, side, 0, 0, size, size);

        var dataUrl = canvas.toDataURL('image/jpeg', 0.88);
        var base64 = dataUrl.split(',')[1];
        session.pendingAvatarDataUrl = dataUrl;
        session.pendingAvatarBase64 = base64;
        $('editorAvatarPreview').src = dataUrl;
        $('resetAvatarBtn').hidden = false;
        onDataEdited();
        showToast('Фото подготовлено (512×512 JPEG, EXIF очищен)', 'ok');
      } finally {
        URL.revokeObjectURL(imgUrl);
      }
    };
    img.onerror = function () {
      URL.revokeObjectURL(imgUrl);
      showToast('Не удалось обработать изображение', 'err');
    };
    img.src = imgUrl;
  });

  // ---------- Tags Editor ----------
  function renderTagsEditor() {
    var wrap = $('tagsEditor');
    wrap.textContent = '';
    session.data.profile.tags.forEach(function (tag, idx) {
      var chip = document.createElement('span');
      chip.className = 'tag-chip';
      var txt = document.createElement('span');
      txt.textContent = tag;
      var del = document.createElement('button');
      del.type = 'button';
      del.className = 'tag-chip__del';
      del.setAttribute('aria-label', 'Удалить тег ' + tag);
      del.textContent = '×';
      del.addEventListener('click', function () {
        session.data.profile.tags.splice(idx, 1);
        renderTagsEditor();
        onDataEdited();
      });
      chip.appendChild(txt);
      chip.appendChild(del);
      wrap.appendChild(chip);
    });
  }

  function addTagFromInput() {
    var input = $('newTagInput');
    var raw = API.cleanText(input.value, 40);
    if (!raw) return;
    if (session.data.profile.tags.length >= 24) {
      showToast('Максимум 24 тега', 'err');
      return;
    }
    raw.split(/\s+/).forEach(function (part) {
      var p = part.trim();
      if (!p) return;
      if (!p.startsWith('#')) p = '#' + p;
      if (session.data.profile.tags.length < 24) {
        session.data.profile.tags.push(p);
      }
    });
    input.value = '';
    renderTagsEditor();
    onDataEdited();
  }

  $('addTagBtn').addEventListener('click', addTagFromInput);
  $('newTagInput').addEventListener('keydown', function (e) {
    if (e.key === 'Enter') {
      e.preventDefault();
      addTagFromInput();
    }
  });

  // ---------- Helpers ----------
  function makeLabeledInput(labelText, value, opts) {
    opts = opts || {};
    var label = document.createElement('label');
    label.className = 'field';
    var sp = document.createElement('span');
    sp.className = 'field__label';
    sp.textContent = labelText;
    var inp = document.createElement('input');
    inp.className = 'input' + (opts.mono ? ' input--mono' : '');
    inp.type = opts.type || 'text';
    inp.value = value || '';
    if (opts.placeholder) inp.placeholder = opts.placeholder;
    if (opts.maxLength) inp.maxLength = opts.maxLength;
    inp.addEventListener('input', function () { opts.onInput(inp.value); });
    label.appendChild(sp);
    label.appendChild(inp);
    return label;
  }

  function makeLabeledSelect(labelText, value, options, onChange) {
    var label = document.createElement('label');
    label.className = 'field';
    var sp = document.createElement('span');
    sp.className = 'field__label';
    sp.textContent = labelText;
    var sel = document.createElement('select');
    sel.className = 'select';
    options.forEach(function (pair) {
      var opt = document.createElement('option');
      opt.value = pair[0];
      opt.textContent = pair[1];
      if (pair[0] === value) opt.selected = true;
      sel.appendChild(opt);
    });
    sel.addEventListener('change', function () { onChange(sel.value); });
    label.appendChild(sp);
    label.appendChild(sel);
    return label;
  }

  function makeItemControls(list, idx, rerender) {
    var controls = document.createElement('div');
    controls.className = 'item-card__controls';

    var upBtn = document.createElement('button');
    upBtn.type = 'button';
    upBtn.className = 'btn btn--sm btn--ghost';
    upBtn.textContent = '↑';
    upBtn.disabled = idx === 0;
    upBtn.setAttribute('aria-label', 'Переместить вверх');
    upBtn.addEventListener('click', function () {
      var tmp = list[idx - 1];
      list[idx - 1] = list[idx];
      list[idx] = tmp;
      rerender();
      onDataEdited();
    });

    var downBtn = document.createElement('button');
    downBtn.type = 'button';
    downBtn.className = 'btn btn--sm btn--ghost';
    downBtn.textContent = '↓';
    downBtn.disabled = idx === list.length - 1;
    downBtn.setAttribute('aria-label', 'Переместить вниз');
    downBtn.addEventListener('click', function () {
      var tmp = list[idx + 1];
      list[idx + 1] = list[idx];
      list[idx] = tmp;
      rerender();
      onDataEdited();
    });

    var delBtn = document.createElement('button');
    delBtn.type = 'button';
    delBtn.className = 'btn btn--sm btn--danger';
    delBtn.textContent = 'Удалить';
    delBtn.addEventListener('click', function () {
      list.splice(idx, 1);
      rerender();
      onDataEdited();
    });

    controls.appendChild(upBtn);
    controls.appendChild(downBtn);
    controls.appendChild(delBtn);
    return controls;
  }

  // ---------- Projects Editor ----------
  function renderProjectsEditor() {
    var wrap = $('projectsEditorList');
    wrap.textContent = '';
    var list = session.data.projects;
    list.forEach(function (item, idx) {
      var card = document.createElement('div');
      card.className = 'item-card';

      var bar = document.createElement('div');
      bar.className = 'item-card__bar';
      var num = document.createElement('span');
      num.className = 'item-card__index';
      num.textContent = 'ПРОЕКТ #' + (idx + 1);
      bar.appendChild(num);
      bar.appendChild(makeItemControls(list, idx, renderProjectsEditor));
      card.appendChild(bar);

      var row1 = document.createElement('div');
      row1.className = 'row-2';
      row1.appendChild(makeLabeledInput('Название', item.title, {
        maxLength: 80,
        placeholder: 'Название проекта',
        onInput: function (v) { item.title = v; onDataEdited(); }
      }));
      row1.appendChild(makeLabeledInput('Подпись / домен', item.meta, {
        mono: true,
        maxLength: 80,
        placeholder: 'example.com',
        onInput: function (v) { item.meta = v; onDataEdited(); }
      }));
      card.appendChild(row1);

      var row2 = document.createElement('div');
      row2.className = 'row-2';
      row2.appendChild(makeLabeledInput('Ссылка (https://...)', item.url, {
        mono: true,
        type: 'url',
        maxLength: 500,
        placeholder: 'https://example.com',
        onInput: function (v) { item.url = v; onDataEdited(); }
      }));
      row2.appendChild(makeLabeledSelect('Иконка', item.icon, PROJECT_ICON_OPTIONS, function (v) {
        item.icon = v;
        onDataEdited();
      }));
      card.appendChild(row2);

      wrap.appendChild(card);
    });
  }

  $('addProjectBtn').addEventListener('click', function () {
    if (session.data.projects.length >= 24) {
      showToast('Максимум 24 проекта', 'err');
      return;
    }
    session.data.projects.push({
      title: 'Новый проект',
      meta: 'example.com',
      url: 'https://example.com',
      icon: 'globe'
    });
    renderProjectsEditor();
    onDataEdited();
  });

  // ---------- Socials Editor ----------
  function renderSocialsEditor() {
    var wrap = $('socialsEditorList');
    wrap.textContent = '';
    var list = session.data.socials;
    list.forEach(function (item, idx) {
      var card = document.createElement('div');
      card.className = 'item-card';

      var bar = document.createElement('div');
      bar.className = 'item-card__bar';
      var num = document.createElement('span');
      num.className = 'item-card__index';
      num.textContent = 'СОЦСЕТЬ #' + (idx + 1);
      bar.appendChild(num);
      bar.appendChild(makeItemControls(list, idx, renderSocialsEditor));
      card.appendChild(bar);

      var row1 = document.createElement('div');
      row1.className = 'row-2';
      row1.appendChild(makeLabeledInput('Платформа', item.name, {
        maxLength: 60,
        placeholder: 'Instagram',
        onInput: function (v) { item.name = v; onDataEdited(); }
      }));
      row1.appendChild(makeLabeledInput('Никнейм', item.handle, {
        mono: true,
        maxLength: 80,
        placeholder: 'username',
        onInput: function (v) { item.handle = v; onDataEdited(); }
      }));
      card.appendChild(row1);

      var row2 = document.createElement('div');
      row2.className = 'row-2';
      row2.appendChild(makeLabeledInput('Ссылка (https://...)', item.url, {
        mono: true,
        type: 'url',
        maxLength: 500,
        placeholder: 'https://...',
        onInput: function (v) { item.url = v; onDataEdited(); }
      }));
      row2.appendChild(makeLabeledSelect('Иконка', item.icon, SOCIAL_ICON_OPTIONS, function (v) {
        item.icon = v;
        onDataEdited();
      }));
      card.appendChild(row2);

      wrap.appendChild(card);
    });
  }

  $('addSocialBtn').addEventListener('click', function () {
    if (session.data.socials.length >= 30) {
      showToast('Максимум 30 ссылок', 'err');
      return;
    }
    session.data.socials.push({
      name: 'Telegram',
      handle: 'username',
      url: 'https://t.me/username',
      icon: 'telegram'
    });
    renderSocialsEditor();
    onDataEdited();
  });

  // ---------- Contacts Editor ----------
  function renderContactsEditor() {
    var wrap = $('contactsEditorList');
    wrap.textContent = '';
    var list = session.data.contacts;
    list.forEach(function (item, idx) {
      var card = document.createElement('div');
      card.className = 'item-card';

      var bar = document.createElement('div');
      bar.className = 'item-card__bar';
      var num = document.createElement('span');
      num.className = 'item-card__index';
      num.textContent = 'КОНТАКТ #' + (idx + 1);
      bar.appendChild(num);
      bar.appendChild(makeItemControls(list, idx, renderContactsEditor));
      card.appendChild(bar);

      var row = document.createElement('div');
      row.className = 'row-3';
      row.appendChild(makeLabeledSelect('Тип', item.type, [
        ['email', 'Email'],
        ['phone', 'Телефон'],
        ['link', 'Ссылка']
      ], function (v) {
        item.type = v;
        onDataEdited();
      }));
      row.appendChild(makeLabeledInput('Отображаемый текст', item.label, {
        maxLength: 80,
        placeholder: '+7 (999) 000-00-00',
        onInput: function (v) { item.label = v; onDataEdited(); }
      }));
      row.appendChild(makeLabeledInput('Значение (адрес / номер)', item.value, {
        mono: true,
        maxLength: 200,
        placeholder: 'me@domain.com',
        onInput: function (v) { item.value = v; onDataEdited(); }
      }));
      card.appendChild(row);
      wrap.appendChild(card);
    });
  }

  $('addContactBtn').addEventListener('click', function () {
    if (session.data.contacts.length >= 12) {
      showToast('Максимум 12 контактов', 'err');
      return;
    }
    session.data.contacts.push({
      type: 'email',
      label: 'hello@sdrozdov.com',
      value: 'hello@sdrozdov.com'
    });
    renderContactsEditor();
    onDataEdited();
  });

  // ---------- PUBLISH / DOWNLOAD ----------
  function triggerFileDownload(filename, contentStr, mimeType) {
    var blob = new Blob([contentStr], { type: mimeType || 'application/json;charset=utf-8' });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  function triggerBase64Download(filename, base64, mimeType) {
    var bytes = API.base64ToBytes(base64);
    var blob = new Blob([bytes], { type: mimeType });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  $('publishBtn').addEventListener('click', async function () {
    var btn = $('publishBtn');
    var cleanData = API.sanitizeSiteData(session.data);

    if (session.pendingAvatarBase64) {
      cleanData.profile.avatar = 'avatar.jpg?v=' + Math.floor(Date.now() / 1000);
    }

    var jsonText = JSON.stringify(cleanData, null, 2) + '\n';

    if (session.mode !== 'github' || !session.repo || !session.pat) {
      triggerFileDownload('data.json', jsonText);
      if (session.pendingAvatarBase64) {
        triggerBase64Download('avatar.jpg', session.pendingAvatarBase64, 'image/jpeg');
      }
      session.data = cleanData;
      setDirty(false);
      showToast('Скачан готовый data.json — замените им файл в репозитории', 'ok');
      return;
    }

    btn.disabled = true;
    var prevLabel = btn.textContent;
    btn.textContent = 'Публикация…';

    try {
      if (session.pendingAvatarBase64) {
        await API.githubPutFile(
          session.repo,
          session.branch,
          session.pat,
          'avatar.jpg',
          session.pendingAvatarBase64,
          'Update avatar.jpg via admin panel'
        );
        session.pendingAvatarBase64 = null;
        session.pendingAvatarDataUrl = null;
        $('resetAvatarBtn').hidden = true;
      }

      await API.githubPutFile(
        session.repo,
        session.branch,
        session.pat,
        'data.json',
        API.utf8ToBase64(jsonText),
        'Update biolink data.json via admin panel'
      );

      session.data = cleanData;
      populateAllEditors();
      setDirty(false);
      syncPreview();
      showToast('Опубликовано! GitHub Pages обновит сайт через ~30–60 сек.', 'ok');
    } catch (err) {
      showToast(err.message || 'Не удалось опубликовать', 'err');
    } finally {
      btn.disabled = false;
      btn.textContent = prevLabel;
    }
  });

  // ---------- SECURITY & DATA TAB ----------
  $('lockBtn').addEventListener('click', function () {
    lockSession('Сессия закрыта, токен очищен из памяти');
  });

  $('syncFromGithubBtn').addEventListener('click', async function () {
    if (session.mode !== 'github' || !session.repo || !session.pat) return;
    try {
      var f = await API.githubGetFile(session.repo, session.branch, session.pat, 'data.json');
      if (!f || !f.text) throw new Error('Файл data.json ещё не существует в репозитории.');
      session.data = API.sanitizeSiteData(JSON.parse(f.text));
      populateAllEditors();
      setDirty(false);
      syncPreview();
      showToast('Актуальный data.json загружен из GitHub', 'ok');
    } catch (err) {
      showToast(err.message || 'Ошибка синхронизации', 'err');
    }
  });

  $('downloadDataBtn').addEventListener('click', function () {
    var clean = API.sanitizeSiteData(session.data);
    triggerFileDownload('data.json', JSON.stringify(clean, null, 2) + '\n');
    showToast('Файл data.json скачан', 'ok');
  });

  $('importDataBtn').addEventListener('click', function () {
    $('importDataInput').click();
  });

  $('importDataInput').addEventListener('change', function (e) {
    var file = e.target.files && e.target.files[0];
    e.target.value = '';
    if (!file) return;
    if (file.size > 500000) {
      showToast('Файл слишком большой', 'err');
      return;
    }
    var reader = new FileReader();
    reader.onload = function () {
      try {
        var parsed = JSON.parse(String(reader.result || ''));
        session.data = API.sanitizeSiteData(parsed);
        populateAllEditors();
        onDataEdited();
        showToast('Данные из data.json импортированы и проверены', 'ok');
      } catch (err) {
        showToast('Некорректный JSON-файл', 'err');
      }
    };
    reader.readAsText(file);
  });

  // ---------- BOOTSTRAP ----------
  (function boot() {
    var hint = API.loadRepoHint();
    if (hint.repo) $('loginRepo').value = hint.repo;
    $('loginBranch').value = hint.branch || 'main';
    startLockoutTicker();
    showView('login');
  })();
})();
