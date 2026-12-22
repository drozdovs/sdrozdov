/* ==========================================================================
   sdrozdov.com Admin — Application Controller
   Strict DOM construction (zero innerHTML), AES-256-GCM vault + RFC 6238 TOTP.
   ========================================================================== */
(function () {
  'use strict';

  var C = window.SDCrypto;
  var QR = window.SDQR;
  var INACTIVITY_MS = 15 * 60 * 1000;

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

  // ---------- Session State (RAM only, wiped on lock) ----------
  var session = {
    unlocked: false,
    masterPassword: null,
    creds: null, // { mode, repo, branch, pat, totpSecret }
    activeVault: null,
    vaultSource: 'none', // 'remote' | 'local' | 'none'
    data: null,
    pendingAvatarDataUrl: null,
    pendingAvatarBase64: null,
    dirty: false,
    previewTheme: document.documentElement.getAttribute('data-theme') || 'dark',
    previewReady: false,
    inactivityTimer: null,
    lockoutInterval: null
  };

  var setupState = {
    mode: 'github',
    totpSecret: ''
  };

  // ---------- DOM Shortcuts ----------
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
    $('setupView').hidden = name !== 'setup';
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
      lockSession('Сессия автоматически заблокирована после 15 минут неактивности.');
    }, INACTIVITY_MS);
  }

  ['pointerdown', 'keydown', 'scroll'].forEach(function (evt) {
    window.addEventListener(evt, resetInactivityTimer, { passive: true });
  });

  function lockSession(notice) {
    clearTimeout(session.inactivityTimer);
    session.unlocked = false;
    session.masterPassword = null;
    session.creds = null;
    session.pendingAvatarDataUrl = null;
    session.pendingAvatarBase64 = null;
    $('loginPassword').value = '';
    $('loginOtp').value = '';
    $('loginError').hidden = true;
    initLoginView();
    showView('login');
    if (notice) showToast(notice);
  }

  // ---------- SETUP FLOW ----------
  function refreshSetupTotp() {
    setupState.totpSecret = C.generateTotpSecret();
    var uri = C.buildOtpAuthUri(setupState.totpSecret, 'admin', 'sdrozdov.com');
    var mount = $('setupQrMount');
    mount.textContent = '';
    mount.appendChild(QR.createSvgElement(uri, 148));
    $('setupSecretText').textContent = C.formatSecretGrouped(setupState.totpSecret);
  }

  function setSetupMode(mode) {
    setupState.mode = mode === 'local' ? 'local' : 'github';
    $('modeGithubBtn').classList.toggle('is-active', setupState.mode === 'github');
    $('modeLocalBtn').classList.toggle('is-active', setupState.mode === 'local');
    $('setupGithubFields').hidden = setupState.mode !== 'github';
    $('setupLocalHint').hidden = setupState.mode !== 'local';
  }

  $('modeGithubBtn').addEventListener('click', function () { setSetupMode('github'); });
  $('modeLocalBtn').addEventListener('click', function () { setSetupMode('local'); });

  $('setupPassword').addEventListener('input', function () {
    var ev = C.evaluatePassword($('setupPassword').value);
    var bar = $('setupStrengthBar');
    bar.style.width = ev.pct + '%';
    bar.setAttribute('data-level', ev.level);
    $('setupStrengthLabel').textContent = ev.label;
  });

  $('genSetupPwBtn').addEventListener('click', function () {
    var generated = C.generateStrongPassword(20);
    $('setupPassword').type = 'text';
    $('setupPassword').value = generated;
    $('setupPasswordConfirm').value = generated;
    $('setupPassword').dispatchEvent(new Event('input'));
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(generated).then(function () {
        showToast('Сгенерирован и скопирован 20-символьный пароль — сохраните его в менеджере паролей!', 'ok');
      }).catch(function () {
        showToast('Сгенерирован 20-символьный пароль — обязательно сохраните его!', 'ok');
      });
    } else {
      showToast('Сгенерирован 20-символьный пароль — обязательно сохраните его!', 'ok');
    }
  });

  $('setupEnableTotp').addEventListener('change', function () {
    $('setupTotpBlock').hidden = !$('setupEnableTotp').checked;
  });

  $('copySecretBtn').addEventListener('click', function () {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(setupState.totpSecret).then(function () {
        showToast('Секретный ключ скопирован', 'ok');
      }).catch(function () {
        showToast('Выделите ключ вручную для копирования');
      });
    }
  });

  $('regenSecretBtn').addEventListener('click', function () {
    refreshSetupTotp();
    $('setupOtpCode').value = '';
    showToast('Сгенерирован новый TOTP-ключ');
  });

  $('openImportVaultBtn').addEventListener('click', function () {
    $('importVaultInput').click();
  });

  $('importVaultInput').addEventListener('change', function (e) {
    var file = e.target.files && e.target.files[0];
    e.target.value = '';
    if (!file) return;
    if (file.size > 100000) {
      showToast('Файл хранилища слишком большой', 'err');
      return;
    }
    var reader = new FileReader();
    reader.onload = function () {
      try {
        var parsed = JSON.parse(String(reader.result || ''));
        if (!parsed || parsed.v !== 1 || !parsed.salt || !parsed.iv || !parsed.ct) {
          throw new Error('Неверный формат зашифрованного хранилища');
        }
        C.saveStoredVault(parsed);
        session.activeVault = parsed;
        session.vaultSource = 'local';
        showToast('Хранилище импортировано. Введите пароль и OTP.', 'ok');
        initLoginView();
        showView('login');
      } catch (err) {
        showToast(err.message || 'Не удалось прочитать файл', 'err');
      }
    };
    reader.readAsText(file);
  });

  $('setupForm').addEventListener('submit', async function (e) {
    e.preventDefault();
    var errEl = $('setupError');
    errEl.hidden = true;

    var pw = $('setupPassword').value;
    var pw2 = $('setupPasswordConfirm').value;
    var totpOn = $('setupEnableTotp').checked;
    var otpCode = $('setupOtpCode').value.trim();
    var submitBtn = $('setupSubmitBtn');

    try {
      var pwEval = C.evaluatePassword(pw);
      if (setupState.mode === 'github') {
        if (!pwEval.cloudSafe) {
          throw new Error('Для облачного vault.enc.json нужен надёжный мастер-пароль: от 14 символов и минимум 3 типа (заглавные, строчные, цифры, спецсимволы). Можно нажать «Сгенерировать 20 симв.».');
        }
      } else if (pw.length < 10) {
        throw new Error('Мастер-пароль должен быть не короче 10 символов.');
      }
      if (pw !== pw2) throw new Error('Пароли не совпадают.');

      var repo = '';
      var branch = 'main';
      var pat = '';

      if (setupState.mode === 'github') {
        repo = $('setupRepo').value.trim();
        branch = $('setupBranch').value.trim() || 'main';
        pat = $('setupPat').value.trim();
        if (!repo || !pat) {
          throw new Error('Укажите репозиторий (owner/repo) и GitHub Fine-Grained Token, либо выберите «Локальный режим».');
        }
      }

      if (totpOn) {
        var okOtp = await C.verifyTotp(setupState.totpSecret, otpCode, { allowReplay: true });
        if (!okOtp) {
          throw new Error('Неверный 6-значный OTP-код. Проверьте время на телефоне и введите актуальный код из аутентификатора.');
        }
      }

      submitBtn.disabled = true;
      submitBtn.textContent = 'Проверка и шифрование…';

      if (setupState.mode === 'github') {
        var tested = await C.githubTestConnection(repo, branch, pat);
        repo = tested.repo;
        branch = tested.branch;
      }

      var creds = {
        mode: setupState.mode,
        repo: repo,
        branch: branch,
        pat: pat,
        totpSecret: totpOn ? setupState.totpSecret : ''
      };

      var vault = await C.encryptVault(creds, pw);
      C.saveStoredVault(vault);
      session.activeVault = vault;
      session.vaultSource = 'local';

      if (setupState.mode === 'github') {
        submitBtn.textContent = 'Публикация vault.enc.json…';
        var vaultJson = JSON.stringify(vault, null, 2) + '\n';
        await C.githubPutFile(
          repo,
          branch,
          pat,
          'admin/vault.enc.json',
          C.utf8ToBase64(vaultJson),
          'Publish encrypted admin vault (AES-256-GCM + PBKDF2 600k)'
        );
        session.vaultSource = 'remote';
      }

      C.resetAuthFailures();

      // Очистить чувствительные поля формы
      $('setupPassword').type = 'password';
      $('setupPassword').value = '';
      $('setupPasswordConfirm').value = '';
      $('setupPat').value = '';
      $('setupOtpCode').value = '';

      await enterWorkspace(creds, pw);
      showToast(
        setupState.mode === 'github'
          ? 'Хранилище зашифровано и опубликовано в admin/vault.enc.json — вход работает с любого устройства!'
          : 'Локальное зашифрованное хранилище создано',
        'ok'
      );
    } catch (err) {
      errEl.textContent = err.message || 'Ошибка настройки';
      errEl.hidden = false;
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = 'Зашифровать и открыть панель';
    }
  });

  // ---------- LOGIN / UNLOCK FLOW ----------
  function updateLockoutUI() {
    var rem = C.getRemainingLockoutSec();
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

  function initLoginView() {
    var vault = session.activeVault || C.loadStoredVault();
    session.activeVault = vault;
    var hasTotp = vault ? vault.hasTotp !== false : true;
    var isRemote = session.vaultSource === 'remote';
    $('loginOtpField').hidden = !hasTotp;
    $('resetVaultFromLoginBtn').hidden = isRemote;
    $('remoteVaultNote').hidden = !isRemote;
    $('loginSubDesc').textContent = hasTotp
      ? 'Введите мастер-пароль и 6-значный код из приложения-аутентификатора.'
      : 'Введите мастер-пароль для расшифровки хранилища.';
    startLockoutTicker();
  }

  // Автоочистка пробелов и дефисов при вставке OTP-кода (например "123 456" -> "123456")
  function bindOtpSanitizer(el) {
    if (!el) return;
    el.addEventListener('input', function () {
      var clean = el.value.replace(/\D/g, '').slice(0, 6);
      if (el.value !== clean) el.value = clean;
    });
  }
  bindOtpSanitizer($('setupOtpCode'));
  bindOtpSanitizer($('loginOtp'));

  $('loginForm').addEventListener('submit', async function (e) {
    e.preventDefault();
    if (updateLockoutUI()) return;

    var errEl = $('loginError');
    errEl.hidden = true;
    var btn = $('loginSubmitBtn');
    var pw = $('loginPassword').value;
    var otp = $('loginOtp').value.replace(/\D/g, '');
    var vault = session.activeVault || C.loadStoredVault();

    if (!vault) {
      showView('setup');
      return;
    }

    btn.disabled = true;
    btn.textContent = 'Расшифровка…';

    try {
      var creds;
      try {
        creds = await C.decryptVault(vault, pw);
      } catch (decErr) {
        throw new Error('Неверный мастер-пароль. Проверьте раскладку клавиатуры, регистр и отсутствие лишних пробелов.');
      }

      if (creds.totpSecret) {
        if (!/^\d{6}$/.test(otp)) {
          throw new Error('Введите ровно 6 цифр из приложения-аутентификатора.');
        }
        var otpRes = await C.verifyTotp(creds.totpSecret, otp, { detailed: true });
        if (!otpRes.ok) {
          if (otpRes.reason === 'replay') {
            throw new Error('Этот OTP-код уже использовался — дождитесь нового кода (обновляется каждые 30 сек).');
          }
          throw new Error('Неверный 6-значный OTP-код. Проверьте, что выбран нужный ключ в аутентификаторе и синхронизировано время на телефоне.');
        }
      }

      C.resetAuthFailures();
      $('loginPassword').value = '';
      $('loginOtp').value = '';
      await enterWorkspace(creds, pw);
    } catch (err) {
      C.recordAuthFailure();
      errEl.textContent = err.message || 'Ошибка входа';
      errEl.hidden = false;
      startLockoutTicker();
    } finally {
      if (C.getRemainingLockoutSec() <= 0) {
        btn.disabled = false;
      }
      btn.textContent = 'Разблокировать';
    }
  });

  $('resetVaultFromLoginBtn').addEventListener('click', function () {
    if (!window.confirm('Удалить зашифрованное хранилище в этом браузере? Данные сайта на GitHub не пострадают — нужно будет настроить вход заново.')) {
      return;
    }
    C.clearStoredVault();
    refreshSetupTotp();
    setSetupMode('github');
    showView('setup');
    showToast('Локальное хранилище очищено');
  });

  // ---------- WORKSPACE INITIALIZATION ----------
  async function loadInitialData(creds) {
    // 1. Если подключён GitHub — сначала пробуем свежий data.json прямо из репозитория
    if (creds.mode === 'github' && creds.repo && creds.pat) {
      try {
        var ghFile = await C.githubGetFile(creds.repo, creds.branch, creds.pat, 'data.json');
        if (ghFile && ghFile.text) {
          return C.sanitizeSiteData(JSON.parse(ghFile.text));
        }
      } catch (e) {
        showToast('Не удалось прочитать data.json из GitHub, загружена локальная версия', 'err');
      }
    }
    // 2. Иначе пробуем ../data.json с того же хоста
    if (window.location.protocol !== 'file:') {
      try {
        var res = await fetch('../data.json', { cache: 'no-cache' });
        if (res.ok) {
          return C.sanitizeSiteData(await res.json());
        }
      } catch (e) {}
    }
    // 3. Фолбэк (для file://)
    return C.sanitizeSiteData(DEFAULT_DATA);
  }

  async function enterWorkspace(creds, masterPassword) {
    session.unlocked = true;
    session.creds = creds;
    session.masterPassword = masterPassword;
    session.pendingAvatarDataUrl = null;
    session.pendingAvatarBase64 = null;

    session.data = await loadInitialData(creds);
    setDirty(false);
    updateConnectionUI();
    populateAllEditors();
    showView('workspace');
    resetInactivityTimer();
    syncPreview();
  }

  function updateConnectionUI() {
    var creds = session.creds || {};
    var isGh = creds.mode === 'github' && Boolean(creds.repo && creds.pat);
    $('connStatusText').textContent = isGh ? ('GitHub: ' + creds.repo) : 'Локальный режим';
    $('connStatusDot').className = 'status-dot' + (isGh ? '' : ' status-dot--warn');
    $('publishBtn').textContent = isGh ? 'Опубликовать в GitHub' : 'Скачать data.json';
    $('secTotpStatus').textContent = creds.totpSecret ? 'Включено (TOTP 6 цифр)' : 'Отключено';
    $('secCloudVaultStatus').textContent = session.vaultSource === 'remote'
      ? 'Активно (vault.enc.json)'
      : (isGh ? 'Не опубликовано' : 'Только локально');
    $('syncVaultToGithubBtn').disabled = !isGh;
    $('syncVaultToGithubBtn').textContent = session.vaultSource === 'remote'
      ? 'Обновить vault.enc.json в GitHub'
      : 'Опубликовать vault.enc.json в GitHub';
    $('secRepo').value = creds.repo || '';
    $('secBranch').value = creds.branch || 'main';
    $('secPat').value = '';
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
      session.previewReady = true;
      syncPreview();
    }
  });

  $('previewFrame').addEventListener('load', function () {
    session.previewReady = true;
    syncPreview();
  });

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

  // Mobile Editor / Preview Switch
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

  // Tabs Navigation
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

  // Profile fields
  $('fieldName').addEventListener('input', function (e) { session.data.profile.name = e.target.value; onDataEdited(); });
  $('fieldSubtitle').addEventListener('input', function (e) { session.data.profile.subtitle = e.target.value; onDataEdited(); });
  $('fieldInitials').addEventListener('input', function (e) { session.data.profile.initials = e.target.value; onDataEdited(); });
  $('fieldTagMark').addEventListener('input', function (e) { session.data.profile.tagMark = e.target.value; onDataEdited(); });
  $('fieldBio').addEventListener('input', function (e) { session.data.profile.bio = e.target.value; onDataEdited(); });

  // Section titles & footer & SEO
  $('fieldProjectsLabel').addEventListener('input', function (e) { session.data.sections.projectsLabel = e.target.value; onDataEdited(); });
  $('fieldSocialsLabel').addEventListener('input', function (e) { session.data.sections.socialsLabel = e.target.value; onDataEdited(); });
  $('fieldContactsLabel').addEventListener('input', function (e) { session.data.sections.contactsLabel = e.target.value; onDataEdited(); });
  $('fieldFooterName').addEventListener('input', function (e) { session.data.footer.copyrightName = e.target.value; onDataEdited(); });
  $('fieldFooterDomain').addEventListener('input', function (e) { session.data.footer.domain = e.target.value; onDataEdited(); });
  $('fieldSeoTitle').addEventListener('input', function (e) { session.data.seo.title = e.target.value; onDataEdited(); });
  $('fieldSeoDesc').addEventListener('input', function (e) { session.data.seo.description = e.target.value; onDataEdited(); });

  // Appearance
  $('fieldDefaultTheme').addEventListener('change', function (e) { session.data.appearance.defaultTheme = e.target.value; onDataEdited(); });
  $('fieldAvatarShape').addEventListener('change', function (e) { session.data.appearance.avatarShape = e.target.value; onDataEdited(); });
  $('fieldShowPreloader').addEventListener('change', function (e) { session.data.appearance.showPreloader = e.target.checked; onDataEdited(); });

  function updateAccent(which, hex) {
    var clean = C.sanitizeHex(hex, null);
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

  // ---------- Avatar Upload (Canvas 512x512 JPEG — strips EXIF/GPS metadata!) ----------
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

        // Center-crop square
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
    var raw = C.cleanText(input.value, 40);
    if (!raw) return;
    if (session.data.profile.tags.length >= 24) {
      showToast('Максимум 24 тега', 'err');
      return;
    }
    var parts = raw.split(/\s+/);
    parts.forEach(function (part) {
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

  // ---------- Helper: Build Labeled Field & Select ----------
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
    inp.addEventListener('input', function () {
      opts.onInput(inp.value);
    });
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
    var bytes = C.base64ToBytes(base64);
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
    var cleanData = C.sanitizeSiteData(session.data);

    // Если загружен новый аватар — добавляем кэш-бастер к avatar.jpg чтобы браузеры сразу показали новое фото
    if (session.pendingAvatarBase64) {
      cleanData.profile.avatar = 'avatar.jpg?v=' + Math.floor(Date.now() / 1000);
    }

    var jsonText = JSON.stringify(cleanData, null, 2) + '\n';
    var creds = session.creds;

    if (creds.mode !== 'github' || !creds.repo || !creds.pat) {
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
        await C.githubPutFile(
          creds.repo,
          creds.branch,
          creds.pat,
          'avatar.jpg',
          session.pendingAvatarBase64,
          'Update avatar.jpg via admin panel'
        );
        session.pendingAvatarBase64 = null;
        session.pendingAvatarDataUrl = null;
        $('resetAvatarBtn').hidden = true;
      }

      await C.githubPutFile(
        creds.repo,
        creds.branch,
        creds.pat,
        'data.json',
        C.utf8ToBase64(jsonText),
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

  // ---------- SECURITY TAB ACTIONS ----------
  $('lockBtn').addEventListener('click', function () {
    lockSession('Панель заблокирована');
  });

  async function syncVaultToGithubIfEligible(vaultObj) {
    var creds = session.creds;
    if (!creds || creds.mode !== 'github' || !creds.repo || !creds.pat) return false;
    var vaultJson = JSON.stringify(vaultObj, null, 2) + '\n';
    await C.githubPutFile(
      creds.repo,
      creds.branch,
      creds.pat,
      'admin/vault.enc.json',
      C.utf8ToBase64(vaultJson),
      'Update encrypted admin vault (AES-256-GCM + PBKDF2 600k)'
    );
    session.activeVault = vaultObj;
    session.vaultSource = 'remote';
    updateConnectionUI();
    return true;
  }

  $('syncVaultToGithubBtn').addEventListener('click', async function () {
    var btn = $('syncVaultToGithubBtn');
    var pwEval = C.evaluatePassword(session.masterPassword);
    if (!pwEval.cloudSafe) {
      showToast('Сначала задайте мастер-пароль от 14 символов (3 типа символов) ниже в блоке «Смена мастер-пароля»', 'err');
      return;
    }
    btn.disabled = true;
    var prev = btn.textContent;
    btn.textContent = 'Публикация…';
    try {
      var vault = await C.encryptVault(session.creds, session.masterPassword);
      C.saveStoredVault(vault);
      await syncVaultToGithubIfEligible(vault);
      showToast('admin/vault.enc.json опубликован! Через ~30–60 сек вход заработает в инкогнито и на любом устройстве.', 'ok');
    } catch (err) {
      showToast(err.message || 'Не удалось опубликовать vault.enc.json', 'err');
    } finally {
      btn.disabled = false;
      updateConnectionUI();
    }
  });

  $('genNewPwBtn').addEventListener('click', function () {
    var generated = C.generateStrongPassword(20);
    $('secNewPw').type = 'text';
    $('secNewPw').value = generated;
    $('secNewPw2').value = generated;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(generated).then(function () {
        showToast('Сгенерирован и скопирован 20-символьный пароль — сохраните его!', 'ok');
      }).catch(function () {
        showToast('Сгенерирован 20-символьный пароль — сохраните его!', 'ok');
      });
    }
  });

  $('saveGithubCfgBtn').addEventListener('click', async function () {
    var btn = $('saveGithubCfgBtn');
    var repo = $('secRepo').value.trim();
    var branch = $('secBranch').value.trim() || 'main';
    var pat = $('secPat').value.trim() || session.creds.pat;

    if (!repo || !pat) {
      showToast('Укажите репозиторий и GitHub Fine-Grained Token', 'err');
      return;
    }

    btn.disabled = true;
    btn.textContent = 'Проверка…';
    try {
      var tested = await C.githubTestConnection(repo, branch, pat);
      session.creds.mode = 'github';
      session.creds.repo = tested.repo;
      session.creds.branch = tested.branch;
      session.creds.pat = pat;

      var vault = await C.encryptVault(session.creds, session.masterPassword);
      C.saveStoredVault(vault);
      session.activeVault = vault;

      var cloudUpdated = false;
      if (C.evaluatePassword(session.masterPassword).cloudSafe) {
        await syncVaultToGithubIfEligible(vault);
        cloudUpdated = true;
      }
      updateConnectionUI();
      showToast(
        cloudUpdated
          ? 'Подключение проверено, admin/vault.enc.json обновлён в GitHub'
          : 'Подключение сохранено локально. Задайте пароль от 14 символов, чтобы опубликовать vault.enc.json.',
        'ok'
      );
    } catch (err) {
      showToast(err.message || 'Ошибка подключения к GitHub', 'err');
    } finally {
      btn.disabled = false;
      btn.textContent = 'Проверить и сохранить';
    }
  });

  $('syncFromGithubBtn').addEventListener('click', async function () {
    var creds = session.creds;
    if (creds.mode !== 'github' || !creds.repo || !creds.pat) return;
    try {
      var f = await C.githubGetFile(creds.repo, creds.branch, creds.pat, 'data.json');
      if (!f || !f.text) throw new Error('Файл data.json ещё не существует в репозитории.');
      session.data = C.sanitizeSiteData(JSON.parse(f.text));
      populateAllEditors();
      setDirty(false);
      syncPreview();
      showToast('Актуальный data.json загружен из GitHub', 'ok');
    } catch (err) {
      showToast(err.message || 'Ошибка синхронизации', 'err');
    }
  });

  $('changePwBtn').addEventListener('click', async function () {
    var btn = $('changePwBtn');
    var pw1 = $('secNewPw').value;
    var pw2 = $('secNewPw2').value;
    var isGh = session.creds && session.creds.mode === 'github' && Boolean(session.creds.repo && session.creds.pat);
    if (isGh && !C.evaluatePassword(pw1).cloudSafe) {
      showToast('Для облачного vault.enc.json нужен пароль от 14 символов и 3 типа символов (A-z, 0-9, !@#)', 'err');
      return;
    }
    if (pw1.length < 10) {
      showToast('Новый пароль должен содержать минимум 10 символов', 'err');
      return;
    }
    if (pw1 !== pw2) {
      showToast('Пароли не совпадают', 'err');
      return;
    }
    btn.disabled = true;
    btn.textContent = 'Перешифровка…';
    try {
      var vault = await C.encryptVault(session.creds, pw1);
      C.saveStoredVault(vault);
      session.masterPassword = pw1;
      session.activeVault = vault;

      var synced = false;
      if (isGh) {
        await syncVaultToGithubIfEligible(vault);
        synced = true;
      }

      $('secNewPw').type = 'password';
      $('secNewPw').value = '';
      $('secNewPw2').value = '';
      showToast(
        synced
          ? 'Пароль обновлён (PBKDF2 600k) и синхронизирован в admin/vault.enc.json'
          : 'Мастер-пароль обновлён, локальное хранилище перешифровано',
        'ok'
      );
    } catch (err) {
      showToast(err.message || 'Не удалось сменить пароль', 'err');
    } finally {
      btn.disabled = false;
      btn.textContent = 'Перешифровать и синхронизировать';
    }
  });

  $('downloadDataBtn').addEventListener('click', function () {
    var clean = C.sanitizeSiteData(session.data);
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
        session.data = C.sanitizeSiteData(parsed);
        populateAllEditors();
        onDataEdited();
        showToast('Данные из data.json импортированы и проверены', 'ok');
      } catch (err) {
        showToast('Некорректный JSON-файл', 'err');
      }
    };
    reader.readAsText(file);
  });

  $('exportVaultBtn').addEventListener('click', function () {
    var vault = session.activeVault || C.loadStoredVault();
    if (!vault) {
      showToast('Хранилище не найдено', 'err');
      return;
    }
    triggerFileDownload('vault.enc.json', JSON.stringify(vault, null, 2) + '\n');
    showToast('Зашифрованное хранилище скачано', 'ok');
  });

  $('wipeVaultBtn').addEventListener('click', function () {
    if (!window.confirm('Удалить локальное хранилище из этого браузера?')) return;
    C.clearStoredVault();
    session.unlocked = false;
    session.masterPassword = null;
    session.creds = null;
    if (session.vaultSource === 'remote' && session.activeVault) {
      initLoginView();
      showView('login');
      showToast('Локальный кэш очищен. Активно облачное хранилище vault.enc.json.');
    } else {
      session.activeVault = null;
      session.vaultSource = 'none';
      refreshSetupTotp();
      setSetupMode('github');
      showView('setup');
      showToast('Локальное хранилище удалено');
    }
  });

  // ---------- BOOTSTRAP ----------
  (async function boot() {
    var remote = await C.fetchRemoteVault();
    var local = C.loadStoredVault();

    // Если есть оба хранилища — берём более свежее (например, пока GitHub Pages пересобирается после смены пароля)
    if (remote && local) {
      var rTime = Date.parse(remote.updatedAt || '') || 0;
      var lTime = Date.parse(local.updatedAt || '') || 0;
      if (lTime > rTime) {
        session.activeVault = local;
        session.vaultSource = 'local';
      } else {
        session.activeVault = remote;
        session.vaultSource = 'remote';
      }
      initLoginView();
      showView('login');
      return;
    }

    if (remote) {
      session.activeVault = remote;
      session.vaultSource = 'remote';
      initLoginView();
      showView('login');
      return;
    }

    if (local) {
      session.activeVault = local;
      session.vaultSource = 'local';
      initLoginView();
      showView('login');
      return;
    }

    // Первичная настройка
    session.activeVault = null;
    session.vaultSource = 'none';
    refreshSetupTotp();
    setSetupMode('github');
    showView('setup');
  })();
})();
