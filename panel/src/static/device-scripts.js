'use strict';

const scriptDesk = (() => {
  const SHARED_API = '/api/scripts/shared';
  let revision, latest, baseline = '', baselineSettings = '', saving = false, stopping = false, revisionEpoch = 0;
  let assignments = [], assignmentSignature = '';
  let logKey = '', logRun = '', logCursor = null, events = [], logEpoch = 0;
  let refreshRequest = null;

  const keyOf = ({ host_id, device_id }) => host_id + '/' + device_id;
  const source = () => $('script-source').value;
  const fields = { repeat_count: 'script-repeat', timeout: 'script-timeout', initial_delay: 'script-initial-delay',
    interval: 'script-interval', command_timeout: 'script-command-timeout' };
  const defaults = { repeat_count: 0, timeout: 0, initial_delay: 0, interval: 0, command_timeout: 0,
    verify_apk: false, android_user: null, package: null };
  function settings() {
    return { ...Object.fromEntries(Object.entries(fields).map(([key, id]) => [key, Number($(id).value)])),
      verify_apk: $('script-verify-apk').checked,
      android_user: $('script-user').value === '' ? null : Number($('script-user').value),
      package: $('script-package').value.trim() || null };
  }
  function setSettings(value) {
    const options = { ...defaults, ...value };
    Object.entries(fields).forEach(([key, id]) => { $(id).value = options[key]; });
    $('script-verify-apk').checked = options.verify_apk;
    $('script-user').value = options.android_user ?? '';
    $('script-package').value = options.package ?? '';
    baselineSettings = JSON.stringify(settings());
  }
  const dirty = () => source() !== baseline || JSON.stringify(settings()) !== baselineSettings;
  const version = (record) => record?.version ?? 0;
  const conflicted = () => version(revision) !== version(latest);
  const currentSession = (generation) => state.authenticated && state.sessionGeneration === generation;

  function deviceLabel(key) {
    const [host, device] = key.split('/');
    const entry = deviceBy(key);
    return (entry?.host.name || hostBy(host)?.hostname || 'سرور ' + host) + ' · ' +
      (entry?.device.name || 'phone-' + device);
  }

  function syncEditor() {
    const ready = revision !== undefined;
    const status = !ready ? 'در حال دریافت نسخه'
      : latest ? 'نسخهٔ ' + numbers.format(latest.version) + ' · ' + (latest.enabled ? 'فعال' : 'متوقف')
      : 'هنوز نسخه‌ای ذخیره نشده است.';
    const label = status + (dirty() ? ' · تغییرات ذخیره‌نشده' : '');
    if ($('script-version-status').textContent !== label) $('script-version-status').textContent = label;
    $('script-source').disabled = !ready || saving;
    $('script-save').disabled = !ready || saving || stopping || conflicted() || !source().trim();
    $('script-download').disabled = !source().trim();
    $('script-reload').hidden = !conflicted();
    $('script-reload').disabled = saving || stopping;
    $('script-stop').hidden = !latest?.enabled;
    $('script-stop').disabled = saving || stopping;
    $('script-run').disabled = !latest || saving || stopping || dirty() || conflicted();
    $('script-template').disabled = !ready || saving || stopping;
    [...Object.values(fields), 'script-user', 'script-package', 'script-verify-apk'].forEach((id) => {
      $(id).disabled = !ready || saving || stopping;
    });
  }

  function setEditor(record, draft = '') {
    revision = latest = record;
    baseline = record?.source ?? draft;
    $('script-source').value = baseline;
    setSettings(record?.settings);
    syncEditor();
  }

  async function readShared(generation) {
    const epoch = revisionEpoch;
    const response = await api(SHARED_API);
    if (!currentSession(generation) || epoch !== revisionEpoch) return;
    const record = response.shared;
    if (revision === undefined && !record) {
      let template = '';
      try {
        const response = await fetch('/static/shared-app-script.py', { credentials: 'same-origin', cache: 'no-store' });
        if (response.ok) template = await response.text();
      } catch {
        // A blank draft is still available if the example could not load.
      }
      if (!currentSession(generation) || epoch !== revisionEpoch) return;
      setEditor(null, template);
      return;
    }
    if (revision === undefined) { setEditor(record); return; }
    latest = record;
    if (!dirty() && (revision?.source !== record?.source || JSON.stringify(record?.settings) !== JSON.stringify(revision?.settings))) {
      setEditor(record);
    } else {
      if (!dirty() || !conflicted()) revision = record;
      syncEditor();
    }
  }

  async function save(event) {
    event.preventDefault();
    if ($('script-save').disabled) return;
    const draft = source();
    const generation = state.sessionGeneration;
    revisionEpoch++;
    saving = true;
    errorAt('script-editor-error');
    syncEditor();
    try {
      const response = await api(SHARED_API, { method: 'PUT', body: { source: draft, settings: settings(), base_version: version(revision) } });
      if (!currentSession(generation)) return;
      setEditor(response.shared);
      say('نسخهٔ ' + numbers.format(revision.version) + ' ذخیره شد و برای اعمال ثبت شد.');
      if (response.refresh_error) errorAt('script-editor-error',
        'نسخه ذخیره شد. بررسی دستگاه‌های فعلی با خطا روبه‌رو شد و نسخه در تازه‌سازی بعدی اعمال می‌شود.');
    } catch (error) {
      if (currentSession(generation)) errorAt('script-editor-error', error.message);
    } finally {
      if (currentSession(generation)) {
        saving = false;
        syncEditor();
        void refresh();
      }
    }
  }

  async function rerun(target) {
    if (!latest || saving || stopping || dirty()) return;
    const generation = state.sessionGeneration;
    saving = true;
    syncEditor();
    errorAt('script-editor-error');
    try {
      const body = { restart_android: true, base_version: version(latest), ...(target ? { targets: [target] } : { all: true }) };
      const response = await api(SHARED_API + '/run', { method: 'POST', body });
      if (!currentSession(generation)) return;
      if (response.shared) latest = revision = response.shared;
      say(response.affected_count
        ? numbers.format(response.affected_count) + ' دستگاه در صف راه‌اندازی دوبارهٔ اندروید قرار گرفت. وضعیت مجوز را کنار هر دستگاه ببینید.'
        : 'درخواست تازه ثبت نشد. صف فعلی، وضعیت دستگاه و تخصیص برنامه را بررسی کنید.');
    } catch (error) {
      if (currentSession(generation)) errorAt('script-editor-error', error.message);
    } finally {
      if (currentSession(generation)) { saving = false; syncEditor(); void refresh(); }
    }
  }

  async function loadTemplate() {
    if (dirty() && !await confirmAction('بارگذاری قالب SDK؟', 'کد ویرایشگر با قالب جدید جایگزین می‌شود؛ نسخهٔ ذخیره‌شده باقی می‌ماند.', 'بارگذاری قالب')) return;
    const response = await fetch('/static/shared-app-script.py', { credentials: 'same-origin', cache: 'no-store' });
    if (!response.ok) { errorAt('script-editor-error', 'قالب دریافت نشد.'); return; }
    $('script-source').value = await response.text();
    syncEditor();
  }

  async function stop() {
    if (!latest?.enabled || saving || stopping) return;
    const generation = state.sessionGeneration;
    revisionEpoch++;
    stopping = true;
    errorAt('script-editor-error');
    syncEditor();
    try {
      const response = await api(SHARED_API + '/stop', { method: 'POST', body: { base_version: version(latest) } });
      if (!currentSession(generation)) return;
      latest = response.shared;
      if (!conflicted()) revision = latest;
      say('توقف اسکریپت مشترک ثبت شد.');
    } catch (error) {
      if (currentSession(generation)) errorAt('script-editor-error', error.message);
    } finally {
      if (currentSession(generation)) {
        stopping = false;
        syncEditor();
        void refresh();
      }
    }
  }

  async function reloadEditor() {
    const generation = state.sessionGeneration;
    if (dirty() && !await confirmAction('بارگذاری نسخهٔ سرور؟', 'ویرایش فعلی ذخیره نشده است.', 'بارگذاری نسخه')) return;
    if (!currentSession(generation) || saving || stopping) return;
    setEditor(latest);
    errorAt('script-editor-error');
  }

  function download() {
    if (!source().trim()) return;
    const url = URL.createObjectURL(new Blob([source()], { type: 'text/plain;charset=utf-8' }));
    const link = document.createElement('a');
    link.href = url;
    link.download = revision && !dirty() ? 'shared-device-script-v' + revision.version + '.py' : 'shared-device-script.py';
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  // Only describe the latest visible event for this run. Keep server detail,
  // state badges and run controls unchanged. Never render event text as HTML.
  function preferenceHints(assignments, events) {
    const fields = ['host_id', 'device_id', 'script_id', 'version', 'iteration'];
    function runKey(row) {
      if (typeof row?.run_id !== 'string' || !row.run_id || fields.some((field) =>
        !Number.isSafeInteger(row[field]) || row[field] < (field === 'iteration' ? 0 : 1))) return null;
      return JSON.stringify([row.run_id, ...fields.map((field) => row[field])]);
    }
    const latest = new Map();
    for (const event of events) {
      const key = runKey(event);
      if (!key || !Number.isSafeInteger(event.id) || event.id < 1) continue;
      const previous = latest.get(key);
      if (!previous || previous.id < event.id) latest.set(key, event);
    }
    return assignments.map((row) => {
      if (row?.state !== 'waiting' || row.detail) return '';
      const event = latest.get(runKey(row));
      if (event?.level !== 'warning') return '';
      switch (event.message) {
        case 'Official regeneration pending: ui_preferences_baseline_binding_or_digest_changed':
          return 'نسخهٔ پشتیبان تنظیمات رابط کاربری با مشخصات دستگاه یا محتوای ثبت‌شده مطابقت ندارد.';
        case 'Official regeneration pending: ui_preferences_native_baseline_binding_or_digest_changed':
          return 'اعتبار نسخهٔ پشتیبان تنظیمات منطقه تأیید نشد.';
        case 'Official regeneration pending: profile_native_display_geometry_pending':
          return 'ابعاد نمایشگر هنوز تأیید نشده است.';
        default:
          return '';
      }
    });
  }

  function androidRouteNote(net) {
    const routes = { routed: 'مسیر پیش‌فرض دارد', blocked: 'در تونل مسدود است',
      missing: 'مسیر پیش‌فرض ندارد', unknown: 'نامشخص' };
    const grant = { allow: 'مجاز', deny: 'رد شده', ignore: 'غیرفعال', default: 'پیش‌فرض', unknown: 'نامشخص' };
    const clock = new Date(net.observed * 1000).toISOString().slice(11, 19);
    const validation = net.validated ? 'اعتبارسنجی اندروید ثبت شد' : 'اعتبارسنجی اندروید ثبت نشد';
    return ['نمونهٔ ' + clock + ' UTC', 'مجوز VPN ' + grant[net.permission],
            'IPv4 ' + routes[net.v4], 'IPv6 ' + routes[net.v6], validation].join(' · ');
  }

  function renderAssignments() {
    const hints = preferenceHints(assignments, events);
    const signature = JSON.stringify([assignments, hints]);
    if (assignmentSignature === signature) return;
    assignmentSignature = signature;
    $('script-assignment-count').textContent = numbers.format(assignments.length) + ' دستگاه';
    const rows = assignments.map((assignment, index) => {
      const row = make('div', 'apk-row');
      const meta = make('div', 'apk-meta');
      const key = keyOf(assignment);
      meta.append(make('strong', 'apk-name', deviceLabel(key)),
                  make('span', 'field-hint', 'نسخهٔ ' + numbers.format(assignment.version)));
      const app = assignment.package_name || assignment.assigned_apk?.name;
      if (app) meta.append(make('bdi', 'field-hint', app));
      if (assignment.detail) meta.append(make('small', 'field-hint', assignment.detail));
      if (assignment.android_vpn) {
        meta.append(make('small', 'field-hint', androidRouteNote(assignment.android_vpn)));
      }
      if (hints[index]) meta.append(make('small', 'field-hint', hints[index]));
      const tools = make('div', 'inline-actions');
      const logs = make('button', 'button secondary compact', 'لاگ این اجرا');
      logs.type = 'button';
      logs.dataset.logs = key;
      logs.dataset.runId = assignment.run_id;
      const run = make('button', 'button secondary compact', 'راه‌اندازی و اجرا');
      run.type = 'button'; run.dataset.rerun = key;
      run.disabled = !['completed', 'failed', 'stopped'].includes(assignment.state) || saving || stopping || dirty();
      tools.append(badge(assignment.state, 'job'), logs, run);
      row.append(meta, tools);
      return row;
    });
    $('script-assignments').replaceChildren(...rows);
    if (!rows.length) $('script-assignments').append(make('p', 'empty-line', 'هنوز اجرایی ثبت نشده است.'));
    renderLogOptions();
  }

  function renderLogOptions() {
    const keys = new Set([...allDevices().map(({ key }) => key), ...assignments.map(keyOf)]);
    if (logKey) keys.add(logKey);
    const filter = $('script-log-filter');
    const entries = [['', 'همهٔ دستگاه‌ها'], ...Array.from(keys, (key) => [key, deviceLabel(key)])];
    const previous = Array.from(filter.options, (option) => [option.value, option.text]);
    if (JSON.stringify(previous) !== JSON.stringify(entries)) {
      filter.replaceChildren(...entries.map(([key, label]) => new Option(label, key)));
    }
    filter.value = logKey;
    $('script-log-device').hidden = !logRun;
  }

  function selectLog(key, run = '') {
    logKey = key;
    logRun = run;
    logCursor = null;
    events = [];
    logEpoch++;
    $('script-output').textContent = '';
    renderAssignments();
    renderLogOptions();
    void refresh();
  }

  function target(keys) {
    selectLog(keys.length === 1 ? keys[0] : '');
    setView('scripts');
    $('script-log-filter').focus();
  }

  function renderLogs() {
    const output = $('script-output');
    const atEnd = output.scrollHeight - output.scrollTop - output.clientHeight < 32;
    output.textContent = events.map((item) => (
      item.time + '  [' + keyOf(item) + ']  [v' + item.version + ']  ' + item.level + '  ' + item.message
    )).join('\n');
    if (atEnd) output.scrollTop = output.scrollHeight;
  }

  async function refreshRuns(generation) {
    const scriptId = latest?.script_id;
    if (!scriptId) return;
    const epoch = logEpoch;
    const limit = logCursor === null && !logKey && !logRun ? 500 : 150;
    const query = new URLSearchParams({ script_id: scriptId, limit });
    if (logKey) {
      const [host, device] = logKey.split('/');
      query.set('host_id', host);
      query.set('device_id', device);
    }
    if (logRun) query.set('run_id', logRun);
    if (logCursor !== null) query.set('after', logCursor);
    const [status, logs] = await Promise.all([
      api('/api/scripts/assignments?script_id=' + encodeURIComponent(scriptId)),
      api('/api/scripts/logs?' + query),
    ]);
    if (!currentSession(generation) || latest?.script_id !== scriptId) return;
    assignments = status.assignments.filter((item) => item.script_id === scriptId);
    if (epoch !== logEpoch) { renderAssignments(); return; }
    events = events.concat(logs.events.filter((item) => item.script_id === scriptId)).slice(-500);
    renderAssignments();
    if (logs.events.length) renderLogs();
    logCursor = logs.cursor;
  }

  async function refresh() {
    if (refreshRequest || !state.authenticated || state.view !== 'scripts') return;
    const request = {};
    refreshRequest = request;
    const generation = state.sessionGeneration;
    const epoch = logEpoch;
    try {
      if (!saving && !stopping) await readShared(generation);
      if (!currentSession(generation)) return;
      await refreshRuns(generation);
      if (currentSession(generation)) errorAt('scripts-load-error');
    } catch (error) {
      if (currentSession(generation)) errorAt('scripts-load-error', error.message);
    } finally {
      if (refreshRequest === request) {
        refreshRequest = null;
        if (epoch !== logEpoch) void refresh();
      }
    }
  }

  function inventory() {
    renderLogOptions();
    assignmentSignature = '';
    renderAssignments();
  }

  function reset() {
    revision = latest = undefined;
    baseline = '';
    setSettings(defaults);
    saving = stopping = false;
    revisionEpoch++;
    assignments = [];
    refreshRequest = null;
    $('script-source').value = '';
    errorAt('scripts-load-error');
    errorAt('script-editor-error');
    selectLog('');
    inventory();
    syncEditor();
  }

  function bind() {
    $('script-editor').addEventListener('submit', save);
    $('script-source').addEventListener('input', syncEditor);
    $('script-reload').addEventListener('click', reloadEditor);
    $('script-download').addEventListener('click', download);
    $('script-stop').addEventListener('click', stop);
    $('script-run').textContent = 'راه‌اندازی دوبارهٔ اندروید و اجرای اسکریپت روی همه';
    $('script-run').addEventListener('click', () => rerun());
    $('script-template').addEventListener('click', () => { void loadTemplate().catch((error) => errorAt('script-editor-error', error.message)); });
    [...Object.values(fields), 'script-user', 'script-package', 'script-verify-apk'].forEach((id) => $(id).addEventListener('input', () => {
      syncEditor(); assignmentSignature = ''; renderAssignments();
    }));
    $('script-log-filter').addEventListener('change', (event) => selectLog(event.target.value));
    $('script-log-device').addEventListener('click', () => selectLog(logKey));
    $('script-assignments').addEventListener('click', (event) => {
      const run = event.target.closest('[data-rerun]');
      if (run) { const [host, device] = run.dataset.rerun.split('/').map(Number); void rerun({ host_id: host, device_ids: [device] }); return; }
      const logs = event.target.closest('[data-logs]');
      if (!logs) return;
      selectLog(logs.dataset.logs, logs.dataset.runId);
      $('script-log-filter').focus();
    });
  }

  return { bind, inventory, refresh, reset, target };
})();
