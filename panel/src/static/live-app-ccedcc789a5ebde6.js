'use strict';

const $ = (id) => document.getElementById(id);
const numbers = new Intl.NumberFormat('fa-IR');
const stamp = new Intl.DateTimeFormat('fa-IR', { dateStyle: 'short', timeStyle: 'medium', timeZone: 'UTC' });
const views = {
  hosts: ['سرورها', 'سرورهای ثبت‌شده و وضعیت نصب Xenoid'],
  devices: ['دستگاه‌ها', 'وضعیت Android، تصویر و دسترسی به هر دستگاه'],
  live: ['نمای زندهٔ همه دستگاه‌ها', 'تصویر سبک همهٔ دستگاه‌ها با فاصلهٔ ۱۰ ثانیه برای هر دستگاه'],
  scripts: ['اسکریپت دستگاه‌ها', 'کنترل اسکریپت، ADB و پنجره‌های هر دستگاه'],
  profiles: ['پروفایل دستگاه‌ها', 'JSON اصلی Xenoid و انتخاب تغییرات تصادفی پس از Regenerate'],
  proxy: ['پروکسی', 'تنظیم و بررسی پروکسی دستگاه‌ها با فرمان رسمی Xenoid'],
  apks: ['برنامه‌ها', 'آپلود APK، نصب و حذف برنامه از دستگاه‌ها'],
  commands: ['دستورها', 'اجرای فرمان برای یک دستگاه، یک سرور یا کل ناوگان'],
  jobs: ['اجرای دستورها', 'پیشرفت عملیات و خروجی ثبت‌شدهٔ SSH'],
};
const actions = {
  check: 'بررسی سرور', install: 'نصب و آماده‌سازی', list: 'فهرست دستگاه‌ها',
  create: 'ساخت دستگاه', delete: 'حذف دستگاه', start: 'روشن‌کردن', stop: 'توقف دستگاه',
  command: 'دستور Xenoid', ssh_loop: 'فهرست دستورهای SSH', register: 'ثبت سرور',
  proxy_set: 'تنظیم پروکسی', proxy_on: 'فعال‌کردن پروکسی', proxy_off: 'غیرفعال‌کردن پروکسی',
  proxy_status: 'وضعیت پروکسی', apk_install: 'نصب برنامهٔ Android', apk_uninstall: 'حذف برنامهٔ Android', chrome_baseline: 'آماده‌سازی Chrome پایه',
  qa_resources: 'اعمال تنظیمات منابع دستگاه‌ها',
  qa_graphics: 'اعمال نام گزارش‌شدهٔ رندرر',
  proxy_routing: 'اعمال استثناهای دامنهٔ پروکسی',
};
const statuses = {
  ready: ['آماده', 'good'], installed: ['نصب‌شده', 'good'], online: ['در دسترس', 'good'],
  running: ['روشن', 'good'], stopped: ['متوقف', 'idle'], offline: ['قطع', 'bad'],
  stopping: ['در حال توقف', 'warn'], waiting: ['در انتظار', 'busy'],
  reachable: ['در دسترس', 'good'], not_installed: ['نصب نشده', 'warn'], uninstalled: ['نصب نشده', 'warn'],
  checking: ['در حال بررسی', 'busy'], installing: ['در حال نصب', 'busy'],
  awaiting_result: ['منتظر نتیجه', 'busy'],
  pending: ['در صف بررسی', 'busy'],
  queued: ['در صف', 'busy'], succeeded: ['موفق', 'good'], completed: ['کامل', 'good'],
  failed: ['خطا', 'bad'], error: ['خطا', 'bad'], cancelled: ['لغو در پنل', 'idle'],
  canceling: ['در حال لغو پیگیری', 'warn'], cancelling: ['در حال لغو پیگیری', 'warn'],
  unreachable: ['در دسترس نیست', 'bad'], unknown: ['نامشخص', 'idle'],
};
const deviceActions = new Set(['run', 'create', 'delete', 'start', 'stop']);
const activeJobStates = new Set(['queued', 'running', 'canceling', 'cancelling']);
const FRAME_HOSTS_IN_PARALLEL = 4;
const state = {
  authenticated: false, csrf: '', sessionGeneration: 0,
  view: 'hosts', hosts: [], jobs: [], loops: [], apks: [], apkRequest: 0, apkUninstall: null, apkUpload: null,
  autoInstallChrome: null, chromeSettingRequest: 0, chromeSettingSaving: false,
  qaResources: null, qaResourceRequest: 0, qaResourceSaving: false, qaResourceDirty: false,
  qaGraphics: null, qaGraphicsRequest: 0, qaGraphicsSaving: false, qaGraphicsDirty: false,
  proxyRouting: null, proxyRoutingRequest: 0, proxyRoutingSaving: false, proxyRoutingDirty: false,
  proxyDefault: null, proxyDefaultInitialized: false, proxyFormDirty: false,
  selectedHosts: new Set(), selectedDevices: new Set(), selectedJobId: null,
  commandTargets: new Set(), explicitDevices: [], allCommandHosts: false,
  hostSignature: '', jobSignature: '', loopSignature: '', pollTimer: null,
  refreshController: null, jobRequest: 0, screen: null,
  editingHost: null, hostFormGeneration: 0,
};

const liveGrid = XenoidLiveGrid.mount({
  container: $('live-grid'), toggle: $('live-toggle'), status: $('live-status'), empty: $('live-empty'),
  make, formatTime: (value) => `${dateText(value)} UTC`,
  capture: (group, { signal }) => api(`/api/hosts/${encodeURIComponent(group.hostKey)}/live-preview?${new URLSearchParams({ device_ids: group.entries.map((entry) => entry.device.id).join(',') })}`, { signal }),
  describe: ({ host, device, key }) => ({ key, hostKey: String(host.id), enabled: isRunning(device),
    identity: [host.hostname, device.container_id, device.instance_id, device.resource_tag].join('|'),
    name: device.name || `phone-${device.id}`, hostName: host.name || host.hostname }),
});

function make(tag, className, text) {
  const result = document.createElement(tag);
  if (className) result.className = className;
  if (text !== undefined && text !== null) result.textContent = text;
  return result;
}

function button(text, action, className = 'secondary compact', extra = {}) {
  const result = make('button', `button ${className}`, text);
  result.type = 'button';
  result.dataset.action = action;
  Object.assign(result.dataset, extra);
  return result;
}

function bdi(value, className = 'mono') {
  const element = make('bdi', className, value ?? '—');
  element.dir = 'ltr';
  return element;
}

function dateText(value) {
  if (!value) return '—';
  const time = typeof value === 'number' && value < 1e12 ? value * 1000 : value;
  const date = new Date(time);
  return Number.isNaN(date.valueOf()) ? String(value) : stamp.format(date);
}

function errorAt(id, message = '') {
  const target = $(id);
  target.textContent = message;
  target.hidden = !message;
}

function say(message, error = false) {
  const item = make('div', error ? 'toast error' : 'toast', message);
  $('toast-region').append(item);
  window.setTimeout(() => item.remove(), error ? 8000 : 4500);
}

function busy(control, pendingLabel) {
  const original = control.textContent;
  control.disabled = true;
  control.textContent = pendingLabel;
  return () => {
    control.disabled = false;
    control.textContent = original;
  };
}

async function api(url, { method = 'GET', body, signal, image = false } = {}) {
  const headers = new Headers({ Accept: image ? 'image/png' : 'application/json' });
  if (state.csrf && method !== 'GET') headers.set('X-CSRF-Token', state.csrf);
  const multipart = body instanceof FormData;
  if (body !== undefined && !multipart) headers.set('Content-Type', 'application/json');
  const response = await fetch(url, {
    method, headers, signal, body: multipart || body === undefined ? body : JSON.stringify(body),
    credentials: 'same-origin', cache: 'no-store',
  });
  if (response.ok && image) {
    if (!(response.headers.get('content-type') || '').startsWith('image/png')) throw new Error('پاسخ تصویر PNG نبود.');
    return response.blob();
  }
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    if (response.status === 401 && state.authenticated) showSession({ authenticated: false });
    const fallback = response.status === 401 ? 'نام کاربری یا رمز درست نیست.' : response.status === 403 ? 'این نشست مجاز نیست. صفحه را دوباره باز کن.' : `پاسخ ناموفق پنل (${response.status})`;
    throw new Error(typeof data.error === 'string' ? data.error : fallback);
  }
  return data;
}

function showSession(session) {
  state.sessionGeneration += 1;
  state.apkUpload?.abort();
  $('apk-transfer').hidden = true;
  state.authenticated = !!session.authenticated;
  state.csrf = session.csrf || '';
  $('loading-view').hidden = true;
  $('login-view').hidden = state.authenticated;
  $('dashboard').hidden = !state.authenticated;
  if (state.authenticated) {
    $('logout').title = session.username || 'خروج از حساب';
    $('login-form').reset();
    errorAt('login-error');
    setView(location.hash.slice(1) || 'hosts');
    schedulePoll(0);
    return;
  }
  clearTimeout(state.pollTimer);
  state.refreshController?.abort();
  state.refreshController = null;
  if (state.apkUninstall) {
    state.apkUninstall.closed = true;
    state.apkUninstall.controller?.abort();
    state.apkUninstall = null;
  }
  for (const dialog of document.querySelectorAll('dialog[open]')) dialog.close();
  stopScreens();
  liveGrid.reset();
  state.hosts = [];
  state.jobs = [];
  state.loops = [];
  state.apks = [];
  scriptDesk.reset();
  profileDesk.reset();
  state.apkRequest += 1;
  state.autoInstallChrome = null;
  state.chromeSettingRequest += 1;
  state.chromeSettingSaving = false;
  state.qaResources = null;
  state.qaResourceRequest += 1;
  state.qaResourceSaving = false;
  state.qaResourceDirty = false;
  state.qaGraphics = null;
  state.qaGraphicsRequest += 1;
  state.qaGraphicsSaving = false;
  state.qaGraphicsDirty = false;
  $('qa-graphics-label').value = 'Mali-G78';
  errorAt('qa-graphics-error');
  renderQaGraphics();
  state.proxyRouting = null;
  state.proxyRoutingRequest += 1;
  state.proxyRoutingSaving = false;
  state.proxyRoutingDirty = false;
  state.proxyDefault = null;
  state.proxyDefaultInitialized = false;
  state.proxyFormDirty = false;
  $('proxy-routing-rows').replaceChildren();
  errorAt('proxy-routing-error');
  renderProxyRouting();
  state.hostSignature = state.jobSignature = state.loopSignature = '';
  state.selectedHosts.clear();
  state.selectedDevices.clear();
  state.commandTargets.clear();
  state.explicitDevices = [];
  state.allCommandHosts = false;
  state.selectedJobId = null;
  state.jobRequest += 1;
  $('job-host-results').hidden = true;
  $('job-host-results-list').replaceChildren();
  state.editingHost = null;
  state.hostFormGeneration += 1;
  $('host-form').reset();
  clearHostSecrets();
  $('command-form').reset();
  $('proxy-form').reset();
  $('proxy-default-hint').textContent = 'در حال دریافت مشخصات پیش‌فرض…';
  $('apk-form').reset();
  $('apk-selection-mode').value = 'percent';
  $('apk-native-only').checked = false;
  errorAt('proxy-error');
  errorAt('apk-list-error');
  errorAt('apk-upload-error');
  errorAt('chrome-setting-error');
  renderChromeSetting('در حال دریافت…');
  renderApks();
  $('job-output').textContent = '';
  $('host-detail-content').replaceChildren();
  renderHosts();
  renderDeviceFilter();
  renderDevices();
  renderCommandTargets();
  renderLoops();
  renderJobs();
  $('toast-region').replaceChildren();
  $('login-user').focus();
}

function progressConnection(online) {
  $('connection-dot').className = `dot ${online ? 'good' : 'bad'}`;
  $('connection-label').textContent = online ? 'پنل در دسترس است' : 'ارتباط با پنل قطع است';
}

function setView(name) {
  const selected = Object.hasOwn(views, name) ? name : 'hosts';
  state.view = selected;
  liveGrid.show(state.authenticated && selected === 'live');
  for (const id of Object.keys(views)) $('view-' + id).hidden = id !== selected;
  for (const control of document.querySelectorAll('.nav [data-view]')) {
    if (control.dataset.view === selected) control.setAttribute('aria-current', 'page');
    else control.removeAttribute('aria-current');
  }
  $('page-title').textContent = views[selected][0];
  $('page-note').textContent = views[selected][1];
  $('breadcrumb').querySelector('strong').textContent = views[selected][0];
  if (location.hash !== '#' + selected) history.replaceState(null, '', '#' + selected);
  if (selected === 'commands') {
    renderCommandTargets();
    syncCommandForm();
    refreshLoops().catch((err) => state.authenticated && say(err.message, true));
  }
  if (selected === 'apks') {
    renderFleetScope();
    refreshChromeSetting();
    refreshApks();
  }
  if (selected === 'proxy') refreshProxyRouting();
  if (selected === 'profiles') { profileDesk.refresh(); refreshQaGraphics(); }
  if (selected === 'scripts') {
    scriptDesk.inventory();
    scriptDesk.refresh();
  }
  if (selected === 'jobs') {
    renderJobs();
    if (!state.selectedJobId && state.jobs.length) openJob(state.jobs[0].id, false);
  }
}

function hostBy(id) {
  return state.hosts.find((host) => String(host.id) === String(id));
}

function allDevices() {
  return state.hosts.flatMap((host) => host.devices.map((device) => ({ host, device, key: `${host.id}/${device.id}` })));
}

function deviceBy(key) {
  return allDevices().find((entry) => entry.key === key);
}

function normalHost(item) {
  return { ...item, id: String(item.id), devices: Array.isArray(item.devices) ? item.devices.map((device) => ({ ...device, id: String(device.id) })) : [] };
}

function hostStatus(host) {
  return host.state || (host.installed ? 'installed' : 'unknown');
}

function hostAuthLabel(host) {
  return host.auth_method === 'private_key' ? 'کلید خصوصی' : host.auth_method === 'password' ? 'رمز عبور' : 'نامشخص';
}

function deviceStatus(device) {
  if (typeof device.status === 'string') return device.status;
  if (typeof device.state === 'string') return device.state;
  if (device.running === true) return 'running';
  if (device.running === false) return 'stopped';
  return 'unknown';
}

function isRunning(device) {
  return ['running', 'online', 'ready'].includes(deviceStatus(device));
}

function badge(status, context = '') {
  const [label, kind] = statuses[status] || [status || statuses.unknown[0], 'idle'];
  const displayed = status === 'running' && context === 'job' ? ['در حال اجرا', 'busy'] : [label, kind];
  const output = make('span', `state-badge ${displayed[1]}`);
  output.append(make('span', `dot ${displayed[1]}`), document.createTextNode(displayed[0]));
  return output;
}

function renderMetrics() {
  const devices = allDevices();
  const ready = state.hosts.filter((host) => host.installed && !['offline', 'unreachable', 'error', 'failed'].includes(hostStatus(host))).length;
  const running = devices.filter(({ device }) => isRunning(device)).length;
  const activeJobs = state.jobs.filter((job) => activeJobStates.has(job.status)).length;
  $('metric-hosts').textContent = numbers.format(state.hosts.length);
  $('metric-ready').textContent = numbers.format(ready);
  $('metric-devices').textContent = numbers.format(running);
  $('metric-jobs').textContent = numbers.format(activeJobs);
  $('nav-host-count').textContent = state.hosts.length ? numbers.format(state.hosts.length) : '';
  $('nav-device-count').textContent = devices.length ? numbers.format(devices.length) : '';
  $('nav-job-count').textContent = activeJobs ? numbers.format(activeJobs) : '';
}

function checkedCell(checked, value, type, label) {
  const cell = make('td', 'check-cell');
  const checkbox = make('input');
  checkbox.type = 'checkbox';
  checkbox.checked = checked;
  checkbox.value = value;
  checkbox.dataset.select = type;
  checkbox.setAttribute('aria-label', label);
  cell.append(checkbox);
  return cell;
}

function column(value) {
  const cell = make('td');
  cell.append(value instanceof Node ? value : document.createTextNode(value ?? '—'));
  return cell;
}

function compressedNames(ids) {
  const names = ids.map((id) => hostBy(id)?.name || hostBy(id)?.hostname || id);
  const visible = names.slice(0, 3).join('، ');
  return names.length > 3 ? `${visible} و ${numbers.format(names.length - 3)} سرور دیگر` : visible;
}

function matchingHosts() {
  const keyword = $('host-search').value.trim().toLowerCase();
  return state.hosts.filter((host) => `${host.name} ${host.hostname} ${host.username}`.toLowerCase().includes(keyword));
}

function matchingDevices() {
  const filter = $('device-host-filter').value;
  return allDevices().filter(({ host }) => !filter || host.id === filter);
}

function updateSelectAll(control, keys, selected) {
  const count = keys.filter((key) => selected.has(key)).length;
  control.checked = keys.length > 0 && count === keys.length;
  control.indeterminate = count > 0 && count < keys.length;
  control.disabled = keys.length === 0;
}

function hostTableRow(host) {
  const name = host.name || host.hostname;
  const selected = state.selectedHosts.has(host.id);
  const row = make('tr', selected ? 'selected' : '');
  const nameButton = button(name, 'host-detail', 'plain cell-name compact', { host: host.id });
  nameButton.classList.add('host-name');
  const ssh = make('div');
  ssh.append(bdi(`${host.username}@${host.hostname}:${host.port}`));
  if (host.auth_method) ssh.append(make('span', 'cell-foot', hostAuthLabel(host)));
  const running = host.devices.filter(isRunning).length;
  const deviceCell = make('td');
  const deviceButton = button(`${numbers.format(running)} / ${numbers.format(host.devices.length)} روشن`, 'show-host-devices', 'plain compact', { host: host.id });
  deviceCell.append(deviceButton);
  const controls = make('div', 'inline-actions');
  controls.append(
    button('بررسی', 'check-host', 'secondary compact', { host: host.id }),
    button('فرمان', 'command-host', 'plain compact', { host: host.id }),
  );
  const condition = badge(hostStatus(host));
  if (host.last_error) condition.title = host.last_error;
  row.append(checkedCell(selected, host.id, 'host', `انتخاب ${name}`), column(nameButton), column(ssh), column(condition), deviceCell, column(dateText(host.last_checked)), column(controls));
  return row;
}

function renderHosts() {
  const rows = matchingHosts();
  $('inventory-count').textContent = `${numbers.format(rows.length)} سرور`;
  $('host-rows').replaceChildren(...rows.map(hostTableRow));
  $('host-table').hidden = rows.length === 0;
  $('host-empty').hidden = rows.length !== 0;
  $('host-empty').querySelector('h3').textContent = state.hosts.length ? 'سروری با این مشخصات پیدا نشد' : 'سروری ثبت نشده است';
  $('host-empty').querySelector('p').textContent = state.hosts.length ? 'عبارت جست‌وجو را تغییر بده.' : 'یک سرور SSH اضافه کن تا وضعیت Xenoid بررسی شود.';
  $('host-empty').querySelector('button').hidden = state.hosts.length > 0;
  $('check-all').disabled = !state.hosts.length;
  $('host-selection').hidden = state.selectedHosts.size === 0;
  $('host-selection-text').textContent = `${numbers.format(state.selectedHosts.size)} سرور انتخاب شد`;
  updateSelectAll($('select-hosts'), rows.map((host) => host.id), state.selectedHosts);
}

function renderDeviceFilter() {
  const requested = $('device-host-filter').value;
  const options = [new Option('همهٔ سرورها', '')].concat(state.hosts.map((host) => new Option(host.name || host.hostname, host.id)));
  $('device-host-filter').replaceChildren(...options);
  if (hostBy(requested)) $('device-host-filter').value = requested;
}

function deviceTableRow(entry) {
  const { host, device, key } = entry;
  const select = state.selectedDevices.has(key);
  const row = make('tr', select ? 'selected' : '');
  const name = device.name || `phone-${device.id}`;
  const controls = make('div', 'inline-actions');
  controls.append(
    button('تصویر', 'screen-device', 'secondary compact', { device: key }),
    button('زنده', 'live-device', 'secondary compact', { device: key }),
    button('فرمان', 'command-device', 'plain compact', { device: key }),
    button('اسکریپت', 'script-device', 'plain compact', { device: key }),
  );
  const apk = device.assigned_apk;
  row.append(checkedCell(select, key, 'device', `انتخاب ${name}`), column(bdi(name)), column(host.name || host.hostname), column(badge(deviceStatus(device))), column(device.model || '—'), column(apk ? bdi(`#${apk.id} · ${apk.name}`) : '—'), column(bdi(device.adb || '—')), column(controls));
  return row;
}

function renderDevices() {
  const devices = matchingDevices();
  $('device-rows').replaceChildren(...devices.map(deviceTableRow));
  $('device-count').textContent = `${numbers.format(devices.length)} دستگاه`;
  $('device-empty').hidden = devices.length !== 0;
  $('device-table').hidden = devices.length === 0;
  $('refresh-devices').disabled = !state.hosts.length;
  $('device-selection').hidden = state.selectedDevices.size === 0;
  $('device-selection-text').textContent = `${numbers.format(state.selectedDevices.size)} دستگاه انتخاب شد`;
  updateSelectAll($('select-devices'), devices.map(({ key }) => key), state.selectedDevices);
}

function jobRow(job) {
  const row = make('button', 'job-row');
  row.type = 'button';
  row.dataset.action = 'open-job';
  row.dataset.job = job.id;
  if (String(job.id) === state.selectedJobId) row.setAttribute('aria-current', 'true');
  const labels = make('div');
  labels.append(make('strong', '', actions[job.action] || job.action || 'عملیات'), make('small', '', compressedNames(job.host_ids || []) || dateText(job.created_at)));
  row.append(labels, badge(jobDisplayStatus(job), 'job'));
  return row;
}

function jobDisplayStatus(job) {
  return job.cancel_requested && activeJobStates.has(job.status) ? 'cancelling' : job.status;
}

function renderJobs() {
  $('recent-jobs').replaceChildren(...(state.jobs.length ? state.jobs.slice(0, 4).map(jobRow) : [make('p', 'empty-line', 'عملیاتی ثبت نشده است.')]));
  $('job-list').replaceChildren(...(state.jobs.length ? state.jobs.map(jobRow) : [make('p', 'empty-line', 'عملیاتی ثبت نشده است.')]));
}

function renderJobHostResults(job) {
  const details = $('job-host-results');
  const ids = job.host_ids || [];
  const results = job.host_results || {};
  const completed = ids.filter((id) => results[id]).length;
  details.hidden = !ids.length || (ids.length < 2 && !['apk_install', 'apk_uninstall'].includes(job.action)) || (!completed && !activeJobStates.has(job.status));
  if (details.hidden) return;
  const summary = `نتیجهٔ سرورها · ${numbers.format(completed)} از ${numbers.format(ids.length)}`;
  if ($('job-host-results-summary').textContent !== summary) $('job-host-results-summary').textContent = summary;
  const list = $('job-host-results-list');
  const offset = list.scrollTop;
  list.replaceChildren(...ids.map((id) => {
    const host = hostBy(id);
    const result = results[id];
    const row = make('li');
    const title = host?.name || host?.hostname || `سرور ${numbers.format(id)}`;
    row.append(make('strong', '', title), badge(result?.status || (activeJobStates.has(job.status) ? 'awaiting_result' : 'unknown'), 'job'));
    if (result?.error) row.append(make('small', '', result.error));
    const devices = Object.entries(result?.device_results || {});
    if (devices.length) {
      const list = make('ul', 'job-device-results');
      for (const [device, item] of devices) {
        const entry = make('li');
        entry.append(bdi(`phone-${device}`), badge(item.status, 'job'));
        if (item.error) entry.append(make('small', '', item.error));
        list.append(entry);
      }
      row.append(list);
    }
    return row;
  }));
  list.scrollTop = offset;
}

function printJob(job) {
  $('console-title').textContent = actions[job.action] || 'خروجی SSH';
  const visibleStatus = jobDisplayStatus(job);
  const jobStatus = visibleStatus === 'running' ? 'در حال اجرا' : (statuses[visibleStatus] || [visibleStatus || 'نامشخص'])[0];
  $('job-detail-meta').textContent = `${jobStatus} · ${dateText(job.created_at)}`;
  const details = $('job-details');
  const bits = [compressedNames(job.host_ids || []), job.finished_at ? `پایان ${dateText(job.finished_at)}` : '', job.error || ''].filter(Boolean);
  details.textContent = bits.join(' · ');
  details.hidden = !bits.length;
  renderJobHostResults(job);
  const output = $('job-output');
  const keepAtEnd = output.scrollHeight - output.clientHeight - output.scrollTop < 25;
  const text = typeof job.output === 'string' ? job.output : Array.isArray(job.output) ? job.output.join('\n') : '';
  if (output.textContent !== text) {
    output.textContent = text;
    if (keepAtEnd) output.scrollTop = output.scrollHeight;
  }
  $('job-copy').disabled = !text;
  $('job-cancel').hidden = !!job.cancel_requested || !activeJobStates.has(job.status);
}

async function refreshJob() {
  const id = state.selectedJobId;
  if (!id || state.view !== 'jobs' || !state.authenticated) return;
  const seq = ++state.jobRequest;
  try {
    const result = await api(`/api/jobs/${encodeURIComponent(id)}`);
    if (seq === state.jobRequest && state.selectedJobId === id) printJob(result.job);
  } catch (error) {
    if (seq === state.jobRequest) $('job-detail-meta').textContent = error.message;
  }
}

function openJob(id, move = true) {
  state.selectedJobId = String(id);
  $('job-output').textContent = '';
  $('job-detail-meta').textContent = 'در حال دریافت خروجی…';
  $('job-cancel').hidden = true;
  $('job-copy').disabled = true;
  $('job-details').hidden = true;
  $('job-host-results').hidden = true;
  $('job-host-results').open = true;
  $('job-host-results-list').replaceChildren();
  if (move) setView('jobs');
  renderJobs();
  refreshJob();
}

function refreshData() {
  if (!state.authenticated || state.refreshController) return;
  const generation = state.sessionGeneration;
  const controller = new AbortController();
  state.refreshController = controller;
  const withSignal = { signal: controller.signal };
  Promise.all([api('/api/hosts', withSignal), api('/api/jobs', withSignal)]).then(([hostResult, jobResult]) => {
    if (generation !== state.sessionGeneration) return;
    progressConnection(true);
    const hosts = (hostResult.hosts || []).map(normalHost);
    const jobs = jobResult.jobs || [];
    const hostSignature = JSON.stringify(hosts);
    const jobSignature = JSON.stringify(jobs);
    if (state.hostSignature !== hostSignature) {
      state.hosts = hosts;
      state.hostSignature = hostSignature;
      for (const id of state.selectedHosts) if (!hostBy(id)) state.selectedHosts.delete(id);
      for (const id of state.commandTargets) if (!hostBy(id)) state.commandTargets.delete(id);
      for (const key of state.selectedDevices) if (!deviceBy(key)) state.selectedDevices.delete(key);
      renderHosts();
      renderDeviceFilter();
      renderDevices();
      liveGrid.update(allDevices());
      renderFleetScope();
      if (state.view === 'commands') renderCommandTargets();
      if (state.view === 'scripts') scriptDesk.inventory();
      if (state.view === 'profiles') profileDesk.inventory();
    }
    if (state.jobSignature !== jobSignature) {
      state.jobs = jobs;
      state.jobSignature = jobSignature;
      renderJobs();
    }
    renderMetrics();
    refreshJob();
    if (state.view === 'scripts' && !document.hidden) scriptDesk.refresh();
    if (state.view === 'profiles' && !document.hidden) profileDesk.refresh();
  }).catch((error) => {
    if (error.name !== 'AbortError' && generation === state.sessionGeneration) progressConnection(false);
  }).finally(() => {
    if (state.refreshController !== controller) return;
    state.refreshController = null;
    if (state.authenticated) schedulePoll(state.view === 'jobs' ? 1800 : 3300);
  });
}

function schedulePoll(delay) {
  window.clearTimeout(state.pollTimer);
  state.pollTimer = window.setTimeout(refreshData, delay);
}

function commandHostIds() {
  return state.allCommandHosts ? state.hosts.map((host) => host.id) : Array.from(state.commandTargets).filter(hostBy);
}

function explicitSelection() {
  return state.explicitDevices.length > 0;
}

function renderCommandTargets() {
  $('command-all-hosts').checked = state.allCommandHosts;
  const explicit = explicitSelection();
  $('command-all-hosts').disabled = explicit || !state.hosts.length;
  $('command-target-count').textContent = `${numbers.format(commandHostIds().length)} سرور انتخاب شده`;
  const rows = state.hosts.map((host) => {
    const label = make('label', 'check-label');
    const control = make('input');
    control.type = 'checkbox';
    control.dataset.select = 'command-host';
    control.value = host.id;
    control.checked = state.allCommandHosts || state.commandTargets.has(host.id);
    control.disabled = explicit || state.allCommandHosts;
    label.append(control, make('span', '', host.name || host.hostname), badge(hostStatus(host)));
    return label;
  });
  $('command-hosts').replaceChildren(...(rows.length ? rows : [make('p', 'muted', 'سروری ثبت نشده است.')]));
  syncCommandForm();
}

function syncCommandForm() {
  const action = $('command-type').value;
  const explicit = explicitSelection();
  const byCount = action === 'create' && !explicit && $('create-mode').value === 'count';
  $('command-target-field').hidden = explicit;
  $('command-target-field').disabled = explicit;
  $('explicit-device-scope').hidden = !explicit;
  for (const option of $('command-type').options) option.disabled = explicit && !deviceActions.has(option.value);
  if (explicit) {
    $('explicit-device-targets').textContent = `این دستور فقط روی این دستگاه‌ها اجرا می‌شود · ${state.explicitDevices.map(({ host, device }) => `${host.name || host.hostname} / ${device.name || `phone-${device.id}`}`).join('، ')}`;
  }
  $('selector-field').hidden = !deviceActions.has(action) || explicit || byCount;
  $('create-count-field').hidden = !byCount;
  $('install-count-field').hidden = action !== 'install';
  $('create-mode-field').hidden = action !== 'create' || explicit;
  $('run-field').hidden = action !== 'run';
  $('profile-field').hidden = action !== 'create';
  $('delete-field').hidden = action !== 'delete';
  $('loop-fields').hidden = action !== 'loop';
  $('create-count').disabled = !byCount;
  $('install-count').disabled = action !== 'install';
  $('loop-repeat').disabled = action !== 'loop';
  $('loop-delay').disabled = action !== 'loop';
  const submit = $('run-submit');
  submit.disabled = !state.hosts.length || (explicit && !deviceActions.has(action));
  submit.textContent = action === 'delete' ? ($('delete-preview').checked ? 'پیش‌نمایش حذف' : 'حذف دستگاه‌ها') : 'اجرای دستور';
  submit.className = `button ${action === 'delete' && !$('delete-preview').checked ? 'danger' : 'primary'}`;
}

function openCommand({ hosts = [], devices = [], action = 'run', command = '' } = {}) {
  state.explicitDevices = devices;
  state.commandTargets = new Set(hosts.concat(devices.map(({ host }) => host.id)));
  state.allCommandHosts = false;
  $('command-type').value = action;
  $('run-command').value = command;
  $('device-selector').value = action === 'create' ? '' : 'all';
  $('create-mode').value = 'count';
  $('delete-preview').checked = true;
  errorAt('command-error');
  if ($('host-detail-dialog').open) $('host-detail-dialog').close();
  setView('commands');
}

function clearDeviceScope() {
  state.explicitDevices = [];
  state.commandTargets.clear();
  state.allCommandHosts = false;
  $('device-selector').value = '';
  errorAt('command-error');
}

function parseDeviceIds(text) {
  const selected = text.trim().replace(/[۰-۹٠-٩]/g, (digit) => String(digit.charCodeAt(0) & 15));
  if (!selected) throw new Error('شناسهٔ دستگاه‌ها را وارد کن یا all را برای همهٔ دستگاه‌ها بنویس.');
  if (selected.toLowerCase() === 'all') return [];
  const values = selected.replace(/،/g, ',').split(',').map((item) => item.trim());
  if (values.length > 100 || new Set(values).size !== values.length || values.some((id) => !/^[1-9][0-9]*$/.test(id) || !Number.isSafeInteger(Number(id)))) {
    throw new Error('شناسه‌ها باید عدد مثبت و یکتا باشند. نمونه 1,2,5 است.');
  }
  return values;
}

function numericField(id, minimum, maximum) {
  const control = $(id);
  const value = Number(control.value);
  if (!control.value || !Number.isInteger(value) || value < minimum || value > maximum) {
    throw new Error(`مقدار عددی را بین ${numbers.format(minimum)} و ${numbers.format(maximum)} وارد کن.`);
  }
  return value;
}

function deviceCountField(id, minimum) {
  if ($(id).value.trim().toLowerCase() === 'auto') return 'auto';
  return numericField(id, minimum, 100);
}

function loopForm() {
  const commands = $('loop-commands').value.split(/\r?\n/).filter((line) => line.trim());
  if (!commands.length || commands.length > 20) throw new Error('برای فهرست بین ۱ تا ۲۰ فرمان وارد کن.');
  return {
    commands, repeat_count: numericField('loop-repeat', 1, 10),
    interval_seconds: numericField('loop-delay', 0, 300), stop_on_error: $('loop-stop-error').checked,
  };
}

function commandForm() {
  const chosen = $('command-type').value;
  const action = chosen === 'run' ? 'command' : chosen === 'loop' ? 'ssh_loop' : chosen;
  const data = { action, host_ids: commandHostIds() };
  if (explicitSelection()) {
    if (!deviceActions.has(chosen)) throw new Error('برای این نوع دستور، هدف را براساس سرور انتخاب کن.');
    const targets = new Map();
    for (const { host, device } of state.explicitDevices) {
      if (!hostBy(host.id)) throw new Error('یکی از سرورهای انتخاب‌شده دیگر ثبت نیست.');
      if (!targets.has(host.id)) targets.set(host.id, []);
      targets.get(host.id).push(device.id);
    }
    data.host_ids = Array.from(targets.keys());
    data.targets = Array.from(targets, ([host_id, device_ids]) => ({ host_id, device_ids }));
  } else if (deviceActions.has(chosen) && !(chosen === 'create' && $('create-mode').value === 'count')) {
    data.device_ids = parseDeviceIds($('device-selector').value);
  }
  if (!data.host_ids.length) throw new Error('دست‌کم یک سرور انتخاب کن.');
  if (chosen === 'run') {
    data.command = $('run-command').value.trim();
    if (!data.command) throw new Error('دستور Xenoid را وارد کن.');
  }
  if (chosen === 'create') {
    if (!explicitSelection() && $('create-mode').value === 'count') data.device_count = deviceCountField('create-count', 1);
    else if (!data.targets?.length && !data.device_ids?.length) throw new Error('برای ساخت با شناسه، شناسهٔ دستگاه را وارد کن.');
    const profile = $('profile-path').value.trim();
    if (profile && !profile.startsWith('/')) throw new Error('مسیر پروفایل باید از / شروع شود.');
    if (profile) data.profile = profile;
  }
  if (chosen === 'install') data.device_count = deviceCountField('install-count', 0);
  if (chosen === 'delete') data.dry_run = $('delete-preview').checked;
  if (chosen === 'loop') Object.assign(data, loopForm());
  return data;
}

async function queue(payload) {
  const data = { ...payload, host_ids: payload.host_ids.map(Number) };
  if (payload.device_ids) data.device_ids = payload.device_ids.map(Number);
  if (payload.targets) data.targets = payload.targets.map(({ host_id, device_ids }) => ({ host_id: Number(host_id), device_ids: device_ids.map(Number) }));
  const response = await api('/api/jobs', { method: 'POST', body: data });
  if (!response.job?.id) throw new Error('شناسهٔ عملیات دریافت نشد.');
  openJob(response.job.id);
  printJob(response.job);
  say('عملیات ثبت شد.');
  schedulePoll(0);
  return response.job;
}

function fleetHostIds() {
  const ids = state.hosts.map((host) => host.id);
  if (!ids.length) throw new Error('سروری در پنل ثبت نشده است.');
  return ids;
}

function renderFleetScope() {
  const count = allDevices().length;
  $('proxy-scope').textContent = `${numbers.format(count)} دستگاه روی ${numbers.format(state.hosts.length)} سرور ثبت‌شده`;
  const explicit = $('apk-selection-mode').value === 'devices';
  const selected = selectedEntries();
  $('apk-scope').textContent = explicit ? `${numbers.format(selected.length)} دستگاه برای نصب انتخاب شده است.` :
    `درصد نصب از ${numbers.format(count)} دستگاهِ آخرین فهرست محاسبه و به نزدیک‌ترین عدد گرد می‌شود.`;
  $('apk-picked').hidden = !explicit;
  $('apk-picked-names').textContent = explicit ? selected.map(({ host, device }) =>
    `${host.name || host.hostname} / ${device.name || 'phone-' + device.id}`).join('، ') : '';
  for (const form of $('apk-list').querySelectorAll('form')) syncApkForm(form);
}

function syncApkForm(form) {
  const explicit = $('apk-selection-mode').value === 'devices';
  const percent = form.elements.percent;
  percent.disabled = explicit;
  percent.parentElement.hidden = explicit;
  const submit = form.querySelector('button[type="submit"]');
  if (form.dataset.submitting) return;
  submit.textContent = explicit ? 'نصب روی انتخاب‌شده‌ها' : 'ثبت درصد و نصب';
  submit.disabled = explicit && !state.selectedDevices.size;
}

function receiveProxyDefault(metadata) {
  if (!metadata || typeof metadata.configured !== 'boolean' || !Number.isSafeInteger(metadata.revision) || metadata.revision < 0) return;
  if (state.proxyDefault && metadata.revision < state.proxyDefault.revision) return;
  const kinds = { endpoint: 'آدرس تکی', uri_list: 'فهرست آدرس‌ها', clash: 'Clash', subscription: 'لینک اشتراک' };
  if (metadata.configured && (!Object.hasOwn(kinds, metadata.kind) || typeof metadata.selectedNode !== 'string' ||
      !['enabled', 'udpAllowed', 'ipv6Allowed', 'allowInsecureHttp'].every((key) => typeof metadata[key] === 'boolean'))) return;
  state.proxyDefault = { configured: metadata.configured, revision: metadata.revision };
  $('proxy-default-hint').textContent = metadata.configured ?
    `پیش‌فرض ذخیره‌شده برای دستگاه‌ها و سرورهای جدید: ${kinds[metadata.kind]}، نسخهٔ ${numbers.format(metadata.revision)}. متن محرمانهٔ پروکسی بازخوانی نمی‌شود.` :
    'هنوز پیش‌فرض سراسری ذخیره نشده است. متن محرمانهٔ پروکسی بازخوانی نمی‌شود.';
  if (!state.proxyDefaultInitialized && !state.proxyFormDirty && metadata.configured) {
    $('proxy-kind').value = metadata.kind;
    $('proxy-name').value = metadata.selectedNode;
    for (const [id, key] of [['proxy-enable', 'enabled'], ['proxy-udp', 'udpAllowed'], ['proxy-ipv6', 'ipv6Allowed'], ['proxy-insecure', 'allowInsecureHttp']]) $(id).checked = metadata[key];
  }
  state.proxyDefaultInitialized = true;
  syncProxyDefaultOptions();
}

function syncProxyDefaultOptions() {
  $('proxy-default-kind-hint').hidden = !$('proxy-save-default').checked || !!$('proxy-kind').value;
}

async function refreshProxyDefault() {
  const generation = state.sessionGeneration;
  const response = await api('/api/settings');
  if (!state.authenticated || generation !== state.sessionGeneration) return;
  receiveProxyDefault(response.proxy_default);
}

async function saveProxy(event) {
  event.preventDefault();
  errorAt('proxy-error');
  const source = $('proxy-source').value;
  if (!source.trim()) { errorAt('proxy-error', 'آدرس یا تنظیمات پروکسی را وارد کن.'); return; }
  if (new TextEncoder().encode(source).length > 65536) { errorAt('proxy-error', 'حداکثر اندازهٔ تنظیمات پروکسی ۶۴ KiB است.'); return; }
  if ($('proxy-save-default').checked && !$('proxy-kind').value) { errorAt('proxy-error', 'برای پیش‌فرض، نوع تنظیمات را انتخاب کن.'); return; }
  const generation = state.sessionGeneration;
  const done = busy($('proxy-submit'), 'در حال ثبت…');
  try {
    const saveDefault = $('proxy-save-default').checked;
    if (saveDefault && !state.proxyDefault) await refreshProxyDefault();
    if (!state.authenticated || generation !== state.sessionGeneration) return;
    if (saveDefault && !state.proxyDefault) throw new Error('مشخصات پیش‌فرض سراسری دریافت نشد؛ دوباره تلاش کن.');
    const kind = $('proxy-kind').value;
    const name = $('proxy-name').value.trim();
    await queue({ action: 'proxy_set', host_ids: fleetHostIds(), source,
      ...(kind && { kind }), ...(name && { name }), enable: $('proxy-enable').checked,
      udp: $('proxy-udp').checked, ipv6: $('proxy-ipv6').checked, allow_insecure_http: $('proxy-insecure').checked,
      save_default: saveDefault, ...(saveDefault && { default_base_revision: state.proxyDefault.revision }) });
    $('proxy-source').value = '';
    if (saveDefault) await refreshProxyDefault();
  } catch (error) { errorAt('proxy-error', error.message); }
  finally { done(); }
}

function proxyRoutingRow(entry = { domain: '', include_subdomains: true }) {
  const row = make('div', 'proxy-routing-row');
  const domain = make('input');
  Object.assign(domain, { type: 'text', dir: 'ltr', value: entry.domain, required: true, autocomplete: 'off', spellcheck: false });
  domain.dataset.routingDomain = '1';
  domain.placeholder = 'example.com';
  domain.setAttribute('aria-label', 'نام دامنه');
  const include = make('input');
  Object.assign(include, { type: 'checkbox', checked: entry.include_subdomains });
  include.dataset.routingSubdomains = '1';
  const label = make('label', 'check-label');
  label.append(include, document.createTextNode('شامل زیردامنه‌ها'));
  const remove = make('button', 'button plain compact', 'حذف');
  remove.type = 'button';
  remove.dataset.routingRemove = '1';
  remove.setAttribute('aria-label', entry.domain ? `حذف ${entry.domain}` : 'حذف ردیف دامنه');
  row.append(domain, label, remove);
  return row;
}

function renderProxyRouting(fill = false, pending = '') {
  if (fill && state.proxyRouting) {
    $('proxy-routing-rows').replaceChildren(...state.proxyRouting.exceptions.map((entry) => proxyRoutingRow(entry)));
    const failure = state.proxyRouting.failure_policy;
    $('proxy-routing-retry').checked = failure?.mode === 'retry_proxy';
    $('proxy-routing-retry-delays').value = (failure?.retry_delays_seconds || [5, 15, 60]).join(', ');
  }
  const disabled = !state.proxyRouting || state.proxyRoutingSaving;
  $('proxy-routing-fields').disabled = disabled;
  $('proxy-routing-retry-delays').disabled = disabled || !$('proxy-routing-retry').checked;
  $('proxy-routing-save').disabled = disabled;
  $('proxy-routing-apply').disabled = disabled;
  $('proxy-routing-empty').hidden = !!$('proxy-routing-rows').children.length;
  $('proxy-routing-status').textContent = pending || (state.proxyRoutingDirty ? 'تغییرات ذخیره نشده' :
    state.proxyRouting ? 'پیش‌فرض ذخیره‌شده' : 'دریافت تنظیمات لازم است');
}

function proxyRoutingForm() {
  const exceptions = [...$('proxy-routing-rows').children].map((row) => {
    const domain = row.querySelector('[data-routing-domain]').value.trim();
    if (!domain || /[\s/:*?@#]/u.test(domain)) throw new Error('نام دامنه را بدون آدرس، پورت، مسیر یا ستاره وارد کن.');
    return { domain, include_subdomains: row.querySelector('[data-routing-subdomains]').checked };
  });
  const profile = { schema: 'dev.xenoid.qa.proxy-routing/v1', exceptions };
  if ($('proxy-routing-retry').checked) {
    const raw = $('proxy-routing-retry-delays').value.replace(/[۰-۹]/g, (digit) => '۰۱۲۳۴۵۶۷۸۹'.indexOf(digit));
    const parts = raw.trim().split(/[\s,،]+/u);
    if (!raw.trim() || parts.length > 8 || parts.some((part) => !/^[0-9]+$/.test(part)
        || !Number.isSafeInteger(Number(part)) || Number(part) < 1 || Number(part) > 2147483647)) {
      throw new Error('بین ۱ تا ۸ فاصلهٔ صحیح و مثبت برحسب ثانیه وارد کن.');
    }
    profile.failure_policy = { schema: 'dev.xenoid.proxy-failure-policy/v1', mode: 'retry_proxy',
      retry_delays_seconds: parts.map(Number) };
  }
  return profile;
}

async function refreshProxyRouting() {
  if (!state.authenticated || state.proxyRoutingSaving || state.proxyRoutingDirty) return;
  const request = ++state.proxyRoutingRequest;
  const generation = state.sessionGeneration;
  renderProxyRouting(false, 'در حال دریافت…');
  try {
    const response = await api('/api/settings');
    if (generation === state.sessionGeneration) receiveProxyDefault(response.proxy_default);
    if (request !== state.proxyRoutingRequest || generation !== state.sessionGeneration || state.proxyRoutingDirty) return;
    if (response.proxy_routing?.schema !== 'dev.xenoid.qa.proxy-routing/v1' || !Array.isArray(response.proxy_routing.exceptions)) throw new Error('تنظیمات استثنای دامنه دریافت نشد.');
    state.proxyRouting = response.proxy_routing;
    errorAt('proxy-routing-error');
    renderProxyRouting(true);
  } catch (error) {
    if (request === state.proxyRoutingRequest && generation === state.sessionGeneration && !state.proxyRoutingDirty) {
      errorAt('proxy-routing-error', error.message);
      renderProxyRouting();
    }
  }
}

async function saveProxyRouting(apply) {
  if (!state.authenticated || state.proxyRoutingSaving || !state.proxyRouting) return;
  errorAt('proxy-routing-error');
  let profile;
  try { profile = proxyRoutingForm(); }
  catch (error) { errorAt('proxy-routing-error', error.message); return; }
  const request = ++state.proxyRoutingRequest;
  const generation = state.sessionGeneration;
  let saved = false;
  state.proxyRoutingSaving = true;
  renderProxyRouting(false, apply ? 'در حال ذخیره و ثبت عملیات…' : 'در حال ذخیره…');
  try {
    const response = await api('/api/settings', { method: 'PUT', body: { proxy_routing: profile } });
    if (request !== state.proxyRoutingRequest || generation !== state.sessionGeneration) return;
    if (response.proxy_routing?.schema !== profile.schema || !Array.isArray(response.proxy_routing.exceptions)) throw new Error('ذخیرهٔ استثناهای دامنه تأیید نشد.');
    state.proxyRouting = response.proxy_routing;
    state.proxyRoutingDirty = false;
    saved = true;
    renderProxyRouting(true, 'ذخیره شد');
    if (apply) {
      const ids = state.hosts.filter((host) => host.installed === true).map((host) => host.id);
      if (ids.length) await queue({ action: 'proxy_routing', host_ids: ids });
      else say('پیش‌فرض ذخیره شد؛ هنگام آماده‌سازی سرور اعمال می‌شود.');
    } else say('پیش‌فرض استثناهای دامنه ذخیره شد.');
  } catch (error) {
    if (request === state.proxyRoutingRequest && generation === state.sessionGeneration) {
      errorAt('proxy-routing-error', saved && apply ? `تنظیمات ذخیره شد، اما عملیات اعمال ثبت نشد: ${error.message}` : error.message);
    }
  } finally {
    if (request === state.proxyRoutingRequest && generation === state.sessionGeneration) {
      state.proxyRoutingSaving = false;
      renderProxyRouting();
    }
  }
}

function apkRow(apk) {
  const form = make('form', 'apk-row');
  form.dataset.apkId = apk.id;
  const text = make('div', 'apk-meta');
  const name = bdi(apk.name, 'apk-name');
  const size = apk.size < 1024 * 1024 ? `${numbers.format(Math.ceil(apk.size / 1024))} KiB`
    : `${numbers.format(Math.round(apk.size / (1024 * 1024) * 100) / 100)} MiB`;
  const counts = apk.total_count != null ? ` · ${numbers.format(apk.selected_count)} از ${numbers.format(apk.total_count)} دستگاه هدف` : '';
  text.append(name, make('small', 'muted', `#${apk.id} · ${size}${counts}`));
  const label = make('label', 'apk-percent-label', 'درصد نصب');
  const percent = make('input');
  Object.assign(percent, { type: 'number', name: 'percent', min: '0', max: '100', step: '1', required: true, dir: 'ltr', value: apk.percent ?? 0 });
  label.append(percent);
  const submit = make('button', 'button primary compact', 'ثبت درصد و نصب');
  submit.type = 'submit';
  const controls = make('div', 'inline-actions');
  controls.append(label, submit);
  controls.append(button('حذف از دستگاه‌ها', 'apk-uninstall', 'danger compact', { apk: apk.id }));
  if (apk.job_id) controls.append(button('نتیجهٔ نصب', 'open-job', 'plain compact', { job: apk.job_id }));
  form.append(text, controls);
  syncApkForm(form);
  return form;
}

function renderApks() {
  $('apk-list').replaceChildren(...(state.apks.length ? state.apks.map(apkRow) : [make('p', 'empty-line', 'هنوز فایلی آپلود نشده است.')]));
}

function currentApkUninstall(context) {
  return state.authenticated && state.apkUninstall === context && !context.closed &&
    context.generation === state.sessionGeneration && $('apk-uninstall-dialog').open;
}

function syncApkUninstall(context) {
  if (!currentApkUninstall(context)) return;
  const installed = context.devices.filter((device) => device.status === 'installed');
  const count = installed.filter((device) => context.selected.has(device.key)).length;
  const locked = context.loading || context.confirming || context.submitting;
  const all = $('apk-uninstall-select-all');
  all.checked = installed.length > 0 && count === installed.length;
  all.indeterminate = count > 0 && count < installed.length;
  all.disabled = locked || !installed.length;
  $('apk-uninstall-refresh').disabled = locked;
  $('apk-uninstall-submit').disabled = locked || !count || !context.sha256;
  $('apk-uninstall-submit').textContent = context.submitting ? 'در حال ثبت حذف…' : 'حذف از انتخاب‌شده‌ها';
  $('apk-uninstall-count').textContent = count ? `${numbers.format(count)} دستگاه انتخاب شده است.` : 'هیچ دستگاهی انتخاب نشده است.';
  $('apk-uninstall-devices').setAttribute('aria-busy', String(context.loading));
  for (const input of $('apk-uninstall-devices').querySelectorAll('input[data-apk-uninstall-device]')) {
    input.disabled = locked;
    input.checked = context.selected.has(input.value);
  }
  for (const control of $('apk-uninstall-dialog').querySelectorAll('[data-close="apk-uninstall-dialog"]')) control.disabled = context.submitting;
}

function renderApkUninstall(context) {
  if (!currentApkUninstall(context)) return;
  const installed = context.devices.filter((device) => device.status === 'installed');
  const absent = context.devices.filter((device) => device.status === 'absent').length;
  const unavailable = context.devices.filter((device) => device.status === 'unavailable').length;
  const versions = new Map(installed.map((device) => [`${device.package}/${device.version_code}`, device]));
  $('apk-uninstall-package').replaceChildren(...Array.from(versions.values(), (device) => {
    const row = make('div');
    row.append(bdi(device.package), make('span', 'muted', `نسخهٔ ${numbers.format(device.version_code)}`));
    return row;
  }));
  if (!installed.length) $('apk-uninstall-package').textContent = context.loading ? 'در حال شناسایی پکیج و نسخه…' : context.failed ? 'پکیج و نسخه هنوز مشخص نشده است.' : 'نصب تأییدشده‌ای برای این فایل پیدا نشد.';
  $('apk-uninstall-status').textContent = context.loading ? 'در حال بررسی نصب برنامه روی دستگاه‌ها…' : context.failed ? 'بررسی کامل نشد. دوباره تلاش کن.' :
    `${numbers.format(installed.length)} نصب‌شده · ${numbers.format(absent)} نصب نیست · ${numbers.format(unavailable)} بررسی نشد`;
  const rows = [...installed, ...context.devices.filter((device) => device.status !== 'installed')].map((device) => {
    const row = make('li', 'apk-uninstall-device');
    row.dataset.status = device.status;
    const name = make(device.status === 'installed' ? 'label' : 'div', 'apk-uninstall-device-name');
    if (device.status === 'installed') {
      const input = make('input');
      input.type = 'checkbox';
      input.value = device.key;
      input.dataset.apkUninstallDevice = '1';
      input.setAttribute('aria-label', `انتخاب ${device.device_name} روی ${device.host_name}`);
      name.append(input);
    }
    const caption = make('span');
    caption.append(make('strong', '', `${device.host_name} / ${device.device_name}`));
    if (versions.size > 1 && device.status === 'installed') {
      const detail = make('small');
      detail.append(bdi(device.package), document.createTextNode(` · نسخهٔ ${numbers.format(device.version_code)}`));
      caption.append(detail);
    }
    name.append(caption);
    const status = device.status === 'installed' ? ['نصب‌شده', 'good'] :
      device.status === 'absent' ? ['نصب نیست', 'idle'] : ['بررسی نشد', 'warn'];
    row.append(name, make('span', `state-badge ${status[1]}`, status[0]));
    return row;
  });
  $('apk-uninstall-devices').replaceChildren(...(rows.length ? rows : [make('li', 'apk-uninstall-empty', context.loading ? 'لطفاً صبر کن…' : context.failed ? 'فهرست نصب‌ها دریافت نشد.' : 'دستگاهی برای حذف برنامه در دسترس نیست.')]));
  syncApkUninstall(context);
}

async function loadApkUninstallPreview(context, preselected = new Set()) {
  if (!currentApkUninstall(context) || context.confirming || context.submitting) return;
  context.controller?.abort();
  const controller = new AbortController();
  context.controller = controller;
  const request = ++context.request;
  context.loading = true;
  context.failed = false;
  context.devices = [];
  context.selected.clear();
  context.sha256 = '';
  errorAt('apk-uninstall-error');
  renderApkUninstall(context);
  try {
    const response = await api(`/api/apks/${encodeURIComponent(context.id)}/installations`, { signal: controller.signal });
    if (!currentApkUninstall(context) || context.request !== request) return;
    if (response.apk_id !== context.id || response.sha256 !== context.fileHash || !/^[a-f0-9]{64}$/.test(response.sha256 || '') || !Array.isArray(response.devices)) throw new Error('پاسخ بررسی نصب برنامه معتبر نیست.');
    const keys = new Set();
    const devices = response.devices.map((device) => {
      if (!Number.isSafeInteger(device.host_id) || device.host_id < 1 || !Number.isSafeInteger(device.device_id) || device.device_id < 1 || !['installed', 'absent', 'unavailable'].includes(device.status)) throw new Error('فهرست دستگاه‌ها معتبر نیست.');
      const key = `${device.host_id}/${device.device_id}`;
      if (keys.has(key)) throw new Error('دستگاهی در پاسخ بررسی تکرار شده است.');
      keys.add(key);
      if (device.status === 'installed' && (typeof device.package !== 'string' || !device.package || !Number.isSafeInteger(device.version_code) || device.version_code < 0 || typeof device.proof !== 'string' || !device.proof)) throw new Error('مشخصات نصب برنامه کامل نیست. دوباره بررسی کن.');
      return { host_id: device.host_id, device_id: device.device_id, key, status: device.status,
        host_name: String(device.host_name || `سرور ${device.host_id}`), device_name: String(device.device_name || `phone-${device.device_id}`),
        package: device.package, version_code: device.version_code, proof: device.proof };
    });
    context.sha256 = response.sha256;
    context.devices = devices;
    context.selected = new Set(devices.filter((device) => device.status === 'installed' && preselected.has(device.key)).map((device) => device.key));
  } catch (error) {
    if (error.name !== 'AbortError' && currentApkUninstall(context) && context.request === request) {
      context.failed = true;
      errorAt('apk-uninstall-error', error.message);
    }
  } finally {
    if (currentApkUninstall(context) && context.request === request) {
      context.loading = false;
      context.controller = null;
      renderApkUninstall(context);
    }
  }
}

async function openApkUninstall(id) {
  if (!state.authenticated || state.apkUninstall) return;
  const apk = state.apks.find((item) => String(item.id) === String(id));
  if (!apk) return;
  const context = { id: Number(apk.id), name: String(apk.name), fileHash: apk.sha256, generation: state.sessionGeneration,
    request: 0, loading: false, failed: false, confirming: false, submitting: false, closed: false,
    controller: null, devices: [], selected: new Set(), sha256: '' };
  state.apkUninstall = context;
  $('apk-uninstall-filename').replaceChildren(bdi(context.name));
  errorAt('apk-uninstall-error');
  $('apk-uninstall-dialog').showModal();
  const preselected = $('apk-selection-mode').value === 'devices' ? new Set(state.selectedDevices) : new Set();
  await loadApkUninstallPreview(context, preselected);
}

async function submitApkUninstall(event) {
  event.preventDefault();
  const context = state.apkUninstall;
  if (!context || !currentApkUninstall(context) || context.loading || context.confirming || context.submitting) return;
  const devices = context.devices.filter((device) => device.status === 'installed' && context.selected.has(device.key))
    .map((device) => ({ host_id: device.host_id, device_id: device.device_id, proof: device.proof }));
  if (!devices.length || !context.sha256) return;
  const snapshot = { request: context.request, sha256: context.sha256, devices };
  context.confirming = true;
  syncApkUninstall(context);
  errorAt('apk-uninstall-error');
  try {
    const names = context.devices.filter((device) => device.status === 'installed' && context.selected.has(device.key))
      .map((device) => device.host_name + ' / ' + device.device_name);
    const scope = names.length <= 3 ? ' (' + names.join('، ') + ')' : '';
    const confirmed = await confirmAction('حذف برنامه از دستگاه‌ها', `«${context.name}» از ${numbers.format(devices.length)} دستگاه انتخاب‌شده${scope} حذف و داده‌های برنامه پاک می‌شود. فایل APK در کتابخانه می‌ماند.`, 'حذف برنامه');
    if (!confirmed || !currentApkUninstall(context) || context.request !== snapshot.request || context.sha256 !== snapshot.sha256) return;
    context.confirming = false;
    context.submitting = true;
    syncApkUninstall(context);
    const response = await api(`/api/apks/${encodeURIComponent(context.id)}/uninstall`, {
      method: 'POST', body: { confirm: true, sha256: snapshot.sha256, devices: snapshot.devices },
    });
    if (!currentApkUninstall(context)) return;
    if (!response.job || response.job.id == null || !Number.isSafeInteger(response.selected_count) || response.selected_count !== snapshot.devices.length) throw new Error('ثبت عملیات حذف تأیید نشد.');
    $('apk-uninstall-dialog').close();
    openJob(response.job.id);
    printJob(response.job);
    say(`حذف برنامه از ${numbers.format(response.selected_count)} دستگاه صف شد.`);
    schedulePoll(0);
  } catch (error) {
    if (currentApkUninstall(context)) errorAt('apk-uninstall-error', error.message);
  } finally {
    context.confirming = false;
    context.submitting = false;
    if (currentApkUninstall(context)) syncApkUninstall(context);
  }
}

function renderChromeSetting(pendingLabel = '') {
  const control = $('chrome-auto-install');
  control.checked = state.autoInstallChrome === true;
  control.disabled = pendingLabel !== '' || state.autoInstallChrome === null;
  $('chrome-setting-status').textContent = pendingLabel ||
    (state.autoInstallChrome === null ? 'نامشخص' : state.autoInstallChrome ? 'روشن' : 'خاموش');
}

function renderQaResources(fill = false, pending = '') {
  const profile = state.qaResources;
  if (fill && profile) {
    $('qa-resource-enabled').checked = profile.enabled;
    $('qa-resource-render-mode').value = profile.render_fps === 15 ? '15' : 'legacy';
    $('qa-resource-fps-mode').value = profile.fps === null ? 'preserve' : profile.fps === 0 ? 'native' : 'custom';
    if (profile.fps > 0) $('qa-resource-fps').value = profile.fps;
    $('qa-resource-scale-mode').value = profile.scale === null ? 'preserve' : profile.scale === 1 ? 'native' : profile.scale === 'minimum' ? 'minimum' : 'custom';
    if (typeof profile.scale === 'number' && profile.scale !== 1) $('qa-resource-scale').value = profile.scale;
    $('qa-resource-side').value = profile.min_side;
    $('qa-resource-dpi').value = profile.dpi;
    $('qa-resource-timeout').value = profile.timeout;
    $('qa-proxy-maintenance-timeout').value = profile.proxy_maintenance_timeout ?? 180;
    $('qa-resource-memory-reserve').value = profile.memory_reserve_mib ?? (profile.render_fps === 15 ? 256 : 0);
  }
  const disabled = !profile || state.qaResourceSaving;
  $('qa-resource-enabled').disabled = disabled;
  $('qa-resource-fields').disabled = disabled || !$('qa-resource-enabled').checked;
  $('qa-resource-save').disabled = disabled;
  $('qa-resource-apply').disabled = disabled;
  const freshRender = $('qa-resource-render-mode').value === '15';
  $('qa-resource-fps-mode').disabled = freshRender;
  $('qa-resource-memory-reserve').disabled = !freshRender;
  $('qa-resource-scale-mode').disabled = freshRender;
  $('qa-resource-fps-field').hidden = $('qa-resource-fps-mode').value !== 'custom';
  $('qa-resource-fps').disabled = freshRender || $('qa-resource-fps-field').hidden;
  const mode = $('qa-resource-scale-mode').value;
  $('qa-resource-scale-field').hidden = mode !== 'custom';
  $('qa-resource-scale').disabled = mode !== 'custom';
  $('qa-resource-side-field').hidden = mode !== 'minimum';
  $('qa-resource-dpi-field').hidden = mode !== 'minimum';
  $('qa-resource-side').disabled = mode !== 'minimum';
  $('qa-resource-dpi').disabled = mode !== 'minimum';
  $('qa-resource-status').textContent = pending || (state.qaResourceDirty ? 'تغییرات ذخیره نشده' : profile ? 'پیش‌فرض ذخیره‌شده' : 'دریافت تنظیمات لازم است');
}

function qaResourceForm() {
  const integer = (id, minimum) => {
    const value = Number($(id).value);
    if (!$(id).value.trim() || !Number.isSafeInteger(value) || value < minimum) throw new Error('مقادیر منابع باید عدد معتبر باشند.');
    return value;
  };
  const fpsMode = $('qa-resource-fps-mode').value;
  const scaleMode = $('qa-resource-scale-mode').value;
  let fps = fpsMode === 'preserve' ? null : fpsMode === 'native' ? 0 : integer('qa-resource-fps', 1);
  if (fps !== null && fps > 1000000000) throw new Error('FPS از دقت زمانی قابل نمایش بیشتر است.');
  let scale = scaleMode === 'minimum' ? 'minimum' : scaleMode === 'native' ? 1 : null;
  if (scaleMode === 'custom') {
    scale = Number($('qa-resource-scale').value);
    if (!Number.isFinite(scale) || scale <= 0) throw new Error('مقیاس باید یک عدد مثبت باشد.');
  }
  const renderFps = $('qa-resource-render-mode').value === '15' ? 15 : null;
  if (renderFps === 15) {
    return { enabled: $('qa-resource-enabled').checked, fps: 60, render_fps: 15,
      scale: null, min_side: 1080, dpi: 420, timeout: integer('qa-resource-timeout', 0),
      proxy_maintenance_timeout: integer('qa-proxy-maintenance-timeout', 0),
      memory_reserve_mib: integer('qa-resource-memory-reserve', 0) };
  }
  return { enabled: $('qa-resource-enabled').checked, fps, render_fps: null, scale,
    min_side: integer('qa-resource-side', 1), dpi: integer('qa-resource-dpi', 1), timeout: integer('qa-resource-timeout', 0),
      proxy_maintenance_timeout: integer('qa-proxy-maintenance-timeout', 0), memory_reserve_mib: 0 };
}

async function saveQaResources(apply) {
  if (!state.authenticated || state.qaResourceSaving || !state.qaResources) return;
  errorAt('qa-resource-error');
  let profile;
  try { profile = qaResourceForm(); }
  catch (error) { errorAt('qa-resource-error', error.message); return; }
  const request = ++state.qaResourceRequest;
  state.qaResourceSaving = true;
  renderQaResources(false, apply ? 'در حال ذخیره و ثبت عملیات…' : 'در حال ذخیره…');
  try {
    const response = await api('/api/settings', { method: 'PUT', body: { qa_resources: profile } });
    if (request !== state.qaResourceRequest) return;
    if (!response.qa_resources || typeof response.qa_resources.enabled !== 'boolean') throw new Error('ذخیرهٔ منابع تأیید نشد.');
    state.qaResources = response.qa_resources;
    state.qaResourceDirty = false;
    renderQaResources(true, 'ذخیره شد');
    if (apply) {
      const ids = state.hosts.filter((host) => host.installed === true).map((host) => host.id);
      if (!ids.length) throw new Error('سرور آماده‌ای برای اعمال تنظیمات وجود ندارد؛ پیش‌فرض‌ها ذخیره شدند.');
      await queue({ action: 'qa_resources', host_ids: ids });
    } else say('پیش‌فرض منابع ذخیره شد.');
  } catch (error) {
    if (request === state.qaResourceRequest) errorAt('qa-resource-error', error.message);
  } finally {
    if (request === state.qaResourceRequest) {
      state.qaResourceSaving = false;
      renderQaResources();
    }
  }
}

function renderQaGraphics(fill = false, pending = '') {
  const profile = state.qaGraphics;
  if (fill && profile) {
    $('qa-graphics-enabled').checked = profile.renderer_label !== null;
    if (profile.renderer_label !== null) $('qa-graphics-label').value = profile.renderer_label;
  }
  const disabled = !profile || state.qaGraphicsSaving || pending !== '';
  $('qa-graphics-enabled').disabled = disabled;
  $('qa-graphics-label').disabled = disabled || !$('qa-graphics-enabled').checked;
  for (const id of ['qa-graphics-save', 'qa-graphics-apply']) $(id).disabled = disabled;
  $('qa-graphics-reload').disabled = state.qaGraphicsSaving || pending !== ''; 
  $('qa-graphics-status').textContent = pending || (state.qaGraphicsDirty ? 'تغییرات ذخیره نشده' :
    profile ? 'پیش‌فرض ذخیره‌شده' : 'دریافت تنظیمات لازم است');
}

async function refreshQaGraphics() {
  if (!state.authenticated || state.qaGraphicsSaving || state.qaGraphicsDirty) return;
  const request = ++state.qaGraphicsRequest, generation = state.sessionGeneration;
  renderQaGraphics(false, 'در حال دریافت…');
  try {
    const response = await api('/api/settings');
    if (request !== state.qaGraphicsRequest || generation !== state.sessionGeneration || state.qaGraphicsDirty) return;
    const label = response.qa_graphics?.renderer_label;
    if (label !== null && typeof label !== 'string') throw new Error('تنظیمات نام رندرر دریافت نشد.');
    state.qaGraphics = response.qa_graphics;
    errorAt('qa-graphics-error');
    renderQaGraphics(true);
  } catch (error) {
    if (request === state.qaGraphicsRequest && generation === state.sessionGeneration && !state.qaGraphicsDirty) {
      errorAt('qa-graphics-error', error.message);
      renderQaGraphics();
    }
  }
}

async function saveQaGraphics(apply) {
  if (!state.authenticated || state.qaGraphicsSaving || !state.qaGraphics) return;
  errorAt('qa-graphics-error');
  const label = $('qa-graphics-enabled').checked ? $('qa-graphics-label').value.trim() : null;
  if (label !== null && !/^[\x20-\x7e]{1,96}$/.test(label)) {
    errorAt('qa-graphics-error', 'نام را با ۱ تا ۹۶ نویسهٔ قابل‌چاپ انگلیسی وارد کن.');
    return;
  }
  const request = ++state.qaGraphicsRequest, generation = state.sessionGeneration;
  let saved = false;
  state.qaGraphicsSaving = true;
  renderQaGraphics(false, 'در حال ذخیره…');
  try {
    const response = await api('/api/settings', { method: 'PUT', body: { qa_graphics: { renderer_label: label } } });
    if (request !== state.qaGraphicsRequest || generation !== state.sessionGeneration) return;
    if (!response.qa_graphics || (response.qa_graphics.renderer_label !== null && typeof response.qa_graphics.renderer_label !== 'string')) throw new Error('ذخیرهٔ نام رندرر تأیید نشد.');
    state.qaGraphics = response.qa_graphics;
    state.qaGraphicsDirty = false;
    saved = true;
    renderQaGraphics(true, 'ذخیره شد');
    if (apply) {
      const ids = state.hosts.filter((host) => host.installed === true).map((host) => host.id);
      if (ids.length) await queue({ action: 'qa_graphics', host_ids: ids });
      else say('پیش‌فرض ذخیره شد؛ برای سرورهای جدید استفاده می‌شود.');
    } else say('پیش‌فرض نام رندرر ذخیره شد.');
  } catch (error) {
    if (request === state.qaGraphicsRequest && generation === state.sessionGeneration) {
      errorAt('qa-graphics-error', saved && apply ? `تنظیمات ذخیره شد، اما عملیات اعمال ثبت نشد: ${error.message}` : error.message);
    }
  } finally {
    if (request === state.qaGraphicsRequest && generation === state.sessionGeneration) {
      state.qaGraphicsSaving = false;
      renderQaGraphics();
    }
  }
}

async function refreshChromeSetting() {
  if (!state.authenticated || state.chromeSettingSaving) return;
  const request = ++state.chromeSettingRequest;
  const qaRequest = state.qaResourceRequest;
  const qaWasSaving = state.qaResourceSaving;
  const canRefreshQa = () => qaRequest === state.qaResourceRequest && !qaWasSaving &&
    !state.qaResourceSaving && !state.qaResourceDirty;
  errorAt('chrome-setting-error');
  renderChromeSetting('در حال دریافت…');
  try {
    const response = await api('/api/settings');
    if (request !== state.chromeSettingRequest) return;
    if (typeof response.auto_install_chrome !== 'boolean') throw new Error('وضعیت نصب خودکار Chrome دریافت نشد.');
    state.autoInstallChrome = response.auto_install_chrome;
    if (response.qa_resources && canRefreshQa()) {
      state.qaResources = response.qa_resources;
      errorAt('qa-resource-error');
      renderQaResources(true);
    }
  } catch (error) {
    if (request === state.chromeSettingRequest) {
      state.autoInstallChrome = null;
      errorAt('chrome-setting-error', error.message);
      if (!state.qaResources && canRefreshQa()) {
        errorAt('qa-resource-error', error.message);
        renderQaResources();
      }
    }
  } finally {
    if (request === state.chromeSettingRequest) renderChromeSetting();
  }
}

async function saveChromeSetting(event) {
  if (!state.authenticated || state.chromeSettingSaving || state.autoInstallChrome === null) return;
  const control = event.currentTarget;
  const enabled = control.checked;
  const request = ++state.chromeSettingRequest;
  const restoreFocus = document.activeElement === control;
  state.chromeSettingSaving = true;
  errorAt('chrome-setting-error');
  control.disabled = true;
  $('chrome-setting-status').textContent = 'در حال ذخیره…';
  try {
    const response = await api('/api/settings', { method: 'PUT', body: { auto_install_chrome: enabled } });
    if (request !== state.chromeSettingRequest) return;
    if (typeof response.auto_install_chrome !== 'boolean') throw new Error('ذخیرهٔ تنظیم Chrome تأیید نشد.');
    state.autoInstallChrome = response.auto_install_chrome;
  } catch (error) {
    if (request === state.chromeSettingRequest) errorAt('chrome-setting-error', error.message);
  } finally {
    if (request === state.chromeSettingRequest) {
      state.chromeSettingSaving = false;
      renderChromeSetting();
      if (restoreFocus && state.view === 'apks' && document.activeElement === document.body) control.focus();
    }
  }
}

async function refreshApks() {
  const request = ++state.apkRequest;
  errorAt('apk-list-error');
  try {
    const response = await api('/api/apks');
    if (request !== state.apkRequest) return;
    state.apks = response.apks || [];
    renderApks();
  } catch (error) { if (request === state.apkRequest) errorAt('apk-list-error', error.message); }
}

function showApkTransfer(phase, ratio, size) {
  const box = $('apk-transfer');
  const meter = $('apk-transfer-meter');
  const labels = {
    sending: 'در حال ارسال فایل',
    processing: 'ارسال تمام شد، منتظر تأیید سرور…',
    saved: 'فایل در کتابخانه ذخیره شد',
  };
  if (box.hidden || box.dataset.phase !== phase) {
    box.hidden = false;
    box.dataset.phase = phase;
    $('apk-transfer-label').textContent = labels[phase];
  }
  if (ratio === null) {
    meter.removeAttribute('value');
    $('apk-transfer-percent').textContent = '…';
    $('apk-transfer-size').textContent = '';
    return;
  }
  meter.value = Math.floor(ratio * 100);
  $('apk-transfer-percent').textContent = numbers.format(meter.value) + '٪';
  const unit = size < 1048576 ? 1024 : 1048576;
  const amount = bytes => numbers.format(Math.round(bytes / unit * 100) / 100);
  $('apk-transfer-size').textContent = amount(size * ratio) + ' / ' + amount(size) + (unit === 1024 ? ' KiB' : ' MiB');
}

function sendApk(xhr, body, fileSize) {
  return new Promise((resolve, reject) => {
    xhr.open('POST', '/api/apks');
    xhr.responseType = 'json';
    xhr.setRequestHeader('Accept', 'application/json');
    if (state.csrf) xhr.setRequestHeader('X-CSRF-Token', state.csrf);
    const update = (phase, ratio) => {
      if (state.apkUpload === xhr) showApkTransfer(phase, ratio, fileSize);
    };
    xhr.upload.onprogress = event => {
      if (!event.lengthComputable || !event.total) update('sending', null);
      else if (event.loaded >= event.total) update('processing', 1);
      else update('sending', event.loaded / event.total);
    };
    xhr.upload.onload = () => update('processing', 1);
    xhr.onload = () => {
      if (xhr.status === 201 && xhr.response?.apk && typeof xhr.response.apk === 'object') {
        resolve();
        return;
      }
      if (xhr.status === 401 && state.apkUpload === xhr) showSession({ authenticated: false });
      const fallback = xhr.status === 413 ? 'حجم فایل از حد مجاز سرور بیشتر است.'
        : xhr.status === 403 ? 'این نشست مجاز نیست. صفحه را دوباره باز کن.'
        : xhr.status === 200 || xhr.status === 201 ? 'ذخیرهٔ فایل تأیید نشد. کتابخانه را بررسی کن.'
        : 'پاسخ ناموفق پنل (' + xhr.status + ')';
      reject(new Error(typeof xhr.response?.error === 'string' ? xhr.response.error : fallback));
    };
    xhr.onerror = () => reject(new Error('ارتباط با پنل قطع شد. قبل از تلاش دوباره، کتابخانه را بررسی کن.'));
    xhr.onabort = () => reject(new Error('ارسال فایل متوقف شد.'));
    xhr.ontimeout = () => reject(new Error('مهلت آپلود تمام شد. کتابخانه را بررسی کن.'));
    xhr.send(body);
  });
}

async function uploadApk(event) {
  event.preventDefault();
  if (state.apkUpload) return;
  $('apk-transfer').hidden = true;
  errorAt('apk-upload-error');
  const input = $('apk-file');
  const file = input.files[0];
  if (!file || !/\.apk$/i.test(file.name)) { errorAt('apk-upload-error', 'یک فایل APK انتخاب کن.'); return; }
  if (!file.size) { errorAt('apk-upload-error', 'فایل انتخاب‌شده خالی است.'); return; }
  if (file.size > 250 * 1024 * 1024) { errorAt('apk-upload-error', 'حداکثر اندازهٔ فایل ۲۵۰ MiB است.'); return; }
  const body = new FormData();
  body.append('file', file);
  const generation = state.sessionGeneration;
  const xhr = new XMLHttpRequest();
  state.apkUpload = xhr;
  input.disabled = true;
  const done = busy($('apk-upload'), 'در حال آپلود…');
  showApkTransfer('sending', 0, file.size);
  try {
    await sendApk(xhr, body, file.size);
    if (generation !== state.sessionGeneration) return;
    $('apk-form').reset();
    showApkTransfer('saved', 1, file.size);
    say('APK آپلود شد. هدف نصب را در کتابخانه انتخاب کن.');
    void refreshApks();
  } catch (error) {
    if (generation === state.sessionGeneration) {
      $('apk-transfer').hidden = true;
      errorAt('apk-upload-error', error.message);
    }
  } finally {
    if (state.apkUpload === xhr) {
      state.apkUpload = null;
      input.disabled = false;
      done();
    }
  }
}

async function deployApk(event) {
  const form = event.target;
  if (!form.dataset.apkId) return;
  event.preventDefault();
  if (form.dataset.submitting) return;
  let selection;
  const allowRecovery = !$('apk-native-only').checked;
  if ($('apk-selection-mode').value === 'devices') {
    const groups = new Map();
    for (const { host, device } of selectedEntries()) {
      if (!groups.has(host.id)) groups.set(host.id, []);
      groups.get(host.id).push(Number(device.id));
    }
    if (!groups.size) { errorAt('apk-list-error', 'دستگاهی برای نصب انتخاب کن.'); return; }
    selection = { targets: Array.from(groups, ([id, device_ids]) => ({ host_id: Number(id), device_ids })) };
  } else {
    const percent = form.elements.percent.valueAsNumber;
    if (!Number.isInteger(percent) || percent < 0 || percent > 100) return;
    selection = { percent };
  }
  form.dataset.submitting = '1';
  const done = busy(form.querySelector('button[type="submit"]'), 'در حال ثبت…');
  errorAt('apk-list-error');
  try {
    const response = await api(`/api/apks/${encodeURIComponent(form.dataset.apkId)}/deploy`, { method: 'POST', body: { ...selection, allow_recovery: allowRecovery } });
    if (response.job) {
      openJob(response.job.id);
      printJob(response.job);
      say(`نصب برای ${numbers.format(response.selected_count)} دستگاه صف شد.`);
      schedulePoll(0);
    } else {
      await refreshApks();
      say('درصد ثبت شد. تعداد دستگاه‌های هدف صفر است.');
    }
  } catch (error) { errorAt('apk-list-error', error.message); }
  finally { delete form.dataset.submitting; done(); syncApkForm(form); }
}

async function submitCommand(event) {
  event.preventDefault();
  errorAt('command-error');
  try {
    const payload = commandForm();
    if (payload.action === 'delete' && !payload.dry_run) {
      const names = compressedNames(payload.host_ids);
      const target = payload.targets ? 'دستگاه‌های انتخاب‌شده' : payload.device_ids?.length ? `دستگاه‌های ${payload.device_ids.join('، ')}` : 'تمام دستگاه‌ها';
      if (!await confirmAction('حذف دستگاه‌ها', `${target} از ${names} حذف می‌شوند و دادهٔ Android آن‌ها پاک می‌شود.`, 'حذف دستگاه‌ها')) return;
      payload.confirm = true;
    }
    const finish = busy($('run-submit'), 'در حال ثبت…');
    try { await queue(payload); } finally { finish(); }
  } catch (error) {
    errorAt('command-error', error.message);
  }
}

function confirmAction(title, message, label) {
  const dialog = $('confirm-dialog');
  if (dialog.open) return Promise.resolve(false);
  $('confirm-title').textContent = title;
  $('confirm-message').textContent = message;
  $('confirm-submit').textContent = label;
  dialog.returnValue = '';
  dialog.showModal();
  return new Promise((resolve) => dialog.addEventListener('close', () => resolve(dialog.returnValue === 'confirm'), { once: true }));
}

async function refreshLoops() {
  if (!state.authenticated) return;
  const generation = state.sessionGeneration;
  const response = await api('/api/loops');
  if (generation !== state.sessionGeneration) return;
  const loops = response.loops || [];
  const signature = JSON.stringify(loops);
  if (signature === state.loopSignature) return;
  state.loops = loops;
  state.loopSignature = signature;
  renderLoops();
}

function renderLoops() {
  const list = state.loops.map((loop) => {
    const item = make('div', 'loop-row');
    const info = make('div');
    const count = loop.commands?.length || 0;
    info.append(make('strong', '', loop.name), make('p', '', `${numbers.format(count)} فرمان · ${numbers.format(loop.repeat_count || 1)} دور`));
    const controls = make('div', 'inline-actions');
    controls.append(button('انتخاب', 'load-loop', 'secondary compact', { loop: loop.id }), button('حذف', 'remove-loop', 'plain compact', { loop: loop.id }));
    item.append(info, controls);
    return item;
  });
  $('saved-loops').replaceChildren(...(list.length ? list : [make('p', 'empty-line', 'هنوز فهرستی ذخیره نشده است.')]));
}

function loadLoop(id) {
  if (explicitSelection()) {
    say('برای اجرای فهرست SSH، ابتدا «انتخاب براساس سرور» را بزن.');
    return;
  }
  const loop = state.loops.find((item) => String(item.id) === String(id));
  if (!loop) return;
  $('command-type').value = 'loop';
  $('loop-name').value = loop.name || '';
  $('loop-commands').value = (loop.commands || []).join('\n');
  $('loop-repeat').value = loop.repeat_count ?? 1;
  $('loop-delay').value = loop.interval_seconds ?? 0;
  $('loop-stop-error').checked = Boolean(loop.stop_on_error ?? true);
  errorAt('command-error');
  syncCommandForm();
  $('loop-commands').focus();
}

async function saveLoop() {
  errorAt('command-error');
  try {
    const name = $('loop-name').value.trim();
    if (!name) throw new Error('برای فهرست یک نام وارد کن.');
    const payload = { name, ...loopForm() };
    const finish = busy($('save-loop'), 'در حال ذخیره…');
    try {
      await api('/api/loops', { method: 'POST', body: payload });
      await refreshLoops();
      say('فهرست ذخیره شد.');
    } finally { finish(); }
  } catch (error) { errorAt('command-error', error.message); }
}

async function removeLoop(id) {
  const loop = state.loops.find((item) => String(item.id) === String(id));
  if (!loop || !await confirmAction('حذف فهرست ذخیره‌شده', `فهرست «${loop.name}» از پنل حذف می‌شود.`, 'حذف فهرست')) return;
  await api(`/api/loops/${encodeURIComponent(id)}`, { method: 'DELETE' });
  await refreshLoops();
  say('فهرست حذف شد.');
}

function clearHostSecrets() {
  $('host-password').value = '';
  $('host-password').type = 'password';
  $('host-identity').value = '';
  $('host-identity-passphrase').value = '';
  $('host-key-file').value = '';
  $('show-password').textContent = 'نمایش';
  $('show-password').setAttribute('aria-pressed', 'false');
}

function hostAuthMode() {
  if (state.editingHost && !$('host-replace-auth').checked) return 'keep';
  return $('host-use-key').checked ? 'private_key' : 'password';
}

function syncHostAuth() {
  const method = hostAuthMode();
  const password = method === 'password';
  const identity = method === 'private_key';
  $('host-use-key').disabled = method === 'keep';
  $('host-replace-auth').disabled = !state.editingHost;
  $('host-password-field').hidden = method === 'keep';
  $('host-password').disabled = !password;
  $('host-password').required = password;
  $('show-password').disabled = !password;
  $('host-key-fields').hidden = !identity;
  for (const id of ['host-identity', 'host-identity-passphrase', 'host-key-file']) $(id).disabled = !identity;
  if (!identity) $('host-key-paste').open = false;
}

function showHostForm(hostId) {
  const host = hostId ? hostBy(hostId) : null;
  if (hostId && !host) return;
  state.hostFormGeneration += 1;
  state.editingHost = host;
  $('host-form').reset();
  clearHostSecrets();
  $('host-key-paste').open = false;
  $('host-submit').disabled = false;
  $('host-submit').textContent = host ? 'ذخیرهٔ تغییرات' : 'ثبت و بررسی سرور';
  $('host-dialog-title').textContent = host ? 'ویرایش اتصال SSH' : 'افزودن سرور';
  $('host-dialog-note').textContent = host ? `روش ورود فعلی · ${hostAuthLabel(host)}` : 'وضعیت Xenoid پس از ثبت بررسی می‌شود.';
  $('host-replace-auth-field').hidden = !host;
  $('host-use-key').checked = host?.auth_method !== 'password';
  $('host-count-field').hidden = !!host;
  $('host-device-count').disabled = !!host;
  if (host) {
    $('host-name').value = host.name || '';
    $('host-address').value = host.hostname;
    $('host-port').value = host.port;
    $('host-username').value = host.username;
    $('host-fingerprint').value = host.host_key_fingerprint || '';
  }
  syncHostAuth();
  errorAt('host-error');
  if ($('host-detail-dialog').open) $('host-detail-dialog').close();
  $('host-dialog').showModal();
  $('host-address').focus();
}

async function hostPrivateKey() {
  const file = $('host-key-file').files[0];
  const pasted = $('host-identity').value.trim();
  if (file && pasted) throw new Error('کلید را از فایل انتخاب کن یا متن آن را وارد کن.');
  if (file && file.size > 65536) throw new Error('حجم فایل کلید بیش از ۶۴ کیلوبایت است.');
  const identity = (file ? await file.text() : pasted).trim();
  if (!identity) throw new Error('فایل یا متن کلید خصوصی را وارد کن.');
  if (!/^-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----\r?\n/.test(identity)) throw new Error('متن باید با سرآیند یک کلید خصوصی OpenSSH یا PEM شروع شود.');
  return identity;
}

function safeHostError(error, submitted) {
  const keyParts = submitted.identity ? submitted.identity.split(/\r?\n/) : [];
  const secrets = [submitted.password, submitted.identity_passphrase, ...keyParts].filter(Boolean);
  return secrets.some((secret) => error.message.includes(secret)) ? 'ذخیرهٔ اطلاعات ورود SSH انجام نشد.' : error.message;
}

async function saveHost(event) {
  event.preventDefault();
  errorAt('host-error');
  const generation = state.hostFormGeneration;
  const host = state.editingHost;
  const finish = busy($('host-submit'), 'در حال ثبت…');
  $('host-use-key').disabled = true;
  $('host-replace-auth').disabled = true;
  const data = {};
  try {
    const form = new FormData($('host-form'));
    const fields = {
      name: String(form.get('name')).trim(), hostname: String(form.get('hostname')).trim(),
      port: numericField('host-port', 1, 65535), username: String(form.get('username')).trim(),
    };
    for (const [field, value] of Object.entries(fields)) if (!host || host[field] !== value) data[field] = value;
    const fingerprint = String(form.get('fingerprint')).trim();
    if (host ? fingerprint !== (host.host_key_fingerprint || '') : fingerprint) data.host_key_fingerprint = fingerprint || null;
    if (!host) data.device_count = deviceCountField('host-device-count', 0);
    const method = hostAuthMode();
    if (method === 'password') data.password = $('host-password').value;
    if (method === 'private_key') {
      const passphrase = $('host-identity-passphrase').value;
      data.identity = await hostPrivateKey();
      if (passphrase) data.identity_passphrase = passphrase;
    }
    if (generation !== state.hostFormGeneration) return;
    if (!Object.keys(data).length) throw new Error('تغییری برای ذخیره وجود ندارد.');
    clearHostSecrets();
    const path = host ? `/api/hosts/${encodeURIComponent(host.id)}` : '/api/hosts';
    const result = await api(path, { method: host ? 'PATCH' : 'POST', body: data });
    schedulePoll(0);
    if (generation !== state.hostFormGeneration) return;
    $('host-form').reset();
    $('host-dialog').close();
    if (result.job?.id) {
      openJob(result.job.id);
      printJob(result.job);
    }
    say(host ? 'تغییرات اتصال ذخیره شد.' : 'سرور ثبت شد و بررسی آن در صف اجرا قرار گرفت.');
  } catch (error) {
    if (generation === state.hostFormGeneration) errorAt('host-error', safeHostError(error, data));
  } finally {
    if (generation === state.hostFormGeneration) {
      clearHostSecrets();
      syncHostAuth();
      finish();
    }
  }
}

function offerHost(id) {
  const host = hostBy(id);
  if (!host) return;
  $('host-detail-title').textContent = host.name || host.hostname;
  $('host-detail-address').textContent = `${host.username}@${host.hostname}:${host.port}`;
  const summary = make('dl', 'detail-list');
  const place = (label, value) => {
    const detail = make('dd');
    detail.append(value instanceof Node ? value : document.createTextNode(value || '—'));
    summary.append(make('dt', '', label), detail);
  };
  place('وضعیت', badge(hostStatus(host)));
  place('Xenoid', host.installed === true ? 'نصب‌شده' : host.installed === false ? 'نصب نشده' : 'نامشخص');
  place('روش ورود SSH', hostAuthLabel(host));
  place('آخرین بررسی', dateText(host.last_checked));
  place('اثر انگشت SSH', bdi(host.host_key_fingerprint));
  place('دستگاه‌ها', numbers.format(host.devices.length));
  if (host.last_error) place('آخرین خطا', host.last_error);
  const controls = make('div', 'form-actions');
  controls.append(
    button('ویرایش اتصال', 'edit-host', 'secondary', { host: host.id }),
    button('بررسی', 'check-host', 'secondary', { host: host.id }),
    button('نصب و آماده‌سازی', 'install-host', 'secondary', { host: host.id }),
    button('ساخت دستگاه', 'create-host-devices', 'primary', { host: host.id }),
    button('حذف ثبت سرور', 'remove-host', 'danger', { host: host.id }),
  );
  $('host-detail-content').replaceChildren(summary, controls);
  $('host-detail-dialog').showModal();
}

async function removeHost(id) {
  const host = hostBy(id);
  if (!host || !await confirmAction('حذف ثبت سرور', `ثبت «${host.name || host.hostname}» و اطلاعات اتصال آن از پنل حذف می‌شود. دستگاه‌های روی سرور به کارشان ادامه می‌دهند.`, 'حذف ثبت')) return;
  await api(`/api/hosts/${encodeURIComponent(id)}`, { method: 'DELETE' });
  if ($('host-detail-dialog').open) $('host-detail-dialog').close();
  say('ثبت سرور حذف شد.');
  schedulePoll(0);
}

function updateFrameMode(context, live) {
  context.live = live;
  if (!live) window.clearTimeout(context.timer);
  $('toggle-live').textContent = live ? 'توقف نمای زنده' : 'شروع نمای زنده';
  $('screen-note').textContent = live ? 'نمای زنده با تازه‌سازی دوره‌ای تصویر' : 'اسکرین‌شات مستقیم Android';
}

function stopScreens() {
  const context = state.screen;
  if (!context) return;
  state.screen = null;
  window.clearTimeout(context.timer);
  context.controller.abort();
  for (const tile of context.tiles) if (tile.url) URL.revokeObjectURL(tile.url);
  $('screen-grid').replaceChildren();
}

function screenTile(entry) {
  const tile = make('article', 'screen-tile');
  const caption = make('div', 'screen-caption');
  caption.append(make('strong', '', entry.device.name || `phone-${entry.device.id}`), make('span', 'muted', entry.host.name || entry.host.hostname));
  const body = make('div', 'screen-body');
  const note = make('p', '', 'در حال دریافت تصویر…');
  const image = make('img');
  image.hidden = true;
  image.alt = `صفحهٔ ${entry.device.name || entry.device.id} روی ${entry.host.name || entry.host.hostname}`;
  body.append(note, image);
  const meta = make('div', 'screen-caption');
  const time = make('small', 'timestamp');
  const save = make('a', 'button plain compact', 'ذخیرهٔ PNG');
  save.download = `xenoid-${entry.host.id}-${entry.device.id}.png`;
  save.hidden = true;
  meta.append(time, save);
  tile.append(caption, body, meta);
  return { ...entry, tile, image, note, time, save, url: null };
}

async function takeFrame(context, tile) {
  try {
    const path = `/api/hosts/${encodeURIComponent(tile.host.id)}/devices/${encodeURIComponent(tile.device.id)}/screenshot`;
    const image = await api(path, { signal: context.controller.signal, image: true });
    if (state.screen !== context) return;
    const url = URL.createObjectURL(image);
    if (tile.url) URL.revokeObjectURL(tile.url);
    tile.url = url;
    tile.image.src = url;
    tile.save.href = url;
    tile.note.hidden = true;
    tile.image.hidden = false;
    tile.save.hidden = false;
    tile.time.classList.remove('error');
    tile.time.textContent = `${dateText(Date.now())} UTC`;
  } catch (error) {
    if (error.name === 'AbortError' || state.screen !== context) return;
    tile.time.classList.add('error');
    tile.time.textContent = error.message;
    if (!tile.url) tile.note.textContent = 'تصویر دریافت نشد.';
  }
}

async function takeScreenRound(context) {
  if (state.screen !== context || context.busy || !state.authenticated) return;
  window.clearTimeout(context.timer);
  context.busy = true;
  $('refresh-screens').disabled = true;
  const groups = context.hostGroups.map((tiles) => ({ tiles, next: 0 }));
  const worker = async () => {
    while (state.screen === context && groups.length) {
      const group = groups.shift();
      await takeFrame(context, group.tiles[group.next++]);
      if (group.next < group.tiles.length) groups.push(group);
    }
  };
  try { await Promise.all(Array.from({ length: Math.min(FRAME_HOSTS_IN_PARALLEL, groups.length) }, worker)); }
  finally {
    context.busy = false;
    if (state.screen === context) {
      $('refresh-screens').disabled = false;
      if (context.live && !document.hidden) context.timer = window.setTimeout(() => takeScreenRound(context), 5000);
    }
  }
}

function openScreens(entries, live) {
  if (!entries.length) throw new Error('دستگاهی برای نمایش انتخاب نشده است.');
  const dialog = $('screen-dialog');
  if (dialog.open) dialog.close();
  stopScreens();
  const tiles = entries.map(screenTile);
  const groups = new Map();
  for (const tile of tiles) {
    if (!groups.has(tile.host.id)) groups.set(tile.host.id, []);
    groups.get(tile.host.id).push(tile);
  }
  const context = { tiles, hostGroups: Array.from(groups.values()), busy: false, timer: null, controller: new AbortController() };
  state.screen = context;
  $('screen-title').textContent = entries.length === 1 ? `صفحهٔ ${entries[0].device.name || `phone-${entries[0].device.id}`}` : `صفحهٔ ${numbers.format(entries.length)} دستگاه`;
  $('screen-grid').replaceChildren(...context.tiles.map((tile) => tile.tile));
  updateFrameMode(context, live);
  dialog.showModal();
  takeScreenRound(context);
}

function selectedEntries() {
  return Array.from(state.selectedDevices).map(deviceBy).filter(Boolean);
}

function showHostDevices(id) {
  if (hostBy(id)) $('device-host-filter').value = id;
  setView('devices');
  renderDevices();
}

async function cancelSelectedJob() {
  const id = state.selectedJobId;
  if (!id || !await confirmAction('لغو پیگیری عملیات', 'پنل فرمان‌های بعدی را نمی‌فرستد. فرمانی که روی سرور شروع شده ممکن است تا پایان ادامه داشته باشد.', 'لغو پیگیری')) return;
  const response = await api(`/api/jobs/${encodeURIComponent(id)}/cancel`, { method: 'POST', body: {} });
  if (state.selectedJobId === id) printJob(response.job);
  schedulePoll(0);
}

async function copyJobOutput() {
  const output = $('job-output');
  if (!output.textContent) return;
  if (navigator.clipboard) await navigator.clipboard.writeText(output.textContent);
  else {
    const selection = window.getSelection();
    const range = document.createRange();
    range.selectNodeContents(output);
    selection.removeAllRanges();
    selection.addRange(range);
    const copied = document.execCommand('copy');
    selection.removeAllRanges();
    if (!copied) throw new Error('کپی انجام نشد. متن خروجی را انتخاب کن.');
  }
  say('خروجی کپی شد.');
}

function restoreCheckbox(type, value) {
  for (const input of document.querySelectorAll('input[data-select]')) {
    if (input.dataset.select === type && input.value === value) {
      input.focus({ preventScroll: true });
      break;
    }
  }
}

function recordSelection(evt) {
  const input = evt.target.closest('input[data-select]');
  if (!input || input.disabled) return;
  const type = input.dataset.select;
  const selection = type === 'host' ? state.selectedHosts : type === 'device' ? state.selectedDevices : state.commandTargets;
  if (input.checked) selection.add(input.value);
  else selection.delete(input.value);
  if (type === 'host') renderHosts();
  if (type === 'device') renderDevices();
  if (type === 'command-host') renderCommandTargets();
  restoreCheckbox(type, input.value);
}

async function onClick(event) {
  const control = event.target.closest('button');
  if (!control || control.disabled) return;
  if (control.dataset.view) setView(control.dataset.view);
  if (control.dataset.close && $(control.dataset.close)?.open) $(control.dataset.close).close();
  const { action, host, device, job, loop, apk } = control.dataset;
  if (!action) return;
  try {
    switch (action) {
      case 'add-host': showHostForm(); break;
      case 'edit-host': showHostForm(host); break;
      case 'host-detail': offerHost(host); break;
      case 'show-host-devices': showHostDevices(host); break;
      case 'remove-host': await removeHost(host); break;
      case 'check-host':
        if ($('host-detail-dialog').open) $('host-detail-dialog').close();
        await queue({ action: 'check', host_ids: [host] });
        break;
      case 'check-hosts': await queue({ action: 'check', host_ids: state.hosts.map((item) => item.id) }); break;
      case 'check-selected': await queue({ action: 'check', host_ids: Array.from(state.selectedHosts) }); break;
      case 'refresh-devices': {
        const filter = $('device-host-filter').value;
        await queue({ action: 'list', host_ids: filter ? [filter] : state.hosts.map((item) => item.id) });
        break;
      }
      case 'clear-host-selection': state.selectedHosts.clear(); renderHosts(); break;
      case 'command-host': openCommand({ hosts: [host], command: 'status' }); break;
      case 'install-host': openCommand({ hosts: [host], action: 'install' }); break;
      case 'create-host-devices': openCommand({ hosts: [host], action: 'create' }); break;
      case 'command-selected': openCommand({ hosts: Array.from(state.selectedHosts), command: 'status' }); break;
      case 'command-device': {
        const entry = deviceBy(device);
        if (entry) openCommand({ devices: [entry], command: 'status' });
        break;
      }
      case 'device-command-selected': openCommand({ devices: selectedEntries(), command: 'status' }); break;
      case 'script-device': scriptDesk.target([device]); break;
      case 'script-selected': scriptDesk.target(Array.from(state.selectedDevices)); break;
      case 'apk-selected':
        $('apk-selection-mode').value = 'devices';
        setView('apks');
        break;
      case 'screen-device': case 'live-device': {
        const entry = deviceBy(device);
        if (entry) openScreens([entry], action === 'live-device');
        break;
      }
      case 'screens-selected': case 'live-selected': openScreens(selectedEntries(), action === 'live-selected'); break;
      case 'proxy-on': case 'proxy-off': case 'proxy-status': await queue({ action: action.replace('-', '_'), host_ids: fleetHostIds() }); break;
      case 'refresh-apks': await refreshApks(); break;
      case 'apk-uninstall': await openApkUninstall(apk); break;
      case 'open-job': openJob(job); break;
      case 'load-loop': loadLoop(loop); break;
      case 'remove-loop': await removeLoop(loop); break;
    }
  } catch (error) { say(error.message, true); }
}

$('login-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  errorAt('login-error');
  const finish = busy($('login-submit'), 'در حال ورود…');
  const data = { username: $('login-user').value.trim(), password: $('login-password').value };
  $('login-password').value = '';
  try {
    const result = await api('/api/login', { method: 'POST', body: data });
    if (!result.authenticated) throw new Error('ورود به پنل تأیید نشد.');
    showSession(result);
  } catch (error) {
    errorAt('login-error', error.message);
    $('login-password').focus();
  } finally { finish(); }
});
$('logout').addEventListener('click', async () => {
  try { await api('/api/logout', { method: 'POST', body: {} }); showSession({ authenticated: false }); }
  catch (error) { say(error.message, true); }
});
$('add-host').addEventListener('click', () => showHostForm());
$('host-form').addEventListener('submit', saveHost);
$('host-dialog').addEventListener('close', () => {
  if ($('host-dialog').open) return;
  state.hostFormGeneration += 1;
  state.editingHost = null;
  clearHostSecrets();
});
function changeHostAuth(event) {
  if (event.target.id === 'host-replace-auth' && !event.target.checked) {
    $('host-use-key').checked = state.editingHost?.auth_method !== 'password';
  }
  clearHostSecrets();
  syncHostAuth();
  errorAt('host-error');
}
$('host-use-key').addEventListener('change', changeHostAuth);
$('host-replace-auth').addEventListener('change', changeHostAuth);
$('show-password').addEventListener('click', () => {
  const control = $('show-password');
  const currentlyVisible = $('host-password').type === 'text';
  $('host-password').type = currentlyVisible ? 'password' : 'text';
  control.textContent = currentlyVisible ? 'نمایش' : 'پنهان';
  control.setAttribute('aria-pressed', String(!currentlyVisible));
});
$('refresh').addEventListener('click', () => {
  if (state.view === 'apks') refreshChromeSetting();
  if (state.view === 'proxy') refreshProxyRouting();
  if (state.view === 'profiles') profileDesk.refresh(true);
  schedulePoll(0);
});
$('host-search').addEventListener('input', renderHosts);
$('device-host-filter').addEventListener('change', renderDevices);
$('select-hosts').addEventListener('change', (event) => {
  for (const host of matchingHosts()) {
    if (event.target.checked) state.selectedHosts.add(host.id);
    else state.selectedHosts.delete(host.id);
  }
  renderHosts();
});
$('select-devices').addEventListener('change', (event) => {
  for (const { key } of matchingDevices()) {
    if (event.target.checked) state.selectedDevices.add(key);
    else state.selectedDevices.delete(key);
  }
  renderDevices();
});
$('command-all-hosts').addEventListener('change', (event) => {
  if (explicitSelection()) return;
  state.allCommandHosts = event.target.checked;
  renderCommandTargets();
});
$('command-type').addEventListener('change', syncCommandForm);
$('create-mode').addEventListener('change', syncCommandForm);
$('delete-preview').addEventListener('change', syncCommandForm);
$('clear-command-targets').addEventListener('click', () => {
  clearDeviceScope();
  renderCommandTargets();
  $('command-all-hosts').focus();
});
$('edit-device-targets').addEventListener('click', () => {
  state.selectedDevices = new Set(state.explicitDevices.map(({ key }) => key));
  clearDeviceScope();
  $('device-host-filter').value = '';
  setView('devices');
  renderDevices();
  $('device-host-filter').focus();
});
$('command-form').addEventListener('submit', submitCommand);
$('proxy-form').addEventListener('submit', saveProxy);
$('proxy-form').addEventListener('input', () => { state.proxyFormDirty = true; });
$('proxy-form').addEventListener('change', () => { state.proxyFormDirty = true; syncProxyDefaultOptions(); });
syncProxyDefaultOptions();
$('proxy-routing-form').addEventListener('submit', (event) => { event.preventDefault(); saveProxyRouting(false); });
$('proxy-routing-apply').addEventListener('click', () => saveProxyRouting(true));
$('proxy-routing-add').addEventListener('click', () => {
  const row = proxyRoutingRow();
  $('proxy-routing-rows').append(row);
  state.proxyRoutingDirty = true;
  renderProxyRouting();
  row.querySelector('[data-routing-domain]').focus();
});
$('proxy-routing-rows').addEventListener('click', (event) => {
  const remove = event.target.closest('[data-routing-remove]');
  if (!remove) return;
  remove.closest('.proxy-routing-row').remove();
  state.proxyRoutingDirty = true;
  renderProxyRouting();
});
for (const name of ['input', 'change']) $('proxy-routing-fields').addEventListener(name, () => {
  state.proxyRoutingDirty = true;
  renderProxyRouting();
});
$('chrome-auto-install').addEventListener('change', saveChromeSetting);
$('qa-graphics-form').addEventListener('submit', (event) => { event.preventDefault(); saveQaGraphics(false); });
$('qa-graphics-apply').addEventListener('click', () => saveQaGraphics(true));
$('qa-graphics-reload').addEventListener('click', () => { state.qaGraphicsDirty = false; refreshQaGraphics(); });
for (const event of ['input', 'change']) $('qa-graphics-form').addEventListener(event, () => {
  state.qaGraphicsDirty = true;
  renderQaGraphics();
});
$('qa-resource-form').addEventListener('submit', (event) => { event.preventDefault(); saveQaResources(false); });
$('qa-resource-apply').addEventListener('click', () => saveQaResources(true));
$('qa-resource-render-mode').addEventListener('change', () => {
  if ($('qa-resource-render-mode').value === '15') {
    $('qa-resource-fps-mode').value = 'custom';
    $('qa-resource-fps').value = 60;
    $('qa-resource-scale-mode').value = 'preserve';
    $('qa-resource-side').value = 1080;
    $('qa-resource-dpi').value = 420;
  }
});
$('qa-resource-form').addEventListener('input', () => { state.qaResourceDirty = true; renderQaResources(); });
$('qa-resource-form').addEventListener('change', () => { state.qaResourceDirty = true; renderQaResources(); });
$('apk-file').addEventListener('change', () => {
  if (!state.apkUpload) {
    $('apk-transfer').hidden = true;
    errorAt('apk-upload-error');
  }
});
$('apk-form').addEventListener('submit', uploadApk);
$('apk-selection-mode').addEventListener('change', renderFleetScope);
$('apk-list').addEventListener('submit', deployApk);
$('apk-uninstall-form').addEventListener('submit', submitApkUninstall);
$('apk-uninstall-refresh').addEventListener('click', () => {
  const context = state.apkUninstall;
  if (context) loadApkUninstallPreview(context);
});
$('apk-uninstall-select-all').addEventListener('change', (event) => {
  const context = state.apkUninstall;
  if (!context || !currentApkUninstall(context) || context.loading || context.confirming || context.submitting) return;
  context.selected = new Set(event.target.checked ? context.devices.filter((device) => device.status === 'installed').map((device) => device.key) : []);
  syncApkUninstall(context);
});
$('apk-uninstall-devices').addEventListener('change', (event) => {
  const input = event.target.closest('input[data-apk-uninstall-device]');
  const context = state.apkUninstall;
  if (!input || input.disabled || !context || !currentApkUninstall(context) || context.loading || context.confirming || context.submitting) return;
  if (!context.devices.some((device) => device.key === input.value && device.status === 'installed')) return;
  if (input.checked) context.selected.add(input.value);
  else context.selected.delete(input.value);
  syncApkUninstall(context);
});
$('apk-uninstall-dialog').addEventListener('cancel', (event) => {
  if (state.apkUninstall?.submitting) event.preventDefault();
});
$('apk-uninstall-dialog').addEventListener('close', () => {
  if ($('apk-uninstall-dialog').open) return;
  const context = state.apkUninstall;
  if (!context) return;
  context.closed = true;
  context.controller?.abort();
  state.apkUninstall = null;
  if (context.confirming && $('confirm-dialog').open) $('confirm-dialog').close('cancel');
});
$('save-loop').addEventListener('click', saveLoop);
$('refresh-screens').addEventListener('click', () => state.screen && takeScreenRound(state.screen));
$('toggle-live').addEventListener('click', () => {
  if (!state.screen) return;
  updateFrameMode(state.screen, !state.screen.live);
  if (state.screen.live && !document.hidden) takeScreenRound(state.screen);
});
$('screen-dialog').addEventListener('close', () => { if (!$('screen-dialog').open) stopScreens(); });
$('job-cancel').addEventListener('click', () => cancelSelectedJob().catch((err) => say(err.message, true)));
$('job-copy').addEventListener('click', () => copyJobOutput().catch((err) => say(err.message, true)));
window.addEventListener('hashchange', () => state.authenticated && setView(location.hash.slice(1)));
document.addEventListener('visibilitychange', () => {
  if (!state.screen?.live) return;
  if (document.hidden) window.clearTimeout(state.screen.timer);
  else takeScreenRound(state.screen);
});
document.addEventListener('change', recordSelection);
document.addEventListener('click', onClick);
scriptDesk.bind();
profileDesk.bind();

api('/api/session').then(showSession).catch((error) => {
  showSession({ authenticated: false });
  errorAt('login-error', error.message);
});
