'use strict';

const profileDesk = (() => {
  let policy = null, catalog = [], records = [], selected = null, preview = null, migration = null;
  let dirty = false, saving = false, loading = false, requestEpoch = 0, detailEpoch = 0, lastRefresh = 0;
  let observationRevision = null;
  const groups = {
    build: 'مدل و بیلد Android', ids: 'شناسه‌های دستگاه', display: 'نمایش',
    input: 'ورودی و لمس رسمی', battery: 'باتری', thermal: 'حرارت',
    cpu: 'پردازندهٔ گزارش‌شده', memory: 'حافظهٔ گزارش‌شده', storage: 'ذخیره‌سازی',
    usb: 'USB', network: 'شبکه', managed: 'شناسه‌های مدیریت‌شده توسط Xenoid',
  };
  const current = (generation) => state.authenticated && generation === state.sessionGeneration;
  const key = (record) => record.host_id + '/' + record.device_id;
  const stringify = (value) => value === undefined ? '—' : JSON.stringify(value, null, 2);
  const fieldValue = (document, path) => String(path).replace(/\[(\d+)\]/g, '.$1').split('.').reduce((value, part) => value?.[part], document);
  const descriptorMutable = (item) => item.mutable !== false && !item.native_managed;
  const auditStatuses = {
    applied: 'اعمال‌شده', partial: 'اعمال جزئی', unchanged: 'بدون تغییر',
    mismatch: 'ناسازگار با درخواست', unobservable: 'قابل مشاهده نبود',
    verified_without_before: 'تأییدشده؛ بدون مشاهدهٔ قبل',
  };
  const reasonText = (reason) => ({
    'This value is descriptive or has no verified native profile setter.': 'این فیلد توصیفی است یا روش اعمال بومیِ تأییدشده ندارد.',
    'Official regenerate owns this ID; the checkbox cannot freeze it.': 'این شناسه را خود Regenerate تغییر می‌دهد و از این بخش ثابت نمی‌شود.',
    'This native image requires its 128GB/UFS3.1/f2fs storage contract.': 'این ایمیج به قالب ذخیره‌سازی ۱۲۸GB / UFS 3.1 / f2fs وابسته است.',
    'A different hardware/OS family requires a matching native image.': 'تغییر خانوادهٔ سخت‌افزار یا نسخهٔ واقعی Android به ایمیج سازگار نیاز دارد.',
    'The current native app runtime fixes this Build field; a JSON-only change is not applied consistently.': 'این مشخصهٔ Build در محیط بومی فعلی ثابت است؛ تغییر JSON به‌تنهایی آن را به‌طور یکسان برای اپ‌ها اعمال نمی‌کند.',
    'Reported JSON identity; per-surface observations show what actually changed. Fingerprint components remain linked.': 'شناسهٔ درخواستی JSON؛ گزارش هر روش خواندن نشان می‌دهد چه چیزی واقعاً تغییر کرده است. اجزای fingerprint هماهنگ می‌مانند.',
    'Kernel build suffix is compiled into the native runtime, not applied by this JSON setter.': 'این مشخصهٔ kernel در ایمیج ساخته شده و با این تنظیم JSON عوض نمی‌شود.',
    'Dimensions and input coordinate limits stay synchronized. Refresh still uses the verified display adapter.': 'ابعاد صفحه و محدودهٔ لمس هماهنگ می‌مانند؛ نرخ تصویر از مسیر نمایش تأییدشده اعمال می‌شود.',
    'The hardware PPI belongs to the fixed native display contract.': 'PPI سخت‌افزار به قالب نمایش بومی وابسته است.',
    'Compile-time hardware display modes; native JSON apply does not replace this catalog.': 'این فهرست حالت‌های سخت‌افزاری نمایش در ایمیج ساخته شده است.',
    'Battery level, charge and charging state must agree.': 'درصد باتری، ظرفیت و وضعیت شارژ باید با هم سازگار باشند.',
    'Native battery contract: scale=100, technology=Li-ion.': 'مقیاس ۱۰۰ و فناوری Li-ion از قالب بومی باتری حفظ می‌شوند.',
    'Retain the declared, present healthy Li-ion battery; scale remains 100.': 'نوع باتری Li-ion، وجود و سلامت آن و مقیاس ۱۰۰ از قالب بومی حفظ می‌شوند.',
    'Virtual thermal profile.': 'مشخصات حرارتیِ گزارش‌شدهٔ دستگاه مجازی.',
    'Virtual thermal profile temperature.': 'دمای گزارش‌شده در مشخصات حرارتی دستگاه مجازی.',
    'Thermal zone types identify fixed hardware roles.': 'نوع ناحیهٔ حرارتی، نقش ثابت سخت‌افزاری آن را مشخص می‌کند.',
    'The native sysinfo contract fixes RAM/swap; a JSON-only override would disagree with the kernel view.': 'RAM و Swap با نمای kernel هماهنگ هستند؛ تغییر تنها در JSON کافی نیست.',
    'Reported RAM/swap through native JSON and /proc; physical allocation and sysinfo may differ. Bytes/KiB and alignment remain linked.': 'RAM و Swap گزارش‌شده در JSON و ‎/proc؛ تخصیص واقعی و sysinfo ممکن است متفاوت باشند. مقدار بایت و KiB هماهنگ می‌مانند.',
    'Reported CPU identity through native JSON and /proc; physical CPU remains unchanged. Eight cores and 4+2+2 cluster agreement are required.': 'مشخصات CPU گزارش‌شده در JSON و ‎/proc؛ هشت هسته و هماهنگی کلاسترهای ۴+۲+۲ حفظ می‌شود. سخت‌افزار واقعی عوض نمی‌شود.',
    'The current eight-core hardware family is retained.': 'خانوادهٔ سخت‌افزار ۸ هسته‌ای فعلی حفظ می‌شود.',
    'Reported CPU frequency; all members of a native cluster must agree.': 'فرکانس گزارش‌شدهٔ CPU؛ هسته‌های هر کلاستر باید هماهنگ باشند.',
    'Keep the official native input-device contract.': 'شناسه و روش رسمی دستگاه ورودی حفظ می‌شود.',
    'Derived with selected display dimensions; disabling it preserves the matching dimension.': 'از ابعاد صفحه محاسبه می‌شود؛ خاموش‌کردن آن، بُعد وابسته را هم ثابت نگه می‌دارد.',
    'Keep the verified official touch-axis contract.': 'محدودهٔ محور لمس رسمی و تأییدشده حفظ می‌شود.',
    'Native USB profile metadata.': 'مشخصات USB در پروفایل بومی دستگاه.',
    'Native USB product label.': 'نام محصول USB در پروفایل بومی دستگاه.',
    'Retain the declared USB vendor/product hardware contract.': 'شناسهٔ سازنده و محصول USB در قالب سخت‌افزار بومی حفظ می‌شوند.',
    'No distinct compatible configured candidate': 'گزینهٔ متفاوت و سازگاری در مقادیر مجاز وجود نداشت.',
    'coherent build: no candidate preserves disabled/linked fields': 'برای حفظ فیلدهای غیرفعال و سازگاری بیلد، این مقدار ثابت ماند.',
    'display/input coordinates: no candidate preserves disabled/linked fields': 'برای هماهنگی اندازهٔ صفحه و محور لمس، این مقدار ثابت ماند.',
    'memory bytes/KiB: no candidate preserves disabled/linked fields': 'مقادیر بایت و KiB حافظه باید با هم سازگار باشند.',
    'CPU cluster: no candidate preserves disabled/linked fields': 'اعضای کلاستر CPU باید مقدار سازگار داشته باشند.',
    'battery charge/state: no candidate preserves disabled/linked fields': 'وضعیت، ظرفیت و شمارندهٔ شارژ باید با هم سازگار باشند.',
  }[reason] || reason);

  function inventory() {
    const control = $('profile-device');
    const choice = control.value;
    const options = records.map((record) => {
      const host = hostBy(record.host_id);
      const device = deviceBy(key(record));
      const option = make('option', '', (host?.name || host?.hostname || 'سرور ' + record.host_id) +
        ' · ' + (device?.device.name || 'phone-' + record.device_id) +
        (record.binding_current === false ? ' · پایهٔ قدیمی' : ''));
      option.value = key(record);
      return option;
    });
    if (!options.length) options.push(make('option', '', 'هنوز JSON اصلی دستگاه‌ها دریافت نشده است'));
    control.replaceChildren(...options);
    if (records.some((record) => key(record) === choice)) control.value = choice;
    control.disabled = !records.length || loading || saving;
    $('profile-inventory-status').textContent = records.length
      ? 'پایهٔ ' + numbers.format(records.length) + ' دستگاه ثبت شده است.'
      : 'پس از ثبت JSON اصلی دستگاه‌ها، فیلدها و مقادیر پایه اینجا نمایش داده می‌شوند.';
  }

  function renderStatus() {
    const ready = !!policy && catalog.length > 0;
    $('profile-policy-enabled').disabled = !ready || saving || loading;
    $('profile-policy-save').disabled = !ready || saving || loading;
    $('profile-policy-preview').disabled = !ready || !selected?.binding_current || saving || loading;
    $('profile-policy-reload').disabled = saving || loading;
    $('profile-all-on').disabled = !ready || saving || loading;
    $('profile-all-off').disabled = !ready || saving || loading;
    $('profile-policy-upgrade').hidden = !migration;
    $('profile-policy-upgrade').disabled = !migration || saving || loading;
    $('profile-refresh').disabled = saving || loading;
    $('profile-device').disabled = !records.length || saving || loading;
    for (const row of $('profile-fields').querySelectorAll('[data-profile-path]')) {
      const item = catalog.find((entry) => entry.path === row.dataset.profilePath);
      const mutable = descriptorMutable(item || {});
      const checkbox = row.querySelector('[data-profile-random]');
      if (checkbox) checkbox.disabled = !mutable || saving || loading;
      const values = row.querySelector('[data-profile-values]');
      if (values) values.disabled = !mutable || saving || loading;
    }
    $('profile-policy-status').textContent = saving ? 'در حال ذخیره…' : loading ? 'در حال دریافت…'
      : !policy ? 'هنوز پروفایلی دریافت نشده است.'
      : 'نسخهٔ ' + numbers.format(policy.revision) + (dirty ? ' · تغییرات ذخیره‌نشده' : ' · ذخیره‌شده');
  }

  function renderFields() {
    const root = $('profile-fields');
    const grouped = new Map();
    for (const item of catalog) {
      const name = item.group || item.path.split('.')[0];
      if (!grouped.has(name)) grouped.set(name, []);
      grouped.get(name).push(item);
    }
    const sections = [];
    for (const [name, items] of grouped) {
      const group = make('details', 'profile-field-group');
      group.open = ['display', 'battery'].includes(name);
      group.append(make('summary', '', (groups[name] || name) + ' · ' + numbers.format(items.length) + ' فیلد'));
      const body = make('div', 'profile-field-list');
      const priority = { 'build.fingerprint': 0, 'build.id': 1, 'build.incremental': 2, 'build.description': 3 };
      items.sort((a, b) => Number(descriptorMutable(b)) - Number(descriptorMutable(a)) ||
        (priority[a.path] ?? 100) - (priority[b.path] ?? 100) || a.path.localeCompare(b.path));
      for (const item of items) {
        const row = make('div', 'profile-field-row');
        row.dataset.profilePath = item.path;
        const checkLabel = make('label', 'profile-field-check');
        if (descriptorMutable(item)) {
          const checkbox = make('input');
          checkbox.type = 'checkbox'; checkbox.dataset.profileRandom = '';
          checkbox.checked = policy?.fields?.[item.path]?.enabled ?? true;
          checkbox.setAttribute('aria-label', 'تغییر تصادفی ' + (item.label || item.path));
          checkLabel.append(checkbox);
        }
        checkLabel.append(make('span', '', item.label || item.path));
        if (!descriptorMutable(item)) checkLabel.append(make('small', 'muted', item.native_managed ? 'مدیریت بومی' : 'ثابت'));
        const title = make('div', 'profile-field-title');
        title.append(checkLabel, make('code', 'mono', item.path));
        const note = make('p', 'field-hint', reasonText(item.reason) || (descriptorMutable(item)
          ? 'تیک روشن: انتخاب مقدار جدید در قرعهٔ بعدی' : 'توسط مسیر رسمی Xenoid مدیریت می‌شود.'));
        title.append(note);
        const values = make('div', 'profile-values-label');
        if (descriptorMutable(item)) {
          const label = make('label', '', 'مقادیر مجاز (آرایهٔ JSON)');
          const input = make('textarea', 'mono');
          input.dir = 'ltr'; input.rows = 3; input.spellcheck = false; input.dataset.profileValues = '';
          input.id = 'profile-values-' + item.path.replace(/[^A-Za-z0-9_-]/g, '-');
          label.htmlFor = input.id;
          input.value = stringify(policy?.fields?.[item.path]?.values || []);
          input.setAttribute('aria-label', 'مقادیر مجاز ' + item.path);
          values.append(label, input);
          if ((policy?.fields?.[item.path]?.values || []).length < 2) {
            values.append(make('small', 'field-hint', 'برای تغییر واقعی، یک گزینهٔ متفاوت و سازگار هم در آرایه قرار بده.'));
          }
        } else {
          values.append(make('span', 'field-hint', item.native_managed
            ? 'این مقدار از نتیجهٔ رسمی Regenerate گرفته می‌شود.'
            : 'این مقدار با قالب بومی فعلی حفظ می‌شود.'));
        }
        const observed = make('div', 'profile-observed');
        observed.append(make('span', 'field-hint', 'پایهٔ دستگاه انتخاب‌شده'),
          make('pre', 'mono', stringify(fieldValue(selected?.base_profile, item.path))));
        row.append(title, observed, values);
        body.append(row);
      }
      group.append(body); sections.push(group);
    }
    if (!sections.length) sections.push(make('p', 'empty-line', 'برای ساخت سیاست، ابتدا JSON اصلی یک دستگاه را دریافت کن.'));
    root.replaceChildren(...sections);
    filterFields(); renderStatus();
  }

  function filterFields() {
    const query = $('profile-field-search').value.trim().toLocaleLowerCase();
    for (const group of $('profile-fields').children) {
      const rows = group.querySelectorAll('[data-profile-path]');
      let visible = 0;
      for (const row of rows) {
        const matches = !query || (row.textContent + ' ' + (row.querySelector('textarea')?.value || '')).toLocaleLowerCase().includes(query);
        row.hidden = !matches;
        if (matches) visible += 1;
      }
      if (rows.length) { group.hidden = !visible; if (query && visible) group.open = true; }
    }
  }

  function collect() {
    if (!policy) throw new Error('پروفایل هنوز دریافت نشده است.');
    const copy = JSON.parse(JSON.stringify(policy));
    copy.enabled = $('profile-policy-enabled').checked;
    for (const row of $('profile-fields').querySelectorAll('[data-profile-path]')) {
      const path = row.dataset.profilePath;
      const item = catalog.find((entry) => entry.path === path);
      if (!descriptorMutable(item || {})) continue;
      let values;
      try { values = JSON.parse(row.querySelector('[data-profile-values]').value); }
      catch { throw new Error('آرایهٔ JSON برای ' + path + ' معتبر نیست.'); }
      if (!Array.isArray(values)) throw new Error('مقادیر ' + path + ' باید یک آرایهٔ JSON باشد.');
      copy.fields[path] = { ...copy.fields[path], enabled: row.querySelector('[data-profile-random]').checked, values };
    }
    return copy;
  }

  function renderDevice() {
    $('profile-base-json').textContent = selected ? stringify(selected.base_profile) : '';
    $('profile-current-json').textContent = selected ? stringify(selected.current_profile) : '';
    const display = selected?.runtime_display;
    const displayText = display?.size && display?.density
      ? ' · نمایش فعلی: \u2066' + display.size.join('×') + '\u2069 / DPI ' + display.density : '';
    $('profile-device-status').textContent = !selected ? '' :
      'پایه: ' + dateText(selected.base_captured_at) + ' · آخرین مشاهده: ' + dateText(selected.current_observed_at) +
      (selected.apply_status ? ' · آخرین اعمال: ' + ({ applied: 'اعمال‌شده', partial: 'اعمال جزئی', pending: 'در انتظار', failed: 'ناموفق' }[selected.apply_status] || selected.apply_status) + (selected.apply_revision ? ' / نسخهٔ ' + numbers.format(selected.apply_revision) : '') : '') +
      (selected.binding_current ? '' : ' · این پایه به شناسهٔ فعلی دستگاه تعلق ندارد.') +
      displayText + (selected.apply_error ? ' · ' + selected.apply_error : '');
    for (const row of $('profile-fields').querySelectorAll('[data-profile-path]')) {
      row.querySelector('.profile-observed pre').textContent = stringify(fieldValue(selected?.base_profile, row.dataset.profilePath));
    }
    renderObservation(); renderStatus();
  }

  function observationValues(values) {
    const list = make('dl', 'profile-observation-values');
    for (const [source, value] of Object.entries(values || {})) {
      list.append(make('dt', 'mono', source), make('dd', 'mono', stringify(value)));
    }
    if (!list.children.length) list.append(make('dd', 'field-hint', 'مشاهده‌ای ثبت نشده است.'));
    return list;
  }

  function filterObservations() {
    const query = $('profile-observation-search').value.trim().toLocaleLowerCase();
    for (const row of $('profile-observation-fields').children) {
      row.hidden = !!query && !row.textContent.toLocaleLowerCase().includes(query);
    }
  }

  function renderObservation() {
    const section = $('profile-observation'), root = $('profile-observation-fields');
    section.hidden = !selected;
    const open = new Set([...root.querySelectorAll('details[open]')].map((row) => row.dataset.auditPath));
    const audit = selected?.field_audit;
    const priority = { mismatch: 0, partial: 1, unobservable: 2, unchanged: 3, verified_without_before: 4, applied: 5 };
    const fields = Object.entries(audit?.fields || {}).sort(([a, x], [b, y]) =>
      (priority[x.status] ?? 6) - (priority[y.status] ?? 6) || a.localeCompare(b));
    $('profile-observation-search').disabled = !fields.length;
    $('profile-observation-empty').hidden = !!fields.length;
    $('profile-observation-empty').textContent = selected?.apply_status
      ? 'برای این اعمال، گزارش جزئی مشاهده‌ها ثبت نشده است؛ نسخه‌های قدیمی همچنان قابل نمایش‌اند.'
      : 'پس از اجرای پروفایل و ثبت مشاهده‌های واقعی، نتیجهٔ فیلدها اینجا نمایش داده می‌شود.';
    const counts = selected?.audit_summary?.counts || audit?.counts || {};
    $('profile-observation-status').textContent = audit
      ? dateText(audit.observed_at) + ' · ' + Object.entries(counts).map(([name, count]) =>
        (auditStatuses[name] || name) + ': ' + numbers.format(count)).join(' · ')
      : '';
    const failures = audit?.official_failure_counts || selected?.audit_summary?.official_failure_counts || {};
    if ((failures.properties || 0) + (failures.commands || 0) > 0) {
      $('profile-observation-status').append(' · برخی فرمان‌های رسمی کامل نشده‌اند؛ نتیجهٔ مشاهده‌شدهٔ هر فیلد را بررسی کن.');
    }
    const revision = JSON.stringify([selected ? key(selected) : null, selected?.audit_sha256,
      selected?.apply_status, selected?.apply_transaction]);
    if (revision === observationRevision) return;
    observationRevision = revision;
    root.replaceChildren(...fields.map(([path, record]) => {
      const row = make('details', 'profile-observation-row'); row.dataset.auditPath = path;
      row.open = open.has(path) || ['partial', 'mismatch', 'unobservable'].includes(record.status);
      const summary = make('summary');
      const badge = make('span', 'profile-observation-badge', auditStatuses[record.status] || record.status);
      badge.dataset.status = record.status;
      summary.append(make('code', 'mono', path), badge);
      const grid = make('div', 'profile-observation-grid');
      const requested = make('div'); requested.append(make('h3', '', 'درخواست JSON'), make('pre', 'mono', stringify(record.requested)));
      const before = make('div'); before.append(make('h3', '', 'مشاهدهٔ قبل'), observationValues(record.before));
      const observed = make('div'); observed.append(make('h3', '', 'مشاهدهٔ بعد'), observationValues(record.observed));
      grid.append(requested, before, observed); row.append(summary, grid);
      if (Array.isArray(record.reported_failures) && record.reported_failures.length) {
        row.append(make('p', 'field-hint', 'گزارش ناموفق اعمال این فیلد: ' + record.reported_failures.join('، ')));
      }
      return row;
    }));
    filterObservations();
  }

  async function loadDevice() {
    const choice = $('profile-device').value;
    const epoch = ++detailEpoch, generation = state.sessionGeneration;
    selected = null; renderDevice();
    if (!choice.includes('/')) return;
    try {
      const response = await api('/api/device-profiles/' + choice);
      if (!current(generation) || epoch !== detailEpoch) return;
      selected = response.device; renderDevice();
    } catch (error) { if (current(generation) && epoch === detailEpoch) errorAt('profile-policy-error', error.message); }
  }

  async function refresh(force = false) {
    if (!state.authenticated || saving || loading || (dirty && !force) ||
        (!force && policy && Date.now() - lastRefresh < 15000)) return;
    const epoch = ++requestEpoch, generation = state.sessionGeneration;
    loading = true; renderStatus();
    try {
      const [inventoryResponse, policyResponse] = await Promise.all([api('/api/device-profiles'), api('/api/device-profiles/policy')]);
      if (!current(generation) || epoch !== requestEpoch) return;
      const changed = force || JSON.stringify(policy) !== JSON.stringify(policyResponse.policy) ||
        JSON.stringify(catalog) !== JSON.stringify(policyResponse.catalog);
      records = inventoryResponse.devices || [];
      policy = policyResponse.policy;
      migration = policyResponse.migration || null;
      catalog = Array.isArray(policyResponse.catalog) ? policyResponse.catalog : [];
      dirty = false;
      $('profile-policy-enabled').checked = policy?.enabled === true;
      inventory(); if (changed) renderFields();
      errorAt('profile-policy-error');
      await loadDevice();
      lastRefresh = Date.now();
    } catch (error) { if (current(generation) && epoch === requestEpoch) errorAt('profile-policy-error', error.message); }
    finally { if (current(generation) && epoch === requestEpoch) { loading = false; renderStatus(); } }
  }

  async function save() {
    if (!policy || saving || loading) return;
    let candidate;
    errorAt('profile-policy-error');
    try { candidate = collect(); } catch (error) { errorAt('profile-policy-error', error.message); return; }
    const generation = state.sessionGeneration;
    saving = true; renderStatus();
    try {
      const response = await api('/api/device-profiles/policy', {
        method: 'PUT', body: { policy: candidate, expected_revision: policy.revision },
      });
      if (!current(generation)) return;
      policy = response.policy; catalog = response.catalog || catalog; migration = response.migration || null; dirty = false;
      $('profile-policy-enabled').checked = policy.enabled;
      renderFields();
      $('profile-save-result').textContent = 'نسخهٔ ' + numbers.format(policy.revision) + ' در پنل ذخیره شد.';
      if (response.distribution?.job_id) $('profile-save-result').append(' عملیات انتشار #' + response.distribution.job_id + ' ثبت شد.');
      if (response.distribution?.status === 'failed') {
        errorAt('profile-policy-error', 'تنظیمات ذخیره شد، اما انتشار آن به سرورها ثبت نشد. تنظیمات ذخیره‌شده را دوباره منتشر کن.');
      }
      say('تنظیمات پروفایل ذخیره شد.');
    } catch (error) { if (current(generation)) errorAt('profile-policy-error', error.message); }
    finally { if (current(generation)) { saving = false; renderStatus(); } }
  }

  async function makePreview() {
    if (!selected || !policy || saving || loading) return;
    let candidate;
    try { candidate = collect(); } catch (error) { errorAt('profile-policy-error', error.message); return; }
    const generation = state.sessionGeneration;
    saving = true; renderStatus(); errorAt('profile-policy-error');
    try {
      const response = await api('/api/device-profiles/preview', { method: 'POST',
        body: { host_id: selected.host_id, device_id: selected.device_id, policy: candidate } });
      if (!current(generation)) return;
      preview = response.preview;
      $('profile-preview-json').textContent = stringify(preview.profile);
      const changed = Array.isArray(preview.changed_fields) ? preview.changed_fields.length : 0;
      const unchanged = Array.isArray(preview.unchanged_enabled_fields) ? preview.unchanged_enabled_fields.length : 0;
      $('profile-preview-status').textContent = 'در JSON پیش‌نمایش، ' + numbers.format(changed) + ' فیلد انتخابی تغییر کرده است.' +
        (unchanged ? ' ' + numbers.format(unchanged) + ' فیلد روشن، گزینهٔ متفاوتِ سازگار نداشت.' : '') +
        ' نتیجهٔ واقعی بعد از اعمال بررسی می‌شود. شناسه‌های مدیریت‌شده، هنگام اجرای رسمی ساخته می‌شوند.';
      const reasons = Array.isArray(preview.unchanged_enabled_fields) ? preview.unchanged_enabled_fields : [];
      $('profile-preview-unchanged').replaceChildren(...reasons.map((item) => {
        const entry = make('li');
        entry.append(make('code', 'mono', item.path), document.createTextNode(' — ' + reasonText(item.reason)));
        return entry;
      }));
      $('profile-preview-notes').hidden = !reasons.length;
      $('profile-preview').hidden = false;
      $('profile-preview').scrollIntoView({ block: 'nearest', behavior: 'smooth' });
    } catch (error) { if (current(generation)) errorAt('profile-policy-error', error.message); }
    finally { if (current(generation)) { saving = false; renderStatus(); } }
  }

  function reset() {
    requestEpoch += 1; detailEpoch += 1;
    policy = selected = preview = migration = null; catalog = []; records = [];
    dirty = saving = loading = false; lastRefresh = 0;
    $('profile-fields').replaceChildren(); $('profile-base-json').textContent = $('profile-current-json').textContent = '';
    $('profile-preview').hidden = true; $('profile-preview-json').textContent = '';
    $('profile-preview-unchanged').replaceChildren(); $('profile-preview-notes').hidden = true;
    $('profile-save-result').textContent = ''; errorAt('profile-policy-error'); inventory(); renderStatus();
    renderObservation();
  }

  function bind() {
    $('profile-policy-form').addEventListener('submit', (event) => { event.preventDefault(); save(); });
    $('profile-refresh').addEventListener('click', () => refresh(true));
    $('profile-policy-reload').addEventListener('click', () => refresh(true));
    $('profile-device').addEventListener('change', loadDevice);
    $('profile-field-search').addEventListener('input', filterFields);
    $('profile-observation-search').addEventListener('input', filterObservations);
    $('profile-policy-upgrade').addEventListener('click', () => {
      if (!migration || saving || loading || !policy) return;
      let draft;
      try { draft = collect(); } catch (error) { errorAt('profile-policy-error', error.message); return; }
      for (const [path, values] of Object.entries(migration.fields || {})) {
        const previous = policy.fields?.[path] || { enabled: true, values: [] };
        if (JSON.stringify(values) !== JSON.stringify(previous) &&
            JSON.stringify(draft.fields?.[path] || previous) === JSON.stringify(previous)) {
          draft.fields[path] = JSON.parse(JSON.stringify(values));
        }
      }
      policy = draft;
      migration = null; dirty = true; renderFields();
      $('profile-save-result').textContent = 'مقادیر پیشنهادی جدید به پیش‌نویس اضافه شد؛ برای اعمال در قرعه‌های بعدی ذخیره کن.';
    });
    $('profile-policy-preview').addEventListener('click', makePreview);
    for (const event of ['input', 'change']) $('profile-policy-form').addEventListener(event, (e) => {
      if (e.target.id === 'profile-field-search') return;
      if (e.target.matches('[data-profile-random],[data-profile-values],#profile-policy-enabled')) {
        dirty = true; $('profile-save-result').textContent = ''; renderStatus();
      }
    });
    for (const [id, value] of [['profile-all-on', true], ['profile-all-off', false]]) $(id).addEventListener('click', () => {
      for (const check of $('profile-fields').querySelectorAll('[data-profile-random]:not(:disabled)')) check.checked = value;
      dirty = true; renderStatus();
    });
    $('profile-preview-download').addEventListener('click', () => {
      if (!preview?.profile) return;
      const url = URL.createObjectURL(new Blob([JSON.stringify(preview.profile, null, 2) + '\n'], { type: 'application/json' }));
      const link = make('a'); link.href = url; link.download = 'xenoid-profile-preview.json'; link.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    });
  }

  return { bind, reset, refresh, inventory };
})();
