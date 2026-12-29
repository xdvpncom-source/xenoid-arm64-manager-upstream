/* Fleet previews only: no input, streaming session, or guest configuration. */
(function (root) {
  'use strict';
  // Match the server interval and keep simultaneous host capture batches bounded.
  const INTERVAL_MS = 10000;
  const MAX_BATCHES = 4;
  const BATCH_SIZE = 6;

  function createScheduler({ capture, onResult = () => {}, onError = () => {}, onActivity = () => {},
    now = () => performance.now(), setTimer = setTimeout, clearTimer = clearTimeout,
    intervalMs = INTERVAL_MS, maxBatches = MAX_BATCHES }) {
    const entries = new Map();
    const lastStarted = new Map();
    const pending = new Set();
    let groups = [];
    let active = false;
    let timer = null;
    let epoch = 0;
    const phase = (index, count) => index * intervalMs / Math.max(1, count);
    function dueAt(group) {
      return Math.max(group.next, ...group.entries.map((entry) => (lastStarted.get(entry.key) ?? -Infinity) + intervalMs));
    }
    function busy(group) {
      return Array.from(pending).some((flight) => flight.group.hostKey === group.hostKey);
    }
    function pump() {
      clearTimer(timer);
      timer = null;
      if (!active) return;
      const due = groups.filter((group) => dueAt(group) <= now())
        .sort((a, b) => dueAt(a) - dueAt(b) || a.order - b.order);
      for (const group of due) {
        if (pending.size >= maxBatches) break;
        if (busy(group)) continue;
        const started = now();
        group.next = started + intervalMs;
        for (const entry of group.entries) lastStarted.set(entry.key, started);
        const flight = { group: { ...group, entries: group.entries.map((entry) => ({ ...entry })) }, epoch, controller: new AbortController() };
        pending.add(flight);
        onActivity();
        Promise.resolve().then(() => {
          if (!flight.controller.signal.aborted) return capture(flight.group, { signal: flight.controller.signal });
        }).then((result) => {
          if (active && epoch === flight.epoch && !flight.controller.signal.aborted) onResult(flight.group, result);
        }, (error) => {
          if (active && epoch === flight.epoch && !flight.controller.signal.aborted) onError(flight.group, error);
        }).catch(() => { /* A rendering failure must not stop scheduling other cards. */ }).finally(() => {
          pending.delete(flight);
          onActivity();
          if (active) pump();
        });
      }
      if (active) timer = setTimer(pump, 100);
    }
    function setEntries(values) {
      entries.clear();
      for (const entry of values) entries.set(entry.key, entry);
      for (const flight of pending) {
        if (flight.group.entries.some((entry) => {
          const current = entries.get(entry.key);
          return !current || !current.enabled || current.identity !== entry.identity;
        })) flight.controller.abort();
      }
      const hosts = new Map();
      for (const entry of entries.values()) if (entry.enabled) {
        if (!hosts.has(entry.hostKey)) hosts.set(entry.hostKey, []);
        hosts.get(entry.hostKey).push(entry);
      }
      const previous = new Map(groups.map((group) => [group.key, group]));
      const next = [];
      for (const [hostKey, members] of hosts) {
        for (let offset = 0; offset < members.length; offset += BATCH_SIZE) {
          const chunk = members.slice(offset, offset + BATCH_SIZE);
          const key = `${hostKey}:${chunk.map((entry) => entry.key).join(',')}`;
          next.push({ key, hostKey, entries: chunk, order: next.length, next: previous.get(key)?.next ?? null });
        }
      }
      next.forEach((group, index) => { if (group.next === null) group.next = now() + phase(index, next.length); });
      groups = next;
      for (const [key, started] of lastStarted) {
        if (!entries.has(key) && started + intervalMs <= now()
            && !Array.from(pending).some((flight) => flight.group.entries.some((entry) => entry.key === key))) lastStarted.delete(key);
      }
      if (active) pump();
    }
    function setActive(value) {
      if (active === value) return;
      active = value;
      epoch += 1;
      clearTimer(timer);
      timer = null;
      if (!active) for (const flight of pending) flight.controller.abort();
      if (active) {
        groups.forEach((group, index) => { group.next = Math.max(now() + phase(index, groups.length), dueAt(group)); });
        pump();
      }
      onActivity();
    }
    function snapshot() {
      return { active, pending: pending.size, devices: entries.size, groups: groups.length,
        delayed: groups.filter((group) => dueAt(group) + 1000 < now()).reduce((sum, group) => sum + group.entries.length, 0) };
    }
    return { setEntries, setActive, snapshot };
  }

  function sameRuntime(frame, entry) {
    return frame && String(frame.device_id) === String(entry.device.id)
      && frame.container_id === entry.device.container_id && frame.instance_id === entry.device.instance_id
      && frame.resource_tag === entry.device.resource_tag;
  }
  function decodePNG(value) {
    if (typeof value !== 'string' || value.length > 2 * 1024 * 1024 || !value.length
        || value.length % 4 || !/^[A-Za-z0-9+/]*={0,2}$/.test(value)) throw new Error('تصویر نامعتبر دریافت شد.');
    const binary = atob(value);
    const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
    const signature = [137, 80, 78, 71, 13, 10, 26, 10];
    if (bytes.length < 33 || !signature.every((byte, index) => bytes[index] === byte)
        || String.fromCharCode(...bytes.slice(-8, -4)) !== 'IEND') throw new Error('تصویر PNG نامعتبر دریافت شد.');
    return new Blob([bytes], { type: 'image/png' });
  }
  function mount({ container, toggle, status, empty, capture, make, describe, formatTime }) {
    const cards = new Map();
    let visible = false;
    let pageActive = true;
    let requested = true;
    let ageTimer = null;
    const scheduler = createScheduler({ capture,
      onResult(group, result) {
        if (!result || String(result.host_id) !== group.hostKey || result.interval_seconds !== 10 || !Array.isArray(result.frames)) {
          failGroup(group, new Error('پاسخ تصاویر نامعتبر است.'));
          return;
        }
        const frames = new Map();
        for (const frame of result.frames) {
          const key = String(frame?.device_id);
          frames.set(key, frames.has(key) ? null : frame);
        }
        for (const entry of group.entries) {
          const card = cards.get(entry.key);
          if (!card || card.identity !== entry.identity || !card.entry.enabled) continue;
          const frame = frames.get(String(entry.device.id));
          try {
            if (!frame) throw new Error('تصویر این دستگاه در پاسخ موجود نیست.');
            if (!sameRuntime(frame, entry)) {
              clearImage(card);
              throw new Error('مشخصات دستگاه تغییر کرده؛ در انتظار تصویر تازه.');
            }
            if (frame.error) throw new Error(String(frame.error));
            if (typeof frame.captured_at !== 'number' || !Number.isFinite(frame.captured_at) || frame.captured_at <= 0
                || frame.captured_at * 1000 > Date.now() + 5000) throw new Error('زمان تصویر نامعتبر است.');
            const stamp = frame.captured_at * 1000;
            if (card.lastFrame !== null && stamp < card.lastFrame) continue;
            const blob = decodePNG(frame.png_base64);
            const url = URL.createObjectURL(blob);
            const old = card.url;
            card.url = url;
            card.image.src = url;
            card.image.hidden = false;
            card.note.hidden = true;
            card.lastFrame = stamp;
            card.error = '';
            if (old) URL.revokeObjectURL(old);
          } catch (error) { card.error = error.message || 'تصویر دریافت نشد.'; }
          renderCard(card);
        }
      },
      onError: failGroup,
      onActivity: renderOverview,
    });
    function failGroup(group, error) {
      for (const entry of group.entries) {
        const card = cards.get(entry.key);
        if (card && card.identity === entry.identity && card.entry.enabled) {
          card.error = error.message || 'تصویر دریافت نشد.';
          renderCard(card);
        }
      }
    }
    function clearImage(card) {
      if (card.url) URL.revokeObjectURL(card.url);
      card.url = null;
      card.lastFrame = null;
      card.image.removeAttribute('src');
      card.image.hidden = true;
      card.note.hidden = false;
    }
    function dispose(card) { clearImage(card); card.element.remove(); }
    function cardFor(entry) {
      const element = make('article', 'live-card');
      const heading = make('div', 'live-card-heading');
      const name = make('strong');
      const host = make('span', 'muted');
      heading.append(name, host);
      const body = make('div', 'live-card-body');
      const image = make('img');
      image.loading = 'lazy';
      image.decoding = 'async';
      image.hidden = true;
      const note = make('p', '', 'در انتظار نوبت تصویر…');
      body.append(note, image);
      const meta = make('div', 'live-card-meta');
      const age = make('span');
      const detail = make('small');
      meta.append(age, detail);
      element.append(heading, body, meta);
      return { element, name, host, image, note, age, detail, identity: entry.identity,
        entry, url: null, lastFrame: null, error: '' };
    }
    function renderOverview() {
      const snapshot = scheduler.snapshot();
      toggle.textContent = requested ? 'توقف تصاویر' : 'شروع تصاویر';
      toggle.setAttribute('aria-pressed', String(requested));
      const mode = !requested ? 'متوقف' : !visible || document.hidden ? 'مکث هنگام خروج از نمای زنده' : 'فعال';
      const text = `${cards.size} دستگاه · ${mode} · فاصلهٔ تصاویر هر دستگاه ۱۰ ثانیه${snapshot.delayed ? ` · ${snapshot.delayed} دستگاه منتظر ظرفیت` : ''}`;
      if (status.textContent !== text) status.textContent = text;
    }
    function renderCard(card) {
      const age = card.lastFrame === null ? null : Math.max(0, Math.floor((Date.now() - card.lastFrame) / 1000));
      const stale = age !== null && age >= 20;
      card.element.classList.toggle('is-stale', stale);
      card.element.classList.toggle('has-error', !!card.error);
      card.element.classList.toggle('is-stopped', !card.entry.enabled);
      card.age.textContent = age === null ? 'هنوز تصویری دریافت نشده' : `${age} ثانیه پیش${stale ? ' · تصویر قدیمی' : ''}`;
      card.detail.textContent = !card.entry.enabled ? 'دستگاه خاموش یا وضعیت نامشخص' : card.error || (card.lastFrame ? formatTime(card.lastFrame) : 'در انتظار نوبت تصویر');
      card.detail.title = card.detail.textContent;
      if (!card.url) card.note.textContent = !card.entry.enabled ? 'دستگاه روشن نیست' : card.error ? 'تصویر دریافت نشد؛ تلاش در نوبت بعدی' : !requested ? 'تصاویر متوقف است' : 'در انتظار نوبت تصویر…';
    }
    function renderStatus() { renderOverview(); for (const card of cards.values()) renderCard(card); }
    function syncActive() {
      scheduler.setActive(visible && pageActive && requested && !document.hidden);
      clearInterval(ageTimer);
      ageTimer = visible && !document.hidden ? setInterval(renderStatus, 1000) : null;
      renderStatus();
    }
    toggle.addEventListener('click', () => { requested = !requested; syncActive(); });
    document.addEventListener('visibilitychange', syncActive);
    window.addEventListener('pagehide', () => { pageActive = false; scheduler.setActive(false); clearInterval(ageTimer); });
    window.addEventListener('pageshow', () => { pageActive = true; syncActive(); });
    return {
      update(values) {
        const normalized = values.map((entry) => ({ ...entry, ...describe(entry) }));
        const keys = new Set(normalized.map((entry) => entry.key));
        for (const [key, card] of cards) if (!keys.has(key)) { dispose(card); cards.delete(key); }
        for (const entry of normalized) {
          let card = cards.get(entry.key);
          if (card && card.identity !== entry.identity) { dispose(card); cards.delete(entry.key); card = null; }
          if (!card) { card = cardFor(entry); cards.set(entry.key, card); }
          card.entry = entry;
          card.name.textContent = entry.name;
          card.host.textContent = entry.hostName;
          card.image.alt = `صفحهٔ ${entry.name} روی ${entry.hostName}`;
          container.append(card.element);
        }
        empty.hidden = normalized.length > 0;
        scheduler.setEntries(normalized);
        renderStatus();
      },
      show(value) { visible = value; syncActive(); },
      reset() {
        visible = false;
        requested = true;
        scheduler.setActive(false);
        scheduler.setEntries([]);
        clearInterval(ageTimer);
        for (const card of cards.values()) dispose(card);
        cards.clear();
        renderStatus();
      },
    };
  }
  root.XenoidLiveGrid = { createScheduler, mount, decodePNG, sameRuntime, INTERVAL_MS, MAX_BATCHES, BATCH_SIZE };
}(typeof globalThis === 'undefined' ? window : globalThis));
