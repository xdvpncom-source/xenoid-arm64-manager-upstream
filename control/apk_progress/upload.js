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
