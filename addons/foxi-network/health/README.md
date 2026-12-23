# وضعیت مسیر VPN در پنل

این افزونه برای پنلی است که سرویس ثبت شبکهٔ فاکسی نسخهٔ ۴۵ روی آن نصب شده است. در بخش اسکریپت‌ها، کنار دستگاهی که نمونهٔ معتبر دارد، ساعت UTC، حالت مجوز `ACTIVATE_VPN`، وضعیت مسیر پیش‌فرض IPv4 و IPv6 و نتیجهٔ اعتبارسنجی اندروید نمایش داده می‌شود. هیچ فرمانی به برنامه یا رابط کاربری اندروید ارسال نمی‌شود. نتیجهٔ اجرای اسکریپت به این گزارش وابسته نیست.

## معنی وضعیت‌ها

* «مسیر پیش‌فرض دارد» یعنی در بخش شبکه‌های جاری اندروید، یک مسیر پیش‌فرض برای همان خانواده روی رابط اصلی تونل ثبت شده است. این مشاهده پاسخ موفق HTTPS را اثبات نمی‌کند.
* «در تونل مسدود است» به مسیر صریح `unreachable`، `prohibit` یا `blackhole` اشاره دارد. نبود مسیر و دادهٔ نامشخص دو وضعیت جداگانه هستند. افزونه هیچ مسیری را عوض نمی‌کند.
* زمان نمایش مربوط به شروع نمونه‌گیری است. اگر بین دو خواندن وضعیت، مالک تونل، کاربر، شناسهٔ شبکه یا مسیرها تغییر کنند، نمونه کنار گذاشته می‌شود. یک اتصال کوتاه ممکن است بین دو نمونه رخ بدهد. خالی بودن ردیف به‌تنهایی نشانهٔ قطع اتصال یا رد مجوز نیست.

پایش هر ۳۵ ثانیه پس از پایان بررسی قبلی انجام می‌شود. فقط نمونه‌های کمتر از ۷۵ ثانیه از اجرای جاری و همان دور نمایش داده می‌شوند. خروجی موقت، اطلاعات اتصال میزبان‌ها، محتوای لاگ، آدرس شبکه، شناسهٔ خام اجرا و محتوای برنامه را ذخیره نمی‌کند. سرویس وب فقط به نتیجهٔ محدودشده در `/run/xenoid-vpn-health` دسترسی خواندن دارد. اطلاعات از پاسخ احرازهویت‌شدهٔ `/api/scripts/assignments` به صفحه می‌رسند.

## نصب روی نسخهٔ سازگار

پوشهٔ مبدأ همین پوشه است. پیش از هر تغییر در پوشه‌ای خصوصی از فایل‌های جاری پنل نسخهٔ پشتیبان بگیرید. این فرایند برای نصب تازهٔ افزونه است. اگر از قبل نسخه‌ای از افزونه نصب شده یا هش‌ها متفاوت‌اند، فایل‌ها را جایگزین نکنید. پیش از انتشار، تغییر را روی کپی پنل بررسی کنید. وصله به سرویس جداگانهٔ ثبت فاکسی یا کنترلر دستگاه‌ها تغییری نمی‌دهد.

```bash
set -eu
source_dir="$PWD"
panel=$(readlink -f /opt/xenoid-fleet-panel/current)
network=/opt/xenoid-foxi-network
stage=$(mktemp -d)
mkdir -p "$stage/static"
test ! -e "$panel/vpn_health.py"
test ! -e "$network/health"
(cd "$network" && sha256sum --check "$source_dir/../fleet-after.sha256")
cp "$panel/app.py" "$stage/"
cp "$panel/static/device-scripts.js" "$stage/static/"
(
  cd "$stage"
  sha256sum --check "$source_dir/panel-before.sha256"
  git apply --check --unidiff-zero "$source_dir/panel.patch"
  git apply --unidiff-zero "$source_dir/panel.patch"
  sha256sum --check "$source_dir/panel-after.sha256"
  node --check static/device-scripts.js
)
systemd-analyze verify "$source_dir"/xenoid-vpn-health.service "$source_dir"/xenoid-vpn-health.timer
install -d -m 755 "$network/health"
install -m 644 observe.py routes.py vpn_health.py collect.py "$network/health/"
install -m 644 xenoid-vpn-health.conf /etc/tmpfiles.d/
install -m 644 xenoid-vpn-health.timer xenoid-vpn-health.service /etc/systemd/system/
systemd-tmpfiles --create /etc/tmpfiles.d/xenoid-vpn-health.conf
systemctl daemon-reload
systemctl start xenoid-vpn-health.service
runuser -u xenoid-fleetweb -- test -r /run/xenoid-vpn-health/observations.json
(
  cd "$panel"
  sha256sum --check "$source_dir/panel-before.sha256"
  install -m 644 "$source_dir/vpn_health.py" .
  install -m 644 "$stage/static/device-scripts.js" static/
  install -m 644 "$stage/app.py" .
  sha256sum --check "$source_dir/panel-after.sha256"
)
systemctl enable --now xenoid-vpn-health.timer
systemctl restart xenoid-fleet-panel
```

برای بررسی، وضعیت تایمر، خروجی `journalctl -u xenoid-vpn-health.service` و ردیف‌های پنل را پس از تازه‌سازی صفحه ببینید. پاسخ درخواست بدون ورود به بخش وضعیت اسکریپت‌ها باید ۴۰۱ باشد. برای بازگشت، تایمر را متوقف و غیرفعال کنید، دو فایل پنل را از پشتیبان برگردانید و فقط سرویس وب پنل را راه‌اندازی مجدد کنید. پس از تأیید هش‌های قبلی، فایل‌های اختصاصی افزونه را از محل نصب آن بردارید و `systemctl daemon-reload` را اجرا کنید.
