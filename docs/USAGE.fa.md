# نصب و استفاده

[English](USAGE.md) · [简体中文](USAGE.zh-CN.md) · [日本語](USAGE.ja.md) · [Русский](USAGE.ru.md) · [فارسی](USAGE.fa.md)

<div dir="rtl" lang="fa">

[تنظیم سریع](GUIDED-SETUP.fa.md) · [عیب‌یابی](RECOVERY.fa.md) · [ساخت از کد منبع](BUILDING.fa.md)

<a id="choose-package"></a>

## کدام بسته را بگیرم؟

بسته را با توجه به میان‌افزار و نام کامل معماری انتخاب کنید. برای opkg از IPK و برای apk از APK استفاده کنید. وابستگی‌ها را از مخازن همان میان‌افزار بگیرید.

## دریافت و بررسی

[GitHub Releases](https://github.com/beezcheyenna/Proxy-Guard/releases)

بسته و `SHA256SUMS` را از یک انتشار بگیرید. برای APK فایل `proxy-guard-local.pem` را نیز دریافت کنید.

نمونه‌ها برای بسته‌های نسخهٔ 2.0.0 با معماری `x86_64` هستند. نام فایل دانلودشده را در `PG_PACKAGE` و فرمان نصب وارد کنید.

<div dir="ltr">

```sh
PG_PACKAGE=luci-app-proxy-guard_2.0.0-8_x86_64.ipk
# PG_PACKAGE=luci-app-proxy-guard-2.0.0-r8_x86_64.apk
awk -v f="$PG_PACKAGE" '$2 == f { print; n++ } END { if (n != 1) exit 1 }' SHA256SUMS > SHA256SUMS.selected &&
sha256sum -c SHA256SUMS.selected
```

</div>

نتیجهٔ بررسی فایل انتخابی باید `OK` باشد. با دستور `shasum -a 256 "$PG_PACKAGE"` نیز می‌توانید مقدار کامل را با سطر همان فایل در `SHA256SUMS` مقایسه کنید.

SHA256 یکپارچگی فایل را با فهرست می‌سنجد. هویت منتشرکننده را جداگانه بررسی کنید و فایل و فهرست را از یک انتشار معتبر بگیرید. برای نصب آفلاین روی میان‌افزار apk، نخست وابستگی‌های هم‌نسخه را نصب کنید.

برای APK پیش از وارد کردن کلید عمومی، `proxy-guard-local.pem` را با همان فهرست بررسی کنید. مدیر بسته با این کلید امضا را بررسی می‌کند.

<div dir="ltr">

```sh
awk '$2 == "proxy-guard-local.pem" { print; n++ } END { if (n != 1) exit 1 }' SHA256SUMS > SHA256SUMS.key &&
sha256sum -c SHA256SUMS.key
```

</div>

<a id="installation"></a>

<a id="نصب-و-حذف"></a>

## نصب بسته

فایل‌های بررسی‌شده را در `/tmp` روتر قرار دهید و فرمان مربوط به قالب بسته را با کاربر root اجرا کنید.

### IPK (opkg)

<div dir="ltr">

```sh
opkg install /tmp/luci-app-proxy-guard_2.0.0-8_x86_64.ipk
```

</div>

### APK (apk)

ابتدا کلید را نصب کنید. برای نصب آفلاین همهٔ وابستگی‌ها را از قبل آماده کنید و از `apk --no-network add` استفاده کنید.

<div dir="ltr">

```sh
mkdir -p /etc/apk/keys &&
cp /tmp/proxy-guard-local.pem /etc/apk/keys/proxy-guard-local.pem &&
chmod 0644 /etc/apk/keys/proxy-guard-local.pem &&
apk add /tmp/luci-app-proxy-guard-2.0.0-r8_x86_64.apk
```

</div>

<a id="guide-setup"></a>

## پیکربندی نخست

در LuCI، «سرویس‌ها → Proxy Guard» را باز کنید تا راهنما آغاز شود.

[تنظیم سریع](GUIDED-SETUP.fa.md) · [بررسی عملکرد محافظت](GUIDED-SETUP.fa.md#verify) · [شرایط حالت محافظت](COMPATIBILITY.fa.md#requirements)

**پس از توقف سرویس Proxy Guard ممکن است قواعد دیوار آتش همچنان دسترسی را مسدود کنند.** برای رفع مسدودی، محافظت را صریحاً غیرفعال کنید یا [مراحل بازیابی](RECOVERY.fa.md) را انجام دهید.

## ارتقا

پیش از ارتقا، از تنظیمات نسخهٔ پشتیبان بگیرید و سپس بستهٔ سازگار با میان‌افزار را نصب کنید. پس از به‌روزرسانی Proxy Guard را در LuCI باز کنید و تنظیمات ذخیره‌شده و محدودهٔ محافظت را بررسی کنید.

## حذف

فقط دستور مربوط به مدیر بستهٔ خود را اجرا کنید.

<div dir="ltr">

```sh
opkg remove luci-app-proxy-guard
apk --no-network del luci-app-proxy-guard
```

</div>

<a id="test-current-proxy"></a>
<a id="guarded-suspend"></a>
<a id="local-api"></a>
<a id="api-status"></a>
<a id="خواندن-وضعیت-محافظت"></a>
<a id="api-diagnostics"></a>
<a id="اجرای-عیبیابی"></a>
<a id="api-block"></a>
<a id="درخواست-مسدودی-موقت"></a>
<a id="api-cancel"></a>
<a id="لغو-مسدودی-موقت"></a>
<a id="خطاهای-رایج"></a>
<a id="test-startup-protection"></a>

[آزمایش پراکسی فعلی](USER-GUIDE.fa.md#test-current-proxy) · [آزمون محافظت هنگام راه‌اندازی](GUIDED-SETUP.fa.md#test-startup-protection) · [خواب و بیدار شدن](USER-GUIDE.fa.md#guarded-suspend) · [رابط محلی API](API.fa.md)

[راهنمای کاربر](USER-GUIDE.fa.md) · [عیب‌یابی و بازیابی](RECOVERY.fa.md)

</div>
