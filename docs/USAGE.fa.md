# نصب و استفاده

[English](USAGE.md) · [简体中文](USAGE.zh-CN.md) · [日本語](USAGE.ja.md) · [Русский](USAGE.ru.md) · [فارسی](USAGE.fa.md)

<div dir="rtl" lang="fa">

[تنظیم سریع](GUIDED-SETUP.fa.md) · [عیب‌یابی](RECOVERY.fa.md) · [ساخت از کد منبع](BUILDING.fa.md)

<a id="choose-package"></a>

## کدام بسته را بگیرم؟

برای opkg از IPK و برای apk از APK استفاده کنید. نام معماری بسته باید دقیقاً با معماری میان‌افزار یکسان باشد. وابستگی‌ها را از مخازن همان میان‌افزار بگیرید.

**نمونهٔ نام معماری‌ها**

<div dir="ltr">

`x86_64` · `aarch64_generic` · `aarch64_cortex-a53` · `aarch64_cortex-a72` · `aarch64_cortex-a76`

</div>

## دریافت و بررسی

[GitHub Releases](https://github.com/beezcheyenna/Proxy-Guard/releases)

بسته و `SHA256SUMS` را از یک انتشار بگیرید. برای APK فایل `proxy-guard-local.pem` را نیز دریافت کنید.

در `PG_PACKAGE` و فرمان نصب، نام فایلی را که دریافت کرده‌اید وارد کنید. [میان‌افزارها و بسته‌های آزمایش‌شده](TEST-MATRIX.fa.md#r8)

<div dir="ltr">

```sh
PG_PACKAGE=luci-app-proxy-guard_2.1.0-8_x86_64.ipk
# PG_PACKAGE=luci-app-proxy-guard-2.1.0-r8_x86_64.apk
awk -v f="$PG_PACKAGE" '$2 == f { print; n++ } END { if (n != 1) exit 1 }' SHA256SUMS > SHA256SUMS.selected &&
sha256sum -c SHA256SUMS.selected
```

</div>

نتیجهٔ بررسی فایل انتخابی باید `OK` باشد. با دستور `shasum -a 256 "$PG_PACKAGE"` نیز می‌توانید مقدار کامل را با سطر همان فایل در `SHA256SUMS` مقایسه کنید.

با SHA-256 می‌توانید فایل را با فهرست تطبیق دهید. هویت منتشرکننده را جداگانه بررسی کنید.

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
opkg install /tmp/luci-app-proxy-guard_2.1.0-8_x86_64.ipk
```

</div>

### APK (apk)

ابتدا کلید را نصب کنید. برای نصب آفلاین همهٔ وابستگی‌ها را از قبل آماده کنید و از `apk --no-network add` استفاده کنید.

<div dir="ltr">

```sh
mkdir -p /etc/apk/keys &&
cp /tmp/proxy-guard-local.pem /etc/apk/keys/proxy-guard-local.pem &&
chmod 0644 /etc/apk/keys/proxy-guard-local.pem &&
apk add /tmp/luci-app-proxy-guard-2.1.0-r8_x86_64.apk
```

</div>

<a id="guide-setup"></a>

## پیکربندی نخست

در LuCI، «Proxy Guard» را از منوی «سرویس‌ها» یا «قواعد سرویس» باز کنید تا راهنما آغاز شود.

«فعال‌سازی Proxy Guard» را علامت بزنید و «فقط پایش» را انتخاب کنید. طبق [راهنمای تنظیم اولیه](GUIDED-SETUP.fa.md) محدودهٔ حفاظت را تعیین و تنظیمات را تأیید کنید.

[بررسی عملکرد محافظت](GUIDED-SETUP.fa.md#verify) · [شرایط حالت حفاظت](COMPATIBILITY.fa.md#requirements)

**پس از توقف سرویس Proxy Guard ممکن است قواعد دیوار آتش همچنان دسترسی را مسدود کنند.** برای رفع مسدودی در «تنظیمات عمومی» علامت «فعال‌سازی Proxy Guard» را بردارید و «ذخیره و اعمال» را بزنید. اگر به LuCI دسترسی ندارید، [مراحل بازیابی](RECOVERY.fa.md) را انجام دهید.

<a id="upgrade"></a>

## ارتقا

در هر شش نسخهٔ آزمایش‌شده برای `x86_64`، با ارتقای مستقیم از 2.0.1 r2 به 2.1.0 r8 تنظیمات قبلی حفظ شد. نیازی به حذف Proxy Guard یا نصب 2.0.2 پیش از ارتقا نبود. هنگام ارتقا ممکن است برای مدت کوتاهی اتصال جدید برقرار نشود. در هر شش آزمایش، ارتباط به‌طور خودکار برقرار شد.

در OpenWrt 24.10.8 و iStoreOS 24.10.8، هنگام ارتقای بستهٔ IPK معماری `x86_64` از 2.1.0 r1 یا r7 به r8 تنظیمات سفارشی حفظ شدند. [مسیرهای ارتقای آزمایش‌شده](TEST-MATRIX.fa.md#install)

پیش از ارتقا، تغییرات در انتظار تأیید را تأیید کنید یا منتظر بمانید تا بازگردانی تنظیمات قبلی به پایان برسد. سپس از تنظیمات مسیریاب نسخهٔ پشتیبان بگیرید. فایل «دانلود محتوای ویرایشگر» در بخش «پیکربندی خام UCI» شامل تغییرات ذخیره‌نشده و اطلاعات محرمانه‌ای است که وارد کرده‌اید. مقادیر پنهان به‌صورت جای‌نگهدار باقی می‌مانند و ممکن است این فایل به‌تنهایی برای بازیابی کامل تنظیمات کافی نباشد.

بستهٔ سازگار با میان‌افزار را نصب کنید. سپس Proxy Guard را در LuCI باز کنید و تنظیمات ذخیره‌شده و محدودهٔ محافظت را بررسی کنید.

- **PassWall** — می‌توانید [جلوگیری از نشت هنگام بارگذاری مجدد](COMPATIBILITY.fa.md#passwall-reload) را روشن نگه دارید. پس از راه‌اندازی دوباره یا بارگذاری قواعد، منتظر تأیید مسیر و اتصال پراکسی بمانید.
- **کلاینت‌های API** — اگر [`GET /status`](API.fa.md#api-access) پاسخ `403 lan_required` برگرداند، مسیر برگشت از روتر به درخواست‌کننده را بررسی کنید. اکنون مبدأ همهٔ درخواست‌ها بررسی می‌شود.
- بررسی اتصال و تأیید IPv4 خروجی با [PGHB](PGHB.fa.md#validation) به TLS 1.3 نیاز دارند. اگر حفاظت فعال است، بدون غیرفعال کردن آن «[آزمایش تنظیمات پراکسی در فرم](USER-GUIDE.fa.md#test-current-proxy)» را بزنید. پیش از فعال‌سازی حفاظت برای نخستین بار، آزمایش را در حالت «فقط پایش» انجام دهید.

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

[آزمایش تنظیمات پراکسی در فرم](USER-GUIDE.fa.md#test-current-proxy) · [آزمون محافظت هنگام راه‌اندازی](GUIDED-SETUP.fa.md#test-startup-protection) · [خواب و بیدار شدن](USER-GUIDE.fa.md#guarded-suspend) · [رابط محلی API](API.fa.md)

[راهنمای کاربر](USER-GUIDE.fa.md) · [عیب‌یابی و بازیابی](RECOVERY.fa.md)

</div>
