# ساخت و راستی‌آزمایی

[English](BUILDING.md) · [简体中文](BUILDING.zh-CN.md) · [日本語](BUILDING.ja.md) · [Русский](BUILDING.ru.md) · [فارسی](BUILDING.fa.md)

<div dir="rtl" lang="fa">

برای ساخت Proxy Guard از SDK متناظر با میان‌افزار مقصد استفاده کنید. برای سامانه‌های opkg می‌توان IPK را با ابزار مستقل هم ساخت.

روی میزبان ساخت به GNU Make، Bash، Perl، CMake و Ninja نیاز دارید. از ابزارهای GCC در SDK با پشتیبانی از بهینه‌سازی هنگام پیوند (LTO) استفاده کنید. SDK سه بایگانی `nghttp2-1.72.0.tar.xz`، `openssl-4.1.1.tar.gz` و `curl-8.23.0.tar.xz` را دریافت می‌کند و هش SHA-256 آن‌ها را با مقادیر تعیین‌شده می‌سنجد. برای ساخت آفلاین، هر سه بایگانی را از پیش در حافظهٔ نهان دانلود SDK بگذارید.

SDK متغیرهای `PG_CROSS` و `PG_DL_DIR` را خودکار تنظیم می‌کند. اگر `package/src/Makefile` را مستقیم اجرا می‌کنید، در همان محیط SDK پیشوند کامپایلر متقاطع مقصد را با خط تیرهٔ پایانی در `PG_CROSS` و مسیر مطلق حافظهٔ نهان دانلود را در `PG_DL_DIR` قرار دهید.

SDK کتابخانه‌های nghttp2، OpenSSL و libcurl را به‌صورت ایستا به `proxy_guard_native.so` پیوند می‌دهد. روتر همچنان برای تأمین گواهی‌های مورد اعتماد به `ca-bundle` نیاز دارد. به‌روزرسانی کتابخانه‌های سیستم نسخه‌های تعبیه‌شده را تغییر نمی‌دهد. برای اعمال اصلاحات، نسخه، هش و اطلاعات مجوز کتابخانهٔ مربوط را به‌روز کنید، سپس Proxy Guard را دوباره بسازید و ارتقا دهید.

ترجمه‌ها از قبل کامپایل شده‌اند. فرمان ساخت ترجمه را فقط پس از ویرایش ترجمه‌ها اجرا کنید. برای ساخت جداگانهٔ IPK مسیر پوشهٔ حاوی سه فایل باینری ساخته‌شده با SDK مقصد را به `--native` بدهید.

`proxy-guard-core` · `proxy_guard_native.so` · `proxy_guard_observe.so`

<div dir="ltr">

```sh
python3 -B tools/build_translations.py /path/to/po2lmo
python3 -B tools/build_ipk.py --arch x86_64 --native /path/to/x86_64
```

</div>

برای ساخت IPK یا APK با SDK، پوشهٔ `package` را در SDK متناسب با نسخهٔ OpenWrt در مسیر `package/proxy-guard` کپی کنید. مخزن‌های وابستگی‌ها را آماده کنید و از ریشهٔ SDK فرمان `make menuconfig` را اجرا کنید. در بخش «LuCI → 3. Applications» بررسی کنید که `luci-app-proxy-guard` انتخاب شده باشد. در صورت انتخاب نبودن، آن را روی `<M>` بگذارید، پیکربندی را ذخیره کنید و بسته را بسازید.

<div dir="ltr">

```sh
make package/proxy-guard/compile V=s
find bin/packages \( -name 'luci-app-proxy-guard-*.apk' -o -name 'luci-app-proxy-guard_*.ipk' \)
```

</div>

[سازگاری](COMPATIBILITY.fa.md) · [جدول آزمون‌ها](TEST-MATRIX.fa.md) · [نصب](USAGE.fa.md)

</div>
