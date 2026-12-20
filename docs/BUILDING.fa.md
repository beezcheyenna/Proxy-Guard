# ساخت و راستی‌آزمایی

[English](BUILDING.md) · [简体中文](BUILDING.zh-CN.md) · [日本語](BUILDING.ja.md) · [Русский](BUILDING.ru.md) · [فارسی](BUILDING.fa.md)

<div dir="rtl" lang="fa">

برای ساخت Proxy Guard از SDK متناظر با میان‌افزار مقصد استفاده کنید. برای سامانه‌های opkg می‌توان IPK را با ابزار مستقل هم ساخت.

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
