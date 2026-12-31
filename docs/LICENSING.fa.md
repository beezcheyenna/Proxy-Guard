# دامنهٔ مجوز و مواد طرف ثالث

[English](LICENSING.md) · [简体中文](LICENSING.zh-CN.md) · [日本語](LICENSING.ja.md) · [Русский](LICENSING.ru.md) · [فارسی](LICENSING.fa.md)

<div dir="rtl" lang="fa">

کد و مستندات اصلی پروژه تحت [مجوز MIT](../LICENSE) منتشر می‌شوند. اجزای شخص ثالث و مطالب برگرفته از پروژه‌های بالادستی شرایط مجوز خود را حفظ می‌کنند.

## سوابق مجوز

[اطلاعیه‌های ثالث](THIRD_PARTY_NOTICES.fa.md) مواد، وابستگی زمان اجرا و ابزار توسعه را مشخص می‌کنند. [فهرست مؤلفه‌ها](THIRD_PARTY_COMPONENTS.json) و [منابع](../LICENSES/SOURCES.json) نسخه، بازبینی، منشأ و جمع نسخهٔ مجوز را ثبت می‌کنند. اصل متن‌ها در [فهرست مجوز](../LICENSES/README.fa.md) است. حق نشر، NOTICE، شرایط فایل و تعهد ارائهٔ منبع متناظر هر مؤلفه برقرارند.

## کتابخانه‌های HTTPS همراه بسته

در بسته‌های IPK و APK، ماژول `proxy_guard_native.so` به‌صورت ایستا به nghttp2 1.72.0 (MIT)، libcurl 8.23.0 (مجوز curl) و OpenSSL 4.1.1 (مجوز Apache-2.0) پیوند خورده است. متن هر سه مجوز در `/usr/share/proxy-guard/LICENSES/UPSTREAM/` نصب می‌شود.

## UCI و وابستگی فریم‌ور

Lua، ucode، LuCI، UCI، rpcd، firewall4 و `ca-bundle` از فریم‌ور می‌آیند. در UCI بازبینی `16ff0badbde7e17ec3bd1f827ffe45922956cf86`، سرآیند `libuci.c` از LGPL v2.1 و `lua/uci.c` از GPL v2 نام می‌برد. فرادادهٔ بسته LGPL-2.1 است. بخش Lua پیوند Lua را مستقیم بارگیری می‌کند. ماژول JavaScript UCI و ماژول ucode جدا هستند.

اگر توزیع ترکیب مشمول GPL باشد، شرایط آن و تعهد منبع متناظر رعایت می‌شود. مواد و شیوهٔ یکپارچه‌سازی واقعی را بررسی کنید.

## مواد تشخیص گزارش

پیام‌ها و ترجمه‌ها از بازبینی‌های ثابت بالادست می‌آیند. فهرست دقیق ۵۵ رشتهٔ خانوادهٔ PassWall، ۱۵ OpenClash، ۱۱ Nikki و ۴ HomeProxy دارد. الگوی پویا جداست.

- اطلاعیهٔ GPL v3 برای PassWall و PassWall2 حفظ می‌شود.
- حق نشر MIT در OpenClash حفظ می‌شود.
- دستور بستهٔ Nikki، GPL-3.0-or-later است.
- اسکریپت آغاز HomeProxy، GPL-2.0-only است.

تجزیه و کنترل کد اصیل پروژه‌اند. مواد مشتق‌شدهٔ مشمول حق نشر، شرایط منبع را حفظ می‌کنند. رشتهٔ کوتاه، ترجمه و چیدمان را جدا بسنجید. پایش در فرایند ucode جدا اجرا و وضعیت JSON را با Lua مبادله می‌کند. تعهد توزیع تابع فایل، وابستگی و ترکیب واقعی است.

## توزیع

MIT، حق نشر و اطلاعیه‌های مربوط را نگه دارید. برای مواد کپی یا تغییر‌یافته، اعلامیه و سابقهٔ تغییر را حفظ و شرایط منبع را رعایت کنید. هنگام افزودن کتابخانه، فریم‌ور، هسته، `node_modules` یا فایل اجرایی، محتوای واقعی و تعهد منبع را بررسی کنید. [سلب ضمانت](DISCLAIMER.fa.md) را ببینید.

منابع بالادست (انگلیسی):

[GNU GPL FAQ](https://www.gnu.org/licenses/gpl-faq.en.html) · [GNU license compatibility](https://www.gnu.org/licenses/license-compatibility.en.html) · [Apache 2.0](https://www.apache.org/licenses/LICENSE-2.0)

</div>
