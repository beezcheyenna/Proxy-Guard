# سازگاری گزارش زمان اجرا

[English](LOG_COMPATIBILITY.md) · [简体中文](LOG_COMPATIBILITY.zh-CN.md) · [日本語](LOG_COMPATIBILITY.ja.md) · [Русский](LOG_COMPATIBILITY.ru.md) · [فارسی](LOG_COMPATIBILITY.fa.md)

<div dir="rtl" lang="fa">

پایش گزارش به پایش سرویس وابسته است. افزونه با تشخیص رویداد قطع در گزارش کلاینت انتخابی می‌تواند پیش از خطای HTTPS محافظت را فعال کند. زبان LuCI بر تشخیص اثر ندارد.

## فعال شدن محافظت و بازیابی

راه‌اندازی مجدد، توقف، خطای شروع یا تغییر قواعد هدایت می‌تواند مسدودی را فعال کند. دانلود، به‌روزرسانی عادی یا خطای گره کمکی به‌تنهایی نشانهٔ توقف پراکسی اصلی نیست.

پس از راه‌اندازی مجدد، پیام پایان همان راه‌اندازی را بررسی کنید. آماده بودن سرویس‌های لازم و موفقیت بررسی تازهٔ پراکسی هم ضروری است. پیام بارگذاری قواعد به‌تنهایی کافی نیست.

**اگر افزونه وقفه‌ای در ثبت گزارش تشخیص دهد**، پس از بررسی سرویس‌ها، درگاه شنوندهٔ SOCKS و قواعد هدایت می‌تواند حتی بدون پیام پایان راه‌اندازی، بررسی اتصال را از سر بگیرد. وقفه به‌تنهایی مسدودی را رفع نمی‌کند. علت‌های باقی‌مانده را در نمای کلی ببینید.

[عیب‌یابی و بازیابی](RECOVERY.fa.md) · [جدول آزمون‌ها](TEST-MATRIX.fa.md)

## قالب‌های پشتیبانی‌شدهٔ گزارش

| کلاینت | قالب گزارش | پیام‌های قابل تشخیص |
| --- | --- | --- |
| PassWall | `YYYY-MM-DD HH:MM:SS: message` | پیام‌های ثابت چینی دربارهٔ چرخهٔ اجرا و شناسه‌های قدیمی. |
| PassWall2 | `YYYY-MM-DD HH:MM:SS: message` | پیام‌های چرخهٔ اجرا به انگلیسی، چینی ساده‌شده و سنتی، روسی و فارسی. |
| OpenClash | `YYYY-MM-DD HH:MM:SS [level] message` | شناسه‌های انگلیسی بررسی‌شده و پیام‌های بارگذاری مجدد پویا برای فایروال. |
| Nikki | `[YYYY-MM-DD HH:MM:SS] [component] message` | شناسه‌های انگلیسی App/Core/Proxy/Profile و پیام‌های شروع با تأخیر. |
| HomeProxy | `YYYY-MM-DD HH:MM:SS [DAEMON] message` | شناسه‌های انگلیسی بررسی‌شده و پیام پایان راه‌اندازی sing-box همراه نسخه. |

اگر راه‌اندازی دوباره تشخیص داده نشد، مسیر گزارش، زمان و قالب پیام‌ها را بررسی کنید. متن پیام‌ها در نسخه‌های مشتق‌شده یا ترجمه‌ها ممکن است متفاوت باشد. وقفه‌های کوتاه بین دو نوبت خواندن گزارش نیز ممکن است تشخیص داده نشوند.

<details>
<summary>زمان و محدودیت خواندن</summary>

برچسب زمان با منطقهٔ زمانی محلی روتر تفسیر می‌شود. اختلاف ثابت UTC برای زمان‌بندی جداست. تأخیر با ساعت یکنواخت سنجیده می‌شود. هر دور حداکثر ۶۴ KiB با پشتیبانی از CRLF، خط ناقص، کوتاه‌شدن و چرخش فایل خوانده می‌شود. قالب ناشناخته، زمان نامعتبر یا آینده و نبود گزارش را بررسی کنید. نمونه‌برداری تنها پیام نوشته‌شده را می‌بیند و تغییر کوتاه میان دو دور ممکن است دیده نشود.

</details>

<details>
<summary>نسخه‌های بالادست و منابع توسعه‌دهندگان</summary>

- [PassWall — 5e2bbfa8](https://github.com/Openwrt-Passwall/openwrt-passwall/tree/5e2bbfa8e6a32f7e54a7fe29891a28fb05439e52)
- [PassWall2 — 896c586a](https://github.com/Openwrt-Passwall/openwrt-passwall2/tree/896c586a27c9a7c0b9e3d75b631965dea86b9945)
- [OpenClash — e553e82e](https://github.com/vernesong/OpenClash/tree/e553e82e01c697aefbe1555261a503f425e00ccd)
- [Nikki — 78e1a751](https://github.com/nikkinikki-org/OpenWrt-nikki/tree/78e1a751d55ed0762811f054ee699049473da7b8)
- [HomeProxy — fadaa676](https://github.com/immortalwrt/homeproxy/tree/fadaa676104f59ff6ace480a780a258d846d0aec)

PassWall / PassWall2 `26.11.3-1` · [PassWall 0b969d5a](https://github.com/Openwrt-Passwall/openwrt-passwall/tree/0b969d5a49743a9725c8dc283b01753c5217dd0d) · [PassWall2 176e27cb](https://github.com/Openwrt-Passwall/openwrt-passwall2/tree/176e27cb8d9852ce9b30d2e180810b544d8fc9dc)

الگوهای گزارش HomeProxy از بازبینی `fadaa676` گرفته شده‌اند. نسخه‌های آزمایش‌شدهٔ کلاینت‌ها را در [جدول آزمون‌ها](TEST-MATRIX.fa.md) ببینید.

پیام‌های پروژه‌های بالادستی مجوزهای اصلی خود را حفظ می‌کنند. برای جزئیات به [اطلاعیه‌های ثالث](THIRD_PARTY_NOTICES.fa.md) مراجعه کنید.

</details>

</div>
