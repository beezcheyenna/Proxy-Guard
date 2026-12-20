# جدول آزمون‌های سازگاری

[English](TEST-MATRIX.md) · [简体中文](TEST-MATRIX.zh-CN.md) · [日本語](TEST-MATRIX.ja.md) · [Русский](TEST-MATRIX.ru.md) · [فارسی](TEST-MATRIX.fa.md)

<div dir="rtl" lang="fa">

این نتایج روی ماشین‌های مجازی `x86_64` به دست آمده‌اند و ممکن است بسته به سخت‌افزار، میان‌افزار و پیکربندی شبکه متفاوت باشند.

<a id="محیطهای-آزمایششده"></a>

## میان‌افزارهای آزمایش‌شده

- **IPK** — OpenWrt 24.10.8 · ImmortalWrt 24.10.7 · iStoreOS 24.10.8-2026073111
- **APK** — OpenWrt 25.12.6 · ImmortalWrt 25.12.2 · iStoreOS 25.12.6-2026112721

## کلاینت، هسته و حالت عبور

مسدودسازی هنگام اختلال و بازیابی دسترسی در ترکیب‌های زیر با Proxy Guard نسخهٔ `2.0.0-7` برای IPK و `2.0.0-r7` برای APK تأیید شد.

| نسخهٔ کلاینت | هسته | حالت |
| --- | --- | --- |
| PassWall 26.12.13-r1 | Xray 26.11.9 / sing-box 1.14.10 | TCP REDIRECT + UDP TPROXY · TCP/UDP TPROXY |
| PassWall2 26.12.1-r1 | Xray 26.11.9 / sing-box 1.14.10 | TCP/UDP TPROXY |
| OpenClash 0.48.002 | Mihomo 1.19.35 | REDIRECT + TPROXY · TUN |
| Nikki LuCI 1.27.0-r1 / Nikki 2026.12.12-r1 | Mihomo 1.19.35 | REDIRECT + TPROXY · TUN |
| HomeProxy `1790927939~fadaa67` | sing-box 1.14.10 | REDIRECT + TPROXY · system TUN |

<a id="هستهها-و-آزمونهای-تکمیلی"></a>

## هسته‌های دیگر پراکسی

آزمون‌های پیشین · PassWall روی ImmortalWrt 24.10.6 و 25.12.2

| هسته | نسخه | دامنه و محدودیت‌ها |
| --- | --- | --- |
| Hysteria2 | 2.13.0 | مسدودی و بازیابی تأیید شد. |
| Shadowsocks-Rust | 1.25.0 | مسدودی و بازیابی تأیید شد. عبور IPv6 از پراکسی را جداگانه بررسی کنید. |
| NaiveProxy | 154.0.8037.49-r5 / ImmortalWrt 25: 154.0.8037.49.5-r1 | HTTPS و QUIC تأیید شدند. رلهٔ عمومی UDP پشتیبانی نمی‌شود. |
| sing-box ShadowTLS v3 → ShadowTLS | sing-box 1.14.4 / shadow-tls 0.2.25 | عبور TCP از پراکسی، مسدودی و بازیابی تأیید شد. UDP را جداگانه بررسی کنید. |

<a id="محدودیتها"></a>

## محدودیت‌های شناخته‌شده

- ترافیک مستقیم نیز ممکن است مسدود شود. در حالت REDIRECT عبور IPv6 از پراکسی را جداگانه بررسی کنید.
- در PassWall تنظیم IPv6 TPROXY را بررسی کنید. در OpenClash گزینهٔ IPv6 UDP را فعال کنید و در HomeProxy عملکرد IPv6 UDP را روی میان‌افزار خود بسنجید.
- بررسی سرتاسری کلاینت بومی ShadowTLS 0.2.25 کامل نشده است.

[سازگاری و محدودیت‌ها](COMPATIBILITY.fa.md) · [بررسی عملکرد محافظت](GUIDED-SETUP.fa.md#verify) · [سازگاری گزارش زمان اجرا](LOG_COMPATIBILITY.fa.md)

</div>
