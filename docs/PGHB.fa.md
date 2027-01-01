# ضربان PGHB و عیب‌یابی

[English](PGHB.md) · [简体中文](PGHB.zh-CN.md) · [日本語](PGHB.ja.md) · [Русский](PGHB.ru.md) · [فارسی](PGHB.fa.md)

<div dir="rtl" lang="fa">

## از کدام نشانی استفاده کنیم؟

| نشانی | کاربرد |
| --- | --- |
| PGHB رسمی `https://hb.pghb.app/` | بررسی سبک اتصال از طریق SOCKS محلی. در صورت فعال بودن تطبیق IPv4 خروجی، می‌توان از همان پاسخ استفاده کرد. این نشانی مقصد پیش‌فرض عیب‌یابی از طریق API با گزینهٔ «بررسی عادی اتصال» است. |
| PGHB رسمی `https://hb.pghb.app/f` | در LuCI ابتدا روی «آزمایش تنظیمات پراکسی در فرم» و سپس روی «اجرای عیب‌یابی کامل با سرویس رسمی HTTPS» بزنید. عیب‌یابی با تنظیمات اعمال‌شدهٔ پراکسی به این نشانی وصل می‌شود، حتی اگر برای بررسی‌های دوره‌ای سایت‌های دیگر را انتخاب کرده باشید. برای استفاده از `/f` در عیب‌یابی API، در «نشانی سرویس رسمی برای عیب‌یابی از طریق API» گزینهٔ «عیب‌یابی کامل» را انتخاب کنید. |
| مسیر `/cgi-bin/proxy-guard-api/*` روی روتر | API کنترل محلی روتر. از نشانی بازگشتی یا دستگاهی که روتر از طریق `lan` مستقیماً به آن دسترسی دارد، UUID را با HTTPS بفرستید. [شرایط دسترسی](API.fa.md#api-access) |

با انتخاب «[آزمایش تنظیمات پراکسی در فرم](USER-GUIDE.fa.md#test-current-proxy)» اتصال HTTPS از طریق SOCKS با مقادیر فرم، از جمله تغییرات ذخیره‌نشده، بررسی می‌شود. اگر بررسی IPv4 خروجی فعال باشد، نشانی خروجی هم بررسی می‌شود. این آزمایش UDP را بررسی نمی‌کند و وضعیت حفاظت را تغییر نمی‌دهد. موفقیت درخواست PGHB فقط عبور همان درخواست از SOCKS را تأیید می‌کند. وضعیت فعلی دسترسی دستگاه را در نمای کلی ببینید.

<a id="قواعد-اعتبارسنجی-در-proxy-guard-202"></a>
<a id="validation"></a>

## قواعد اعتبارسنجی در Proxy Guard 2.1.0

ضربان قلب رسمی (`/`)، تأیید IPv4 خروجی با پاسخ آن و عیب‌یابی کامل (`/f`) به **TLS 1.3** نیاز دارند. نسخهٔ داخلی OpenSSL 4.1.1 گروه `X25519MLKEM768` را ترجیح می‌دهد، اما گروه‌های دیگر تبادل کلید را هم در صورت پشتیبانی هر دو طرف می‌پذیرد. بررسی HTTPS سایت‌های شخص ثالث و استعلام IP خروجی از سرویس‌های شخص ثالث با TLS 1.2 و بالاتر سازگارند.

این تنظیمات TLS فقط برای بررسی‌های Proxy Guard است و بر ارتباط خود پراکسی، ترافیک عبوری دستگاه‌ها یا اتصال‌های ورودی به API روتر اثری ندارد.

### ECH و HTTP/2

در این درخواست‌ها اولویت با Encrypted Client Hello یا ECH است. انتخاب HTTP/2 یا HTTP/1.1 مستقل از ECH انجام می‌شود. برای دریافت تنظیمات ECH، کلاینت می‌تواند رکورد HTTPS دامنهٔ مقصد را از طریق همان پراکسی SOCKS5h از `cloudflare-dns.com` بپرسد. این پرس‌وجو مقدار یک‌بارمصرف عیب‌یابی را در بر ندارد. پراکسی همچنان نام دامنه را می‌بیند و نشانی مقصد را پیدا می‌کند. [اطلاعاتی که Cloudflare DNS می‌بیند](PRIVACY.fa.md#ech)

ECH به TLS 1.3 و تنظیمات معتبر سرور نیاز دارد. اگر تنظیمات در دسترس نباشد یا اصالت پاسخ رد ECH از سوی سرور تأیید شود، کلاینت می‌تواند بدون ECH متصل شود. در این حالت نام واقعی سرور (SNI) در دست‌دهی TLS پس از خروج از پراکسی دیده می‌شود. اگر سرور تنظیمات جایگزین معتبر بدهد، کلاینت ابتدا یک بار با آن تلاش می‌کند. پرس‌وجو و همهٔ تلاش‌ها در همان مهلت اولیه انجام می‌شوند. خطای گواهی، پایان مهلت یا خطای HTTP در مقصد باعث تلاش دوباره بدون ECH نمی‌شود.

<a id="pghb-kex"></a>

### سرآیندهای عیب‌یابی

`X-PGHB-TLS` نسخهٔ TLS را نشان می‌دهد. حتی در نبود این سرآیند، بررسی PGHB به TLS 1.3 نیاز دارد. در پاسخ `/f`، سرآیند `X-PGHB-KEX` گروه تبادل کلید توافق‌شده با Cloudflare را نشان می‌دهد. `X25519MLKEM768` روش ترکیبی پساکوانتومی و `X25519` و `P-256` روش‌های متداول‌اند. از روی این سرآیند اختیاری نمی‌توان موفقیت ECH را تشخیص داد.

### اعتبارسنجی پاسخ

- PGHB باید HTTP `200` و متن دقیق `ネットは広大だわ` را برگرداند. متن ۲۴ بایت UTF-8 است و پایان خط یا BOM ندارد.
- برای هر درخواست `/f`، افزونه یک `X-PGHB-Nonce` تازه می‌سازد و بررسی می‌کند که همان مقدار بدون تغییر در پاسخ برگشته باشد. UUID مربوط به API فقط به روتر فرستاده می‌شود.
- بزرگی و کوچکی حروف نام سرآیند تفاوتی ندارد. تکرار `X-PGHB-IP` یا `X-PGHB-Nonce` در یک بلوک سرآیند باعث رد پاسخ می‌شود. تکرار سرآیندهای دیگر می‌تواند در رکوردهای جدا نمایش داده شود. فیلدهای اختیاری مبهم از خلاصه حذف می‌شوند.
- سقف خواندن سرآیندهای HTTP برابر **۳۲ کیبی‌بایت (۳۲٬۷۶۸ بایت)** است. آرایهٔ سرآیندهای عیب‌یابی پس از تبدیل به JSON نیز باید در **۳۲ کیبی‌بایت** جا شود. هر دو سقف برای مجموع داده و قالب‌بندی آن است.
- با فعال بودن تطبیق IPv4 خروجی از PGHB، مقدار `X-PGHB-IP` باید همان IPv4 مورد انتظار باشد. کشور، ASN و سرآیندهای مختص مرورگر دادهٔ اختیاری عیب‌یابی هستند. نبود آن‌ها به‌خودی‌خود نشانهٔ خرابی اتصال نیست.

مقدارهای `X-PGHB-*` به ترتیب پاسخ و به‌صورت رشته برمی‌گردند. مقدارهای خارج از UTF-8 با `"encoding":"base64"` مشخص می‌شوند. سرآیندهای تازهٔ `X-PGHB-*` با قالب معتبر می‌توانند بدون به‌روزرسانی افزونه در نتیجه دیده شوند.

## خواندن نتیجهٔ عیب‌یابی

| مورد بررسی | سرآیندهای پاسخ |
| --- | --- |
| IP خروجی، کشور و شبکه | `X-PGHB-IP` · `X-PGHB-Country` · `X-PGHB-ASN` |
| نسخهٔ TLS و گروه تبادل کلید | `X-PGHB-TLS` · `X-PGHB-KEX` |
| نسخهٔ HTTP و شناسهٔ درخواست | `X-PGHB-HTTP` · `X-PGHB-Ray` |
| زمان رفت‌وبرگشت تا Cloudflare | `X-PGHB-TCP-RTT` · `X-PGHB-QUIC-RTT` |

پیش از انتشار نتیجه، داده‌های حساس را بپوشانید. نتیجه ممکن است نشانی، موقعیت تقریبی، شناسه‌های TLS و داده‌های بازتاب‌داده‌شدهٔ درخواست مانند کوکی، Authorization یا پارامترهای URL را در بر داشته باشد. [حریم خصوصی](PRIVACY.fa.md)

پاسخ سبک `/` از پنج فیلد پایهٔ IP، کشور یا منطقه، ASN، TLS و Ray استفاده می‌کند. نشانی IP مربوط به مبدأیی است که Cloudflare می‌بیند. برای درخواست از SOCKS، این اطلاعات به خروجی پراکسی مربوط است.

رفت‌وبرگشت TCP و QUIC به اتصال تا Cloudflare مربوط است. `milliseconds` در API روتر زمان آزمون از روتر را نشان می‌دهد. زمان دریافت درخواست در Cloudflare از `Timestamp` بر حسب ثانیه و `Received-MS` بر حسب میلی‌ثانیه در همان ثانیه ساخته می‌شود. `Edge-IP` نشانی لبهٔ Cloudflare و `IP` نشانی مبدأ مشاهده‌شده است.

<a id="فیلدهای-پاسخ-کامل"></a>
## فهرست کامل سرآیندهای پاسخ `/f`

در فهرست تنظیمات `/f` **۱۰۳ سرآیند** تعریف شده است. هر پاسخ ممکن است سرآیندهای کمتری داشته باشد. Cloudflare می‌تواند سرآیند دارای مقدار خالی یا تعریف‌نشده را حذف کند. بعضی سنجه‌های ناموجود `0` برمی‌گردانند. [قواعد سرآیندهای پاسخ Cloudflare](https://developers.cloudflare.com/rules/transform/response-header-modification/#important-remarks) · [مرجع فیلدها](https://developers.cloudflare.com/ruleset-engine/rules-language/fields/reference/)

[اتصال، مسیر و TLS](#pghb-connection) · [اطلاعات درخواست و مقدارهای بازتابی](#pghb-request) · [اطلاعات پاسخ و مقدارهای ثابت](#pghb-response)

<a id="اتصال-مسیر-و-tls"></a>
<a id="pghb-connection"></a>

<details>
<summary>اتصال، مسیر و TLS</summary>

| سرآیند | عبارت Cloudflare یا مقدار ثابت | واحد | نبود داده | کاربرد در اعتبارسنجی |
| --- | --- | --- | --- | --- |
| `X-PGHB-IP` | `to_string(ip.src)` | — | پاسخِ فقط IPv6 برای تطبیق IPv4 کافی نیست | تطبیق اختیاری IPv4 خروجی |
| `X-PGHB-Country` | `ip.src.country` | — | مکان‌یابی IP یا ASN در دسترس نیست | خیر |
| `X-PGHB-ASN` | `to_string(ip.src.asnum)` | — | مکان‌یابی IP یا ASN در دسترس نیست | خیر |
| `X-PGHB-City` | `ip.src.city` | — | مکان‌یابی IP یا ASN در دسترس نیست | خیر |
| `X-PGHB-Region` | `ip.src.region` | — | مکان‌یابی IP یا ASN در دسترس نیست | خیر |
| `X-PGHB-Region-Code` | `ip.src.region_code` | — | مکان‌یابی IP یا ASN در دسترس نیست | خیر |
| `X-PGHB-Continent` | `ip.src.continent` | — | مکان‌یابی IP یا ASN در دسترس نیست | خیر |
| `X-PGHB-Latitude` | `ip.src.lat` | درجه | مکان‌یابی IP یا ASN در دسترس نیست | خیر |
| `X-PGHB-Longitude` | `ip.src.lon` | درجه | مکان‌یابی IP یا ASN در دسترس نیست | خیر |
| `X-PGHB-Metro-Code` | `ip.src.metro_code` | — | مکان‌یابی IP یا ASN در دسترس نیست | خیر |
| `X-PGHB-Postal-Code` | `ip.src.postal_code` | — | مکان‌یابی IP یا ASN در دسترس نیست | خیر |
| `X-PGHB-Client-Port` | `to_string(cf.edge.client_port)` | — | دادهٔ لایهٔ انتقال در دسترس نیست | خیر |
| `X-PGHB-Client-TCP` | `to_string(cf.edge.client_tcp)` | — | دادهٔ لایهٔ انتقال در دسترس نیست | خیر |
| `X-PGHB-Edge-IP` | `to_string(cf.edge.server_ip)` | — | دادهٔ لبه در دسترس نیست | خیر |
| `X-PGHB-Edge-Port` | `to_string(cf.edge.server_port)` | — | دادهٔ لبه در دسترس نیست | خیر |
| `X-PGHB-HTTP` | `http.request.version` | — | معمولاً موجود است | خیر |
| `X-PGHB-SSL` | `to_string(ssl)` | — | معمولاً موجود است | خیر |
| `X-PGHB-Delivery-Rate` | `to_string(cf.edge.l4.delivery_rate)` | بایت بر ثانیه | بدون آمار L4 مقدار `0` | خیر |
| `X-PGHB-TCP-RTT` | `to_string(cf.timings.client_tcp_rtt_msec)` | میلی‌ثانیه | برای اتصال غیر TCP مقدار `0` | خیر |
| `X-PGHB-QUIC-RTT` | `to_string(cf.timings.client_quic_rtt_msec)` | میلی‌ثانیه | برای اتصال غیر QUIC مقدار `0` | خیر |
| `X-PGHB-Edge-Time` | `to_string(cf.timings.edge_msec)` | میلی‌ثانیه | دادهٔ لبه در دسترس نیست | خیر |
| `X-PGHB-Origin-TTFB` | `to_string(cf.timings.origin_ttfb_msec)` | میلی‌ثانیه | زمان مبدأ در دسترس نیست، مثلاً در پاسخ کش‌شده | خیر |
| `X-PGHB-Worker-Time` | `to_string(cf.timings.worker_msec)` | میلی‌ثانیه | اجرای Worker یا زمان‌سنجی آن موجود نیست | خیر |
| `X-PGHB-Ray` | `cf.ray_id` | — | معمولاً موجود است | خیر |
| `X-PGHB-Zone` | `cf.zone.name` | — | دادهٔ لبه در دسترس نیست | خیر |
| `X-PGHB-TLS` | `cf.tls_version` | — | دادهٔ دست‌دهی TLS موجود نیست | خیر |
| `X-PGHB-KEX` | `set_expression` · [`cf.tls_client_key_exchange_group`](https://developers.cloudflare.com/ruleset-engine/rules-language/fields/reference/cf.tls_client_key_exchange_group/) | — | `UNK` یعنی گروه ناشناخته است و `NONE` یعنی روی هیچ گروه نام‌داری توافق نشده است. اگر فرادادهٔ TLS در دسترس نباشد، ممکن است سرآیند حذف شود. | خیر |
| `X-PGHB-Cipher` | `cf.tls_cipher` | — | دادهٔ دست‌دهی TLS موجود نیست | خیر |
| `X-PGHB-TLS-Hello` | `to_string(cf.tls_client_hello_length)` | بایت | دادهٔ دست‌دهی TLS موجود نیست | خیر |
| `X-PGHB-Ciphers-SHA1` | `cf.tls_client_ciphers_sha1` | — | دادهٔ دست‌دهی TLS موجود نیست | خیر |
| `X-PGHB-TLS-Extensions` | `cf.tls_client_extensions_sha1` | — | دادهٔ دست‌دهی TLS موجود نیست | خیر |
| `X-PGHB-Extensions-LE` | `cf.tls_client_extensions_sha1_le` | — | دادهٔ دست‌دهی TLS موجود نیست | خیر |
| `X-PGHB-TLS-Client-Random` | `cf.tls_client_random` | — | دادهٔ دست‌دهی TLS موجود نیست | خیر |
| `X-PGHB-MTLS-Presented` | `to_string(cf.tls_client_auth.cert_presented)` | — | بدون mTLS معمولاً `false` | خیر |
| `X-PGHB-MTLS-Verified` | `to_string(cf.tls_client_auth.cert_verified)` | — | بدون mTLS معمولاً `false` | خیر |

</details>

<a id="اطلاعات-درخواست-و-مقدارهای-بازتابی"></a>
<a id="pghb-request"></a>

<details>
<summary>اطلاعات درخواست و مقدارهای بازتابی</summary>

| سرآیند | عبارت Cloudflare یا مقدار ثابت | واحد | نبود داده | کاربرد در اعتبارسنجی |
| --- | --- | --- | --- | --- |
| `X-PGHB-Host` | `http.host` | — | معمولاً موجود است | خیر |
| `X-PGHB-Method` | `http.request.method` | — | معمولاً موجود است | خیر |
| `X-PGHB-Path` | `http.request.uri.path` | — | معمولاً موجود است | خیر |
| `X-PGHB-URI` | `http.request.uri` | — | معمولاً موجود است | خیر |
| `X-PGHB-Full-URI` | `http.request.full_uri` | — | معمولاً موجود است | خیر |
| `X-PGHB-Raw-Path` | `raw.http.request.uri.path` | — | معمولاً موجود است | خیر |
| `X-PGHB-Raw-URI` | `raw.http.request.uri` | — | معمولاً موجود است | خیر |
| `X-PGHB-Raw-Full-URI` | `raw.http.request.full_uri` | — | معمولاً موجود است | خیر |
| `X-PGHB-Query` | `http.request.uri.query` | — | رشتهٔ پرس‌وجو وجود ندارد | خیر |
| `X-PGHB-Raw-Query` | `raw.http.request.uri.query` | — | رشتهٔ پرس‌وجو وجود ندارد | خیر |
| `X-PGHB-URI-Extension` | `http.request.uri.path.extension` | — | مسیر پسوند ندارد | خیر |
| `X-PGHB-Timestamp` | `to_string(http.request.timestamp.sec)` | ثانیهٔ یونیکس | دادهٔ لبه در دسترس نیست | خیر |
| `X-PGHB-Received-MS` | `to_string(http.request.timestamp.msec)` | میلی‌ثانیه در همان ثانیه (۰ تا ۹۹۹) | دادهٔ لبه در دسترس نیست | خیر |
| `X-PGHB-Request-ID` | `uuidv4(cf.random_seed)` | — | معمولاً موجود است | خیر |
| `X-PGHB-Headers-Truncated` | `to_string(http.request.headers.truncated)` | — | معمولاً موجود است | خیر |
| `X-PGHB-Verified-Bot` | `to_string(cf.client.bot)` | — | معمولاً موجود است | خیر |
| `X-PGHB-Verified-Bot-Category` | `cf.verified_bot_category` | — | دسته‌بندی ربات موجود نیست | خیر |
| `X-PGHB-Nonce` | `http.request.headers["x-pghb-nonce"][0]` | — | اگر درخواست Nonce نداشته باشد، این فیلد غایب است | تطبیق Nonce برای `/f` |
| `X-PGHB-Accept` | `http.request.headers["accept"][0]` | — | سرآیند یا مقدار در درخواست نیست | خیر |
| `X-PGHB-Accept-Encoding` | `http.request.headers["accept-encoding"][0]` | — | سرآیند یا مقدار در درخواست نیست | خیر |
| `X-PGHB-Accept-Language` | `http.request.headers["accept-language"][0]` | — | سرآیند یا مقدار در درخواست نیست | خیر |
| `X-PGHB-Authorization` | `http.request.headers["authorization"][0]` | — | سرآیند یا مقدار در درخواست نیست | خیر |
| `X-PGHB-Cookie` | `http.cookie` | — | سرآیند یا مقدار در درخواست نیست | خیر |
| `X-PGHB-User-Agent` | `http.user_agent` | — | سرآیند یا مقدار در درخواست نیست | خیر |
| `X-PGHB-Origin` | `http.request.headers["origin"][0]` | — | سرآیند یا مقدار در درخواست نیست | خیر |
| `X-PGHB-Referer` | `http.referer` | — | سرآیند یا مقدار در درخواست نیست | خیر |
| `X-PGHB-Range` | `http.request.headers["range"][0]` | — | سرآیند یا مقدار در درخواست نیست | خیر |
| `X-PGHB-DNT` | `http.request.headers["dnt"][0]` | — | سرآیند یا مقدار در درخواست نیست | خیر |
| `X-PGHB-GPC` | `http.request.headers["sec-gpc"][0]` | — | سرآیند یا مقدار در درخواست نیست | خیر |
| `X-PGHB-Save-Data` | `http.request.headers["save-data"][0]` | — | سرآیند یا مقدار در درخواست نیست | خیر |
| `X-PGHB-Upgrade-Insecure` | `http.request.headers["upgrade-insecure-requests"][0]` | — | سرآیند یا مقدار در درخواست نیست | خیر |
| `X-PGHB-Sec-Purpose` | `http.request.headers["sec-purpose"][0]` | — | سرآیند یا مقدار در درخواست نیست | خیر |
| `X-PGHB-Fetch-Dest` | `http.request.headers["sec-fetch-dest"][0]` | — | سرآیند یا مقدار در درخواست نیست | خیر |
| `X-PGHB-Fetch-Mode` | `http.request.headers["sec-fetch-mode"][0]` | — | سرآیند یا مقدار در درخواست نیست | خیر |
| `X-PGHB-Fetch-Site` | `http.request.headers["sec-fetch-site"][0]` | — | سرآیند یا مقدار در درخواست نیست | خیر |
| `X-PGHB-Fetch-User` | `http.request.headers["sec-fetch-user"][0]` | — | سرآیند یا مقدار در درخواست نیست | خیر |
| `X-PGHB-Client-Hints-UA` | `http.request.headers["sec-ch-ua"][0]` | — | سرآیند یا مقدار در درخواست نیست | خیر |
| `X-PGHB-Client-Hints-Mobile` | `http.request.headers["sec-ch-ua-mobile"][0]` | — | سرآیند یا مقدار در درخواست نیست | خیر |
| `X-PGHB-Client-Hints-Platform` | `http.request.headers["sec-ch-ua-platform"][0]` | — | سرآیند یا مقدار در درخواست نیست | خیر |
| `X-PGHB-UA-Arch` | `http.request.headers["sec-ch-ua-arch"][0]` | — | سرآیند یا مقدار در درخواست نیست | خیر |
| `X-PGHB-UA-Bitness` | `http.request.headers["sec-ch-ua-bitness"][0]` | — | سرآیند یا مقدار در درخواست نیست | خیر |
| `X-PGHB-UA-Full-Version-List` | `http.request.headers["sec-ch-ua-full-version-list"][0]` | — | سرآیند یا مقدار در درخواست نیست | خیر |
| `X-PGHB-UA-Platform-Version` | `http.request.headers["sec-ch-ua-platform-version"][0]` | — | سرآیند یا مقدار در درخواست نیست | خیر |
| `X-PGHB-Top-Language` | `http.request.accepted_languages[0]` | — | زبان ترجیحی در دسترس نیست | خیر |
| `X-PGHB-If-Match` | `http.request.headers["if-match"][0]` | — | سرآیند یا مقدار در درخواست نیست | خیر |
| `X-PGHB-If-Modified-Since` | `http.request.headers["if-modified-since"][0]` | — | سرآیند یا مقدار در درخواست نیست | خیر |
| `X-PGHB-If-None-Match` | `http.request.headers["if-none-match"][0]` | — | سرآیند یا مقدار در درخواست نیست | خیر |
| `X-PGHB-If-Unmodified-Since` | `http.request.headers["if-unmodified-since"][0]` | — | سرآیند یا مقدار در درخواست نیست | خیر |
| `X-PGHB-Request-Cache-Control` | `http.request.headers["cache-control"][0]` | — | سرآیند یا مقدار در درخواست نیست | خیر |
| `X-PGHB-Request-Content-Length` | `http.request.headers["content-length"][0]` | بایت | سرآیند یا مقدار در درخواست نیست | خیر |
| `X-PGHB-Request-Content-Type` | `http.request.headers["content-type"][0]` | — | سرآیند یا مقدار در درخواست نیست | خیر |
| `X-PGHB-Request-Priority` | `http.request.headers["priority"][0]` | — | سرآیند یا مقدار در درخواست نیست | خیر |

</details>

<a id="اطلاعات-پاسخ-و-مقدارهای-ثابت"></a>
<a id="pghb-response"></a>

<details>
<summary>اطلاعات پاسخ و مقدارهای ثابت</summary>

| سرآیند | عبارت Cloudflare یا مقدار ثابت | واحد | نبود داده | کاربرد در اعتبارسنجی |
| --- | --- | --- | --- | --- |
| `X-PGHB-Response-Code` | `to_string(http.response.code)` | — | معمولاً موجود است | خیر |
| `X-PGHB-Response-Type` | `http.response.content_type.media_type` | — | فیلد اصلی در پاسخ نیست | خیر |
| `X-PGHB-Response-Cache-Control` | `http.response.headers["cache-control"][0]` | — | فیلد اصلی در پاسخ نیست | خیر |
| `X-PGHB-Response-Content-Length` | `http.response.headers["content-length"][0]` | بایت | فیلد اصلی در پاسخ نیست | خیر |
| `X-PGHB-Response-Encoding` | `http.response.headers["content-encoding"][0]` | — | فیلد اصلی در پاسخ نیست | خیر |
| `X-PGHB-Response-ETag` | `http.response.headers["etag"][0]` | — | فیلد اصلی در پاسخ نیست | خیر |
| `X-PGHB-Response-Age` | `http.response.headers["age"][0]` | ثانیه | فیلد اصلی در پاسخ نیست | خیر |
| `X-PGHB-Response-Last-Modified` | `http.response.headers["last-modified"][0]` | — | فیلد اصلی در پاسخ نیست | خیر |
| `X-PGHB-Response-Location` | `http.response.headers["location"][0]` | — | فیلد اصلی در پاسخ نیست | خیر |
| `X-PGHB-Response-Vary` | `http.response.headers["vary"][0]` | — | فیلد اصلی در پاسخ نیست | خیر |
| `X-PGHB-Error-Code` | `to_string(cf.response.1xxx_code)` | — | بدون خطای 1xxx در Cloudflare مقدار `0` | خیر |
| `X-PGHB-Error-Type` | `cf.response.error_type` | — | نوع خطای Cloudflare وجود ندارد | خیر |
| `X-PGHB-Endpoint` | `full` | — | مقدار ثابت `/f` | خیر |
| `X-PGHB-Heartbeat-Version` | `1` | — | مقدار ثابت `/f` | خیر |
| `X-PGHB-Schema-Version` | `1` | — | مقدار ثابت `/f` | خیر |
| `X-PGHB-Service` | `PGHB` | — | مقدار ثابت `/f` | خیر |

وضعیت واقعی HTTP جداگانه بررسی می‌شود و رشتهٔ `X-PGHB-Response-Code` برای عیب‌یابی است.

</details>

[راهنمای کاربر](USER-GUIDE.fa.md) · [API محلی](API.fa.md) · [کد تحلیل پاسخ](../package/root/usr/lib/proxy-guard/public-heartbeat.lua#L45-L95)

</div>
