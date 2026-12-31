# رابط محلی API

[English](API.md) · [简体中文](API.zh-CN.md) · [日本語](API.ja.md) · [Русский](API.ru.md) · [فارسی](API.fa.md)

<div dir="rtl" lang="fa">

<a id="local-api"></a>

با API شبکهٔ محلی می‌توانید وضعیت را بخوانید و عیب‌یابی را اجرا کنید. برای آغاز یا لغو مسدودی موقت، حالت حفاظت نیز باید فعال باشد. اگر فقط از LuCI استفاده می‌کنید، API را خاموش نگه دارید.

**نشانی پایه**  `https://router.example/cgi-bin/proxy-guard-api`

| روش | مسیر | کاربرد |
| --- | --- | --- |
| GET | [`/status`](#api-status) | خواندن وضعیت محافظت |
| GET | [`/diagnostics`](#api-diagnostics) | اجرای یک‌بارهٔ عیب‌یابی |
| POST | [`/block`](#api-block) | درخواست مسدودی موقت اینترنت |
| POST | [`/cancel`](#api-cancel) | لغو مسدودی موقت |

## اتصال به روتر

در LuCI زبانهٔ «API کنترل شبکه محلی» را باز کنید، گزینهٔ «فعال‌سازی API کنترل محلی» را علامت بزنید و روی «ذخیره و اعمال» بزنید. اگر از شما خواسته شد، تنظیمات را تأیید کنید. کنار «UUID رابط API» روی «کپی UUID» بزنید و در هر درخواست `Authorization: Bearer YOUR_UUID` را بفرستید.

برای تغییر UUID در LuCI روی «جایگزینی UUID» بزنید و جایگزینی را تأیید کنید. UUID قبلی بلافاصله از اعتبار می‌افتد. زمان پایان مسدودی‌های موقت فعال تغییر نمی‌کند و با UUID جدید می‌توانید آن‌ها را زودتر لغو کنید.

وقتی API را غیرفعال و تنظیمات را اعمال می‌کنید، UUID فوراً از اعتبار می‌افتد. بازگردانی تنظیمات هم اعتبار آن را برنمی‌گرداند. با فعال‌سازی مجدد API یا راه‌اندازی دوبارهٔ روتر در حالی که API فعال است، UUID تازه‌ای ایجاد می‌شود. پس از هر تغییر، UUID را در همهٔ برنامه‌هایی که از API استفاده می‌کنند به‌روز کنید.

فراخوانی API به ورود به LuCI نیاز ندارد. UUID در پاسخ درخواست‌های پذیرفته‌شده و گزارش رویدادهای LuCI برای مدیران دیده می‌شود. پیش از اشتراک‌گذاری پاسخ یا گزارش، **UUID را بپوشانید**.

**از نشانی HTTPS مدیریت روتر استفاده کنید.** API درخواست‌ها را از نشانی‌های بازگشتی خود روتر (`127.0.0.1` یا `::1`) یا از مبدأهایی می‌پذیرد که مسیر برگشت مستقیم از رابطی در ناحیهٔ دیوار آتش `lan` دارند. اگر مسیر به دروازهٔ دیگری نیاز داشته باشد، درخواست رد می‌شود. ناحیه‌های دیگر، VLAN مسیریابی‌شده یا VPN ممکن است پاسخ `403 lan_required` بگیرند. از نام میزبان منطبق با گواهی استفاده کنید. برای CA خصوصی یا گواهی خودامضا، گواهی مورد اعتماد را با گزینهٔ `--cacert` در curl مشخص کنید.

`router.example` را با نام میزبان HTTPS مدیریت روتر و `YOUR_UUID` را با UUID فعلی جایگزین کنید. JSONهای زیر مقادیر نمونه دارند. درخواست‌های POST دسترسی اینترنت را در محدودهٔ محافظت تغییر می‌دهند. فقط در صورت نیاز آن‌ها را اجرا کنید.

<a id="api-status"></a>

### خواندن وضعیت محافظت

`GET /status` وضعیت فعلی دیوار آتش و درخواست‌های فعال مسدودی API را برمی‌گرداند. در برنامه از `enforcement` استفاده کنید. متن `reason` برای نمایش است و ممکن است چینی باشد. `last_check` زمان آخرین بررسی کامل‌شده بر حسب ثانیهٔ یونیکس است و در نبود سابقه ممکن است حذف شود.

<div dir="ltr">

```sh
curl -H 'Authorization: Bearer YOUR_UUID' 'https://router.example/cgi-bin/proxy-guard-api/status'
```

</div>

HTTP 200

<div dir="ltr">

```json
{
  "ok": true,
  "api_version": 2,
  "uuid": "YOUR_UUID",
  "enabled": true,
  "mode": "guard",
  "check_mode": "web",
  "phase": "blocked",
  "enforcement": "blocked",
  "blocked": true,
  "reason": "API 限时断网生效中",
  "block_reasons": [
    "api"
  ],
  "failure_progress": {
    "count": 0,
    "threshold": 3
  },
  "last_check": 1794628800,
  "stale": false,
  "heartbeat": {
    "enabled": false,
    "allowed": true
  },
  "api": {
    "enabled": true,
    "count": 1,
    "remaining": 95
  },
  "requests": [
    {
      "request_id": "example-block-01",
      "remaining": 95
    }
  ],
  "default_seconds": 300,
  "max_seconds": 3600,
  "exit_check": {
    "enabled": false
  }
}
```

</div>

| `enforcement` | `blocked` | معنی |
| --- | --- | --- |
| `blocked` | `true` | ترافیک تحت محافظت مسدود است. |
| `allowing` | `false` | افزونه عبور ترافیک تحت محافظت را مجاز می‌داند. |
| `off` | `false` یا حذف می‌شود | مسدودسازی غیرفعال است، مثلاً در حالت «فقط پایش». |
| `missing` | حذف می‌شود | قواعد لازم برای حالت حفاظت وجود ندارند. |
| `unknown` | حذف می‌شود | خواندن وضعیت دیوار آتش ممکن نیست. |
| `unverified` | حذف می‌شود | سازگاری قواعد یا وضعیت اجرا هنوز تأیید نشده است. |

فقط `allowing` عبور ترافیک با محافظت فعال را تأیید می‌کند. نبود فیلد `blocked` به معنی مجاز بودن عبور نیست. وقتی مقدار `enforcement` برابر `blocked` است، `block_reasons` می‌تواند چند علت هم‌زمان داشته باشد.

اگر `public_observation` موجود باشد، آخرین نتیجهٔ بررسی PGHB را نشان می‌دهد. مقدار `stale` در این بخش فقط به همان نتیجه مربوط است. برای وضعیت فعلی دسترسی، `enforcement` را بررسی کنید.

| `block_reasons` | معنی |
| --- | --- |
| `schedule` | مسدودی طبق برنامه |
| `schedule_confirmation` | انتظار برای تأیید بررسی پایان مسدودی زمان‌بندی‌شده |
| `api` | مسدودی مدت‌دار از طریق API |
| `passwall_path` | انتظار برای تأیید قواعد هدایت PassWall یا PassWall2 |
| `services` | انتظار برای آمادگی سرویس‌های کلاینت یا تأیید رویداد در گزارش |
| `connectivity` | شکست بررسی اتصال HTTPS |
| `udp` | شکست بررسی مسیر UDP |
| `exit_mismatch` | عدم تطابق IPv4 خروجی |
| `exit_unavailable` | تأیید IPv4 خروجی ممکن نیست |
| `permit` | انتظار برای مجوز معتبر عبور ترافیک |

<a id="api-diagnostics"></a>

### اجرای عیب‌یابی

`GET /diagnostics` یک بررسی از طریق پراکسی SOCKS محلی انجام می‌دهد و نتیجه را در همان پاسخ برمی‌گرداند. مقصد پیش‌فرض مسیر `/` در PGHB است. برای دریافت سرآیندهای کامل نمونه، در «نشانی سرویس رسمی برای عیب‌یابی از طریق API» گزینهٔ «عیب‌یابی کامل» (`/f`) را انتخاب کنید و روی «ذخیره و اعمال» بزنید. اگر پیام تأیید ظاهر شد، پیش از فراخوانی API تنظیمات را تأیید کنید. این گزینه فقط بر عیب‌یابی از طریق API اثر دارد. [راهنمای پاسخ PGHB](PGHB.fa.md)

فاصلهٔ پیش‌فرض بین دو درخواست عیب‌یابی API حداقل ۶۰ ثانیه است. اگر پاسخ `429 diagnostic_cooldown` دریافت کردید، به تعداد ثانیه‌های مشخص‌شده در `Retry-After` صبر کنید.

<div dir="ltr">

```sh
curl -H 'Authorization: Bearer YOUR_UUID' 'https://router.example/cgi-bin/proxy-guard-api/diagnostics'
```

</div>

HTTP 200

<div dir="ltr">

```json
{
  "ok": true,
  "uuid": "YOUR_UUID",
  "diagnostics": {
    "ok": true,
    "source": "https://hb.pghb.app/f",
    "checked_at": 1794628800,
    "http_code": 200,
    "curl_code": 0,
    "milliseconds": 117,
    "received_http_status": 200,
    "timings": {
      "proxy_tcp_ms": 1,
      "tls_ready_ms": 85,
      "first_http_byte_ms": 116
    },
    "nonce_verified": true,
    "headers": [
      {
        "name": "x-pghb-ip",
        "value": "203.0.113.10"
      },
      {
        "name": "x-pghb-tls",
        "value": "TLSv1.3"
      },
      {
        "name": "x-pghb-kex",
        "value": "X25519MLKEM768"
      },
      {
        "name": "x-pghb-nonce",
        "value": "0123456789abcdef0123456789abcdef"
      }
    ]
  }
}
```

</div>

`milliseconds` کل زمان عیب‌یابی را با احتساب دریافت تنظیمات ECH و تلاش‌های مجدد نشان می‌دهد. مقادیر `timings` بر حسب میلی‌ثانیه از آغاز آخرین تلاش برای ارسال درخواست تا برقراری اتصال TCP با پراکسی (`proxy_tcp_ms`)، پایان دست‌دهی TLS (`tls_ready_ms`) و دریافت نخستین بایت پاسخ HTTP (`first_http_byte_ms`) محاسبه می‌شوند. این مقادیر را با هم جمع نکنید.

در پاسخ `/f`، برای دیدن گروه تبادل کلید توافق‌شده با Cloudflare، در `diagnostics.headers` به دنبال [`X-PGHB-KEX`](PGHB.fa.md#pghb-kex) بگردید. بزرگی و کوچکی حروف نام سرآیند اهمیتی ندارد. نبود این فیلد بر نتیجهٔ اعتبارسنجی اثری نمی‌گذارد.

`diagnostics.headers` نام و مقدار رشته‌ای سرآیندهای `X-PGHB-*` را به ترتیب پاسخ برمی‌گرداند. تکرار `X-PGHB-IP` یا `X-PGHB-Nonce` باعث رد اعتبارسنجی می‌شود. سایر سرآیندهای تکراری می‌توانند در رکوردهای جدا بازگردند. برای مقدارهایی خارج از UTF-8، `"encoding":"base64"` افزوده می‌شود. `checked_at` زمان یونیکس بر حسب ثانیه است.

<a id="api-block"></a>

### درخواست مسدودی موقت

`POST /block` دسترسی به اینترنت را در محدودهٔ حفاظت به‌طور موقت مسدود می‌کند. API شبکهٔ محلی باید فعال باشد و سرویس Proxy Guard در «حالت حفاظت» اجرا شود. زمان پیش‌فرض ۳۰۰ ثانیه و سقف اولیه ۳۶۰۰ ثانیه است. حذف `seconds` یا مقدار `0` از پیش‌فرض تنظیم‌شده استفاده می‌کند. اگر `request_id` را نفرستید، روتر آن را می‌سازد. شناسهٔ دلخواه باید ۸ تا ۶۴ نویسه از حروف لاتین، رقم، خط تیره یا زیرخط باشد. تکرار شناسهٔ فعال با همان مدت، زمان انقضا را تغییر نمی‌دهد. مدت متفاوت خطای `409 request_conflict` می‌دهد.

<div dir="ltr">

```sh
curl -H 'Authorization: Bearer YOUR_UUID' \
  -H 'Content-Type: application/json' \
  --data '{"seconds":120,"request_id":"example-block-01"}' \
  'https://router.example/cgi-bin/proxy-guard-api/block'
```

</div>

HTTP 200

<div dir="ltr">

```json
{
  "ok": true,
  "uuid": "YOUR_UUID",
  "request_id": "example-block-01",
  "effective": true,
  "remaining": 120,
  "seconds": 120
}
```

</div>

<a id="api-cancel"></a>

### لغو مسدودی موقت

برای `POST /cancel` شناسهٔ درخواست لازم است. API محلی و محافظت باید فعال باشند، «حالت عملیاتی» روی «حالت حفاظت» باشد و سرویس Proxy Guard در حال اجرا باشد. برای یک شناسه با قالب معتبر، حتی اگر درخواست متناظر منقضی شده یا پیدا نشود، API می‌تواند `cancelled: true` برگرداند. `effective` و `remaining` وضعیت مسدودی باقی‌ماندهٔ API را نشان می‌دهند. زمان‌بندی و ناموفق بودن بررسی اتصال ممکن است همچنان ترافیک را مسدود کنند.

<div dir="ltr">

```sh
curl -H 'Authorization: Bearer YOUR_UUID' \
  -H 'Content-Type: application/json' \
  --data '{"request_id":"example-block-01"}' \
  'https://router.example/cgi-bin/proxy-guard-api/cancel'
```

</div>

HTTP 200

<div dir="ltr">

```json
{
  "ok": true,
  "uuid": "YOUR_UUID",
  "request_id": "example-block-01",
  "cancelled": true,
  "effective": false,
  "remaining": 0
}
```

</div>

<a id="errors"></a>

### خطاهای رایج

| وضعیت HTTP و خطا | موارد بررسی |
| --- | --- |
| `401 authentication_required` | UUID فرستاده نشده یا معتبر نیست. مقدار فعلی را در LuCI بررسی کنید. |
| `403 https_required`، `api_disabled` یا `lan_required` | HTTPS، وضعیت فعال بودن API و مسیر به ناحیهٔ `lan` را بررسی کنید. |
| 409 `configuration_pending`، `configuration_changed`، `protection_not_active` یا `request_conflict` | پیش از تکرار عیب‌یابی، تنظیمات را تأیید کنید یا حالت حفاظت و مدت مربوط به شناسهٔ فعال را بررسی کنید. |
| 429 | زمان انتظار عیب‌یابی یا سقف درخواست‌های فعال اعمال شده است. اگر `Retry-After` وجود دارد، به همان مدت صبر کنید. |
| 502 / 504 | عیب‌یابی ناموفق بود یا مهلت آن تمام شد. در صورت وجود، جزئیات را در `diagnostics` ببینید. |
| 503 `busy` | عملیات دیگری در جریان است. پیش از تلاش دوباره، به تعداد ثانیه‌های `Retry-After` صبر کنید. |
| 503 `policy_not_ready`، `request_state_unavailable` یا `firewall_failed` | سیاست دیوار آتش آماده نیست، وضعیت درخواست در دسترس نیست یا به‌روزرسانی قواعد ناموفق بوده است. پیش از تلاش دوباره با همان شناسهٔ درخواست، وضعیت محافظت و گزارش رویدادها را بررسی کنید. |

[نصب](USAGE.fa.md) · [حریم خصوصی](PRIVACY.fa.md) · [عیب‌یابی و بازیابی](RECOVERY.fa.md)

</div>
