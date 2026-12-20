# Локальный API

[English](API.md) · [简体中文](API.zh-CN.md) · [日本語](API.ja.md) · [Русский](API.ru.md) · [فارسی](API.fa.md)

<a id="local-api"></a>

Через локальный API программы могут читать состояние, запускать диагностику, временно блокировать доступ и снимать блокировку. Если вы используете только LuCI, оставьте API выключенным.

**Базовый URL**  `https://router.example/cgi-bin/proxy-guard-api`

| Метод | Путь | Назначение |
| --- | --- | --- |
| GET | [`/status`](#api-status) | Получить состояние защиты |
| GET | [`/diagnostics`](#api-diagnostics) | Запустить разовую проверку |
| POST | [`/block`](#api-block) | Запросить временную блокировку |
| POST | [`/cancel`](#api-cancel) | Отменить временную блокировку |

## Подключение к роутеру

Включите API на вкладке «API управления в локальной сети» в LuCI, нажмите «Сохранить и применить» и подтвердите настройки, если появится запрос. Скопируйте **UUID API** на той же вкладке. Передавайте `Authorization: Bearer YOUR_UUID` в каждом запросе.

Новый UUID создаётся при нажатии «Заменить UUID» в LuCI, повторном включении API или перезагрузке роутера с включённым API. Старый UUID сразу теряет силу. Обновите его в программах. Действующие блокировки сохраняют срок. Их можно отменить с новым UUID.

Вход в LuCI для вызовов API не нужен. UUID виден в ответах на принятые запросы и в журнале событий LuCI для администраторов. **Скройте UUID** перед публикацией ответов или журналов.

**Используйте текущий адрес управления роутером по HTTPS.** API принимает обращения с петлевого интерфейса или от узла, к которому есть прямой обратный маршрут через устройство в зоне межсетевого экрана с именем `lan`. Источники за другим шлюзом отклоняются. Другие зоны, маршрутизируемые VLAN и VPN могут получить `403 lan_required`. Используйте имя узла из сертификата. Для частного центра сертификации или самоподписанного сертификата укажите доверенный сертификат через параметр curl `--cacert`.

Замените `router.example` именем роутера для управления по HTTPS, а `YOUR_UUID` текущим UUID API. В JSON ниже используются примеры значений. Вызывайте POST, только если нужно изменить доступ в Интернет в настроенной области защиты.

<a id="api-status"></a>

### Получить состояние защиты

`GET /status` возвращает текущее состояние межсетевого экрана и активные блокировки через API. Для принятия решений используйте `enforcement`. Текст `reason` предназначен для отображения и может быть на китайском языке. `last_check` содержит время последней завершённой проверки в секундах Unix и может отсутствовать, если записей нет.

```sh
curl -H 'Authorization: Bearer YOUR_UUID' 'https://router.example/cgi-bin/proxy-guard-api/status'
```

HTTP 200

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

| `enforcement` | `blocked` | Значение |
| --- | --- | --- |
| `blocked` | `true` | Защищаемый трафик заблокирован. |
| `allowing` | `false` | Плагин пропускает защищаемый трафик. |
| `off` | `false` или нет поля | Защита не действует, например в режиме наблюдения. |
| `missing` | нет поля | Нет правил, необходимых для режима защиты. |
| `unknown` | нет поля | Не удалось прочитать состояние межсетевого экрана. |
| `unverified` | нет поля | Не удалось подтвердить соответствие правил или рабочего состояния. |

Только `allowing` подтверждает, что защита действует и пропускает трафик. Отсутствие `blocked` не означает, что доступ открыт. При `enforcement` равном `blocked` поле `block_reasons` может содержать несколько причин одновременно.

| `block_reasons` | Значение |
| --- | --- |
| `schedule` | Блокировка по расписанию |
| `schedule_confirmation` | Ожидание проверки к концу блокировки по расписанию |
| `api` | Временная блокировка через API |
| `passwall_path` | Ожидание проверки правил перенаправления PassWall или PassWall2 |
| `services` | Ожидание готовности служб клиента или события в журнале |
| `connectivity` | Не пройдена проверка HTTPS |
| `udp` | Не пройдена проверка UDP |
| `exit_mismatch` | Выходной IPv4 не совпадает |
| `exit_unavailable` | Не удалось проверить выходной IPv4 |
| `permit` | Ожидание действующего разрешения на доступ |

<a id="api-diagnostics"></a>

### Запустить диагностику

`GET /diagnostics` запускает проверку через локальный SOCKS и возвращает её результат в том же ответе. В настройке «Адрес для обновления через API» по умолчанию выбран PGHB `/`. Для заголовков из примера выберите `/f` и примените настройку. [Описание ответа PGHB](PGHB.ru.md)

```sh
curl -H 'Authorization: Bearer YOUR_UUID' 'https://router.example/cgi-bin/proxy-guard-api/diagnostics'
```

HTTP 200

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
        "name": "x-pghb-nonce",
        "value": "0123456789abcdef0123456789abcdef"
      }
    ]
  }
}
```

В `diagnostics.headers` имена и строковые значения заголовков `X-PGHB-*` перечислены в порядке ответа. Повторы `X-PGHB-IP` или `X-PGHB-Nonce` приводят к ошибке проверки. Другие повторяющиеся заголовки могут возвращаться отдельными элементами. Для данных вне UTF-8 добавляется `"encoding":"base64"`. `checked_at` содержит время Unix в секундах.

<a id="api-block"></a>

### Запросить временную блокировку

Для `POST /block` нужен активный режим защиты. Запрос действует на настроенную область защиты. Значение по умолчанию 300 секунд, исходный максимум 3600 секунд. Отсутствующее или нулевое `seconds` использует настроенное значение по умолчанию. Если `request_id` не задан, роутер создаёт его сам. Указанный ID должен состоять из 8–64 символов. Допустимы латинские буквы, цифры, дефисы и знаки подчёркивания. Повтор действующего ID с тем же сроком сохраняет исходное время окончания. Другой срок вызывает `409 request_conflict`.

```sh
curl -H 'Authorization: Bearer YOUR_UUID' \
  -H 'Content-Type: application/json' \
  --data '{"seconds":120,"request_id":"example-block-01"}' \
  'https://router.example/cgi-bin/proxy-guard-api/block'
```

HTTP 200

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

<a id="api-cancel"></a>

### Отменить временную блокировку

Для `POST /cancel` нужен ID запроса. Локальный API и защита должны быть включены, выбран режим защиты, а служба Proxy Guard должна работать. Для корректного ID API может вернуть `cancelled: true`, даже если запрос уже истёк или отсутствует. `effective` и `remaining` описывают оставшуюся блокировку API. Расписание и сбой проверки могут продолжать блокировать трафик.

```sh
curl -H 'Authorization: Bearer YOUR_UUID' \
  -H 'Content-Type: application/json' \
  --data '{"request_id":"example-block-01"}' \
  'https://router.example/cgi-bin/proxy-guard-api/cancel'
```

HTTP 200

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

<a id="errors"></a>

### Распространённые ошибки

| HTTP-статус и ошибка | Что проверить |
| --- | --- |
| 401 `authentication_required` | UUID отсутствует или недействителен. Проверьте текущее значение в LuCI. |
| 403 `https_required`, `api_disabled` или `lan_required` | Проверьте HTTPS, состояние API или маршрут через зону `lan`. |
| 409 `configuration_pending`, `configuration_changed`, `protection_not_active` или `request_conflict` | Подтвердите настройки перед повтором диагностики либо проверьте режим защиты и длительность для уже действующего ID. |
| 429 | Действует интервал между диагностическими запросами или достигнут лимит блокировок. Учитывайте `Retry-After`, если заголовок присутствует. |
| 502 / 504 | Проверка не прошла или истёк её тайм-аут. Подробности могут быть в поле `diagnostics`. |
| 503 `busy` | Выполняется другая операция. Перед повтором подождите число секунд из `Retry-After`. |
| 503 `policy_not_ready`, `request_state_unavailable` или `firewall_failed` | Политика межсетевого экрана не готова, состояние запросов недоступно либо обновление правил завершилось ошибкой. Проверьте состояние защиты и журнал перед повтором с тем же ID запроса. |

[Установка](USAGE.ru.md) · [Конфиденциальность](PRIVACY.ru.md) · [Устранение неполадок и восстановление](RECOVERY.ru.md)
