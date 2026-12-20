# Установка и использование

[English](USAGE.md) · [简体中文](USAGE.zh-CN.md) · [日本語](USAGE.ja.md) · [Русский](USAGE.ru.md) · [فارسی](USAGE.fa.md)

[Быстрая настройка](GUIDED-SETUP.ru.md) · [Устранение неполадок](RECOVERY.ru.md) · [Сборка из исходников](BUILDING.ru.md)

<a id="choose-package"></a>

## Какой пакет скачать?

Выберите пакет для своей прошивки. Проверьте полное название архитектуры. Для opkg нужен IPK, для apk — APK. Установите зависимости из репозиториев этой прошивки.

## Загрузка и проверка

[GitHub Releases](https://github.com/beezcheyenna/Proxy-Guard/releases)

Скачайте пакет и `SHA256SUMS` из одного выпуска. Для APK также нужен `proxy-guard-local.pem`.

В примерах используются пакеты 2.0.0 для `x86_64`. В `PG_PACKAGE` и команде установки укажите имя скачанного файла.

```sh
PG_PACKAGE=luci-app-proxy-guard_2.0.0-8_x86_64.ipk
# PG_PACKAGE=luci-app-proxy-guard-2.0.0-r8_x86_64.apk
awk -v f="$PG_PACKAGE" '$2 == f { print; n++ } END { if (n != 1) exit 1 }' SHA256SUMS > SHA256SUMS.selected &&
sha256sum -c SHA256SUMS.selected
```

Для выбранного файла должно появиться `OK`. Если вы используете `shasum`, выполните `shasum -a 256 "$PG_PACKAGE"` и сравните всю контрольную сумму со строкой этого файла в `SHA256SUMS`.

SHA256 проверяет целостность по списку. Издателя проверяйте отдельно, а файл и список берите из одного доверенного релиза. Для автономной установки на прошивке с apk заранее установите подходящие зависимости.

Для APK сверьте `proxy-guard-local.pem` с тем же списком контрольных сумм перед импортом. Этот ключ нужен apk для проверки подписи.

```sh
awk '$2 == "proxy-guard-local.pem" { print; n++ } END { if (n != 1) exit 1 }' SHA256SUMS > SHA256SUMS.key &&
sha256sum -c SHA256SUMS.key
```

<a id="installation"></a>

<a id="установка-и-удаление"></a>

## Установка пакета

Поместите проверенные файлы в `/tmp` на роутере и выполните команду для своего формата от имени root.

### IPK (opkg)

```sh
opkg install /tmp/luci-app-proxy-guard_2.0.0-8_x86_64.ipk
```

### APK (apk)

Сначала установите ключ. Если все зависимости доступны локально, для автономной установки используйте `apk --no-network add`.

```sh
mkdir -p /etc/apk/keys &&
cp /tmp/proxy-guard-local.pem /etc/apk/keys/proxy-guard-local.pem &&
chmod 0644 /etc/apk/keys/proxy-guard-local.pem &&
apk add /tmp/luci-app-proxy-guard-2.0.0-r8_x86_64.apk
```

<a id="guide-setup"></a>

## Первичная настройка

В LuCI откройте «Службы → Proxy Guard», чтобы запустить мастер.

[Быстрая настройка](GUIDED-SETUP.ru.md) · [Как проверить защиту](GUIDED-SETUP.ru.md#verify) · [Требования режима защиты](COMPATIBILITY.ru.md#requirements)

**После остановки службы Proxy Guard правила межсетевого экрана могут продолжить блокировку.** Чтобы снять её, явно отключите защиту или следуйте [инструкции по восстановлению](RECOVERY.ru.md).

## Обновление

Перед обновлением сохраните копию настроек, затем установите подходящий пакет. После обновления откройте Proxy Guard в LuCI и проверьте сохранённые настройки и область защиты.

## Удаление

Выполните только строку для вашего менеджера пакетов.

```sh
opkg remove luci-app-proxy-guard
apk --no-network del luci-app-proxy-guard
```

<a id="test-current-proxy"></a>
<a id="guarded-suspend"></a>
<a id="local-api"></a>
<a id="api-status"></a>
<a id="получить-состояние-защиты"></a>
<a id="api-diagnostics"></a>
<a id="запустить-диагностику"></a>
<a id="api-block"></a>
<a id="запросить-временную-блокировку"></a>
<a id="api-cancel"></a>
<a id="отменить-временную-блокировку"></a>
<a id="распространённые-ошибки"></a>
<a id="test-startup-protection"></a>

[Проверить текущий прокси](USER-GUIDE.ru.md#test-current-proxy) · [Проверка защиты при запуске](GUIDED-SETUP.ru.md#test-startup-protection) · [Сон и пробуждение](USER-GUIDE.ru.md#guarded-suspend) · [Локальный API](API.ru.md)

[Руководство пользователя](USER-GUIDE.ru.md) · [Устранение неполадок и восстановление](RECOVERY.ru.md)
