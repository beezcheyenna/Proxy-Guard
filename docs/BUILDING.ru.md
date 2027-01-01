# Сборка и проверка

[English](BUILDING.md) · [简体中文](BUILDING.zh-CN.md) · [日本語](BUILDING.ja.md) · [Русский](BUILDING.ru.md) · [فارسی](BUILDING.fa.md)

Для сборки Proxy Guard используйте SDK целевой прошивки. Для систем с opkg доступна отдельная утилита сборки IPK.

На машине для сборки нужны GNU Make, Bash, Perl, CMake и Ninja. Используйте GCC из SDK с поддержкой оптимизации на этапе компоновки (LTO). SDK скачивает `nghttp2-1.72.0.tar.xz`, `openssl-4.1.1.tar.gz` и `curl-8.23.0.tar.xz` и сверяет их контрольные суммы SHA-256 с заданными значениями. Для автономной сборки заранее поместите все три архива в кеш загрузок SDK.

SDK автоматически задаёт `PG_CROSS` и `PG_DL_DIR`. Если вы вызываете `package/src/Makefile` напрямую, используйте то же окружение SDK. Укажите в `PG_CROSS` префикс кросс-компилятора целевой платформы с дефисом на конце, а в `PG_DL_DIR` — абсолютный путь к кешу загрузок.

SDK статически связывает nghttp2, OpenSSL и libcurl с `proxy_guard_native.so`. На роутере по-прежнему нужен пакет доверенных сертификатов `ca-bundle`. Обновление системных библиотек не затрагивает встроенные копии. Чтобы применить исправления, обновите версию, контрольную сумму и сведения о лицензии соответствующей библиотеки, затем пересоберите и обновите Proxy Guard.

Переводы уже скомпилированы. Команда сборки переводов нужна только после их изменения. Для отдельной сборки IPK укажите в `--native` каталог с тремя двоичными файлами, собранными с помощью SDK целевой системы.

`proxy-guard-core` · `proxy_guard_native.so` · `proxy_guard_observe.so`

```sh
python3 -B tools/build_translations.py /path/to/po2lmo
python3 -B tools/build_ipk.py --arch x86_64 --native /path/to/x86_64
```

Для сборки IPK или APK с помощью SDK скопируйте каталог `package` в `package/proxy-guard` подходящего OpenWrt SDK. Подготовьте репозитории с зависимостями и запустите `make menuconfig` из корня SDK. Проверьте, выбран ли `luci-app-proxy-guard` в разделе «LuCI → 3. Applications». Если пакет не выбран, установите значение `<M>`, сохраните конфигурацию и выполните сборку.

```sh
make package/proxy-guard/compile V=s
find bin/packages \( -name 'luci-app-proxy-guard-*.apk' -o -name 'luci-app-proxy-guard_*.ipk' \)
```

[Совместимость](COMPATIBILITY.ru.md) · [Матрица тестов](TEST-MATRIX.ru.md) · [Установка](USAGE.ru.md)
