# irontls

Неубиваемая обёртка поверх `libcurl` + `OpenSSL` (C++17), чтобы HTTPS просто работал даже на устройствах со сбитыми часами и протухшими системными сертификатами — без отключения проверки TLS и без прав `root`.

Библиотека выросла из [Machess](https://github.com/p0lymatic/Machess) для Nokia N900 (**Maemo 5 Fremantle** и **Maemo Leste**), но не зависит от GLib/GTK и подходит для любого Linux-проекта: старых смартфонов, одноплатников без батарейки RTC, роутеров, встроенных систем и обычного десктопа.

---

## Зачем это вообще нужно

Если вы хоть раз запускали современный HTTPS-клиент на Nokia N900, старом Debian или железке после севшей батарейки, вы знаете эту боль:

1. **Системные часы сбросились в 1970 или 2009 год** — OpenSSL отклоняет любой нормальный сертификат с `certificate is not yet valid`, а у обычного приложения нет прав менять системное время.
2. **Системные корневые сертификаты протухли** — в `/etc/ssl/certs` нет современных корней (ISRG Root X1/X2, DigiCert G2/G5, Sectigo R46/E46, GTS и т.д.), зато лежат просроченные (вроде DST Root CA X3), из-за которых ломается построение цепочки.
3. **Нельзя просто выключить `CURLOPT_SSL_VERIFYPEER`** — это превращает HTTPS в тыкву и открывает дорогу любому MITM.

`irontls` решает обе проблемы честно, не ослабляя проверку сертификатов.

---

## Как это работает

### 1. Свежие сертификаты выше системных
- В библиотеку включён актуальный набор серверных корневых CA из программы **Mozilla NSS** (`certs/cacert.pem`). При сборке он дополнительно вшивается прямо в бинарник — так что всё работает, даже если файл на диске потерялся или приложение перенесли в другой каталог.
- Через `CURLOPT_SSL_CTX_FUNCTION` библиотека собирает чистый `X509_STORE` и загружает **сначала** свежие встроенные корни (с флагом `X509_V_FLAG_TRUSTED_FIRST`).
- Системное хранилище подключается только как нижний резерв (например, если в системе стоит корпоративный или локальный CA), причём **все просроченные и ещё не действующие системные сертификаты автоматически отсеиваются** относительно проверенного времени.
- Порядок приоритета CA:
  1. `TlsOptions::extra_ca_pem` (если передали свой CA в коде)
  2. `IRONTLS_CA_BUNDLE` (если задана переменная окружения) / файл `cacert.pem` на диске / встроенный в бинарник бандл Mozilla NSS
  3. Только валидные (не просроченные) сертификаты из системного хранилища (можно отключить флагом `include_system_fallback = false`)

### 2. Сетевое время вместо системных часов (`NetClock`)
- **Уровень 1 — SNTP v4 (UDP/123):** параллельно опрашиваются несколько независимых NTP-серверов (`time.cloudflare.com`, `pool.ntp.org`, `time.google.com`, `0.pool.ntp.org`). Проверяются режим, `stratum` (отсекаются Kiss-o'-Death), случайный 64-битный nonce в `Originate Timestamp` (защита от подмены ответов) и корректно обрабатывается переход эпохи NTP 2036 года. При получении нескольких ответов берётся согласованное время.
- **Уровень 2 — HTTP `Date:` (TCP/80):** если мобильный оператор, Wi-Fi или файрвол режут UDP/123, `NetClock` сам переключается на лёгкие `HEAD`-запросы по обычному HTTP и парсит заголовок `Date:` (RFC 7231 / RFC 850 / `asctime`, строго UTC без зависимости от системной локали и `mktime`).
- **Привязка к `CLOCK_MONOTONIC`:** после синхронизации время тикает по монотонным часам ядра — даже если системная дата прыгнет на годы вперёд или назад прямо во время работы, `NetClock` этого не заметит.
- **Передача в OpenSSL:** перед рукопожатием библиотека вызывает `X509_VERIFY_PARAM_set_time()`, поэтому OpenSSL проверяет `notBefore` / `notAfter` всей цепочки сертификатов по сетевому времени, а не по сломанным системным часам.

### 3. Сетевая гигиена
- Всегда включены `CURLOPT_SSL_VERIFYPEER = 1` и `CURLOPT_SSL_VERIFYHOST = 2`.
- Принудительно требуется TLS ≥ 1.2, отключены неконтролируемые редиректы и сигналы (`CURLOPT_NOSIGNAL = 1`), настроен TCP keepalive (15 с / 10 с) для выживания на нестабильной мобильной сети и переключениях Wi-Fi ↔ 3G.
- Совместимость со старыми и новыми версиями стека: `libcurl` 7.18..8.x, `OpenSSL` 0.9.8 / 1.0.2 / 1.1.1 / 3.x / 4.x, `glibc` 2.5+ и `musl`.

---

## Быстрый старт

### Простой синхронный запрос (фоновый поток или CLI)

```cpp
#include <irontls/irontls.hpp>
#include <curl/curl.h>
#include <iostream>
#include <string>

int main() {
    curl_global_init(CURL_GLOBAL_DEFAULT);

    // Синхронизируем UTC через NTP (или HTTP Date, если UDP/123 закрыт)
    irontls::NetClock::instance().ensure_synced(3000);

    CURL *curl = curl_easy_init();
    std::string url = "https://lichess.org/api/account";
    std::string body;

    // ВАЖНО: TlsHandleState должен жить до curl_easy_cleanup(curl)!
    irontls::TlsHandleState tls_state;
    irontls::TlsOptions opts;

    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION,
        +[](char *d, size_t sz, size_t n, void *p) -> size_t {
            static_cast<std::string *>(p)->append(d, sz * n);
            return sz * n;
        });
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &body);

    irontls::apply_curl_hardening(curl, url, opts, tls_state);

    CURLcode rc = curl_easy_perform(curl);
    curl_easy_cleanup(curl);

    if (rc != CURLE_OK) {
        std::cerr << "Ошибка: " << curl_easy_strerror(rc) << "\n";
        return 1;
    }
    std::cout << "Получено байт: " << body.size() << "\n";
    return 0;
}
```

### Использование в UI-приложении (без заморозки интерфейса)

Если у вас событийный цикл (GTK/Hildon, Qt, `curl_multi`):

1. При старте приложения запустите `irontls::NetClock::instance().start_background_sync();` — это не блокирует главный поток.
2. Перед активацией HTTPS-запроса при желании можно неблокирующе подождать пару секунд, пока `NetClock::instance().syncing()` станет `false`.
3. Если запрос всё же упал и `irontls::is_tls_cert_or_time_error(rc)` вернула `true` — вызовите `start_background_sync(true)` и повторите запрос один раз.

---

## Сборка и подключение

Зависимости: компилятор C++17, `libcurl` (с бэкендом OpenSSL), `OpenSSL`, `python3` (только на этапе сборки для генерации встроенного заголовка сертификатов).

### Meson (рекомендуется, удобно как subproject)

```sh
meson setup build -Dtests=true -Dexamples=true
ninja -C build
meson test -C build --print-errorlogs
```

Как subproject в другом Meson-проекте (например, через `git submodule` в `subprojects/irontls`):

```meson
irontls_dep = dependency('irontls', fallback: ['irontls', 'irontls_dep'])
```

### CMake

```sh
cmake -S . -B build -DIRONTLS_BUILD_TESTS=ON -DIRONTLS_BUILD_EXAMPLES=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

### Обычный `make` (для Maemo 5 Fremantle / Scratchbox / MADDE без Meson и CMake)

```sh
make
make test
make example
sudo make install PREFIX=/usr
```

После установки библиотека подхватывается через `pkg-config --cflags --libs irontls`.

---

## Обновление корневых сертификатов

```sh
# Из локального системного хранилища p11-kit (Mozilla NSS):
scripts/update-ca-bundle.sh

# Или напрямую с curl.se (официальная выгрузка Mozilla CA):
scripts/update-ca-bundle.sh --fetch
```

---

## Тесты

Тесты полностью автономны (работают на `127.0.0.1` без выхода в интернет):

- `tests/clock_test.cpp` — парсер HTTP `Date:` (високосные годы, RFC 7231/850/`asctime`), валидация SNTP v4 (nonce, Kiss-o'-Death, переход 2036 года), локальный UDP NTP-сервер с консенсусом и автоматический переход на локальный HTTP `Date:`-сервер.
- `tests/tls_test.cpp` + `tests/tls_fixture.py` — поднимает реальные локальные HTTPS-серверы с сертификатами на 2026 и 2031–2033 годы плюс просроченный «системный» CA 2009 года. Проверяет, что:
  - сертификат 2031–2033 проходит при `NetClock = 2032`, несмотря на реальные часы ОС;
  - сертификат 2026 отклоняется при `NetClock = 2009` (подтверждая, что OpenSSL реально проверяет время по `NetClock`);
  - просроченный системный CA отфильтровывается, а встроенные корни имеют приоритет;
  - неподписанный сертификат по-прежнему жёстко отклоняется.

---

## Честные ограничения

- **SNTP v4 и HTTP `Date:` не криптографически подписаны.** Чтобы снизить риск подмены времени в враждебной сети, `NetClock` проверяет 64-битный nonce, отсеивает аномальные даты вне диапазона `[2025..2100]` и ищет согласие между несколькими серверами. Сама же проверка TLS-цепочек, подписей и имени хоста остаётся полностью строгой.
- **Подмена времени проверки сертификатов работает с OpenSSL-бэкендом `libcurl`** (OpenSSL / LibreSSL / BoringSSL — это стандарт в Debian, Maemo Leste и Maemo 5 Fremantle). На других TLS-бэкендах `libcurl` (GnuTLS / mbedTLS) встроенный свежий бандл CA всё равно подключается выше системного, но переопределение времени проверки зависит от возможностей бэкенда.

---

## Лицензия

Исходный код — **MIT** ([LICENSE](LICENSE)).  
Встроенный набор корневых сертификатов Mozilla NSS (`certs/cacert.pem`) — **MPL-2.0** (см. [THIRD_PARTY.md](THIRD_PARTY.md)).
