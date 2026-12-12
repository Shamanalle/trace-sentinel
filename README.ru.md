<p align="center"><img src="docs/images/social-preview.png" width="840" alt="TraceSentinel — Биометрическая криминалистика твинков, глобальная IP/ASN-разведка и Fail-Closed Anti-Raid для Paper и Purpur"></p>

<p align="center"><a href="README.md">English</a> · <b>Русский</b></p>

<p align="center">Биометрия чувствительности мыши, информационно-теоретический (IDF) фингерпринтинг клиентов с жёсткой защитой от ложных срабатываний, глобальная IP/ASN/rDNS-разведка с физической проверкой Geo ↔ RTT, OP-стелс режим команд и многоуровневый Fail-Closed Anti-Raid для Paper и Purpur (<code>1.20.4 – 26.3</code>).</p>

<p align="center">
<a href="https://github.com/Shamanalle/trace-sentinel/releases"><img src="https://img.shields.io/github/v/release/Shamanalle/trace-sentinel?include_prereleases&logo=github&color=brightgreen" alt="Релиз"></a>
<a href="#версии-и-файлы"><img src="https://img.shields.io/badge/Minecraft-1.20.4%20%E2%80%93%2026.3-blue.svg" alt="Minecraft 1.20.4 – 26.3"></a>
<a href="#версии-и-файлы"><img src="https://img.shields.io/badge/loaders-Paper%20%C2%B7%20Purpur-6d4aff.svg" alt="Загрузчики"></a>
<a href="https://github.com/Shamanalle/trace-sentinel/actions/workflows/ingame.yml"><img src="https://img.shields.io/badge/in--game_tests-passing-brightgreen.svg" alt="Проверки в игре"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="Лицензия: MIT"></a>
</p>

| Биометрия чувствительности мыши | Объяснимая графовая кластеризация |
|---|---|
| ![Биометрия чувствительности мыши](docs/images/showcase-biometrics.png) | ![Объяснимая графовая кластеризация твинков](docs/images/showcase-clusters.png) |

| Fail-Closed защита от бот-рейдов | Досье игрока и экспорт отчётов |
|---|---|
| ![Многоуровневая Fail-Closed защита от бот-рейдов](docs/images/showcase-antiraid.png) | ![Досье игрока и экспорт отчётов в JSON и Markdown](docs/images/showcase-dossier.png) |

Обычные плагины проверки по IP перестают работать, как только забаненный нарушитель включает VPN, и при этом засыпают администрацию ложными тревогами на братьях с одного Wi-Fi, общежитиях и мобильном CGNAT. **TraceSentinel** объединяет криминалистическую корреляцию и защиту от рейдов без единой блокировки основного потока и Netty:

- **Биометрия чувствительности мыши.** Восстанавливает точный процент слайдера чувствительности игрока (`0–200%`) с помощью сеточного ML-квантизатора, устраняющего классический гармонический скачок $2^{1/3}$ (`100% → 143%`), на кольцевом буфере `128` сэмплов без аллокаций.
- **IDF-корреляция твинков и три гарантии против ложных срабатываний.** Взвешивает признаки клиента, последовательность пакетов входа (`CONFIGURATION`), время распаковки ресурспака, базовый RTT и адаптивный суточный часовой пояс по живой частотности (IDF) на вашем сервере, а совместный онлайн `CO-ONLINE >= 60 с`, скидка на `MOBILE_CGNAT` / `VPN_HOSTING` / `RESIDENTIAL_PROXY` и противоречия чистых домашних ISP защищают невиновных игроков.
- **Глобальная IP / ASN / rDNS-разведка и физическая проверка Geo ↔ RTT.** Поставляется с базой операторов, хостингов, VPN и Tor по США, ЕС, Азии и СНГ (`asn-rules.yml`), глобальным rDNS-парсером городов провайдеров (`rdns-cities.yml`), физической проверкой `Geo ↔ RTT` (ортодромия Haversine + иммунитет к высокому джиттеру Wi-Fi/мобильной сети), квотированным детектором резидентных прокси (`proxycheck.io v2`) и 30-минутным трекингом всплесков `/20` и ASN.
- **Сигнатура входа и аномалии распаковки ресурспака.** Фиксирует порядок пакетов фазы `CONFIGURATION` (`CI`, `BR`, `RG`, `KP`, `CE`), помечает аномалии входа (`NO_BRAND`, `NO_KNOWN_PACKS`, `BRAND_SPOOF`) с безопасной отсечкой для `< 766` / ViaVersion / Bedrock и отлавливает поддельную мгновенную распаковку ресурспака (`PACK_FAKE_APPLY` / `PACK_FAST_APPLY`).
- **OP-стелс режим, экспорт досье и Discord Webhooks.** Скрывает `/trace`, `/fp`, `/alts` и внешние IP-команды от не-OP персонала как неизвестную команду, выгружает отчёты в JSON/Markdown и асинхронно отправляет Discord-оповещения (9 типов событий) с поддержкой `HTTP 429`.
- **Многоуровневый Fail-Closed Anti-Raid.** Отсекает флуд ещё до базы авторизации с помощью O(1) скользящего окна по IP, включает fail-closed шлюз `RAID_ACTIVE` (свободно пропуская старых игроков), карантин чата новичков и гомоглиф-антиспам.

> **Строго защитная сетевая и протокольная телеметрия:** TraceSentinel обрабатывает исключительно стандартные сетевые пакеты Minecraft, публичные метаданные маршрутизации IP/ASN и серверные игровые тайминги для предотвращения обхода банов и бот-рейдов. Плагин никогда не собирает персональные данные (PII), серийные номера оборудования или сведения о файловой системе клиента и не требует установки чего-либо на стороне игрока.

## Содержание

- [Быстрый старт](#быстрый-старт)
- [Инженерная архитектура](#инженерная-архитектура)
- [Версии и файлы](#версии-и-файлы)
- [Команды и права](#команды-и-права)
- [Настройки](#настройки)
- [Мягкие интеграции и PlaceholderAPI](#мягкие-интеграции-и-placeholderapi)
- [Публичное API для разработчиков](#публичное-api-для-разработчиков)
- [Вопросы и проблемы](#вопросы-и-проблемы)
- [Сборка](#сборка)
- [Лицензия](#лицензия)

## Быстрый старт

1. Положите `TraceSentinel-*.jar` в папку `plugins/` (требуется **Paper** или **Purpur** `1.20.4 – 26.3` на **Java 21**).
2. *(Рекомендуется)* Установите [PacketEvents](https://modrinth.com/plugin/packetevents), чтобы открыть перехват адреса подключения (Handshake), последовательности пакетов фазы `CONFIGURATION`, чистых C2S-каналов модов (`minecraft:brand` / `minecraft:register`) и zero-allocation биометрии мыши. Без PacketEvents Anti-Raid, IP-разведка, RTT и базовые проверки профилей всё равно работают без обязательных зависимостей.
3. Запустите сервер. Настройте `plugins/TraceSentinel/config.yml` (язык `en_US` или `ru_RU`, Discord webhook, `ip-intel.geo-rtt`, `ip-intel.proxycheck`, стелс-режим и пороги) и выполните `/trace reload`.
4. Используйте `/trace profile <ник>`, `/trace alts <ник>`, `/trace suspects` или `/antiraid status` из консоли или от имени оператора.

## Инженерная архитектура

### 1. Биометрия чувствительности мыши (`MouseSensitivityAnalyzer`)
Клиент Minecraft квантует повороты камеры по формуле ванильного слайдера чувствительности:

$$\text{step}(\text{pct}) = \left(\frac{\text{pct}}{200.0} \cdot 0.6 + 0.2\right)^3 \cdot 1.2$$

Наивные GCD-алгоритмы страдают от **гармонического скачка $2^{1/3}$** (ошибочно определяя `100%` как `143%`, `70%` как `106%`, `52%` как `83%`, `90%` как `130%`) и сбиваются при телепортах или зуме.

TraceSentinel решает обе проблемы:
- **Сеточный ML-квантизатор:** Проверяет всю сетку целых процентов `0..200%` (с уточнением дробных значений). Для реальной чувствительности `100%` нечётные кратные `0.15°` мгновенно отсеивают кандидата `143%` (`0.30°`), а для реальных `143%` правило максимального шага не проваливается в подгармонику `100%`.
- **Zero-Allocation горячий путь:** Кольцевой буфер `double[128]` на каждого онлайн-игрока (`~1.1 КБ` ОЗУ, ноль аллокаций на входящий пакет вращения в Netty).
- **Фильтрация выбросов и мультисессионная стабилизация:** Игнорирует пакеты при телепортах, смене мира, езде в транспорте и использовании подзорной трубы, требует `inlierRate >= 0.85` и стабилизирует моду чувствительности между сессиями.

### 2. IDF-корреляция твинков, суточный часовой пояс и защита от ложных срабатываний (`AltCorrelationEngine`)
Универсальные дефолты (`fabric`, `ru_RU`, полный скин `0x7f`, правая рука, `100%` чувствительности, серверные каналы) почти не несут уникальности. TraceSentinel пересчитывает **IDF-веса редкости** по базе вашего сервера: частые дефолты дают около нуля баллов, тогда как редкие сборки C2S-модов, нестандартная чувствительность, адрес подключения, последовательность пакетов входа (`CONFIGURATION`), базовый RTT, время распаковки ресурспака (`packApplyMs`) и кэш ресурспака на 1-м входе формируют точную объяснимую оценку (`0–100%`).

- **Автоматическая оценка часового пояса (`TimezoneEstimate`):** Сопоставляет 24-часовой профиль активной игры (`activeHours[24]`) с суточной кривой активности, восстанавливая вероятный сдвиг UTC (`UTC-11..UTC+12`) и ночное окно тишины. Вместо жёстко зашитого региона `CorpusStats` считает **адаптивную IDF-редкость поясов** по корпусу вашего сервера (`timezoneDf`): доминирующий пояс аудитории даёт `0` баллов, а редкие совпадающие пояса добавляют адаптивный вес; при расхождении расчётного пояса с часовым поясом IP (`diff >= 4 ч` при уверенности `>= 50%`) `/trace <ник>` подсвечивает конфликт.

Три строгих **анти-FP контр-сигнала**:
1. **Совместная активная игра (`CO-ONLINE >= 60 с`):** Два аккаунта с реальным вводом (не AFK) одновременно онлайн `>= 60 секунд` получают штраф `-45` и жёсткий потолок `45%` (если нет детерминированной связки 2FA/Discord/Email). Братья на одном Wi-Fi корректно разделяются со статусом `CO_ONLINE_SEPARATED`.
2. **Скидка на мобильный CGNAT, резидентные прокси и публичные VPN/VPS:** Общие пулы сотовых операторов (`MOBILE_CGNAT`), резидентных прокси (`RESIDENTIAL_PROXY`) и хостингов/VPN (`VPN_HOSTING`) дают сильно сниженный вес (`+12` / `+10` вместо `+42`, без буста `<24ч`) и логарифмически затухают при `>= 4` аккаунтах на одном IP.
3. **Противоречие гео/домашних ISP:** Разные страны или удалённые города у чистых домашних провайдеров (с приоритетом rDNS-города филиала) дают `-20` / `-12` против гипотезы твинка — и автоматически отключаются, если хотя бы одна сторона использует VPN, хостинг, резидентный прокси или мобильную сеть.

Связанные пары (`CLUSTER_EDGE_THRESHOLD = 75`, до `MAX_CLUSTER_SIZE = 32`) объединяются в **графовые кластеры связных компонент**, выявляя цепочки обхода банов даже через промежуточные аккаунты.

### 3. Глобальная база IP / ASN / rDNS, физическая проверка Geo ↔ RTT и детектор резидентных прокси (`IpIntelClassifier` + `asn-rules.yml` + `rdns-cities.yml`)
- **Мировые правила провайдеров, облаков и Tor (`asn-rules.yml`):** Поставляется с базой ASN, ключевых слов и rDNS-шаблонов по **США, ЕС, Азии и СНГ** (мобильные операторы, домашние провайдеры, VPN/VPS и выходные узлы Tor). Администраторы могут расширять файл `plugins/TraceSentinel/asn-rules.yml`.
- **Глобальный rDNS-парсер городов (`rdns-cities.yml`):** Извлекает город филиала домашнего ISP из reverse-DNS по Северной Америке, Европе/Великобритании, APAC и СНГ. Короткие 2–4-буквенные коды срабатывают строго в связке с доменами соответствующих провайдеров и никогда не срабатывают на хостингах/VPN.
- **Физическая проверка `Geo ↔ RTT` и иммунитет к джиттеру:** Каждые 5 с после 8 с прогрева неблокирующе собирает `Player.getPing()` в кольцевой буфер (`min / med / MAD jitter`, сброс при смене IP) и сопоставляет базовую задержку с ортодромическим расстоянием (Haversine) и скоростью света в оптоволокне (`CONSISTENT`, `IMPOSSIBLE_FAST`, `HIGH_OVERHEAD`). Высокий джиттер (`jitter > 35 ms`) распознаётся как нестабильный Wi-Fi/мобильная сеть и не вызывает ложных VPN-тревог. Поддерживается однократное автоопределение координат узла сервера при старте (`server-location: "auto"`) или ручные `server-lat` / `server-lon` за прокси (TCPShield / Velocity).
- **Резидентные прокси (`proxycheck.io v2`) и трекинг всплесков:** Основной `ip-api.com` (с `lat/lon/timezone/offset`) + резервный `ipinfo.io` + квотированный `proxycheck.io v2` (`85/день` бесплатно, `900/день` с ключом; принудительно по ручному `/trace ip <цель>`). Чистые ответы `proxy: "no"` с общими типами `"Residential"` / `"Business"` / `"Wireless"` никогда не сохраняются в `proxyType` и не ложно помечаются как `RESIDENTIAL_PROXY`. Ограниченный по памяти 30-минутный трекер всплесков свежих входов по `/20` и ASN мгновенно оповещает о наплывах из одной сети.

### 4. Сигнатура пакетов входа, аномалии ресурспака, SQLite WAL и Discord Webhooks
- **Последовательность пакетов `CONFIGURATION` и распаковка ресурспака:** Собирает порядок клиентских пакетов (`CLIENT_SETTINGS`, `PLUGIN_MESSAGE`, `SELECT_KNOWN_PACKS`, `CONFIGURATION_END_ACK`) в `handshakeSeq` и 8-символьный SHA-256 `handshakeSeqHash`; выставляет флаги `NO_BRAND`, `NO_KNOWN_PACKS` (защищён от `< 766` / ViaVersion / Bedrock), `BRAND_SPOOF` и мгновенную поддельную распаковку ресурспака (`PACK_FAKE_APPLY` / `PACK_FAST_APPLY`, пороги настраиваются в `config.yml`).
- **Выделенный поток SQLite WAL и бесшовная миграция:** `ForensicsStore` работает в режиме SQLite WAL на отдельном daemon-потоке (`TraceSentinel-ForensicsDb`) с ограниченными очередями (`ArrayBlockingQueue` `2048`/`512`), лимитами профиля (`256` каналов, длина до `96`), асинхронным чтением хвоста `forensics.log` через `RandomAccessFile` и идемпотентной автомиграцией схемы `v1.0.0 → v1.1.0` без потери данных.
- **Экспорт досье и Discord Webhooks:** Команда `/trace export <ник> [json|md]` сохраняет структурированный JSON (`schemaVersion 1.1`) или Markdown-отчёт с RTT/Geo вердиктом, часовым поясом, сигнатурой входа, rDNS-городом и риском прокси. Асинхронные Discord-оповещения поддерживают `HTTP 429 Retry-After` и 9 настраиваемых событий.

### 5. OP-стелс режим скрытия криминалистики
При включённом `stealth.op-only-forensics: true` (по умолчанию) команды `/trace`, `/fp`, `/alts` и опционально внешние IP-команды (`/dupeip`, `/ipreport`, `/iphistory`, `/geoip`) полностью вырезаются из `PlayerCommandSendEvent` и перехватываются в `PlayerCommandPreprocessEvent` как обычная неизвестная команда для всех не-OP игроков и младшего персонала.

### 6. Многоуровневый Fail-Closed Anti-Raid (`AntiRaidManager` + `AntiRaidCore`)
- **Fail-Closed шлюз `RAID_ACTIVE`:** На этапе `AsyncPlayerPreLoginEvent` наплыв новых уникальных IP или волна регистраций автоматически включают режим защиты. Старые игроки продолжают заходить свободно через TTL-кэш регистраций (5 мин / 30 сек), а новые и незарегистрированные аккаунты отсекаются fail-closed (даже при перегрузке БД авторизации) с автопродлением во время активных волн до 30 минут.
- **O(1) антифлуд до БД:** Скользящее окно по IP (`IpWindowCounter`) отбрасывает флуд с отдельных адресов ещё до запроса к плагину авторизации.
- **Карантин чата новичков и гомоглиф-антиспам:** Задержка + проверка движения на спавне для свежезарегистрированных аккаунтов, мгновенный фильтр запрещённых символов и кросс-аккаунтный детектор спама в чате и чат-командах (`/msg`, `/tell`, `/me`, `/mail` и др.) с нормализацией кириллических/латинских гомоглифов и отловом случайных хвостов.

## Версии и файлы

| Платформа | Minecraft | Файл | Java | Примечание |
|---|---|---|---|---|
| **Paper / Purpur** | `1.20.4 – 26.3` | `TraceSentinel-….jar` | 21+ | Ноль обязательных зависимостей; [PacketEvents](https://modrinth.com/plugin/packetevents) рекомендуется для биометрии мыши, сигнатуры входа и C2S-каналов модов |

- **Только серверный плагин:** ванильные и модовые клиенты заходят без каких-либо модификаций.
- **Чисто Java-ядро `:common`:** вся корреляция, биометрия, IP/rDNS/Geo-RTT разведка, трекинг всплесков, хранилище SQLite WAL, ядро Anti-Raid, экспорт досье и вебхуки не имеют ни одного импорта Bukkit.

## Команды и права

### Криминалистика (`/trace`, алиасы: `/fp`, `/fingerprint`, `/fcheck`, `/tracesentinel`)

| Команда | Описание |
|---|---|
| `/trace profile <ник>` | Полная карточка профиля (IP, rDNS-город, ASN, RTT и проверка Geo ↔ RTT, оценка часового пояса, сигнатура входа, моды, мышь, кэш ресурспака, кластер) |
| `/trace alts <ник> [all]` | Кластер связанных аккаунтов и ранжированный список совпадений |
| `/trace compare <ник1> <ник2>` | Подробный разбор всех аргументов «за» и «против» пары |
| `/trace suspects [N]` | Список наиболее подозрительных пар на сервере (`>= 55%`) |
| `/trace search <ключ:знач>` | Поиск по базе (`ip:`, `subnet:`, `asn:`, `mod:`, `brand:`, `host:`, `sens:`, `hash:`, `hs:`, `handshake:`, `city:`, `rdns:`) |
| `/trace link <ник1> <ник2> [причина\|clear]` | Подтвердить пару как одного человека (или снять ручную отметку) |
| `/trace unlink <ник1> <ник2> [причина\|clear]` | Отметить пару как разных людей (например, братья на одном Wi-Fi) |
| `/trace ip <ник\|ip>` | Глубокая проверка геолокации, rDNS-города, ASN, риска резидентного прокси, всплесков `/20`/ASN и Geo ↔ RTT |
| `/trace recent [N]` | Последние входы с метками подмены бренда, VPN и кэша пака |
| `/trace log [N]` | Асинхронный просмотр хвоста `forensics.log` |
| `/trace watch list\|add\|remove ...` | Управление правилами наблюдения (`nick:`, `ip:`, `subnet:`, `asn:`, `mod:`, `hash:`) с действиями `alert`, `mute` (теневой мут), `kick` |
| `/trace export <ник> [json\|md]` | Экспорт досье игрока в JSON или Markdown |
| `/trace reload` | Перезагрузка `config.yml`, `asn-rules.yml`, `rdns-cities.yml` и локализации |

### Защита от рейда (`/antiraid`, алиас: `/ar`)

| Команда | Описание |
|---|---|
| `/antiraid status` | Текущий режим защиты, таймер, счётчики отбитых входов/спама, кикнутых ботов и IP |
| `/antiraid on [мин]` | Вручную включить режим рейда (`1–180` мин, по умолчанию `10`) |
| `/antiraid off` | Выключить режим рейда и очистить временный блок IP |
| `/antiraid purge <префикс> [--force]` | Включить режим рейда и кикнуть/пометить всех онлайн-ботов с указанным префиксом |
| `/antiraid unflag <ник\|all>` | Снять метку бота с игрока или очистить все флаги |
| `/antiraid unblock <ip\|all>` | Снять рейдовую блокировку с IP или очистить весь список |

### Права доступа

| Право | По умолчанию | Описание |
|---|:---:|---|
| `tracesentinel.forensics` | `op` | Доступ к `/trace` / `/fp` (при `stealth.op-only-forensics: true` дополнительно ограничен только OP/консолью) |
| `tracesentinel.antiraid` | `op` | Управление `/antiraid`, получение алертов рейда и обход карантина чата |
| `tracesentinel.admin` | `op` | Административные действия, включая `/trace reload` и `/trace export` (включает `forensics` и `antiraid`) |

## Настройки

Файл `plugins/TraceSentinel/config.yml` создаётся при первом запуске и перечитывается на лету командой `/trace reload`. Языковые файлы лежат в `plugins/TraceSentinel/lang/` (встроены `en_US.yml` и `ru_RU.yml`), пользовательские правила ASN/rDNS — в `plugins/TraceSentinel/asn-rules.yml`, а правила rDNS-городов — в `plugins/TraceSentinel/rdns-cities.yml`.

<details>
<summary><b>Основные параметры <code>config.yml</code></b></summary>

| Раздел / Ключ | По умолчанию | Назначение |
|---|---|---|
| `language` | `"en_US"` | Активный файл локализации (`en_US`, `ru_RU` или свой язык в `lang/`) |
| `stealth.op-only-forensics` | `true` | Ограничивает `/trace` / `/fp` / `/alts` только OP и консолью, скрывая их из Tab и подменяя на «неизвестная команда» |
| `stealth.hide-external-ip-commands` | `true` | Также скрывает `/dupeip`, `/ipreport`, `/iphistory`, `/geoip` от не-OP |
| `stealth.extra-hidden-commands` | `[]` | Дополнительные команды (без `/`), скрываемые от не-OP |
| `forensics.twin-alert-threshold` | `80` | Минимальный балл (`60–100`) для оповещения о высоковероятном твинке |
| `forensics.ban-evasion-threshold` | `70` | Минимальный балл (`55–95`) для тревоги об обходе бана |
| `forensics.collect-mouse-sensitivity` | `true` | Сбор биометрии чувствительности мыши через пакеты вращения PacketEvents |
| `forensics.collect-resource-pack-cache` | `true` | Определение кэша ресурспака на 1-м входе по таймингам загрузки |
| `forensics.pack-anomaly.*` | `10 мс` / `35 мс` | Пороги флагов `PACK_FAKE_APPLY` и `PACK_FAST_APPLY` при распаковке ресурспака |
| `forensics.surge.*` | `30 мин` / `4` акк. | Скользящее окно и порог свежих входов для всплесков `/20` и ASN |
| `forensics.log-timezone` | `"UTC"` | Часовой пояс IANA для отметок времени в `forensics.log` |
| `ip-intel.cache-ttl-days` | `7` | Срок кеширования успешных IP-ответов в SQLite (дней) |
| `ip-intel.retry-failed-minutes` | `5` | Пауза перед повтором неудачного запроса (ошибки никогда не кешируются на 24 ч) |
| `ip-intel.requests-per-minute` / `burst-capacity` | `30` / `10` | Ограничитель частоты исходящих HTTP-запросов (token-bucket) |
| `ip-intel.custom-asn-rules-file` | `"asn-rules.yml"` | Пользовательский файл правил ASN/rDNS в `plugins/TraceSentinel/` |
| `ip-intel.custom-rdns-cities-file` | `"rdns-cities.yml"` | Пользовательский файл глобальных правил rDNS-городов |
| `ip-intel.geo-rtt.*` | `enabled: true`, `"auto"` | Физическая проверка `Geo ↔ RTT`: автоопределение координат узла при старте или ручные `server-lat` / `server-lon` за прокси |
| `ip-intel.proxycheck.*` | `enabled: true`, `85` / `900` | Квотированный детектор резидентных прокси `proxycheck.io v2` с опциональным API-ключом |
| `discord-webhook.*` | `enabled: false` | URL вебхука, имя сервера и 9 флагов событий (`alt-match`, `ban-evasion`, `vpn-join`, `brand-spoof`, `watchlist`, `raid-activated`, `geo-rtt-mismatch`, `network-surge`, `bot-handshake`) |
| `anti-raid.new-ip-window-seconds` / `new-ip-threshold` | `15` / `5` | Порог наплыва уникальных новых IP для автозапуска `RAID_ACTIVE` |
| `anti-raid.per-ip-prelogin-threshold` | `6` | O(1) антифлуд с одного IP до обращения к базе авторизации |
| `anti-raid.register-window-seconds` / `register-threshold` | `20` / `4` | Порог волны регистраций для автозапуска `RAID_ACTIVE` |
| `anti-raid.raid-duration-minutes` | `10` | Базовая длительность щита (автопродление до 30 мин при активной волне) |
| `anti-raid.newbie-chat-delay-seconds` / `newbie-min-move-blocks` | `20` / `2.0` | Карантин чата для новых аккаунтов и минимальная дистанция движения |
| `anti-raid.cross-account-spam-*` | `15 с` / `20` симв. / `3` акк. | Окно и пороги кросс-аккаунтного гомоглиф-антиспама |
| `integrations.*` | `auto` / `true` | Выбор и переключение `packetevents`, `punishments`, `auth`, `simple-voice-chat` и `placeholderapi` |

</details>

## Мягкие интеграции и PlaceholderAPI

TraceSentinel работает **без обязательных зависимостей** и автоматически подключает дополнительные источники сигналов при наличии плагинов:

| Плагин | Возможности |
|---|---|
| **[PacketEvents](https://modrinth.com/plugin/packetevents)** *(Рекомендуется)* | Перехват адреса подключения (Handshake), LoginStart UUID, порядка пакетов фазы `CONFIGURATION`, чистых C2S каналов `minecraft:brand` / `minecraft:register` и zero-allocation биометрии мыши |
| **LiteBans / LibertyBans / AdvancedBan / Vanilla** | Автоматическая подгрузка активных банов, причин и истории IP для мгновенного выявления обхода банов |
| **AuthMe / nLogin / Online-Mode** | Проверка статуса регистрации на pre-login для Fail-Closed Anti-Raid и фиксация дат создания аккаунтов |
| **[Simple Voice Chat](https://modrinth.com/plugin/simple-voice-chat)** | Определение установленного и подключённого голосового мода как дополнительного признака |
| **[PlaceholderAPI](https://hangar.papermc.io/HelpChat/PlaceholderAPI)** | 22 живых плейсхолдера в пространстве `%tracesentinel_*%` |

<details>
<summary><b>Все плейсхолдеры PlaceholderAPI (<code>%tracesentinel_*%</code>)</b></summary>

| Плейсхолдер | Значение |
|---|---|
| `%tracesentinel_raid_active%` | `true` или `false` |
| `%tracesentinel_raid_remaining%` | Оставшееся время щита в секундах (`0` в режиме ожидания) |
| `%tracesentinel_raid_reason%` | Причина активации текущего рейдового щита |
| `%tracesentinel_profiles%` | Общее число загруженных профилей |
| `%tracesentinel_cluster_size%` | Размер графового кластера твинков игрока |
| `%tracesentinel_mouse_sens%` | Стабилизированная чувствительность мыши (например, `100%` или `N/A`) |
| `%tracesentinel_net_class%` | Локализованный класс сети игрока |
| `%tracesentinel_blocked_logins%` | Всего отбитых pre-login подключений |
| `%tracesentinel_blocked_chat%` | Всего заблокированных спам-сообщений и команд |
| `%tracesentinel_kicked_bots%` | Всего кикнутых рейдовых ботов |
| `%tracesentinel_flagged_bots%` | Число текущих помеченных бот-аккаунтов |
| `%tracesentinel_shadow_muted%` | `true`, если игрок в теневом муте по правилу наблюдения |
| `%tracesentinel_brand%` | Зафиксированный бренд клиента |
| `%tracesentinel_rtt_min%` | Базовая минимальная задержка RTT (например, `24ms` или `N/A`) |
| `%tracesentinel_rtt_med%` | Медианная задержка RTT (например, `27ms` или `N/A`) |
| `%tracesentinel_rtt_jitter%` | MAD-джиттер RTT (например, `2ms` или `N/A`) |
| `%tracesentinel_geo_rtt_status%` | Локализованный физический вердикт Geo ↔ RTT |
| `%tracesentinel_tz_estimate%` | Оценённый часовой пояс активности (например, `UTC+3` или `N/A`) |
| `%tracesentinel_rdns_city%` | Город филиала домашнего ISP по rDNS |
| `%tracesentinel_handshake_hash%` | 8-символьный SHA-256 хэш последовательности пакетов входа |
| `%tracesentinel_login_flags%` | Флаги аномалий входа и ресурспака через запятую |
| `%tracesentinel_ip_risk%` | Оценка риска IP от `proxycheck.io` (`0–100` или `N/A`) |

</details>

## Публичное API для разработчиков

Сторонние плагины могут получать данные TraceSentinel через Bukkit `ServicesManager` (или `TraceSentinelAPI.get()`) и подписываться на события (`AltMatchDetectedEvent`, `BanEvasionDetectedEvent`, `RaidStateChangeEvent`, `WatchlistTriggeredEvent`):

```java
import com.kasper.tracesentinel.api.TraceSentinelAPI;
import org.bukkit.Bukkit;

TraceSentinelAPI api = Bukkit.getServicesManager().load(TraceSentinelAPI.class);
if (api != null) {
    boolean raidActive = api.isRaidActive();
    int clusterSize = api.getAltCluster(player.getUniqueId()).size();
    api.getMouseSensitivity(player.getUniqueId()).ifPresent(sensPct ->
            getLogger().info("Чувствительность мыши " + player.getName() + ": " + sensPct + "%")
    );
}
```

## Вопросы и проблемы

- **Почему модераторы видят «Неизвестная команда» при вводе `/trace`?** По умолчанию `stealth.op-only-forensics: true` оставляет команды криминалистики только для OP и консоли, защищая чувствительные данные от утечек. Выставьте `stealth.op-only-forensics: false` в `config.yml`, если нужно открыть доступ не-OP персоналу с правом `tracesentinel.forensics`.
- **Будет ли TraceSentinel работать без PacketEvents?** Да — Anti-Raid, IP/ASN/rDNS-разведка, физическая проверка Geo ↔ RTT, интеграции банов и авторизации, списки наблюдения, экспорт досье и Discord Webhooks работают без зависимостей. Установка PacketEvents добавляет биометрию мыши, перехват адреса подключения, сигнатуры входа `CONFIGURATION` и чистые C2S-каналы модов.
- **Как обрабатываются братья и сёстры на одном домашнем Wi-Fi?** Два аккаунта, активно играющие одновременно `>= 60 секунд`, получают статус `CO_ONLINE_SEPARATED` (штраф `-45` и потолок `45%`). Пару также можно навсегда разделить командой `/trace unlink <ник1> <ник2> братья`.
- **Как добавить региональные правила ISP, CGNAT, VPN или rDNS-городов?** Отредактируйте `plugins/TraceSentinel/asn-rules.yml` или `plugins/TraceSentinel/rdns-cities.yml` и выполните `/trace reload`.
- **Нашли ошибку или есть идея?** [Создайте issue на GitHub](https://github.com/Shamanalle/trace-sentinel/issues).

## Сборка

Требуется **JDK 21**:

```bash
git clone https://github.com/Shamanalle/trace-sentinel.git
cd trace-sentinel
./gradlew clean :common:test :bukkit:shadowJar
```

Готовый JAR появится по пути `bukkit/build/libs/TraceSentinel-1.1.0.jar`. Устройство модулей, добавление правил ASN/rDNS и проверки описаны в [CONTRIBUTING.md](CONTRIBUTING.md).

## Лицензия

[MIT](LICENSE).
