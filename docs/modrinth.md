Traditional IP-check plugins break the moment a banned player toggles a VPN or residential proxy — or worse, falsely flag innocent siblings on shared home Wi-Fi, dormitories, and mobile CGNAT carriers. **TraceSentinel** combines **biometric mouse-sensitivity fingerprinting**, **IDF alt correlation with adaptive timezone inference and three anti-false-positive guarantees**, **global IP/ASN/rDNS intelligence with physical Geo ↔ RTT verification**, **login-sequence & resource-pack anomaly detection**, **stealth OP-only forensics**, and **multi-layer fail-closed Anti-Raid** in one lightweight Paper/Purpur plugin (`1.20.4 – 26.3`).

**Zero required dependencies** — drop it into `plugins/` and go. Installing [PacketEvents](https://modrinth.com/plugin/packetevents) is recommended to unlock mouse-sensitivity biometrics, `CONFIGURATION`-phase login sequence signatures, handshake hostnames, and true C2S mod-channel capture. **Vanilla and modded clients join normally without installing anything.**

> **Strictly defensive protocol & network telemetry:** TraceSentinel inspects only standard Minecraft protocol packets, public IP/ASN routing metadata, and server-side gameplay timings for ban-evasion and bot-raid protection. It never collects personal data (PII), hardware serials, or client filesystem details.

![TraceSentinel — Biometric alt-account forensics, global IP/ASN intelligence, and fail-closed Anti-Raid](https://raw.githubusercontent.com/Shamanalle/trace-sentinel/main/docs/images/social-preview.png)

## Core capabilities

**🎯 Biometric mouse-sensitivity fingerprinting**
- Recovers each player's exact vanilla Minecraft sensitivity percentage (`0–200%`) directly from rotation packets using a Maximum-Likelihood grid quantizer.
- Eliminates the classic $2^{1/3}$ harmonic jump (`100% → 143%`, `70% → 106%`, `52% → 83%`, `90% → 130%`), filters out teleports, world switches, vehicles, and spyglass zoom (`inlierRate >= 0.85`), and runs on a **zero-allocation `128`-sample ring buffer** (`~1.1 KB` per online player).

**🕸️ Explainable IDF alt correlation, diurnal timezones & connected-component clusters**
- Computes live **Inverse Document Frequency (IDF)** weights across your server so universal defaults (`fabric`, `en_US`, `100%` sensitivity, right hand) contribute near zero while rare mod combinations, non-default sensitivity, connect hostnames, `CONFIGURATION` login sequences, baseline RTT, resource-pack unpack speed, and 1st-join resource-pack cache hits drive explainable `0–100%` match scores.
- Estimates each player's active **UTC timezone** from their 24-hour play schedule using adaptive corpus-wide IDF rarity (automatically adapting to US, EU, APAC, or CIS server demographics) and highlights conflicts against the IP's UTC offset.
- Protects innocent players with **three strict anti-false-positive counter-signals**: active `CO-ONLINE >= 60s` separation (`-45` penalty & `45%` cap, cleanly marking siblings as `CO_ONLINE_SEPARATED`), `MOBILE_CGNAT` / `RESIDENTIAL_PROXY` / `VPN_HOSTING` shared-pool discounts with logarithmic decay, and residential geo/ISP contradiction penalties.
- Groups strong edges (`>= 75%`, up to `32` accounts) into **connected-component alt clusters**, surfacing ban-evasion rings even across throwaway intermediate accounts.

![Biometric mouse sensitivity fingerprinting](https://raw.githubusercontent.com/Shamanalle/trace-sentinel/main/docs/images/showcase-biometrics.png)

**🌐 Global IP / ASN / rDNS intelligence, physical Geo ↔ RTT & residential proxy detection**
- Ships with curated global rules (`asn-rules.yml` & `rdns-cities.yml`) covering **US, EU, APAC, and CIS** mobile CGNAT carriers, residential ISP branch cities, Tor exit nodes, and major VPN/VPS providers — freely extensible in `plugins/TraceSentinel/`.
- Validates measured player baseline RTT (`min / med / MAD jitter`) against Haversine distance and optical-fiber latency (`CONSISTENT`, `IMPOSSIBLE_FAST`, `HIGH_OVERHEAD`), with built-in **high-jitter immunity (`jitter > 35 ms`)** so unstable Wi-Fi or cellular lag never triggers false VPN alerts. Supports one-shot async server location detection or manual coordinates behind proxies (TCPShield / Velocity).
- Combines `ip-api.com` + `ipinfo.io` fallback with quota-governed **`proxycheck.io v2` residential proxy detection** (with strict anti-false-positive guards so clean residential IPs are never misclassified), plus 30-minute `/20` subnet & ASN fresh-join surge tracking.

**🤖 Login sequence signatures & resource-pack unpack anomalies**
- Captures the `CONFIGURATION`-phase packet sequence (`CLIENT_SETTINGS`, `PLUGIN_MESSAGE`, `SELECT_KNOWN_PACKS`, `CONFIGURATION_END_ACK`) into a compact signature hash (`hs:` / `city:` search filters in `/trace search`).
- Flags missing brands, missing known-packs (safely gated for `< 766` / ViaVersion / Bedrock clients), brand spoofing, and suspiciously instant spoofed resource-pack unpack timings (`PACK_FAKE_APPLY` / `PACK_FAST_APPLY`).

**🛡️ Multi-layer fail-closed Anti-Raid (`/antiraid`)**
- Automatically activates fail-closed `RAID_ACTIVE` mode on surges of distinct unregistered IPs or mass registrations: **existing players continue joining freely**, while flood connections are rejected before touching your auth DB, with automatic extension up to `30` minutes during active waves.
- Includes an O(1) per-IP pre-login flood guard, soft chat quarantine for freshly registered accounts (delay + spawn movement check), blocked-symbol filtering, and cross-account homoglyph + random-tail spam detection across chat and monitored commands (`/msg`, `/tell`, `/me`, `/mail`, etc.).

![Multi-layer fail-closed Anti-Raid shield](https://raw.githubusercontent.com/Shamanalle/trace-sentinel/main/docs/images/showcase-antiraid.png)

## For server owners & staff

- **Zero main-thread or Netty blocking:** SQLite WAL storage runs on a single dedicated writer thread (`TraceSentinel-ForensicsDb`) with bounded queues, idempotent schema auto-migration, and async `RandomAccessFile` log tailing.
- **Stealth OP-only forensics:** with `stealth.op-only-forensics: true` (default), `/trace`, `/fp`, `/alts`, and external IP commands (`/dupeip`, `/ipreport`, `/iphistory`, `/geoip`) are stripped from tab-completion and return unknown command to non-OP staff.
- **Forensic exports, watchlists & Discord webhooks:** export structured JSON or Markdown dossiers (`/trace export <player> [json|md]`), create watchlists with `alert`, `mute` (shadow-mute), or `kick` actions, and receive async Discord embeds across `9` alert types with automatic `HTTP 429 Retry-After` handling.
- **Soft-depend integrations & Public API:** automatic hooks for **PacketEvents**, **LiteBans**, **LibertyBans**, **AdvancedBan**, **AuthMe**, **nLogin**, **[Simple Voice Chat](https://modrinth.com/plugin/simple-voice-chat)**, and **PlaceholderAPI** (`22` `%tracesentinel_*%` placeholders), plus a `ServicesManager` Java API and custom Bukkit events. Built-in English and Russian translations.

![Player forensic dossier and JSON/Markdown exports](https://raw.githubusercontent.com/Shamanalle/trace-sentinel/main/docs/images/showcase-dossier.png)

## Why TraceSentinel vs traditional IP-check plugins

| Capability | TraceSentinel | Traditional `/dupeip` plugins |
|---|---|---|
| **VPN & residential proxy evasion** | Catches ban evaders via mouse biometrics, `Geo ↔ RTT` physics, residential proxy risk, rare C2S mods, handshake order & pack cache | Completely blind once IP changes |
| **Siblings on same Wi-Fi** | Active `CO-ONLINE >= 60s` counter-signal caps score at `45%` (`CO_ONLINE_SEPARATED`) | Flags family members as alts |
| **Mobile CGNAT & shared pools** | Global US/EU/APAC/CIS `asn-rules.yml` discounts CGNAT/proxy/VPN pools with logarithmic decay | Treats shared carrier NAT like a static home IP |
| **Bot-raid & network surge protection** | Built-in fail-closed `RAID_ACTIVE` gate, `/20`/ASN surge tracker, O(1) IP flood guard & homoglyph anti-spam | None |
| **Staff leak protection** | Stealth OP-only mode hides `/trace`, `/fp` and external IP commands as unknown commands | Visible to lower-tier staff |
| **Server TPS impact** | Zero-alloc rotation ring buffer + dedicated async SQLite WAL writer thread | Often queries DB on main thread |

## Compatibility & install

1. Place `TraceSentinel-*.jar` into `plugins/` on **Paper** or **Purpur (`1.20.4 – 26.3`, Java 21+)**.
2. *(Recommended)* Install [PacketEvents](https://modrinth.com/plugin/packetevents) for mouse biometrics, `CONFIGURATION` login signatures, and C2S mod-channel capture.
3. Start the server, adjust `plugins/TraceSentinel/config.yml`, and reload live with `/trace reload`.

**[All settings, commands and permissions →](https://github.com/Shamanalle/trace-sentinel#readme)** · [Changelog](https://github.com/Shamanalle/trace-sentinel/blob/main/CHANGELOG.md) · [Questions and problems](https://github.com/Shamanalle/trace-sentinel#questions-and-problems) · [Report a bug](https://github.com/Shamanalle/trace-sentinel/issues)

---

<details>
<summary><b>🇷🇺 Русский</b></summary>

Обычные плагины проверки по IP перестают работать, как только забаненный нарушитель включает VPN или резидентный прокси, и при этом засыпают администрацию ложными тревогами на братьях с одного Wi-Fi и мобильном CGNAT. **TraceSentinel** объединяет **биометрию чувствительности мыши**, **IDF-корреляцию твинков с оценкой часового пояса и тремя гарантиями от ложных срабатываний**, **глобальную IP/ASN/rDNS-разведку с физической проверкой Geo ↔ RTT**, **детектор сигнатур входа и аномалий ресурспака**, **OP-стелс режим** и **многоуровневый Fail-Closed Anti-Raid** в одном лёгком плагине для **Paper и Purpur (`1.20.4 – 26.3`)**.

**Ноль обязательных зависимостей** — достаточно положить jar в `plugins/`. Для биометрии мыши, сигнатур фазы входа `CONFIGURATION` и чистых C2S-каналов модов рекомендуется установить [PacketEvents](https://modrinth.com/plugin/packetevents). **Клиентам игроков ничего устанавливать не нужно.** Плагин использует строго защитную протокольную и сетевую телеметрию (без сбора PII/доксинга).

## Основные возможности

- **🎯 Биометрия чувствительности мыши:** определяет точный процент чувствительности игрока (`0–200%`) через сеточный ML-квантизатор без гармонического скачка $2^{1/3}$ (`100% → 143%`), фильтрует телепорты и подзорную трубу и работает на кольцевом буфере `128` сэмплов без аллокаций.
- **🕸️ IDF-корреляция, часовые пояса и кластеры твинков:** взвешивает признаки, сигнатуры входа, RTT, время распаковки пака и адаптивно редкие часовые пояса по базе сервера и защищает честных игроков тремя контр-сигналами — совместный активный онлайн `>= 60 с` (`CO_ONLINE_SEPARATED`, потолок `45%`), скидка на мобильный CGNAT, резидентные прокси и VPN/VPS и противоречия чистых домашних ISP.
- **🌐 Глобальная база IP / ASN / rDNS, Geo ↔ RTT и резидентные прокси:** встроенные `asn-rules.yml` и `rdns-cities.yml` покрывают операторов, хостинги, Tor и города филиалов США, ЕС, Азии и СНГ; физическая проверка `Geo ↔ RTT` (с иммунитетом к высокому джиттеру Wi-Fi/мобильной сети), квотированный `proxycheck.io v2` и 30-минутный трекинг всплесков `/20` и ASN.
- **🤖 Сигнатура входа и аномалии ресурспака:** фиксирует порядок пакетов `CONFIGURATION` (фильтры `hs:` / `city:` в `/trace search`), выявляет аномалии ботов (`NO_BRAND`, `NO_KNOWN_PACKS` с защитой `< 766` / Bedrock) и поддельную мгновенную распаковку ресурспака.
- **🛡️ Fail-Closed Anti-Raid (`/antiraid`):** автоматически включает щит при наплыве ботов, свободно пропуская старых игроков и отсекая новые флуд-подключения ещё до БД авторизации; включает карантин чата новичков и кросс-аккаунтный гомоглиф-антиспам.
- **🕵️ OP-стелс, экспорт досье и Discord Webhooks:** скрывает `/trace`, `/fp`, `/alts` и внешние IP-команды от не-OP персонала как неизвестную команду, выгружает отчёты в JSON/Markdown (`/trace export`) и отправляет асинхронные Discord-уведомления (9 типов событий).

## Совместимость и установка

1. Положите `TraceSentinel-*.jar` в папку `plugins/` на сервере **Paper** или **Purpur (`1.20.4 – 26.3`, Java 21+)**.
2. *(Рекомендуется)* Установите [PacketEvents](https://modrinth.com/plugin/packetevents). Поддерживаются также **LiteBans**, **LibertyBans**, **AdvancedBan**, **AuthMe**, **nLogin**, **Simple Voice Chat** и **PlaceholderAPI** (`22` плейсхолдера).
3. Встроенные переводы: английский (`en_US`) и русский (`ru_RU`).

**[Все настройки, команды и права →](https://github.com/Shamanalle/trace-sentinel/blob/main/README.ru.md)** · [Список изменений](https://github.com/Shamanalle/trace-sentinel/blob/main/CHANGELOG.md) · [Вопросы и проблемы](https://github.com/Shamanalle/trace-sentinel/blob/main/README.ru.md#вопросы-и-проблемы) · [Сообщить об ошибке](https://github.com/Shamanalle/trace-sentinel/issues)

</details>
