Traditional IP-check plugins stop working the moment a banned player turns on a VPN or residential proxy — or worse, falsely flag innocent siblings on shared home Wi-Fi, dormitories, and mobile CGNAT carriers. **TraceSentinel** combines **biometric mouse-sensitivity profiling**, **rarity-weighted alt correlation with anti-false-positive safeguards**, **global IP/ASN/rDNS & physical Geo ↔ RTT checks**, **protocol anomaly detection**, **stealth OP-only forensics**, and **multi-layer fail-closed Anti-Raid** in one lightweight Paper/Purpur plugin (`1.20.4 – 26.3`).

**Zero required dependencies** — drop it into `plugins/` and go. Installing [PacketEvents](https://modrinth.com/plugin/packetevents) is recommended to unlock mouse-sensitivity profiling, login sequence signatures, handshake hostnames, and true C2S mod-channel capture. **Vanilla and modded clients join normally without installing anything.**

> **Strictly defensive protocol & network telemetry:** TraceSentinel inspects only standard Minecraft protocol packets, public IP/ASN routing metadata, and server-side gameplay timings for ban-evasion and bot-raid protection. It never collects personal data (PII), hardware serials, or client filesystem details.

![TraceSentinel — Biometric alt-account forensics, global IP/ASN intelligence, and fail-closed Anti-Raid](https://raw.githubusercontent.com/Shamanalle/trace-sentinel/main/docs/images/social-preview.png)

## Core capabilities

**🎯 Biometric mouse-sensitivity profiling**
- Recovers each player's underlying mouse sensitivity from normal camera movement, resolving harmonic ambiguity and stabilizing estimates across multiple sessions.
- Automatically filters out teleports, world switches, vehicles, and zoom, with zero heap allocations on the packet hot path.

**🕸️ Rarity-weighted alt correlation, activity timezones & cluster graph**
- Continuously weights client traits by live Inverse Document Frequency (IDF) across your server so universal defaults contribute near zero while rare shared combinations (mod channels, non-default settings, sensitivity, connect hostnames, login sequences, baseline latency, and resource-pack timings) drive explainable match scores.
- Estimates each account's likely activity timezone from play-hour patterns, automatically adapts to your server's region (US, EU, APAC, CIS), and highlights major discrepancies against the IP timezone.
- Protects innocent players with built-in anti-false-positive safeguards: simultaneously active players on shared home Wi-Fi (such as siblings) are separated automatically, shared mobile CGNAT / residential proxy / VPN pools are heavily discounted, and residential geo checks disable automatically when proxies, VPNs, or mobile networks are involved.
- Groups strong links into connected-component alt clusters so staff can spot ban-evasion rings even across throwaway accounts.

**🌐 Global IP / ASN / rDNS intelligence, Geo ↔ RTT & residential proxy detection**
- Ships with extensible global rules (`asn-rules.yml` & `rdns-cities.yml`) covering US, EU, APAC, and CIS mobile carriers, residential ISP branch cities, Tor exit nodes, and major VPN/VPS providers.
- Verifies measured baseline ping stability against geographic distance to spot hidden tunnels while ignoring noisy Wi-Fi or cellular lag. Supports one-shot async server location detection or manual coordinates behind proxies (TCPShield / Velocity).
- Combines resilient dual-provider geolocation with quota-governed residential proxy detection (protecting clean residential ISPs from false flags), plus sliding-window surge alerts for `/20` subnets and ASNs.

**🤖 Login sequence & resource-pack anomaly checks**
- Profiles login packet ordering (searchable via `hs:` and `city:` in `/trace search`) and flags automated bot clients, brand spoofing, and spoofed instant resource-pack applies — with compatibility safeguards for older versions, protocol translators, and Bedrock players.

**🛡️ Multi-layer fail-closed Anti-Raid (`/antiraid`)**
- Automatically engages fail-closed `RAID_ACTIVE` mode during surges of unregistered IPs or mass registrations: **existing players continue joining freely**, while flood connections are rejected before touching your auth DB.
- Includes per-IP pre-login flood limiting, configurable newbie chat quarantine, blocked-symbol filtering, and cross-account homoglyph anti-spam across chat and private-message commands.

## In-game chat UI

```text
▋ Profile Alex_94 · Online · joins: 12
│ IP Address · 198.51.100.42 (2 total)
│ Network · Dynamic Residential ISP · DE / Frankfurt (rDNS)
│ Ping (RTT) · min 24 / med 27 ms (±2)
│ Timezone (act.) · ~UTC+1 (82%) · IP UTC+1
│ Client · fabric · proto 767
│ Mods · 3 mod(s) (hover) · voice connected
│ Mouse Sens · 73% (conf 97%, n=100)
│ Cluster · 2 accts · contains ban
│ [Alts]  [IP Intel]  [Shadow Mute]  [Export]
```

## For server owners & staff

- **Zero main-thread or Netty blocking:** SQLite WAL runs on a single dedicated background writer thread with bounded queues, seamless schema auto-migration, and async log tailing.
- **Stealth OP-only forensics:** with `stealth.op-only-forensics: true` (default), `/trace`, `/fp`, `/alts`, and external IP commands (`/dupeip`, `/ipreport`, `/iphistory`, `/geoip`) are hidden from non-OP tab-completion and return unknown command.
- **Exports, watchlists & Discord webhooks:** export structured JSON or Markdown dossiers (`/trace export <player> [json|md]`), create watchlists (`alert`, shadow-`mute`, `kick`), and receive async Discord embeds across `9` configurable alert types with `HTTP 429` backoff.
- **Soft-depend integrations & Public API:** automatic hooks for **PacketEvents**, **LiteBans**, **LibertyBans**, **AdvancedBan**, **AuthMe**, **nLogin**, **[Simple Voice Chat](https://modrinth.com/plugin/simple-voice-chat)**, and **PlaceholderAPI** (`22` `%tracesentinel_*%` placeholders), plus a `ServicesManager` Java API and custom Bukkit events. Built-in English and Russian translations.

## Why TraceSentinel vs traditional IP-check plugins

| Capability | TraceSentinel | Traditional `/dupeip` plugins |
|---|---|---|
| **VPN & residential proxy evasion** | Catches ban evaders via mouse profiling, `Geo ↔ RTT` checks, proxy risk, rare C2S mods, login signatures & pack timings | Completely blind once IP changes |
| **Siblings on same Wi-Fi** | Built-in co-online counter-signals automatically separate simultaneous household players | Flags family members as alts |
| **Mobile CGNAT & shared pools** | Global US/EU/APAC/CIS rules heavily discount CGNAT, proxy & VPN pools | Treats shared carrier NAT like a static home IP |
| **Bot-raid & network surge protection** | Built-in fail-closed raid shield, subnet/ASN surge tracker, pre-login flood guard & homoglyph anti-spam | None |
| **Staff leak protection** | Stealth OP-only mode hides `/trace`, `/fp` and external IP commands as unknown commands | Visible to lower-tier staff |
| **Server TPS impact** | Zero-alloc packet sampling + dedicated async SQLite WAL writer thread | Often queries DB on main thread |

## Compatibility & install

1. Place `TraceSentinel-*.jar` into `plugins/` on **Paper** or **Purpur (`1.20.4 – 26.3`, Java 21+)**.
2. *(Recommended)* Install [PacketEvents](https://modrinth.com/plugin/packetevents) for mouse profiling, login signatures, and C2S mod-channel capture.
3. Start the server, adjust `plugins/TraceSentinel/config.yml`, and reload live with `/trace reload`.

**[All settings, commands and permissions →](https://github.com/Shamanalle/trace-sentinel#readme)** · [Changelog](https://github.com/Shamanalle/trace-sentinel/blob/main/CHANGELOG.md) · [Questions and problems](https://github.com/Shamanalle/trace-sentinel#questions-and-problems) · [Report a bug](https://github.com/Shamanalle/trace-sentinel/issues)

---

<details>
<summary><b>🇷🇺 Русский</b></summary>

Обычные плагины проверки по IP перестают работать, как только забаненный нарушитель включает VPN или резидентный прокси, и при этом засыпают администрацию ложными тревогами на братьях с одного Wi-Fi и мобильном CGNAT. **TraceSentinel** объединяет **биометрию чувствительности мыши**, **IDF-корреляцию твинков с защитой от ложных срабатываний**, **глобальную IP/ASN/rDNS-разведку с проверкой Geo ↔ RTT**, **протокольный контроль входа и ресурспака**, **OP-стелс режим** и **многоуровневый Fail-Closed Anti-Raid** в одном лёгком плагине для **Paper и Purpur (`1.20.4 – 26.3`)**.

**Ноль обязательных зависимостей** — достаточно положить jar в `plugins/`. Для биометрии мыши, сигнатур входа и чистых C2S-каналов модов рекомендуется установить [PacketEvents](https://modrinth.com/plugin/packetevents). **Клиентам игроков ничего устанавливать не нужно.** Плагин использует строго защитную протокольную и сетевую телеметрию (без сбора PII).

## Основные возможности

- **🎯 Биометрия чувствительности мыши:** восстанавливает реальную чувствительность мыши игрока без гармонических ошибок, фильтрует телепорты, транспорт и зум и работает без аллокаций на горячем пути.
- **🕸️ IDF-корреляция, часовые пояса и кластеры твинков:** взвешивает признаки по редкости на вашем сервере, оценивает вероятный часовой пояс активности и защищает честных игроков встроенными контр-сигналами (разделение одновременно играющих на одном Wi-Fi, скидка на мобильный CGNAT / резидентные прокси / VPN и безопасная домашняя гео-проверка).
- **🌐 Глобальная база IP / ASN / rDNS, Geo ↔ RTT и резидентные прокси:** расширяемые `asn-rules.yml` и `rdns-cities.yml` по США, ЕС, Азии и СНГ, физическая проверка `Geo ↔ RTT` без ложных тревог на нестабильном Wi-Fi или мобильной сети, квотированная проверка резидентных прокси и трекинг всплесков `/20` и ASN.
- **🤖 Аномалии входа и ресурспака:** сигнатуры порядка пакетов входа (фильтры `hs:` / `city:` в `/trace search`), выявление бот-клиентов и поддельной мгновенной распаковки ресурспака с защитой старых версий и Bedrock.
- **🛡️ Fail-Closed Anti-Raid (`/antiraid`):** автоматически включает щит при наплыве ботов, свободно пропуская старых игроков и отсекая флуд ещё до БД авторизации; включает настраиваемый карантин чата новичков и кросс-аккаунтный гомоглиф-антиспам.
- **🕵️ OP-стелс, экспорт досье и Discord Webhooks:** скрывает команды расследования от не-OP персонала как неизвестную команду, выгружает отчёты в JSON/Markdown (`/trace export`) и отправляет асинхронные Discord-уведомления (9 типов событий).

## Совместимость и установка

1. Положите `TraceSentinel-*.jar` в папку `plugins/` на сервере **Paper** или **Purpur (`1.20.4 – 26.3`, Java 21+)**.
2. *(Рекомендуется)* Установите [PacketEvents](https://modrinth.com/plugin/packetevents). Поддерживаются также **LiteBans**, **LibertyBans**, **AdvancedBan**, **AuthMe**, **nLogin**, **Simple Voice Chat** и **PlaceholderAPI** (`22` плейсхолдера).
3. Встроенные переводы: английский (`en_US`) и русский (`ru_RU`).

**[Все настройки, команды и права →](https://github.com/Shamanalle/trace-sentinel/blob/main/README.ru.md)** · [Список изменений](https://github.com/Shamanalle/trace-sentinel/blob/main/CHANGELOG.md) · [Вопросы и проблемы](https://github.com/Shamanalle/trace-sentinel/blob/main/README.ru.md#вопросы-и-проблемы) · [Сообщить об ошибке](https://github.com/Shamanalle/trace-sentinel/issues)

</details>
