A defensive alt-account forensics, global IP/ASN/rDNS & Geo ↔ RTT intelligence, and fail-closed Anti-Raid plugin for **Paper and Purpur (`1.20.4 – 26.3`)** with zero main-thread or Netty blocking.

TraceSentinel runs with **zero required dependencies** — vanilla and modded clients join normally without installing anything. Installing [PacketEvents](https://modrinth.com/plugin/packetevents) is recommended to unlock mouse-sensitivity biometrics, `CONFIGURATION` login sequence signatures, pre-join handshake hostnames, and true C2S mod-channel capture.

> **Strictly defensive protocol & network telemetry:** TraceSentinel processes only standard Minecraft network packets, public IP/ASN routing metadata, and server-side gameplay timings for ban-evasion and bot-raid mitigation. It never collects personal data (PII), hardware serials, or client filesystem details.

![TraceSentinel — Biometric alt forensics, IP/ASN intelligence, and fail-closed Anti-Raid](https://raw.githubusercontent.com/Shamanalle/trace-sentinel/main/docs/images/social-preview.png)

## Forensics & Anti-Raid

- **🎯 Biometric mouse-sensitivity fingerprinting** — recovers each player's exact vanilla sensitivity slider percentage (`0–200%`) using a Maximum-Likelihood grid quantizer that eliminates the $2^{1/3}$ harmonic jump (`100% → 143%`), filters out teleports and spyglass zoom (`inlierRate >= 0.85`), and runs on a zero-allocation `128`-sample ring buffer.
- **🕸️ Explainable IDF correlation, diurnal timezones & anti-false-positive guarantees** — computes live server-wide IDF rarity weights across client mods, sensitivity, connect hostnames, login packet order, baseline RTT, resource-pack unpack speed, 1st-join pack cache hits, and adaptive corpus-rare active timezones, while three built-in counter-signals protect innocent players: active `CO-ONLINE >= 60s` separation (`-45` penalty & `45%` cap for siblings on shared Wi-Fi), `MOBILE_CGNAT` / `RESIDENTIAL_PROXY` / `VPN_HOSTING` pool discounts with decay, and residential geo/ISP contradiction checks. Strong links form connected-component alt clusters.
- **🌐 Global IP / ASN / rDNS intelligence, physical Geo ↔ RTT & residential proxies** — ships with curated US, EU, APAC, and CIS carrier, residential branch-city, Tor, and VPN/VPS rules (`asn-rules.yml` & `rdns-cities.yml`), physical `Geo ↔ RTT` verification with high-jitter (`> 35 ms`) lag immunity, dual-provider geolocation (`ip-api.com` + `ipinfo.io` fallback), quota-governed `proxycheck.io v2` residential proxy detection, and 30-minute `/20` subnet & ASN surge tracking.
- **🤖 Protocol & pack unpack anomaly detection** — captures `CONFIGURATION`-phase login sequence signatures (`hs:` / `city:` search filters), detects missing brands/known-packs (safely gated for `< 766` / ViaVersion / Bedrock), and flags spoofed instant resource-pack applies (`PACK_FAKE_APPLY` / `PACK_FAST_APPLY`).
- **🛡️ Multi-layer fail-closed Anti-Raid (`/antiraid`)** — activates `RAID_ACTIVE` automatically during bot waves so existing players join freely while unregistered flood connections are rejected fail-closed before touching your auth DB; includes an O(1) per-IP flood guard, newbie chat quarantine, blocked-symbol filter, and homoglyph + random-tail cross-account anti-spam.

![Explainable connected-component alt cluster graph](https://raw.githubusercontent.com/Shamanalle/trace-sentinel/main/docs/images/showcase-clusters.png)

## Tools for admins

- **Stealth OP-only forensics** — with `stealth.op-only-forensics: true` (default), `/trace`, `/fp`, `/alts`, and external IP commands (`/dupeip`, `/ipreport`, `/iphistory`, `/geoip`) are hidden from non-OP tab-completion and return unknown command.
- **Non-blocking SQLite WAL, watchlists, dossier exports & Discord webhooks** — dedicated daemon writer thread (`TraceSentinel-ForensicsDb`) with seamless schema auto-migration, async `RandomAccessFile` log tailing, `/trace watch` rules (`alert`, `mute` shadow-mute, `kick`), `/trace export <player> [json|md]`, and async Discord embeds across `9` alert types with `HTTP 429 Retry-After` handling.
- **Soft-depend integrations & Public API** — automatic hooks for **PacketEvents**, **LiteBans**, **LibertyBans**, **AdvancedBan**, **AuthMe**, **nLogin**, **[Simple Voice Chat](https://hangar.papermc.io/henkelmax/SimpleVoiceChat)**, and **[PlaceholderAPI](https://hangar.papermc.io/HelpChat/PlaceholderAPI)** (`22` `%tracesentinel_*%` placeholders), plus `TraceSentinelAPI` via `ServicesManager` and custom Bukkit events. Built-in English (`en_US`) and Russian (`ru_RU`) translations.

![Player forensic dossier and JSON/Markdown exports](https://raw.githubusercontent.com/Shamanalle/trace-sentinel/main/docs/images/showcase-dossier.png)

## Install

1. Put `TraceSentinel-*.jar` into `plugins/`. [PacketEvents](https://modrinth.com/plugin/packetevents), [PlaceholderAPI](https://hangar.papermc.io/HelpChat/PlaceholderAPI), and [Simple Voice Chat](https://hangar.papermc.io/henkelmax/SimpleVoiceChat) are optional and detected automatically.
2. Start the server. Edit `plugins/TraceSentinel/config.yml` (and optional `asn-rules.yml` / `rdns-cities.yml`) and reload live with `/trace reload`.

- **Platforms:** Paper, Purpur — **Minecraft `1.20.4 – 26.3`** (**Java 21+**).
- **Permissions:** `tracesentinel.forensics` (access `/trace` / `/fp`, also OP-only while stealth mode is on), `tracesentinel.antiraid` (manage `/antiraid`, receive raid alerts, bypass newbie quarantine), `tracesentinel.admin` (full access including `/trace reload` and `/trace export`; all default to `op`).

**[All settings, commands and permissions →](https://github.com/Shamanalle/trace-sentinel#readme)** · [Changelog](https://github.com/Shamanalle/trace-sentinel/blob/main/CHANGELOG.md) · [Questions and problems](https://github.com/Shamanalle/trace-sentinel#questions-and-problems) · [Report a bug](https://github.com/Shamanalle/trace-sentinel/issues)

---

<details>
<summary><b>🇷🇺 Русский</b></summary>

Плагин биометрической криминалистики твинков, глобальной IP/ASN/rDNS-разведки с физической проверкой Geo ↔ RTT и Fail-Closed защиты от бот-рейдов для **Paper и Purpur (`1.20.4 – 26.3`)** без блокировок главного потока и Netty.

TraceSentinel работает **без обязательных зависимостей** — игрокам не нужно ничего устанавливать. Для биометрии мыши, сигнатур фазы `CONFIGURATION`, перехвата адреса подключения и C2S-каналов модов рекомендуется установить [PacketEvents](https://modrinth.com/plugin/packetevents). Плагин использует исключительно защитную сетевую и протокольную телеметрию (без сбора PII/доксинга).

### Возможности для администраторов

- **🎯 Биометрия мыши, суточные пояса и IDF-корреляция** — точный процент чувствительности игрока (`0–200%`) без гармонического скачка `100% → 143%` на zero-alloc кольцевом буфере `128` сэмплов, IDF-взвешивание редких модов, сигнатур входа, времени распаковки ресурспака, RTT и адаптивно редких часовых поясов, графовые кластеры твинков и 3 контр-сигнала от ложных срабатываний (`CO-ONLINE >= 60 с` для братьев на одном Wi-Fi, скидка на мобильный CGNAT, резидентные прокси и VPN, гео-противоречие домашних ISP).
- **🌐 Глобальная IP/ASN/rDNS-разведка, Geo ↔ RTT и Fail-Closed Anti-Raid** — встроенные `asn-rules.yml` и `rdns-cities.yml` по США, ЕС, Азии и СНГ, физическая проверка `Geo ↔ RTT` (с защитой от высокого джиттера), квотированный детектор резидентных прокси `proxycheck.io v2`, 30-минутный трекинг всплесков `/20` и ASN, автоматический щит `RAID_ACTIVE`, карантин чата новичков и гомоглиф-антиспам (`/antiraid`).
- **🕵️ Стелс-режим, отчёты и интеграции** — скрытие `/trace`, `/fp`, `/alts` и внешних IP-команды от не-OP персонала, SQLite WAL на выделенном потоке, список наблюдения (`alert`, теневой `mute`, `kick`), экспорт досье в JSON/Markdown (`/trace export`), 9 типов Discord Webhooks, встроенные языки `en_US` / `ru_RU` и мягкая интеграция с PacketEvents, LiteBans, LibertyBans, AdvancedBan, AuthMe, nLogin, Simple Voice Chat и PlaceholderAPI (`22` плейсхолдера).

**[Все настройки, команды и права →](https://github.com/Shamanalle/trace-sentinel/blob/main/README.ru.md)** · [Список изменений](https://github.com/Shamanalle/trace-sentinel/blob/main/CHANGELOG.md) · [Сообщить об ошибке](https://github.com/Shamanalle/trace-sentinel/issues)

</details>
