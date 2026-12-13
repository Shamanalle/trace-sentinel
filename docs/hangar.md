A defensive alt-account forensics, global IP/ASN/rDNS & Geo ↔ RTT intelligence, and fail-closed Anti-Raid plugin for **Paper and Purpur (`1.20.4 – 26.3`)** with zero main-thread or Netty blocking.

TraceSentinel runs with **zero required dependencies** — vanilla and modded clients join normally without installing anything. Installing [PacketEvents](https://modrinth.com/plugin/packetevents) is recommended to unlock mouse-sensitivity profiling, login sequence signatures, pre-join handshake hostnames, and true C2S mod-channel capture.

> **Strictly defensive protocol & network telemetry:** TraceSentinel processes only standard Minecraft network packets, public IP/ASN routing metadata, and server-side gameplay timings for ban-evasion and bot-raid mitigation. It never collects personal data (PII), hardware serials, or client filesystem details.

![TraceSentinel — Biometric alt forensics, IP/ASN intelligence, and fail-closed Anti-Raid](https://raw.githubusercontent.com/Shamanalle/trace-sentinel/main/docs/images/social-preview.png)

## Forensics & Anti-Raid

- **🎯 Biometric mouse-sensitivity profiling** — recovers each player's true sensitivity from normal camera movement, resolving harmonic ambiguity, filtering teleports and zoom, and running without allocations on the packet hot path.
- **🕸️ Rarity-weighted alt correlation, activity timezones & cluster graph** — computes live server-wide IDF rarity weights across client mods, sensitivity, connect hostnames, login packet order, baseline latency, resource-pack timings, and adaptive play-hour timezones, while built-in anti-false-positive safeguards separate simultaneously active players on shared home Wi-Fi, discount mobile CGNAT / residential proxy / VPN pools, and handle residential geography safely. Strong links form connected-component alt clusters.
- **🌐 Global IP / ASN / rDNS intelligence, physical Geo ↔ RTT & residential proxies** — ships with extensible US, EU, APAC, and CIS carrier, branch-city, Tor, and VPN/VPS rules (`asn-rules.yml` & `rdns-cities.yml`), physical `Geo ↔ RTT` latency verification that ignores unstable Wi-Fi/mobile lag, resilient dual-provider geolocation, quota-governed residential proxy detection, and sliding-window `/20` subnet & ASN surge tracking.
- **🤖 Protocol & resource-pack anomaly checks** — profiles login packet sequences (`hs:` / `city:` search filters), detects automated bot anomalies and brand spoofing, and flags spoofed instant resource-pack applies with compatibility safeguards for older versions and Bedrock clients.
- **🛡️ Multi-layer fail-closed Anti-Raid (`/antiraid`)** — activates `RAID_ACTIVE` automatically during bot waves so existing players join freely while unregistered flood connections are rejected fail-closed before touching your auth DB; includes per-IP flood limiting, configurable newbie chat quarantine, blocked-symbol filtering, and homoglyph cross-account anti-spam.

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

## Tools for admins

- **Stealth OP-only forensics** — with `stealth.op-only-forensics: true` (default), `/trace`, `/fp`, `/alts`, and external IP commands (`/dupeip`, `/ipreport`, `/iphistory`, `/geoip`) are hidden from non-OP tab-completion and return unknown command.
- **Non-blocking SQLite WAL, watchlists, dossier exports & Discord webhooks** — dedicated background writer thread with seamless schema auto-migration, async log tailing, `/trace watch` rules (`alert`, shadow-`mute`, `kick`), `/trace export <player> [json|md]`, and async Discord embeds across `9` alert types with `HTTP 429` backoff.
- **Soft-depend integrations & Public API** — automatic hooks for **PacketEvents**, **LiteBans**, **LibertyBans**, **AdvancedBan**, **AuthMe**, **nLogin**, **[Simple Voice Chat](https://hangar.papermc.io/henkelmax/SimpleVoiceChat)**, and **[PlaceholderAPI](https://hangar.papermc.io/HelpChat/PlaceholderAPI)** (`22` `%tracesentinel_*%` placeholders), plus `TraceSentinelAPI` via `ServicesManager` and custom Bukkit events. Built-in English (`en_US`) and Russian (`ru_RU`) translations.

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

TraceSentinel работает **без обязательных зависимостей** — игрокам не нужно ничего устанавливать. Для биометрии мыши, сигнатур входа, перехвата адреса подключения и C2S-каналов модов рекомендуется установить [PacketEvents](https://modrinth.com/plugin/packetevents). Плагин использует исключительно защитную сетевую и протокольную телеметрию (без сбора PII).

### Возможности для администраторов

- **🎯 Биометрия мыши, суточные пояса и IDF-корреляция** — точное определение чувствительности мыши без гармонических ошибок и аллокаций, IDF-взвешивание редких модов, сигнатур входа, таймингов ресурспака, пинга и адаптивно редких часовых поясов, графовые кластеры твинков и встроенные контр-сигналы от ложных срабатываний (разделение одновременно играющих на одном Wi-Fi, скидка на мобильный CGNAT, резидентные прокси и VPN, безопасная домашняя гео-проверка).
- **🌐 Глобальная IP/ASN/rDNS-разведка, Geo ↔ RTT и Fail-Closed Anti-Raid** — расширяемые `asn-rules.yml` и `rdns-cities.yml` по США, ЕС, Азии и СНГ, физическая проверка `Geo ↔ RTT` без ложных тревог на нестабильном Wi-Fi/мобильной сети, квотированный детектор резидентных прокси, трекинг всплесков `/20` и ASN, автоматический щит `RAID_ACTIVE`, карантин чата новичков и гомоглиф-антиспам (`/antiraid`).
- **🕵️ Стелс-режим, отчёты и интеграции** — скрытие `/trace`, `/fp`, `/alts` и внешних IP-команд от не-OP персонала, SQLite WAL на выделенном потоке, список наблюдения (`alert`, теневой `mute`, `kick`), экспорт досье в JSON/Markdown (`/trace export`), 9 типов Discord Webhooks, встроенные языки `en_US` / `ru_RU` и мягкая интеграция с PacketEvents, LiteBans, LibertyBans, AdvancedBan, AuthMe, nLogin, Simple Voice Chat и PlaceholderAPI (`22` плейсхолдера).

**[Все настройки, команды и права →](https://github.com/Shamanalle/trace-sentinel/blob/main/README.ru.md)** · [Список изменений](https://github.com/Shamanalle/trace-sentinel/blob/main/CHANGELOG.md) · [Сообщить об ошибке](https://github.com/Shamanalle/trace-sentinel/issues)

</details>
