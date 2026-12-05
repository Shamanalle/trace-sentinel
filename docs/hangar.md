A biometric alt-account forensics, global IP/ASN intelligence, and fail-closed Anti-Raid plugin for **Paper and Purpur (`1.20.4 – 26.3`)** with zero main-thread or Netty blocking.

TraceSentinel runs with **zero required dependencies** — vanilla and modded clients join normally without installing anything. Installing [PacketEvents](https://modrinth.com/plugin/packetevents) is recommended to unlock mouse-sensitivity biometrics, pre-join handshake hostnames, and true C2S mod-channel capture.

![TraceSentinel — Biometric alt forensics, IP/ASN intelligence, and fail-closed Anti-Raid](https://raw.githubusercontent.com/Shamanalle/trace-sentinel/main/docs/images/social-preview.png)

## Forensics & Anti-Raid

- **🎯 Biometric mouse-sensitivity fingerprinting** — recovers each player's exact vanilla sensitivity slider percentage (`0–200%`) using a Maximum-Likelihood grid quantizer that eliminates the $2^{1/3}$ harmonic jump (`100% → 143%`), filters out teleports and spyglass zoom (`inlierRate >= 0.85`), and runs on a zero-allocation `128`-sample ring buffer.
- **🕸️ Explainable IDF correlation & anti-false-positive guarantees** — computes live server-wide IDF rarity weights across client mods, sensitivity, connect hostnames, and 1st-join resource-pack cache hits, while three built-in counter-signals protect innocent players: active `CO-ONLINE >= 60s` separation (`-45` penalty & `45%` cap for siblings on shared Wi-Fi), `MOBILE_CGNAT` / `VPN_HOSTING` pool discounts with decay, and residential geo/ISP contradiction checks. Strong links form connected-component alt clusters.
- **🌐 Global IP / ASN / rDNS intelligence** — ships with curated US, EU, APAC, and CIS carrier, residential, and VPN/VPS rules (`asn-rules.yml`, extensible in `plugins/TraceSentinel/asn-rules.yml`), dual-provider geolocation (`ip-api.com` + `ipinfo.io` fallback), and a `30 req/min` token-bucket limiter that never caches failed lookups for 24h.
- **🛡️ Multi-layer fail-closed Anti-Raid (`/antiraid`)** — activates `RAID_ACTIVE` automatically during bot waves so existing players join freely while unregistered flood connections are rejected fail-closed before touching your auth DB; includes an O(1) per-IP flood guard, newbie chat quarantine, blocked-symbol filter, and homoglyph + random-tail cross-account anti-spam.

![Explainable connected-component alt cluster graph](https://raw.githubusercontent.com/Shamanalle/trace-sentinel/main/docs/images/showcase-clusters.png)

## Tools for admins

- **Stealth OP-only forensics** — with `stealth.op-only-forensics: true` (default), `/trace`, `/fp`, `/alts`, and external IP commands (`/dupeip`, `/ipreport`, `/iphistory`, `/geoip`) are hidden from non-OP tab-completion and return unknown command.
- **Non-blocking SQLite WAL, watchlists, dossier exports & Discord webhooks** — dedicated daemon writer thread (`TraceSentinel-ForensicsDb`), async `RandomAccessFile` log tailing, `/trace watch` rules (`alert`, `mute` shadow-mute, `kick`), `/trace export <player> [json|md]`, and async Discord embeds with `HTTP 429 Retry-After` handling.
- **Soft-depend integrations & Public API** — automatic hooks for **PacketEvents**, **LiteBans**, **LibertyBans**, **AdvancedBan**, **AuthMe**, **nLogin**, **[Simple Voice Chat](https://hangar.papermc.io/henkelmax/SimpleVoiceChat)**, and **[PlaceholderAPI](https://hangar.papermc.io/HelpChat/PlaceholderAPI)** (`13` `%tracesentinel_*%` placeholders), plus `TraceSentinelAPI` via `ServicesManager` and custom Bukkit events. Built-in English (`en_US`) and Russian (`ru_RU`) translations.

![Player forensic dossier and JSON/Markdown exports](https://raw.githubusercontent.com/Shamanalle/trace-sentinel/main/docs/images/showcase-dossier.png)

## Install

1. Put `TraceSentinel-*.jar` into `plugins/`. [PacketEvents](https://modrinth.com/plugin/packetevents), [PlaceholderAPI](https://hangar.papermc.io/HelpChat/PlaceholderAPI), and [Simple Voice Chat](https://hangar.papermc.io/henkelmax/SimpleVoiceChat) are optional and detected automatically.
2. Start the server. Edit `plugins/TraceSentinel/config.yml` (and optional `plugins/TraceSentinel/asn-rules.yml`) and reload live with `/trace reload`.

- **Platforms:** Paper, Purpur — **Minecraft `1.20.4 – 26.3`** (**Java 21+**).
- **Permissions:** `tracesentinel.forensics` (access `/trace` / `/fp`, also OP-only while stealth mode is on), `tracesentinel.antiraid` (manage `/antiraid`, receive raid alerts, bypass newbie quarantine), `tracesentinel.admin` (full access including `/trace reload` and `/trace export`; all default to `op`).

**[All settings, commands and permissions →](https://github.com/Shamanalle/trace-sentinel#readme)** · [Changelog](https://github.com/Shamanalle/trace-sentinel/blob/main/CHANGELOG.md) · [Questions and problems](https://github.com/Shamanalle/trace-sentinel#questions-and-problems) · [Report a bug](https://github.com/Shamanalle/trace-sentinel/issues)

---

<details>
<summary><b>🇷🇺 Русский</b></summary>

Плагин биометрической криминалистики твинков, глобальной IP/ASN-разведки и Fail-Closed защиты от бот-рейдов для **Paper и Purpur (`1.20.4 – 26.3`)** без блокировок главного потока и Netty.

TraceSentinel работает **без обязательных зависимостей** — игрокам не нужно ничего устанавливать. Для биометрии мыши, перехвата адреса подключения и C2S-каналов модов рекомендуется установить [PacketEvents](https://modrinth.com/plugin/packetevents).

### Возможности для администраторов

- **🎯 Биометрия мыши и IDF-корреляция** — точный процент чувствительности игрока (`0–200%`) без гармонического скачка `100% → 143%` на zero-alloc кольцевом буфере `128` сэмплов, IDF-взвешивание редких модов и кэша ресурспака, графовые кластеры твинков и 3 контр-сигнала от ложных срабатываний (`CO-ONLINE >= 60 с` для братьев на одном Wi-Fi, скидка на мобильный CGNAT и VPN, гео-противоречие домашних ISP).
- **🌐 Глобальная IP/ASN-разведка и Fail-Closed Anti-Raid** — встроенная база операторов и VPN по США, ЕС, Азии и СНГ (`asn-rules.yml`), `ip-api.com` + `ipinfo.io` с token-bucket лимитером, автоматический щит `RAID_ACTIVE` (пропускает старых игроков, блокирует флуд до БД авторизации), карантин чата новичков и гомоглиф-антиспам (`/antiraid`).
- **🕵️ Стелс-режим, отчёты и интеграции** — скрытие `/trace`, `/fp`, `/alts` и внешних IP-команд от не-OP персонала, SQLite WAL на выделенном потоке, список наблюдения (`alert`, теневой `mute`, `kick`), экспорт досье в JSON/Markdown (`/trace export`), Discord Webhooks, встроенные языки `en_US` / `ru_RU` и мягкая интеграция с PacketEvents, LiteBans, LibertyBans, AdvancedBan, AuthMe, nLogin, Simple Voice Chat и PlaceholderAPI.

**[Все настройки, команды и права →](https://github.com/Shamanalle/trace-sentinel/blob/main/README.ru.md)** · [Список изменений](https://github.com/Shamanalle/trace-sentinel/blob/main/CHANGELOG.md) · [Сообщить об ошибке](https://github.com/Shamanalle/trace-sentinel/issues)

</details>
