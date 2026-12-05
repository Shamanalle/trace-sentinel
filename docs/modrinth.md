Traditional IP-check plugins break the moment a banned player toggles a VPN — or worse, falsely flag innocent siblings on shared home Wi-Fi, dormitories, and mobile CGNAT carriers. **TraceSentinel** combines **biometric mouse-sensitivity fingerprinting**, **IDF alt correlation with three anti-false-positive guarantees**, **global IP/ASN intelligence**, **stealth OP-only forensics**, and **multi-layer fail-closed Anti-Raid** in one lightweight Paper/Purpur plugin (`1.20.4 – 26.3`).

**Zero required dependencies** — drop it into `plugins/` and go. Installing [PacketEvents](https://modrinth.com/plugin/packetevents) is recommended to unlock mouse-sensitivity biometrics, handshake hostnames, and true C2S mod-channel capture. **Vanilla and modded clients join normally without installing anything.**

![TraceSentinel — Biometric alt-account forensics, global IP/ASN intelligence, and fail-closed Anti-Raid](https://raw.githubusercontent.com/Shamanalle/trace-sentinel/main/docs/images/social-preview.png)

## Core capabilities

**🎯 Biometric mouse-sensitivity fingerprinting**
- Recovers each player's exact vanilla Minecraft sensitivity percentage (`0–200%`) directly from rotation packets using a Maximum-Likelihood grid quantizer.
- Eliminates the classic $2^{1/3}$ harmonic jump (`100% → 143%`, `70% → 106%`, `52% → 83%`, `90% → 130%`), filters out teleports, world switches, vehicles, and spyglass zoom (`inlierRate >= 0.85`), and runs on a **zero-allocation `128`-sample ring buffer** (`~1.1 KB` per online player).

**🕸️ Explainable IDF alt correlation & connected-component clusters**
- Computes live **Inverse Document Frequency (IDF)** weights across your server so universal defaults (`fabric`, `en_US`, `100%` sensitivity, right hand) contribute near zero while rare mod combinations, non-default sensitivity, connect hostnames, and 1st-join resource-pack cache hits drive explainable `0–100%` match scores.
- Protects innocent players with **three strict anti-false-positive counter-signals**: active `CO-ONLINE >= 60s` separation (`-45` penalty & `45%` cap, cleanly marking siblings as `CO_ONLINE_SEPARATED`), `MOBILE_CGNAT` / `VPN_HOSTING` shared-pool discounts with logarithmic decay, and residential geo/ISP contradiction penalties.
- Groups strong edges (`>= 75%`, up to `32` accounts) into **connected-component alt clusters**, surfacing ban-evasion rings even across throwaway intermediate accounts.

![Biometric mouse sensitivity fingerprinting](https://raw.githubusercontent.com/Shamanalle/trace-sentinel/main/docs/images/showcase-biometrics.png)

**🌐 Global IP / ASN / rDNS intelligence**
- Ships with curated global rules (`asn-rules.yml`) covering **US, EU, APAC, and CIS** mobile CGNAT carriers, dynamic residential ISPs, and major VPN/VPS providers (Hetzner, OVH, DigitalOcean, Vultr, AWS, GCP, Azure, Oracle Cloud, Cloudflare WARP, Mullvad, NordVPN, ProtonVPN, Selectel, Aeza, and more) — freely extensible in `plugins/TraceSentinel/asn-rules.yml`.
- Built-in token-bucket limiter (`30 req/min`, burst `10`) with `ip-api.com` + `ipinfo.io` fallback; failed lookups are **never cached for 24h**.

**🛡️ Multi-layer fail-closed Anti-Raid (`/antiraid`)**
- Automatically activates fail-closed `RAID_ACTIVE` mode on surges of distinct unregistered IPs or mass registrations: **existing players continue joining freely**, while flood connections are rejected before touching your auth DB, with automatic extension up to `30` minutes during active waves.
- Includes an O(1) per-IP pre-login flood guard, soft chat quarantine for freshly registered accounts (delay + spawn movement check), blocked-symbol filtering, and cross-account homoglyph + random-tail spam detection across chat and monitored commands (`/msg`, `/tell`, `/me`, `/mail`, etc.).

![Multi-layer fail-closed Anti-Raid shield](https://raw.githubusercontent.com/Shamanalle/trace-sentinel/main/docs/images/showcase-antiraid.png)

## For server owners & staff

- **Zero main-thread or Netty blocking:** SQLite WAL storage runs on a single dedicated writer thread (`TraceSentinel-ForensicsDb`) with bounded queues and async `RandomAccessFile` log tailing.
- **Stealth OP-only forensics:** with `stealth.op-only-forensics: true` (default), `/trace`, `/fp`, `/alts`, and external IP commands (`/dupeip`, `/ipreport`, `/iphistory`, `/geoip`) are stripped from tab-completion and return unknown command to non-OP staff.
- **Forensic exports, watchlists & Discord webhooks:** export structured JSON or Markdown dossiers (`/trace export <player> [json|md]`), create watchlists with `alert`, `mute` (shadow-mute), or `kick` actions, and receive async Discord embeds with automatic `HTTP 429 Retry-After` handling.
- **Soft-depend integrations & Public API:** automatic hooks for **PacketEvents**, **LiteBans**, **LibertyBans**, **AdvancedBan**, **AuthMe**, **nLogin**, **[Simple Voice Chat](https://modrinth.com/plugin/simple-voice-chat)**, and **PlaceholderAPI** (`13` `%tracesentinel_*%` placeholders), plus a `ServicesManager` Java API and custom Bukkit events. Built-in English and Russian translations.

![Player forensic dossier and JSON/Markdown exports](https://raw.githubusercontent.com/Shamanalle/trace-sentinel/main/docs/images/showcase-dossier.png)

## Why TraceSentinel vs traditional IP-check plugins

| Capability | TraceSentinel | Traditional `/dupeip` plugins |
|---|---|---|
| **VPN / dynamic IP evasion** | Catches ban evaders via mouse-sensitivity biometrics, rare C2S mod fingerprints, handshake host & resource-pack cache | Completely blind once IP changes |
| **Siblings on same Wi-Fi** | Active `CO-ONLINE >= 60s` counter-signal caps score at `45%` (`CO_ONLINE_SEPARATED`) | Flags family members as alts |
| **Mobile CGNAT & shared pools** | Global US/EU/APAC/CIS `asn-rules.yml` discounts CGNAT/VPN pools with logarithmic decay | Treats shared carrier NAT like a static home IP |
| **Bot-raid protection** | Built-in fail-closed `RAID_ACTIVE` gate, O(1) IP flood guard & homoglyph anti-spam | None |
| **Staff leak protection** | Stealth OP-only mode hides `/trace`, `/fp` and external IP commands as unknown commands | Visible to lower-tier staff |
| **Server TPS impact** | Zero-alloc rotation ring buffer + dedicated async SQLite WAL writer thread | Often queries DB on main thread |

## Compatibility & install

1. Place `TraceSentinel-*.jar` into `plugins/` on **Paper** or **Purpur (`1.20.4 – 26.3`, Java 21+)**.
2. *(Recommended)* Install [PacketEvents](https://modrinth.com/plugin/packetevents) for mouse biometrics and C2S mod-channel capture.
3. Start the server, adjust `plugins/TraceSentinel/config.yml`, and reload live with `/trace reload`.

**[All settings, commands and permissions →](https://github.com/Shamanalle/trace-sentinel#readme)** · [Changelog](https://github.com/Shamanalle/trace-sentinel/blob/main/CHANGELOG.md) · [Questions and problems](https://github.com/Shamanalle/trace-sentinel#questions-and-problems) · [Report a bug](https://github.com/Shamanalle/trace-sentinel/issues)

---

<details>
<summary><b>🇷🇺 Русский</b></summary>

Обычные плагины проверки по IP перестают работать, как только забаненный нарушитель включает VPN, и при этом засыпают администрацию ложными тревогами на братьях с одного Wi-Fi и мобильном CGNAT. **TraceSentinel** объединяет **биометрию чувствительности мыши**, **IDF-корреляцию твинков с тремя гарантиями от ложных срабатываний**, **глобальную IP/ASN-разведку**, **OP-стелс режим** и **многоуровневый Fail-Closed Anti-Raid** в одном лёгком плагине для **Paper и Purpur (`1.20.4 – 26.3`)**.

**Ноль обязательных зависимостей** — достаточно положить jar в `plugins/`. Для биометрии мыши и чистых C2S-каналов модов рекомендуется установить [PacketEvents](https://modrinth.com/plugin/packetevents). **Клиентам игроков ничего устанавливать не нужно.**

## Основные возможности

- **🎯 Биометрия чувствительности мыши:** определяет точный процент чувствительности игрока (`0–200%`) через сеточный ML-квантизатор без гармонического скачка $2^{1/3}$ (`100% → 143%`), фильтрует телепорты и подзорную трубу и работает на кольцевом буфере `128` сэмплов без аллокаций.
- **🕸️ IDF-корреляция и кластеры твинков:** взвешивает признаки по редкости на сервере и защищает честных игроков тремя контр-сигналами — совместный активный онлайн `>= 60 с` (`CO_ONLINE_SEPARATED`, потолок `45%`), скидка на мобильный CGNAT и VPN/VPS и противоречия чистых домашних ISP. Сильные связи объединяются в графовые кластеры.
- **🌐 Глобальная база IP / ASN / rDNS:** встроенный `asn-rules.yml` покрывает мобильные операторы и хостинги США, ЕС, Азии и СНГ, работает через `ip-api.com` + резервный `ipinfo.io` с token-bucket лимитером и никогда не кеширует ошибки на 24 часа.
- **🛡️ Fail-Closed Anti-Raid (`/antiraid`):** автоматически включает щит при наплыве ботов, свободно пропуская старых игроков и отсекая новые флуд-подключения ещё до БД авторизации; включает карантин чата новичков и кросс-аккаунтный гомоглиф-антиспам.
- **🕵️ OP-стелс, экспорт досье и Discord Webhooks:** скрывает `/trace`, `/fp`, `/alts` и внешние IP-команды от не-OP персонала как неизвестную команду, выгружает отчёты в JSON/Markdown (`/trace export`) и отправляет асинхронные Discord-уведомления.

## Совместимость и установка

1. Положите `TraceSentinel-*.jar` в папку `plugins/` на сервере **Paper** или **Purpur (`1.20.4 – 26.3`, Java 21+)**.
2. *(Рекомендуется)* Установите [PacketEvents](https://modrinth.com/plugin/packetevents). Поддерживаются также **LiteBans**, **LibertyBans**, **AdvancedBan**, **AuthMe**, **nLogin**, **Simple Voice Chat** и **PlaceholderAPI** (`13` плейсхолдеров).
3. Встроенные переводы: английский (`en_US`) и русский (`ru_RU`).

**[Все настройки, команды и права →](https://github.com/Shamanalle/trace-sentinel/blob/main/README.ru.md)** · [Список изменений](https://github.com/Shamanalle/trace-sentinel/blob/main/CHANGELOG.md) · [Вопросы и проблемы](https://github.com/Shamanalle/trace-sentinel/blob/main/README.ru.md#вопросы-и-проблемы) · [Сообщить об ошибке](https://github.com/Shamanalle/trace-sentinel/issues)

</details>
