# Store pages / Страницы на площадках

The Modrinth project page is `docs/modrinth.md`: the whole page in English, with the Russian translation collapsed in a `<details>` block at the end. The *Modrinth page* workflow (`.github/workflows/modrinth-page.yml`) validates and uploads `docs/modrinth.md` and the `**Summary:**` line below to Modrinth on every change pushed to `main` (needs `MODRINTH_TOKEN` with *Write projects* scope), and uploads `docs/hangar.md` to PaperMC Hangar when `"hangar"` in `.github/publish.json` and `HANGAR_TOKEN` (`edit_page` permission) are set. CurseForge cannot be updated via API: open the Bukkit Plugins description editor's source view (`<>`) and paste `docs/curseforge-plugin.html` by hand. Every `<img>` in `docs/curseforge-plugin.html` sets `width="840"`, keeping all rendered images strictly `< 850 px` wide as required by CurseForge.

Страница проекта на Modrinth — `docs/modrinth.md`: вся страница на английском, а русский перевод свёрнут в `<details>` в конце. Workflow *Modrinth page* (`.github/workflows/modrinth-page.yml`) проверяет и выкладывает `docs/modrinth.md` и строку `**Summary:**` ниже на Modrinth при каждом изменении в `main` (нужен секрет `MODRINTH_TOKEN` с правом *Write projects*), а также обновляет страницу на PaperMC Hangar из `docs/hangar.md`, если заданы `"hangar"` в `.github/publish.json` и секрет `HANGAR_TOKEN` (`edit_page`). На CurseForge описание вставляется вручную в режиме исходного кода (`<>`) из `docs/curseforge-plugin.html` (раздел Bukkit Plugins). Каждый тег `<img>` в `docs/curseforge-plugin.html` задаёт `width="840"`, что строго меньше лимита CurseForge в `850 px`.

---

## English

**Name:** TraceSentinel — Biometric Alt Forensics & Fail-Closed Anti-Raid

**Slugs:** Modrinth `trace-sentinel` · CurseForge Bukkit Plugin `trace-sentinel` · Hangar `trace-sentinel`

**Summary:** Defensive alt-account forensics & Anti-Raid for Paper/Purpur (1.20.4–26.4.1): mouse biometrics, IDF & timezone correlation, Geo-RTT checks, residential proxy & bot-handshake detection.

**Plugin summary:** Defensive protocol & network alt forensics (mouse biometrics, Geo-RTT, residential proxy & bot-handshake detection) + fail-closed Anti-Raid for Paper/Purpur (1.20.4–26.4.1). Zero required dependencies; no PII collected.

**Hangar summary (≤ 120 chars):** Biometric alt forensics, Geo-RTT, proxy detection & fail-closed Anti-Raid for Paper/Purpur (1.20.4–26.4.1).

**Categories**

| Site | Main | Additional |
|---|---|---|
| Modrinth (up to 3 shown) | Management, Utility | Moderation |
| CurseForge, plugin (Bukkit Plugins) | Admin Tools (main), Anti-Griefing Tools | — |
| PaperMC Hangar | Admin Tools | — |

**Tags / Keywords:** `anti-raid`, `alt-detector`, `alt-checker`, `forensics`, `biometrics`, `mouse-sensitivity`, `anti-bot`, `anti-spam`, `vpn-detection`, `proxy-detection`, `geo-rtt`, `ip-intel`, `packetevents`, `paper`, `purpur`, `security`

**Environment**

| Site | Client | Server |
|---|---|---|
| Modrinth | Unsupported | Required (server-only plugin; vanilla & modded clients need nothing installed) |
| CurseForge (Plugin) / Hangar | Server only (vanilla & modded clients join with nothing installed) | |

**Dependencies (Relations):**
- Required: none.
- Optional: `packetevents` (recommended for mouse biometrics, `CONFIGURATION` login signatures & C2S mod-channel capture), `placeholderapi` (22 placeholders), `simple-voice-chat`. Also detects LiteBans, LibertyBans, AdvancedBan, AuthMe, and nLogin automatically at runtime.

**Moderation / Privacy Scope Note:** Strictly defensive server-side protocol & network telemetry (standard Minecraft packets, public IP/ASN/rDNS routing metadata, and server-measured timings) for ban-evasion and bot-raid mitigation. Collects zero PII, zero hardware identifiers, and zero client filesystem data.

**Images:** `docs/images/icon.png` (`512x512` store icon), `docs/images/social-preview.png` (`1280x640` repository & project banner), `docs/images/screen-profile.png` (`1600x900` in-game `/trace profile`), `docs/images/screen-compare.png` (`1600x900` in-game `/trace compare`), `docs/images/screen-antiraid.png` (`1600x900` in-game `/antiraid status`).

**Links:** source https://github.com/Shamanalle/trace-sentinel · issues https://github.com/Shamanalle/trace-sentinel/issues · changelog https://github.com/Shamanalle/trace-sentinel/blob/main/CHANGELOG.md · license MIT.

## Русский

**Название:** TraceSentinel — Biometric Alt Forensics & Fail-Closed Anti-Raid

**Краткое описание** (на площадках на английском, строка `**Summary:**` выше укладывается в лимит 250 символов у CurseForge и 256 у Modrinth). Перевод: Защитная криминалистика твинков и Anti-Raid для Paper/Purpur (1.20.4–26.4.1): биометрия мыши, IDF и суточные пояса, проверка Geo-RTT, детектор резидентных прокси и сигнатур входа ботов.

**Краткое описание для Hangar** (строка `**Hangar summary**` до 120 символов выше). Перевод: Биометрический поиск твинков, Geo-RTT, детектор прокси и Fail-Closed Anti-Raid для Paper/Purpur (1.20.4–26.4.1).

**Категории:** Management, Utility, Moderation (CurseForge Bukkit Plugins: Admin Tools, Anti-Griefing Tools; Hangar: Admin Tools).

**Опциональные зависимости (Relations):** `packetevents` (рекомендуется для биометрии мыши, сигнатур входа `CONFIGURATION` и C2S-каналов), `placeholderapi` (22 плейсхолдера), `simple-voice-chat`, а также автоопределение LiteBans, LibertyBans, AdvancedBan, AuthMe и nLogin.

**Изображения:** `docs/images/icon.png` (`512x512` иконка для площадок), `docs/images/social-preview.png` (`1280x640` баннер репозитория и страниц), `docs/images/screen-profile.png` (`1600x900` игровой скриншот `/trace profile`), `docs/images/screen-compare.png` (`1600x900` игровой скриншот `/trace compare`), `docs/images/screen-antiraid.png` (`1600x900` игровой скриншот `/antiraid status`).
