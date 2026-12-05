# Store pages / Страницы на площадках

The Modrinth project page is `docs/modrinth.md`: the whole page in English, with the Russian translation collapsed in a `<details>` block at the end. The *Modrinth page* workflow (`.github/workflows/modrinth-page.yml`) validates and uploads `docs/modrinth.md` and the `**Summary:**` line below to Modrinth on every change pushed to `main` (needs `MODRINTH_TOKEN` with *Write projects* scope), and uploads `docs/hangar.md` to PaperMC Hangar when `"hangar"` in `.github/publish.json` and `HANGAR_TOKEN` (`edit_page` permission) are set. CurseForge cannot be updated via API: open the Bukkit Plugins description editor's source view (`<>`) and paste `docs/curseforge-plugin.html` by hand. Every `<img>` in `docs/curseforge-plugin.html` sets `width="840"`, keeping all rendered images strictly `< 850 px` wide as required by CurseForge.

Страница проекта на Modrinth — `docs/modrinth.md`: вся страница на английском, а русский перевод свёрнут в `<details>` в конце. Workflow *Modrinth page* (`.github/workflows/modrinth-page.yml`) проверяет и выкладывает `docs/modrinth.md` и строку `**Summary:**` ниже на Modrinth при каждом изменении в `main` (нужен секрет `MODRINTH_TOKEN` с правом *Write projects*), а также обновляет страницу на PaperMC Hangar из `docs/hangar.md`, если заданы `"hangar"` в `.github/publish.json` и секрет `HANGAR_TOKEN` (`edit_page`). На CurseForge описание вставляется вручную в режиме исходного кода (`<>`) из `docs/curseforge-plugin.html` (раздел Bukkit Plugins). Каждый тег `<img>` в `docs/curseforge-plugin.html` задаёт `width="840"`, что строго меньше лимита CurseForge в `850 px`.

---

## English

**Name:** TraceSentinel — Biometric Alt Forensics & Fail-Closed Anti-Raid

**Slugs:** Modrinth `trace-sentinel` · CurseForge Bukkit Plugin `trace-sentinel` · Hangar `trace-sentinel`

**Summary:** Biometric mouse-sensitivity alt forensics, IDF client correlation with anti-false-positive guards, global IP/ASN intel & fail-closed Anti-Raid for Paper and Purpur (1.20.4–26.3).

**Plugin summary:** Biometric alt-account forensics, global IP/ASN intelligence, stealth OP-only mode & fail-closed Anti-Raid for Paper and Purpur (1.20.4–26.3). Zero required dependencies; vanilla clients join normally.

**Hangar summary (≤ 120 chars):** Biometric alt forensics, global IP/ASN intel & fail-closed Anti-Raid for Paper/Purpur (1.20.4–26.3).

**Categories**

| Site | Main | Additional |
|---|---|---|
| Modrinth (up to 3 shown) | Management, Utility | Moderation |
| CurseForge, plugin (Bukkit Plugins) | Admin Tools (main), Anti-Griefing Tools | — |
| PaperMC Hangar | Admin Tools | — |

**Tags / Keywords:** `anti-raid`, `alt-detector`, `alt-checker`, `forensics`, `biometrics`, `mouse-sensitivity`, `anti-bot`, `anti-spam`, `vpn-detection`, `ip-intel`, `packetevents`, `paper`, `purpur`, `security`

**Environment**

| Site | Client | Server |
|---|---|---|
| Modrinth | Unsupported | Required (server-only plugin; vanilla & modded clients need nothing installed) |
| CurseForge (Plugin) / Hangar | Server only (vanilla & modded clients join with nothing installed) | |

**Dependencies (Relations):**
- Required: none.
- Optional: `packetevents` (recommended for mouse biometrics & C2S mod-channel capture), `placeholderapi`, `simple-voice-chat`. Also detects LiteBans, LibertyBans, AdvancedBan, AuthMe, and nLogin automatically at runtime.

**Images:** `docs/images/social-preview.png` (`1280x640`), `docs/images/showcase-biometrics.png`, `docs/images/showcase-clusters.png`, `docs/images/showcase-antiraid.png`, `docs/images/showcase-dossier.png` (`1200x675`).

**Links:** source https://github.com/Shamanalle/trace-sentinel · issues https://github.com/Shamanalle/trace-sentinel/issues · changelog https://github.com/Shamanalle/trace-sentinel/blob/main/CHANGELOG.md · license MIT.

## Русский

**Название:** TraceSentinel — Biometric Alt Forensics & Fail-Closed Anti-Raid

**Краткое описание** (на площадках на английском, строка `**Summary:**` выше укладывается в лимит 250 символов у CurseForge и 256 у Modrinth). Перевод: Биометрическая криминалистика твинков по чувствительности мыши, IDF-корреляция клиентов с защитой от ложных срабатываний, глобальная IP/ASN-разведка и Fail-Closed Anti-Raid для Paper и Purpur (1.20.4–26.3).

**Краткое описание для Hangar** (строка `**Hangar summary**` до 120 символов выше). Перевод: Биометрический поиск твинков, глобальная IP/ASN-разведка и Fail-Closed Anti-Raid для Paper/Purpur (1.20.4–26.3).

**Категории:** Management, Utility, Moderation (CurseForge Bukkit Plugins: Admin Tools, Anti-Griefing Tools; Hangar: Admin Tools).

**Опциональные зависимости (Relations):** `packetevents` (рекомендуется для биометрии мыши и C2S-каналов), `placeholderapi`, `simple-voice-chat`, а также автоопределение LiteBans, LibertyBans, AdvancedBan, AuthMe и nLogin.

**Изображения:** `docs/images/social-preview.png` (`1280x640`), `docs/images/showcase-biometrics.png`, `docs/images/showcase-clusters.png`, `docs/images/showcase-antiraid.png`, `docs/images/showcase-dossier.png` (`1200x675`).
