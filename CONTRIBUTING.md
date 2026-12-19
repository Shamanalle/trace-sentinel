# Contributing / Участие в разработке

**[English](#english)** · **[Русский](#русский)**

---

## English

### Setup

- **JDK 21** (Temurin or equivalent)
- **Git**
- Always use the bundled Gradle Wrapper (`./gradlew` or `gradlew.bat`).

```bash
git clone https://github.com/Shamanalle/trace-sentinel.git
cd trace-sentinel
./gradlew clean :common:test :bukkit:shadowJar   # run full unit test suite and build the plugin jar
./gradlew :common:test                           # fast: pure-Java forensics, biometrics, IP intel, Anti-Raid, i18n
```

The built plugin jar is written to `bukkit/build/libs/TraceSentinel-<version>.jar`.

### Where code lives

| Directory | Compiled into | Contains |
|---|---|---|
| `common/` | shaded into the plugin jar (pure Java 21, zero Bukkit/Paper imports) | `MouseSensitivityAnalyzer`, `AltCorrelationEngine`, `IpIntelClassifier`, `AsnRules` (+ `asn-rules.yml`), SQLite WAL `ForensicsStore`, `AntiRaidCore`, `DossierExporter`, `DiscordWebhookNotifier`, and the JUnit 5 test suite |
| `bukkit/` | `bukkit/build/libs/TraceSentinel-<version>.jar` | Paper/Purpur `1.20.4 – 26.4.1` plugin entrypoint (`TraceSentinelPlugin`), `FingerprintCollector`, `PacketEvents` soft-depend bridge, `AntiRaidManager`, stealth command cloaking, pluggable auth / punishment / voice / PlaceholderAPI adapters, `TraceSentinelAPI` + Bukkit events, `config.yml`, and bilingual translations (`en_US.yml`, `ru_RU.yml`) |

Rules of thumb:
- Logic that does not need Bukkit or Paper goes into `:common` and gets JUnit 5 unit tests there. Never import `org.bukkit` or `io.papermc` inside `common/`.
- **Zero main-thread or Netty blocking:** never run SQLite queries, file I/O, or HTTP calls on the server main thread or PacketEvents Netty threads.
- **Zero allocation on hot paths:** `MouseSensitivityAnalyzer.SessionSampler` must remain allocation-free per incoming rotation packet.
- **Zero compiler warnings:** all subprojects compile with `-Xlint:all,-processing`. Pull requests must compile cleanly with zero warnings.
- **Paper `1.20.4 – 26.4.1` compatibility:** every optional soft-depend (`PacketEvents`, `PlaceholderAPI`, `Simple Voice Chat`, `LiteBans`, `LibertyBans`, `AdvancedBan`, `AuthMe`, `nLogin`) must stay classload-isolated so the plugin runs cleanly with zero external plugins installed.

### Translations & ASN rules

- **Translations:** language files live in `bukkit/src/main/resources/lang/` (`en_US.yml`, `ru_RU.yml`). Add every new key to **all** files. `BrandLeakAndI18nTest` fails if a key used in code is missing, if key sets differ, or if `{placeholder}` sets do not match.
- **Global ASN / rDNS rules:** regional CGNAT, residential, and VPN/hosting rules live in `common/src/main/resources/asn-rules.yml`. Add clear comments naming the carrier or provider and cover new rules with a test in `IpIntelClassifierTest`.

### Documentation

The README is two files: `README.md` in English and `README.ru.md` in Russian. They share the same sections and are updated together. The rest of the documentation (`CHANGELOG.md`, `CONTRIBUTING.md`, issue and pull request templates) is written in English first, followed by a complete Russian translation.

GitHub release notes are generated from `CHANGELOG.md` by `.github/scripts/release-notes.sh`. When `CHANGELOG.md` changes on `main`, the *Sync release notes* workflow updates the notes of already-published releases.

The repository description and topics live in `.github/about.json` and are validated/applied by `.github/workflows/repo-about.yml`.

### In-game tests & compatibility checks

- **In-game tests (`.github/workflows/ingame.yml`):** `.github/scripts/server-smoke.sh` boots Paper servers with `TraceSentinel-*.jar`, confirms clean startup with zero errors, and runs console smoke checks (`/trace help`, `/antiraid status`).
- **API linkage checks (`.github/workflows/compat-bukkit.yml`, `.github/workflows/compat-26.yml`):** verifies bytecode linkage of the shaded plugin jar across Paper API releases from `1.20.4` through `26.x`.

### Releases

1. Update `plugin_version` in `gradle.properties` and add its section to `CHANGELOG.md` (English, then Russian).
2. Merge into `main` and wait for the green build. The release workflow runs in-game smoke tests again and stops if they fail.
3. Run *Actions → Publish Release → Run workflow* on `main`, or push the tag `vX.Y.Z`. The workflow builds `TraceSentinel-<version>.jar`, creates the GitHub release using notes from `CHANGELOG.md`, and publishes the same jar to Modrinth, CurseForge, and Hangar.

### Modrinth, CurseForge and Hangar

- *Publish to Modrinth, CurseForge & Hangar* (`.github/workflows/publish.yml`) downloads the jar attached to the GitHub release (never rebuilds) and uploads it according to `.github/publish.json`.
- *Modrinth page* (`.github/workflows/modrinth-page.yml`) validates and syncs `docs/modrinth.md`, the `**Summary:**` line from `docs/store-description.md`, and `docs/hangar.md`.
- CurseForge Bukkit Plugins descriptions are updated manually by pasting `docs/curseforge-plugin.html` in source view (`<>`). Every `<img>` tag in `docs/curseforge-plugin.html` must render `< 850 px` wide (`width="840"`).

### Pull requests

1. Branch off `main` (`feature/…`, `fix/…`).
2. Run `./gradlew clean :common:test :bukkit:shadowJar` locally.
3. Keep commit messages and PR descriptions clean and concise — do not add `Co-Authored-By` or AI-attribution trailers.
4. Add an entry to `CHANGELOG.md` under `[Unreleased]`, in English and in Russian. The changelog becomes the release notes on GitHub, Modrinth, CurseForge, and Hangar: plain items describing what players and server owners notice, with no class names, config keys, thresholds, algorithms, or CI/test internals.

---

## Русский

### Подготовка

- **JDK 21** (Temurin или аналог)
- **Git**
- Всегда используйте встроенный Gradle Wrapper (`./gradlew` или `gradlew.bat`).

```bash
git clone https://github.com/Shamanalle/trace-sentinel.git
cd trace-sentinel
./gradlew clean :common:test :bukkit:shadowJar   # полный прогон юнит-тестов и сборка jar плагина
./gradlew :common:test                           # быстро: чисто Java-ядро криминалистики, биометрии, IP, Anti-Raid и i18n
```

Готовый jar плагина собирается в `bukkit/build/libs/TraceSentinel-<version>.jar`.

### Где какой код

| Папка | Куда попадает | Что внутри |
|---|---|---|
| `common/` | включается в jar плагина (чистая Java 21, ноль импортов Bukkit/Paper) | `MouseSensitivityAnalyzer`, `AltCorrelationEngine`, `IpIntelClassifier`, `AsnRules` (+ `asn-rules.yml`), SQLite WAL `ForensicsStore`, `AntiRaidCore`, `DossierExporter`, `DiscordWebhookNotifier` и набор юнит-тестов JUnit 5 |
| `bukkit/` | `bukkit/build/libs/TraceSentinel-<version>.jar` | точка входа плагина для Paper/Purpur `1.20.4 – 26.4.1` (`TraceSentinelPlugin`), `FingerprintCollector`, мост `PacketEvents` (soft-depend), `AntiRaidManager`, стелс-скрытие команд, адаптеры авторизации / банов / голосового чата / PlaceholderAPI, `TraceSentinelAPI` + события Bukkit, `config.yml` и переводы (`en_US.yml`, `ru_RU.yml`) |

Правила:
- Логика, которой не нужен Bukkit или Paper, живёт в `:common` и покрывается юнит-тестами JUnit 5 там же. Импорты `org.bukkit` и `io.papermc` внутри `common/` строго запрещены.
- **Никаких блокировок главного потока и Netty:** не выполняйте запросы к SQLite, файловый ввод-вывод или HTTP-запросы в основном потоке сервера или потоках PacketEvents Netty.
- **Ноль аллокаций на горячих путях:** `MouseSensitivityAnalyzer.SessionSampler` должен оставаться без аллокаций на входящих пакетах вращения.
- **Ноль предупреждений компилятора:** все подпроекты собираются с `-Xlint:all,-processing`. Pull request должен компилироваться без предупреждений.
- **Совместимость с Paper `1.20.4 – 26.4.1`:** каждый опциональный плагин (`PacketEvents`, `PlaceholderAPI`, `Simple Voice Chat`, `LiteBans`, `LibertyBans`, `AdvancedBan`, `AuthMe`, `nLogin`) изолируется по загрузке классов, чтобы плагин чисто запускался вообще без сторонних зависимостей.

### Переводы и правила ASN

- **Переводы:** языковые файлы лежат в `bukkit/src/main/resources/lang/` (`en_US.yml`, `ru_RU.yml`). Каждый новый ключ добавляйте во **все** файлы. `BrandLeakAndI18nTest` упадёт, если используемый в коде ключ отсутствует, наборы ключей различаются или не совпадают `{плейсхолдеры}`.
- **Глобальные правила ASN / rDNS:** правила CGNAT, домашних ISP и VPN/хостингов лежат в `common/src/main/resources/asn-rules.yml`. Добавляйте понятные комментарии с названием оператора или хостинга и покрывайте новые правила тестом в `IpIntelClassifierTest`.

### Документация

README состоит из двух файлов: `README.md` на английском и `README.ru.md` на русском. В них одинаковые разделы, и меняются они вместе. Остальная документация (`CHANGELOG.md`, `CONTRIBUTING.md`, шаблоны issue и pull request) пишется сначала на английском, затем идёт полный перевод на русский.

Описания релизов на GitHub формируются из `CHANGELOG.md` скриптом `.github/scripts/release-notes.sh`. Когда `CHANGELOG.md` меняется в `main`, workflow *Sync release notes* обновляет тексты уже опубликованных релизов.

Описание репозитория и теги хранятся в `.github/about.json` и проверяются/применяются workflow `.github/workflows/repo-about.yml`.

### Проверки в игре и совместимость

- **Проверки в игре (`.github/workflows/ingame.yml`):** `.github/scripts/server-smoke.sh` запускает серверы Paper с `TraceSentinel-*.jar`, проверяет чистый старт без ошибок и выполняет консольные smoke-команды (`/trace help`, `/antiraid status`).
- **Проверка бинарной совместимости (`.github/workflows/compat-bukkit.yml`, `.github/workflows/compat-26.yml`):** проверяет связывание байткода собранного jar со всеми версиями Paper API от `1.20.4` до `26.x`.

### Релизы

1. Обновите `plugin_version` в `gradle.properties` и добавьте раздел этой версии в `CHANGELOG.md` (сначала английский, затем русский).
2. Слейте изменения в `main` и дождитесь зелёной сборки. Релизный workflow ещё раз прогоняет проверки в игре и останавливается при ошибке.
3. Запустите *Actions → Publish Release → Run workflow* на `main` или запушьте тег `vX.Y.Z`. Workflow соберёт `TraceSentinel-<version>.jar`, создаст релиз на GitHub с описанием из `CHANGELOG.md` и выгрузит этот же jar на Modrinth, CurseForge и Hangar.

### Modrinth, CurseForge и Hangar

- *Publish to Modrinth, CurseForge & Hangar* (`.github/workflows/publish.yml`) скачивает готовый jar из релиза на GitHub (никогда не пересобирает) и публикует его по конфигурации `.github/publish.json`.
- *Modrinth page* (`.github/workflows/modrinth-page.yml`) проверяет и синхронизирует `docs/modrinth.md`, строку `**Summary:**` из `docs/store-description.md` и `docs/hangar.md`.
- Описание плагина на CurseForge Bukkit Plugins обновляется вручную вставкой `docs/curseforge-plugin.html` в режиме исходного кода (`<>`). Каждый тег `<img>` в `docs/curseforge-plugin.html` должен иметь ширину `< 850 px` (`width="840"`).

### Pull request

1. Создайте ветку от `main` (`feature/…`, `fix/…`).
2. Локально выполните `./gradlew clean :common:test :bukkit:shadowJar`.
3. Пишите чистые и лаконичные сообщения коммитов и PR — без `Co-Authored-By` и любых ИИ-подписей.
4. Добавьте запись в `CHANGELOG.md` в раздел `[Unreleased]` на английском и на русском. Журнал изменений идёт прямо в релиз-ноты на GitHub, Modrinth, CurseForge и Hangar: простые пункты о том, что заметят игроки и владельцы серверов — без имён классов, ключей конфига, порогов, алгоритмов и деталей CI/тестов.
