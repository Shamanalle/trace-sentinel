# Changelog

All notable changes are listed here, newest first. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
each version is in English, then in Russian.

## [Unreleased]

## [1.1.1] - 2026-12-19

### English

#### Changed
- **Added Minecraft `26.4` and `26.4.1` support.** TraceSentinel now officially supports Paper and Purpur servers from `1.20.4` through `26.4.1` using the same single plugin JAR.

### Русский

#### Изменено
- **Добавлена поддержка Minecraft `26.4` и `26.4.1`.** TraceSentinel теперь официально поддерживает серверы Paper и Purpur от `1.20.4` до `26.4.1` одним и тем же JAR-файлом плагина.

## [1.1.0] - 2026-12-13

### English

#### Added
- **Ping vs. distance checks and global reverse-DNS city detection.** `/trace <player>` and `/trace ip <target>` now measure baseline ping stability and compare it against network distance to flag hidden tunnels while ignoring noisy Wi-Fi or mobile lag. Residential provider cities are read directly from reverse DNS worldwide, and server coordinates can be detected automatically at startup or configured manually in `config.yml` when running behind a proxy.
- **Residential proxy detection and network surge alerts.** `/trace ip <target>` now performs a deeper proxy lookup to spot residential proxies and compromised relays without flagging clean home connections. Staff also receive an alert when a wave of newly joined accounts arrives from the same subnet or provider.
- **Activity timezone estimation.** Player cards now estimate an account's likely timezone from play-hour patterns, highlight major conflicts against the network timezone, and factor rare server timezones into alt matching regardless of your server's region.
- **Login packet order and resource-pack load checks.** Detects unusual bot login sequences and impossibly fast spoofed resource-pack loads (safely ignoring older game versions and Bedrock players), and adds `hs:`, `handshake:`, `city:`, and `rdns:` filters to `/trace search`.
- **Expanded reports, webhooks, placeholders, and automatic database upgrade.** Exported JSON and Markdown player reports now include latency, timezone, login sequence, and proxy risk details; three new Discord alert toggles and nine new PlaceholderAPI placeholders are available; existing databases upgrade automatically on startup with no data loss.

### Русский

#### Добавлено
- **Сверка пинга с расстоянием и глобальное определение города по обратному DNS.** Команды `/trace <ник>` и `/trace ip <цель>` теперь измеряют стабильный пинг игрока и сверяют его с географическим расстоянием до сервера, выявляя скрытые туннели без ложных срабатываний на нестабильном Wi-Fi или мобильной сети. Город филиала провайдера определяется по обратному DNS для операторов по всему миру, а координаты узла сервера определяются автоматически при запуске или задаются вручную в `config.yml` для серверов за прокси.
- **Определение резидентных прокси и тревоги о всплесках сетей.** Команда `/trace ip <цель>` выполняет углублённую проверку на резидентные прокси и скомпрометированные узлы без ложных меток на обычных домашних адресах. Администрация также получает уведомление при наплыве новых аккаунтов из одной подсети или от одного провайдера.
- **Автоматическая оценка часового пояса активности.** Карточка игрока оценивает вероятный часовой пояс по суточному графику игры, подсвечивает серьёзное расхождение с поясом IP и учитывает редкие для сервера пояса при поиске твинков в любом регионе мира.
- **Проверка порядка пакетов входа и распаковки ресурспака.** Фиксирует аномальные последовательности входа ботов и фиктивную мгновенную загрузку ресурспака (безопасно для старых версий игры и Bedrock-клиентов), а в `/trace search` добавлены фильтры `hs:`, `handshake:`, `city:` и `rdns:`.
- **Обновлённые отчёты, Discord-уведомления, плейсхолдеры и бесшовное обновление базы.** Экспорт досье в JSON и Markdown дополнен новыми сетевыми и протокольными данными, добавлены три переключателя уведомлений Discord и девять новых плейсхолдеров PlaceholderAPI, а существующая база данных обновляется автоматически при запуске без потери записей.

## [1.0.0] - 2026-12-05

### English

#### Added
- **Initial release for Paper and Purpur (`1.20.4 – 26.3`).** TraceSentinel helps server owners identify ban evaders and linked alt accounts while protecting innocent players on shared home Wi-Fi or mobile networks from false positives.
- **Forensics commands (`/trace`, aliases `/fp`, `/fingerprint`, `/fcheck`, `/tracesentinel`).** Inspect player profiles, network details, mouse sensitivity, linked alt clusters, side-by-side account comparisons, and suspect leaderboards; search recorded accounts; manually confirm or separate pairs; view recent joins and logs; and manage watchlists with alert, shadow-mute, or kick actions.
- **Anti-raid protection (`/antiraid`, alias `/ar`).** Automatically activates raid shield mode during bot waves so existing players can keep joining normally while flood connections are blocked, adds a brief newbie chat quarantine and cross-account spam protection, and provides manual shield controls, prefix purges, and IP unblocking.
- **Stealth mode, dossier exports, and Discord alerts.** Hides investigation commands from non-operator staff as unknown commands, exports structured JSON or Markdown player reports, and optionally sends real-time notifications to Discord.
- **Translations and plugin compatibility.** Includes English and Russian translations out of the box with optional support for PacketEvents, LiteBans, LibertyBans, AdvancedBan, AuthMe, nLogin, Simple Voice Chat, and PlaceholderAPI.

### Русский

#### Добавлено
- **Первый релиз для серверов Paper и Purpur (`1.20.4 – 26.3`).** TraceSentinel помогает владельцам серверов находить твинков и обход банов, защищая обычных игроков на общем Wi-Fi и мобильных сетях от ложных срабатываний.
- **Команды расследования (`/trace`, алиасы `/fp`, `/fingerprint`, `/fcheck`, `/tracesentinel`).** Просматривайте карточки игроков, сетевые данные, чувствительность мыши, кластеры связанных аккаунтов, сравнение пар и список подозреваемых; ищите по базе; вручную подтверждайте или разделяйте пары; смотрите последние входы и журнал событий; настраивайте список наблюдения с оповещением, теневым мутом или киком.
- **Защита от бот-рейдов (`/antiraid`, алиас `/ar`).** Автоматически включает режим щита во время наплыва ботов, свободно пропуская старых игроков и блокируя новые флуд-подключения, добавляет мягкий карантин чата для новичков и защиту от массового спама с разных аккаунтов, а также ручное управление щитом, очистку по префиксу и разблокировку IP.
- **Скрытый режим, экспорт досье и уведомления в Discord.** Скрывает команды расследования от персонала без прав оператора, выгружает отчёты по игрокам в форматах JSON и Markdown и при желании отправляет оповещения в Discord.
- **Переводы и совместимость с плагинами.** Встроенные английский и русский языки, а также опциональная поддержка PacketEvents, LiteBans, LibertyBans, AdvancedBan, AuthMe, nLogin, Simple Voice Chat и PlaceholderAPI.
