# Changelog

All notable changes are listed here, newest first. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
each version is in English, then in Russian.

## [Unreleased]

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
