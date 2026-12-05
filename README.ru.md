![TraceSentinel](docs/images/social-preview.png)

<p align="center">
  <a href="README.md">English</a> | <strong>Русский</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Paper%20%7C%20Purpur-1.20.4%E2%80%9326.3-2b7a78?style=flat-square" alt="Paper / Purpur 1.20.4–26.3">
  <img src="https://img.shields.io/badge/Java-21-ed8b00?style=flat-square&logo=openjdk&logoColor=white" alt="Java 21">
  <img src="https://img.shields.io/badge/License-MIT-blue?style=flat-square" alt="MIT License">
  <a href="https://github.com/Shamanalle/TraceSentinel/actions/workflows/build.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/Shamanalle/TraceSentinel/build.yml?branch=main&label=build&style=flat-square" alt="Статус сборки">
  </a>
  <a href="https://modrinth.com/plugin/tracesentinel">
    <img src="https://img.shields.io/badge/Modrinth-TraceSentinel-1bd96a?style=flat-square&logo=modrinth&logoColor=white" alt="Modrinth">
  </a>
  <a href="https://www.curseforge.com/minecraft/bukkit-plugins/tracesentinel">
    <img src="https://img.shields.io/badge/CurseForge-TraceSentinel-f16436?style=flat-square&logo=curseforge&logoColor=white" alt="CurseForge">
  </a>
  <a href="https://hangar.papermc.io/Shamanalle/TraceSentinel">
    <img src="https://img.shields.io/badge/Hangar-TraceSentinel-2196f3?style=flat-square" alt="Hangar">
  </a>
</p>

# TraceSentinel

**TraceSentinel** — бесплатный плагин **биометрической криминалистики твинков, глобальной IP/ASN-разведки и многоуровневой Fail-Closed защиты от бот-рейдов** для серверов **Paper и Purpur (`1.20.4 – 26.3`)**.

Обычные плагины проверки по IP перестают работать, как только забаненный нарушитель включает VPN, и при этом засыпают администрацию ложными тревогами на братьях с одного Wi-Fi, общежитиях и мобильном CGNAT. TraceSentinel объединяет **биометрию чувствительности мыши**, **информационно-теоретический (IDF) фингерпринтинг клиента**, **три жёстких контр-сигнала против ложных срабатываний**, **графовую кластеризацию твинков** и **Fail-Closed Anti-Raid** в одном лёгком плагине на Java 21 без блокировок основного потока и Netty.

---

## Визуальный обзор

| Биометрия чувствительности мыши | Объяснимая графовая кластеризация |
| :---: | :---: |
| ![Биометрия](docs/images/showcase-biometrics.png) | ![Кластеры](docs/images/showcase-clusters.png) |
| **Fail-Closed защита от бот-рейдов** | **Досье игрока и экспорт отчётов** |
| ![Анти-рейд](docs/images/showcase-antiraid.png) | ![Досье](docs/images/showcase-dossier.png) |

---

## Инженерная архитектура

### 1. Биометрия чувствительности мыши (`MouseSensitivityAnalyzer`)
Клиент Minecraft квантует повороты камеры по формуле ванильного слайдера чувствительности:

$$\text{step}(\text{pct}) = \left(\frac{\text{pct}}{200.0} \cdot 0.6 + 0.2\right)^3 \cdot 1.2$$

Наивные GCD-алгоритмы страдают от **гармонического скачка $2^{1/3}$** (ошибочно определяя `100%` как `143%`, `70%` как `106%`, `52%` как `83%`, `90%` как `130%`) и сбиваются при телепортах или зуме.

TraceSentinel решает обе проблемы:
- **Сеточный ML-квантизатор:** Проверяет всю сетку целых процентов `0..200%` (с уточнением дробных значений). Для реальной чувствительности `100%` нечётные кратные `0.15°` мгновенно отсеивают кандидата `143%` (`0.30°`), а для реальных `143%` правило максимального шага не проваливается в подгармонику `100%`.
- **Zero-Allocation горячий путь:** Кольцевой буфер `double[128]` на каждого онлайн-игрока (`~1.1 КБ` ОЗУ, ноль аллокаций на входящий пакет вращения в Netty).
- **Фильтрация выбросов и мультисессионная стабилизация:** Игнорирует пакеты при телепортах, смене мира, езде в транспорте и использовании подзорной трубы, требует `inlierRate >= 0.85` и стабилизирует моду чувствительности между сессиями.

### 2. IDF-корреляция твинков и защита от ложных срабатываний (`AltCorrelationEngine`)
Универсальные дефолты (`fabric`, `ru_RU`, полный скин `0x7f`, правая рука, `100%` чувствительности, серверные каналы) почти не несут уникальности. TraceSentinel пересчитывает **IDF-веса редкости** по базе вашего сервера: частые дефолты дают около нуля баллов, тогда как редкие сборки C2S-модов, нестандартная чувствительность, адрес подключения и кэш ресурспака на 1-м входе формируют точную объяснимую оценку (`0–100%`).

Три строгих **анти-FP контр-сигнала**:
1. **Совместная активная игра (`CO-ONLINE >= 60 с`):** Два аккаунта с реальным вводом (не AFK) одновременно онлайн `>= 60 секунд` получают штраф `-45` и жёсткий потолок `45%` (если нет детерминированной связки 2FA/Discord/Email). Братья на одном Wi-Fi корректно разделяются со статусом `CO_ONLINE_SEPARATED`.
2. **Скидка на мобильный CGNAT и публичные VPN/VPS:** Общие пулы сотовых операторов (`MOBILE_CGNAT`) и хостингов/VPN (`VPN_HOSTING`) дают сильно сниженный вес вместо домашнего IP и логарифмически затухают при `>= 4` аккаунтах на одном IP.
3. **Противоречие гео/домашних ISP:** Разные страны или удалённые города у чистых домашних провайдеров дают `-20` / `-12` против гипотезы твинка — и автоматически отключаются, если хотя бы одна сторона использует VPN, хостинг или мобильную сеть.

Связанные пары (`CLUSTER_EDGE_THRESHOLD = 75`, до `MAX_CLUSTER_SIZE = 32`) объединяются в **графовые кластеры связных компонент**, выявляя цепочки обхода банов даже через промежуточные аккаунты.

### 3. Глобальная база IP / ASN / rDNS (`IpIntelClassifier` + `asn-rules.yml`)
- **Мировые правила провайдеров и хостингов (`asn-rules.yml`):** Поставляется с базой ASN, ключевых слов и rDNS-шаблонов по **США, ЕС, Азии и СНГ** (T-Mobile, AT&T, Verizon, Vodafone, Orange, Jio, NTT Docomo, МегаФон, МТС, Tele2, Yota, Ростелеком, Билайн, Киевстар, Kcell; а также Hetzner, OVH, DigitalOcean, Vultr, AWS, GCP, Azure, Cloudflare WARP, Mullvad, NordVPN, ProtonVPN, Selectel, Aeza и др.). Администраторы могут расширять файл `plugins/TraceSentinel/asn-rules.yml`.
- **Отказоустойчивость и лимитирование:** Token-bucket (`30 req/min`, burst `10`) защищает от бана API при бот-рейдах, основной источник `ip-api.com` автоматически переключается на резервный `ipinfo.io`, а неудачные запросы **никогда не кешируются на 24 часа**.

### 4. Неблокирующая SQLite WAL, экспорт досье и Discord Webhooks
- **Выделенный поток записи:** `ForensicsStore` работает в режиме SQLite WAL на отдельном daemon-потоке (`TraceSentinel-ForensicsDb`) с ограниченными очередями (`ArrayBlockingQueue`) и асинхронным чтением хвоста `forensics.log` через `RandomAccessFile`.
- **Экспорт досье:** Команда `/trace export <ник> [json|md]` сохраняет структурированный JSON или читаемый Markdown-отчёт в `plugins/TraceSentinel/exports/`.
- **Discord Webhooks:** Асинхронные embed-уведомления об обходе банов, высоковероятных твинках, подмене бренда, срабатываниях списка наблюдения, VPN-входах и активации рейда с корректной обработкой `HTTP 429 Retry-After`.

### 5. OP-стелс режим скрытия криминалистики
При включённом `stealth.op-only-forensics: true` (по умолчанию) команды `/trace`, `/fp`, `/alts` и опционально внешние IP-команды (`/dupeip`, `/ipreport`, `/iphistory`, `/geoip`) полностью вырезаются из `PlayerCommandSendEvent` и перехватываются в `PlayerCommandPreprocessEvent` как обычная неизвестная команда для всех не-OP игроков и младшего персонала.

### 6. Многоуровневый Fail-Closed Anti-Raid (`AntiRaidManager` + `AntiRaidCore`)
- **Fail-Closed шлюз `RAID_ACTIVE`:** На этапе `AsyncPlayerPreLoginEvent` наплыв новых уникальных IP или волна регистраций автоматически включают режим защиты. Старые игроки продолжают заходить свободно через TTL-кэш регистраций (5 мин / 30 сек), а новые и незарегистрированные аккаунты отсекаются fail-closed (даже при перегрузке БД авторизации) с автопродлением во время активных волн до 30 минут.
- **O(1) антифлуд до БД:** Скользящее окно по IP (`IpWindowCounter`) отбрасывает флуд с отдельных адресов ещё до запроса к плагину авторизации.
- **Карантин чата новичков и гомоглиф-антиспам:** Задержка + проверка движения на спавне для свежезарегистрированных аккаунтов, мгновенный фильтр запрещённых символов и кросс-аккаунтный детектор спама в чате и чат-командах (`/msg`, `/tell`, `/me`, `/mail` и др.) с нормализацией кириллических/латинских гомоглифов и отловом случайных хвостов.

---

## Команды и права

### Криминалистика (`/trace`, алиасы: `/fp`, `/fingerprint`, `/tracesentinel`)

| Команда | Описание |
| :--- | :--- |
| `/trace profile <ник>` | Полная карточка профиля (IP, ASN, тип сети, клиент/моды, мышь, кэш ресурспака, кластер) |
| `/trace alts <ник> [all]` | Кластер связанных аккаунтов и ранжированный список совпадений |
| `/trace compare <ник1> <ник2>` | Подробный разбор всех аргументов «за» и «против» пары |
| `/trace suspects [N]` | Список наиболее подозрительных пар на сервере (`>= 55%`) |
| `/trace search <ключ:знач>` | Поиск по базе (`ip:`, `subnet:`, `asn:`, `mod:`, `brand:`, `host:`, `sens:`, `hash:`) |
| `/trace link <ник1> <ник2> [причина\|clear]` | Подтвердить пару как одного человека (или снять ручную отметку) |
| `/trace unlink <ник1> <ник2> [причина\|clear]` | Отметить пару как разных людей (например, братья на одном Wi-Fi) |
| `/trace ip <ник\|ip>` | Проверка геолокации, ASN, rDNS и классификации сети |
| `/trace recent [N]` | Последние входы с метками подмены бренда, VPN и кэша пака |
| `/trace log [N]` | Асинхронный просмотр хвоста `forensics.log` |
| `/trace watch list\|add\|remove ...` | Управление правилами наблюдения (`nick:`, `ip:`, `subnet:`, `asn:`, `mod:`, `hash:`) с действиями `alert`, `mute` (теневой мут), `kick` |
| `/trace export <ник> [json\|md]` | Экспорт досье игрока в JSON или Markdown |
| `/trace reload` | Перезагрузка `config.yml`, `asn-rules.yml` и локализации |

### Защита от рейда (`/antiraid`)

| Команда | Описание |
| :--- | :--- |
| `/antiraid status` | Текущий режим защиты, таймер, счётчики отбитых входов/спама, кикнутых ботов и IP |
| `/antiraid on [мин]` | Вручную включить режим рейда (`1–180` мин, по умолчанию `10`) |
| `/antiraid off` | Выключить режим рейда и очистить временный блок IP |
| `/antiraid purge <префикс> [--force]` | Включить режим рейда и кикнуть/пометить всех онлайн-ботов с указанным префиксом |
| `/antiraid unflag <ник\|all>` | Снять метку бота с игрока или очистить все флаги |
| `/antiraid unblock <ip\|all>` | Снять рейдовую блокировку с IP или очистить весь список |

### Права доступа

| Право | По умолчанию | Описание |
| :--- | :---: | :--- |
| `tracesentinel.forensics` | `op` | Доступ к `/trace` / `/fp` (при `stealth.op-only-forensics: true` дополнительно ограничен только OP/консолью) |
| `tracesentinel.antiraid` | `op` | Управление `/antiraid`, получение алертов рейда и обход карантина чата |
| `tracesentinel.admin` | `op` | Административные действия, включая `/trace reload` и `/trace export` |

---

## Мягкие интеграции (Soft-Depend)

TraceSentinel работает **без обязательных зависимостей** и автоматически подключает дополнительные источники сигналов при наличии плагинов:

| Плагин | Возможности |
| :--- | :--- |
| **PacketEvents** *(Рекомендуется)* | Перехват адреса подключения (Handshake), LoginStart UUID, чистых C2S каналов `minecraft:brand` / `minecraft:register` и zero-allocation биометрии мыши |
| **LiteBans / LibertyBans / AdvancedBan / Vanilla** | Автоматическая подгрузка активных банов, причин и истории IP для мгновенного выявления обхода банов |
| **AuthMe / nLogin / Online-Mode** | Проверка статуса регистрации на pre-login для Fail-Closed Anti-Raid и фиксация дат создания аккаунтов |
| **Simple Voice Chat** | Определение установленного и подключённого голосового мода как дополнительного признака |
| **PlaceholderAPI** | Плейсхолдеры `%tracesentinel_raid_active%`, `%tracesentinel_raid_remaining%`, `%tracesentinel_profiles%`, `%tracesentinel_cluster_size%`, `%tracesentinel_mouse_sens%`, `%tracesentinel_net_class%`, `%tracesentinel_blocked_logins%` |

---

## Публичное API для разработчиков

Сторонние плагины могут получать данные TraceSentinel через Bukkit `ServicesManager`:

```java
import com.kasper.tracesentinel.api.TraceSentinelAPI;
import org.bukkit.Bukkit;

TraceSentinelAPI api = Bukkit.getServicesManager().load(TraceSentinelAPI.class);
if (api != null) {
    boolean raidActive = api.isRaidActive();
    int clusterSize = api.getAltCluster(player.getUniqueId()).size();
    api.getMouseSensitivity(player.getUniqueId()).ifPresent(sensPct ->
            getLogger().info("Чувствительность мыши " + player.getName() + ": " + sensPct + "%")
    );
}
```

---

## Сборка из исходников

Требуется **Java 21**:

```bash
git clone https://github.com/Shamanalle/TraceSentinel.git
cd TraceSentinel
./gradlew clean :common:test :bukkit:shadowJar
```

Готовый JAR появится по пути `bukkit/build/libs/TraceSentinel-1.0.0.jar`.

---

## Лицензия

Распространяется под лицензией [MIT](LICENSE). Copyright © 2026 Shamanalle.
