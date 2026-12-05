![TraceSentinel](docs/images/social-preview.png)

<p align="center">
  <strong>English</strong> | <a href="README.ru.md">Русский</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Paper%20%7C%20Purpur-1.20.4%E2%80%9326.3-2b7a78?style=flat-square" alt="Paper / Purpur 1.20.4–26.3">
  <img src="https://img.shields.io/badge/Java-21-ed8b00?style=flat-square&logo=openjdk&logoColor=white" alt="Java 21">
  <img src="https://img.shields.io/badge/License-MIT-blue?style=flat-square" alt="MIT License">
  <a href="https://github.com/Shamanalle/TraceSentinel/actions/workflows/build.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/Shamanalle/TraceSentinel/build.yml?branch=main&label=build&style=flat-square" alt="Build Status">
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

**TraceSentinel** is a biometric alt-account forensics, global IP intelligence, and multi-layer fail-closed Anti-Raid plugin for **Paper & Purpur (`1.20.4 – 26.3`)**.

Traditional IP-check plugins break the moment a banned player toggles a VPN — or worse, falsely flag innocent siblings on shared home Wi-Fi, dormitories, and mobile CGNAT carriers. TraceSentinel combines **mouse-sensitivity biometrics**, **information-theoretic (IDF) client fingerprinting**, **three strict anti-false-positive counter-signals**, **connected-component cluster graphs**, and a **fail-closed Anti-Raid shield** into one lightweight Java 21 plugin with zero main-thread or Netty blocking.

---

## Visual Showcase

| Biometric Mouse Fingerprinting | Explainable Alt Cluster Graph |
| :---: | :---: |
| ![Biometrics](docs/images/showcase-biometrics.png) | ![Clusters](docs/images/showcase-clusters.png) |
| **Fail-Closed Anti-Raid Shield** | **Forensic Dossier & Exports** |
| ![Anti-Raid](docs/images/showcase-antiraid.png) | ![Dossier](docs/images/showcase-dossier.png) |

---

## Technical Deep Dive

### 1. Biometric Mouse Sensitivity Analyzer (`MouseSensitivityAnalyzer`)
Every Minecraft client quantizes camera pitch changes using the vanilla sensitivity slider formula:

$$\text{step}(\text{pct}) = \left(\frac{\text{pct}}{200.0} \cdot 0.6 + 0.2\right)^3 \cdot 1.2$$

Naive pairwise GCD estimators suffer from the **$2^{1/3}$ harmonic jump** (misclassifying `100%` as `143%`, `70%` as `106%`, `52%` as `83%`, `90%` as `130%`) and corrupt readings during teleports or spyglass zoom.

TraceSentinel solves both:
- **Maximum-Likelihood Grid Quantizer:** Evaluates every integer percentage `0..200%` (plus sub-integer refinement). For a true `100%` player, odd multiples of `0.15°` immediately eliminate the `143%` (`0.30°`) candidate; for a true `143%` player, the largest-step rule locks onto `143%` without collapsing into the `100%` sub-harmonic.
- **Zero-Allocation Hot Path:** Uses a fixed `128`-sample primitive `double[]` ring buffer per online player (`~1.1 KB` RAM, zero allocations per Netty rotation packet).
- **Artifact Rejection & Multi-Session Stabilization:** Automatically discards samples around server teleports, world changes, vehicles, and spyglass zoom, requires `inlierRate >= 0.85`, and stabilizes a player's sensitivity mode across multiple sessions.

### 2. IDF Alt Correlation & Anti-False-Positive Guarantees (`AltCorrelationEngine`)
Universal defaults (`fabric`, `en_US`, full skin mask `0x7f`, right hand, `100%` sensitivity, server-injected channels) carry almost no identifying entropy. TraceSentinel computes live **Inverse Document Frequency (IDF)** weights across your server corpus so common defaults contribute near zero while rare mod combinations, non-default sensitivity, connect hostnames, and 1st-join resource-pack PC cache hits drive accurate correlation scores (`0–100%`).

Three built-in **anti-false-positive counter-signals** protect innocent players:
1. **Active `CO-ONLINE >= 60s` Separation:** Two accounts actively playing simultaneously (with real input, not AFK) for `>= 60 seconds` receive a `-45` penalty and a hard `45%` score cap unless deterministically linked via 2FA/Discord/Email. Siblings on the same Wi-Fi are cleanly labeled `CO_ONLINE_SEPARATED`.
2. **Mobile CGNAT & VPN/Hosting Pool Discount:** Shared carrier NAT (`MOBILE_CGNAT`) and public VPN/VPS exit nodes (`VPN_HOSTING`) are heavily discounted compared to clean residential IPs and decay logarithmically as `>= 4` accounts share the same pool.
3. **Residential Geo/ISP Contradiction:** Different countries or distant cities across clean residential ISPs apply `-20` / `-12` counter-evidence — automatically disabled whenever either side uses a VPN, hosting node, or mobile carrier.

Accounts connected by strong edges (`CLUSTER_EDGE_THRESHOLD = 75`, capped at `MAX_CLUSTER_SIZE = 32`) are grouped into **connected-component alt clusters**, surfacing ban-evasion rings even across intermediate throwaway accounts.

### 3. Global IP / ASN / rDNS Intelligence (`IpIntelClassifier` + `asn-rules.yml`)
- **Worldwide Carrier & Cloud Ruleset (`asn-rules.yml`):** Ships with curated global ASN, keyword, and reverse-DNS rules covering **US, EU, APAC, and CIS** mobile CGNAT carriers (T-Mobile, AT&T Mobility, Verizon Wireless, Vodafone, Orange, Jio, Airtel, NTT Docomo, SoftBank, Telstra, MegaFon, Tele2, MTS, Kyivstar, Kcell), dynamic residential broadband ISPs, and major VPN/VPS providers (Hetzner, OVH, DigitalOcean, Vultr, AWS, GCP, Azure, Oracle Cloud, Cloudflare WARP, Mullvad, NordVPN, ProtonVPN, Selectel, Aeza, and more). Server owners can override or extend `plugins/TraceSentinel/asn-rules.yml`.
- **Rate-Limited & Resilient:** Built-in token bucket (`30 req/min`, burst `10`) prevents API bans during bot waves, uses `ip-api.com` with automatic `ipinfo.io` fallback, and **never caches failed lookups for 24h**.

### 4. Non-Blocking SQLite WAL, Dossier Exports & Discord Webhooks
- **Dedicated Writer Thread:** `ForensicsStore` runs SQLite in WAL mode on a single dedicated daemon thread (`TraceSentinel-ForensicsDb`) backed by bounded queues (`ArrayBlockingQueue`), with async `RandomAccessFile` log tailing.
- **Forensic Exports:** `/trace export <player> [json|md]` writes structured JSON or clean Markdown investigation reports to `plugins/TraceSentinel/exports/`.
- **Discord Webhooks:** Asynchronous embed alerts for ban evasion, high-confidence alt matches, brand spoofing, watchlist triggers, VPN joins, and raid activations with automatic HTTP `429 Retry-After` handling.

### 5. Stealth OP-Only Forensics Mode
With `stealth.op-only-forensics: true` (default), `/trace`, `/fp`, `/alts`, and optional external IP commands (`/dupeip`, `/ipreport`, `/iphistory`, `/geoip`) are stripped from `PlayerCommandSendEvent` tab-completion and intercepted on `PlayerCommandPreprocessEvent` as a standard unknown command for non-OP players and lower-tier staff — keeping forensic operations invisible to leaks or compromised moderators.

### 6. Multi-Layer Fail-Closed Anti-Raid (`AntiRaidManager` + `AntiRaidCore`)
- **Fail-Closed `RAID_ACTIVE` Gate:** On `AsyncPlayerPreLoginEvent`, surges of distinct new IPs or mass registrations automatically activate raid shield mode. Existing players pass through freely via a 5-minute positive / 30-second negative registration TTL cache, while new/unregistered connections are rejected fail-closed (even under auth DB pressure), with automatic wave extension up to 30 minutes.
- **O(1) Pre-Login Flood Protection:** Constant-time per-IP sliding windows (`IpWindowCounter`) shed brute-force flooders before touching your authentication database.
- **Newbie Chat Quarantine & Homoglyph Cross-Account Anti-Spam:** Soft delay + movement requirement for freshly registered accounts, instant blocked-symbol filtering, and cross-account spam detection across chat and monitored commands (`/msg`, `/tell`, `/me`, `/mail`, etc.) that normalizes Cyrillic/Latin homoglyphs, strips color codes, and catches randomized-tail spam.

---

## Commands & Permissions

### Forensics (`/trace`, aliases: `/fp`, `/fingerprint`, `/tracesentinel`)

| Command | Description |
| :--- | :--- |
| `/trace profile <player>` | Full player dossier (IP, ASN, network class, client brand/mods, mouse sensitivity, resource-pack cache, cluster) |
| `/trace alts <player> [all]` | Connected-component alt cluster and ranked correlation scores |
| `/trace compare <p1> <p2>` | Detailed supporting signals and anti-FP counter-signals for a pair |
| `/trace suspects [limit]` | Server-wide leaderboard of high-probability alt pairs (`>= 55%`) |
| `/trace search <key:value>` | Search across all profiles (`ip:`, `subnet:`, `asn:`, `mod:`, `brand:`, `host:`, `sens:`, `hash:`) |
| `/trace link <p1> <p2> [reason\|clear]` | Manually confirm two accounts as the same person (or clear override) |
| `/trace unlink <p1> <p2> [reason\|clear]` | Manually mark two accounts as different people (e.g., family/siblings) |
| `/trace ip <player\|ip>` | Live IP geolocation, ASN, reverse DNS, and network classification |
| `/trace recent [limit]` | Most recent joins with spoof/VPN/cache indicators |
| `/trace log [lines]` | Async tail of `forensics.log` |
| `/trace watch list\|add\|remove ...` | Manage watchlist rules (`nick:`, `ip:`, `subnet:`, `asn:`, `mod:`, `hash:`) with `alert`, `mute` (shadow-mute), or `kick` |
| `/trace export <player> [json\|md]` | Export a full dossier to JSON or Markdown |
| `/trace reload` | Reload `config.yml`, custom `asn-rules.yml`, and active language file |

### Anti-Raid (`/antiraid`)

| Command | Description |
| :--- | :--- |
| `/antiraid status` | Active raid state, remaining shield time, blocked logins/chat, kicked bots, and flagged IP counters |
| `/antiraid on [minutes]` | Manually enable fail-closed raid shield (`1–180` minutes, default `10`) |
| `/antiraid off` | Immediately deactivate raid shield and clear temporary raid IP blocks |
| `/antiraid purge <prefix> [--force]` | Activate raid shield and kick/flag all online non-staff accounts matching `<prefix>` |
| `/antiraid unflag <player\|all>` | Remove bot restriction flag from a player or clear all flags |
| `/antiraid unblock <ip\|all>` | Remove an IP from the raid block list or clear all blocked IPs |

### Permissions

| Permission | Default | Description |
| :--- | :---: | :--- |
| `tracesentinel.forensics` | `op` | Access `/trace` / `/fp` (still restricted to OP/console while `stealth.op-only-forensics: true`) |
| `tracesentinel.antiraid` | `op` | Access `/antiraid`, receive raid alerts, and bypass chat quarantine/anti-spam |
| `tracesentinel.admin` | `op` | Administrative access including `/trace reload` and `/trace export` |

---

## Soft-Depend Integrations

TraceSentinel runs cleanly with **zero required dependencies** and automatically unlocks deeper signals when these plugins are installed:

| Plugin | Role |
| :--- | :--- |
| **PacketEvents** *(Recommended)* | Captures pre-join handshake hostname, LoginStart UUID, true C2S `minecraft:brand` & `minecraft:register` channels, and zero-allocation mouse rotation packets |
| **LiteBans / LibertyBans / AdvancedBan / Vanilla** | Enriches profiles with active bans, ban reasons, and historical IPs for instant ban-evasion detection |
| **AuthMe / nLogin / Online-Mode** | Supplies pre-login account registration verification for fail-closed Anti-Raid and registration timestamps |
| **Simple Voice Chat** | Records client voice-mod installation and live connection state as an extra correlation signal |
| **PlaceholderAPI** | Exposes placeholders such as `%tracesentinel_raid_active%`, `%tracesentinel_raid_remaining%`, `%tracesentinel_profiles%`, `%tracesentinel_cluster_size%`, `%tracesentinel_mouse_sens%`, `%tracesentinel_net_class%`, `%tracesentinel_blocked_logins%` |

---

## Public Developer API

Third-party plugins can query TraceSentinel through the Bukkit `ServicesManager`:

```java
import com.kasper.tracesentinel.api.TraceSentinelAPI;
import org.bukkit.Bukkit;

TraceSentinelAPI api = Bukkit.getServicesManager().load(TraceSentinelAPI.class);
if (api != null) {
    boolean raidActive = api.isRaidActive();
    int clusterSize = api.getAltCluster(player.getUniqueId()).size();
    api.getMouseSensitivity(player.getUniqueId()).ifPresent(sensPct ->
            getLogger().info(player.getName() + " mouse sensitivity: " + sensPct + "%")
    );
}
```

---

## Building from Source

Requires **Java 21**:

```bash
git clone https://github.com/Shamanalle/TraceSentinel.git
cd TraceSentinel
./gradlew clean :common:test :bukkit:shadowJar
```

The built plugin JAR will be located at `bukkit/build/libs/TraceSentinel-1.0.0.jar`.

---

## License

Licensed under the [MIT License](LICENSE). Copyright © 2026 Shamanalle.
