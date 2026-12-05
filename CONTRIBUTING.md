# Contributing to TraceSentinel

Thank you for your interest in contributing to **TraceSentinel**! Whether you are adding regional ISP/VPN rules, improving translations, reporting bugs, or submitting code improvements, your help is welcome.

## Prerequisites

- **JDK 21** (Temurin or equivalent)
- **Git**
- No local Gradle installation is required — always use the included Gradle Wrapper (`./gradlew` or `gradlew.bat`).

## Project Structure

TraceSentinel uses a strict two-module Gradle layout:

- `:common` — Pure Java 21 forensics & anti-raid core with **zero Bukkit/Paper imports** (`MouseSensitivityAnalyzer`, `AltCorrelationEngine`, `IpIntelClassifier`, `AsnRules`, `ForensicsStore`, `AntiRaidCore`, `DossierExporter`, `DiscordWebhookNotifier`). Everything here is covered by standalone JUnit 5 unit tests.
- `:bukkit` — Paper/Purpur plugin entry point (`1.20.4 – 26.3`), packet capture (`PacketEvents` soft-depend), `AntiRaidManager`, stealth command cloaking, pluggable auth/punishment/voice adapters, PlaceholderAPI expansion, Public API, and bilingual resources.

## Building & Running Tests

```bash
# Run full unit test suite and build the shaded plugin JAR
./gradlew clean :common:test :bukkit:shadowJar
```

The final plugin JAR is produced at `bukkit/build/libs/TraceSentinel-<version>.jar`.

## Architectural Guidelines

1. **Zero Main-Thread or Netty Blocking:** Never run SQLite queries, file I/O, or HTTP calls on the main server thread or PacketEvents Netty threads.
2. **Zero Allocation on Hot Paths:** `MouseSensitivityAnalyzer.SessionSampler` must remain allocation-free per incoming rotation packet.
3. **Paper 1.20.4–26.3 Compatibility:** Do not call 1.20.5+ only APIs directly in `:bukkit` without verifying compilation across `1.20.4` through `26.x`.
4. **Zero Compiler Warnings:** All subprojects compile with `-Xlint:all,-processing`. Pull requests must compile cleanly with zero warnings.
5. **Test Coverage:** Any change to correlation scoring, sensitivity math, IP classification, SQLite storage, or anti-raid normalization must include JUnit 5 tests in `:common`.

## Adding ASN Rules or Localizations

- **ISP / CGNAT / VPN Rules:** Add entries to `common/src/main/resources/asn-rules.yml` with clear comments naming the carrier or hosting provider, and include a test case in `IpIntelClassifierTest`.
- **Translations:** Add or update `bukkit/src/main/resources/lang/<locale>.yml`. Keep 100% key and `{placeholder}` parity with `en_US.yml` and `ru_RU.yml`.

## Pull Request Process

1. Fork the repository and create a focused feature branch (`git checkout -b fix/my-change`).
2. Write clear, concise commit messages describing the change.
3. Ensure `./gradlew clean :common:test :bukkit:shadowJar` passes locally.
4. Open a pull request explaining the motivation, testing performed, and any server-owner visible behavior changes.
