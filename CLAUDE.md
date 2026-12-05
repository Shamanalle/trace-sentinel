# Notes for AI Agents (Shamanalle repo standard)

- **Commits and pull requests:** no `Co-Authored-By` trailer, no `Claude-Session` line, no "Generated with ..." line.
  The author (`Shamanalle`) must not be listed with any AI assistant as a co-author or contributor. When squash-merging,
  pass an explicit commit message so GitHub does not copy trailers from branch commits.
- **CHANGELOG (and GitHub / Modrinth / CurseForge / Hangar release notes):** only what players and server owners notice,
  a few plain sentences per item (what changed, where the toggle is, the command for players).
  No tests, CI or build internals, no implementation details (algorithms, thresholds, config keys, class names);
  technical details belong in `README.md` / `docs/`.
  Small tweaks players barely notice get a single line: `Small fixes.` / `Мелкие исправления.`.
- **Packaging & Metadata:** Maven group `com.kasper.tracesentinel`, Groovy Gradle (`build.gradle`, `settings.gradle`, `gradle.properties`),
  MIT license, bilingual `README.md` + `README.ru.md` with `docs/images/social-preview.png`.
