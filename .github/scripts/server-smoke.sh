#!/usr/bin/env bash
# Starts a real Paper or Purpur server with TraceSentinel, runs /trace and /antiraid commands from
# the console, verifies clean startup, localized answers, SQLite WAL store, config & ASN extraction,
# and stops the server. Fails when the server does not come up, when commands answer with bare text
# keys or unexpected output, when data files are missing, or when the plugin throws.
#
#   server-smoke.sh <paper|purpur> <minecraft version|latest> <plugin jar>
#
# A download that fails on the way (net-failure.sh: a timeout, a reset connection, HTTP 429 / 5xx)
# is tried again: curl does it by itself, and the server is started once more when it stopped on a
# download before any plugin was loaded. Each of these leaves a warning on the run.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=net-failure.sh
. "${here}/net-failure.sh"

loader="$1"
mc="$2"
plugin="$(realpath "$3")"
dir="${RUNNER_TEMP:-/tmp}/server-${loader}-${mc}"
log="${dir}/server.log"
start_timeout=300

rm -rf "${dir}"
mkdir -p "${dir}"
cd "${dir}"

say() {
  echo "::group::$*" >&2
  echo "::endgroup::" >&2
  echo "== $*"
}

# curl tries a timeout, a refused connection and HTTP 408 / 429 / 5xx again by itself; a 404 is final
api() {
  curl -fsSL --retry 4 --retry-delay 3 --retry-connrefused --connect-timeout 20 --max-time 120 \
    -A "Shamanalle/trace-sentinel (GitHub Actions)" "$@"
}

fetch() {
  curl -fsSL --retry 4 --retry-delay 3 --retry-connrefused --connect-timeout 20 --max-time 900 \
    -A "Shamanalle/trace-sentinel (GitHub Actions)" -o "$2" "$1"
}

# A warning on the run, so a passing job still shows that something had to be tried twice
retrying() {
  echo "::warning title=Network failure (${loader} ${mc})::$*"
  sleep "${NET_RETRY_DELAY:-30}"
}

# PaperMC project's newest build of this version (Fill v3 API, then v2 API fallback)
papermc() {
  local project="$1" url
  url=$(api "https://fill.papermc.io/v3/projects/${project}/versions/${mc}/builds/latest" 2>/dev/null \
    | jq -r '.downloads["server:default"].url // empty' || true)
  if [ -z "${url}" ]; then
    local build jar_name
    build=$(api "https://api.papermc.io/v2/projects/${project}/versions/${mc}/builds" \
      | jq -r '.builds[-1].build')
    jar_name=$(api "https://api.papermc.io/v2/projects/${project}/versions/${mc}/builds/${build}" \
      | jq -r '.downloads.application.name')
    url="https://api.papermc.io/v2/projects/${project}/versions/${mc}/builds/${build}/downloads/${jar_name}"
  fi
  echo "${project}: ${url}"
  fetch "${url}" server.jar
}

# PurpurMC newest build of this version
purpurmc() {
  local url="https://api.purpurmc.org/v2/purpur/${mc}/latest/download"
  echo "purpur: ${url}"
  fetch "${url}" server.jar
}

# "latest": the newest version PaperMC / PurpurMC builds for
if [ "${mc}" = "latest" ]; then
  case "${loader}" in
    paper)
      mc=$(api "https://fill.papermc.io/v3/projects/paper" 2>/dev/null \
        | jq -r '[.versions | to_entries[] | .value[]] | .[0] // empty' || true)
      if [ -z "${mc}" ]; then
        mc=$(api "https://api.papermc.io/v2/projects/paper" | jq -r '.versions[-1] // empty')
      fi
      ;;
    purpur)
      mc=$(api "https://api.purpurmc.org/v2/purpur" | jq -r '.versions[-1] // empty')
      ;;
    *)
      echo "Unknown loader ${loader}"
      exit 2
      ;;
  esac
  echo "Newest ${loader}: ${mc}"
fi

say "Setting up ${loader} ${mc}"
case "${loader}" in
  paper)
    papermc paper
    ;;
  purpur)
    purpurmc
    ;;
  *)
    echo "Unknown loader ${loader} (expected paper or purpur)"
    exit 2
    ;;
esac

mkdir -p plugins
cp "${plugin}" plugins/
run=(java -Xms512M -Xmx2G -jar server.jar nogui)

echo "eula=true" > eula.txt
cat > server.properties <<'EOF'
online-mode=false
level-type=minecraft\:flat
generate-structures=false
spawn-monsters=false
spawn-animals=false
spawn-npcs=false
spawn-protection=0
max-tick-time=-1
max-players=4
view-distance=4
simulation-distance=4
server-port=25599
EOF

send() {
  echo "$*" >&3
}

stop_server() {
  if [ -n "${server}" ] && kill -0 "${server}" 2>/dev/null; then
    send stop
    for _ in $(seq 1 60); do
      kill -0 "${server}" 2>/dev/null || break
      sleep 1
    done
    kill -9 "${server}" 2>/dev/null || true
  fi
}

# Starts the server and waits for it. Sets state to "up", "stopped" or "timeout".
# The console reads from a FIFO that stays open, so commands can be sent while it runs.
start_server() {
  rm -f console
  case "$(uname -s)" in
    MINGW* | MSYS*)
      : > console
      exec 3>>console
      tail -f -n +1 console | "${run[@]}" > "${log}" 2>&1 &
      ;;
    *)
      mkfifo console
      exec 3<>console
      "${run[@]}" < console > "${log}" 2>&1 &
      ;;
  esac
  server=$!
  for _ in $(seq 1 "${start_timeout}"); do
    if grep -q 'Done (' "${log}"; then
      state=up
      return
    fi
    if ! kill -0 "${server}" 2>/dev/null; then
      state=stopped
      return
    fi
    sleep 1
  done
  state=timeout
}

say "Waiting for the server"
server=''
trap stop_server EXIT
start_server
# Paper downloads Minecraft and patches it on the first start, before any plugin is loaded.
# Only a server that stopped there, on a failed download, is started again.
if [ "${state}" = stopped ] && network_failure "${log}" && ! grep -Eiq 'tracesentinel' "${log}"; then
  exec 3>&-
  mv "${log}" "${dir}/server-1.log"
  retrying "${loader} ${mc} stopped on a download before loading any plugin ($(grep -Eo "${net_failure_pattern}" "${dir}/server-1.log" | head -1)), starting it once more"
  start_server
fi
if [ "${state}" != up ]; then
  tail -80 "${log}"
  echo "::error::${loader} ${mc} did not start"
  exit 1
fi

say "Running /trace and /antiraid console smoke commands"
for command in \
  "trace help" \
  "trace recent" \
  "trace watch list" \
  "antiraid status" \
  "antiraid on 5" \
  "antiraid status" \
  "antiraid off" \
  "trace reload"; do
  send "${command}"
  sleep 1
done
# Allow async forensics log & SQLite WAL queue to flush cleanly before shutdown
sleep 2
stop_server
trap - EXIT

# Strip ANSI colour escapes and section-sign colour codes so assertions match cleanly
sed -i 's/\x1b\[[0-9;]*m//g; s/\xc2\xa7.//g' "${log}"

failed=false
if ! grep -Eq 'TraceSentinel v[0-9][^ ]* enabled' "${log}"; then
  echo "::error::TraceSentinel did not log its enabled startup line"
  failed=true
fi

if grep -Eq '(^|[^.a-z_])(trace\.(help|error|reload|watch)\.|antiraid\.(status|cmd|help)\.|common\.no-permission)' "${log}"; then
  echo "::error::TraceSentinel answered with raw i18n keys instead of localized text"
  failed=true
fi

for answer in \
  'TraceSentinel Forensics' \
  '/trace profile <player>' \
  '/trace reload' \
  'Anti-Raid Defense' \
  'Standby' \
  'Raid shield enabled for 5 min.' \
  'RAID ACTIVE' \
  'Raid shield disabled.' \
  'TraceSentinel reloaded (language: en_US).'; do
  if ! grep -qF "${answer}" "${log}"; then
    echo "::error::Console commands did not answer with \"${answer}\""
    failed=true
  fi
done

if grep -q 'at com\.kasper\.tracesentinel' "${log}"; then
  echo "::error::TraceSentinel threw an exception"
  grep -n -B8 -A4 'at com\.kasper\.tracesentinel' "${log}" | head -80
  failed=true
fi

for bad in \
  "Could not load 'plugins/TraceSentinel" \
  "Error occurred while enabling TraceSentinel" \
  "Error occurred while disabling TraceSentinel" \
  'Exception in thread "TraceSentinel-'; do
  if grep -qF "${bad}" "${log}"; then
    echo "::error::Found failure marker in server log: ${bad}"
    failed=true
  fi
done

for expected_file in \
  "plugins/TraceSentinel/config.yml" \
  "plugins/TraceSentinel/asn-rules.yml" \
  "plugins/TraceSentinel/rdns-cities.yml" \
  "plugins/TraceSentinel/lang/en_US.yml" \
  "plugins/TraceSentinel/lang/ru_RU.yml" \
  "plugins/TraceSentinel/forensics.db"; do
  if [ ! -s "${expected_file}" ]; then
    echo "::error::Expected generated data file missing or empty: ${expected_file}"
    failed=true
  fi
done

say "Server log"
grep -Ei 'tracesentinel|antiraid|forensics|exception|error' "${log}" | head -120 || true

if [ "${failed}" = true ]; then
  echo "--- last lines ---"
  tail -60 "${log}"
  exit 1
fi
echo "${loader} ${mc}: OK"
