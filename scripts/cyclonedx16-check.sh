#!/usr/bin/env bash
# Validates the CycloneDX 1.6 CBOMs that scan, convert and cbom write with the
# official CycloneDX CLI, an independent check of the embedded schema.
# Usage: scripts/cyclonedx16-check.sh (CYCLONEDX_CLI=<path> skips the download).

set -euo pipefail

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT_DIR"

readonly CLI_VERSION="0.33.1"
readonly CLI_LINUX_X64_SHA256="bfc8b2538da86fe239bc53658bbb63c1c8c510a293c1e6891aa5bea5d3c58746"
readonly CLI_OSX_ARM64_SHA256="750c148780154833f6401f9067d08c5a4c31567b6ee3c26c062c3a95c62d741c"

# The cbom step talks only to the local stub; never send a real key anywhere.
unset SCANOSS_API_KEY SCANOSS_API_URL

WORK=$(mktemp -d)
STUB_PID=""
cleanup() {
  [[ -n $STUB_PID ]] && kill "$STUB_PID" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

die() {
  printf 'cyclonedx16-check: %s\n' "$1" >&2
  exit 1
}

sha256_of() {
  if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

fetch_cli() {
  local asset sum
  case "$(uname -s)/$(uname -m)" in
    Linux/x86_64) asset=cyclonedx-linux-x64 sum=$CLI_LINUX_X64_SHA256 ;;
    Darwin/arm64) asset=cyclonedx-osx-arm64 sum=$CLI_OSX_ARM64_SHA256 ;;
    *) die "no pinned CycloneDX CLI for $(uname -s)/$(uname -m); set CYCLONEDX_CLI" ;;
  esac
  curl -fsSL --retry 3 -o "$WORK/cyclonedx" \
    "https://github.com/CycloneDX/cyclonedx-cli/releases/download/v${CLI_VERSION}/${asset}"
  [[ $(sha256_of "$WORK/cyclonedx") == "$sum" ]] || die "checksum mismatch for $asset v$CLI_VERSION"
  chmod +x "$WORK/cyclonedx"
  CLI="$WORK/cyclonedx"
}

start_stub() {
  python3 .claude/skills/verify/scripts/api-stub.py "$WORK/stub.port" "$WORK/stub.log" &
  STUB_PID=$!
  for _ in $(seq 50); do
    [[ -s $WORK/stub.port ]] && return
    sleep 0.1
  done
  die "API stub did not start"
}

CLI=${CYCLONEDX_CLI:-}
[[ -n $CLI ]] || fetch_cli
"$CLI" --version

go build -o "$WORK/crypto-finder" ./cmd/crypto-finder
CF="$WORK/crypto-finder"
OUT="$WORK/out"
mkdir -p "$OUT"

# 1.6 may move values to scanoss properties, never drop components or their crypto properties.
counts='[(.components | length), ([.components[]? | select(.cryptoProperties)] | length)]'
for report in internal/converter/testdata/*.json; do
  name=$(basename "$report")
  "$CF" convert "$report" --format cyclonedx16 --output "$OUT/convert-$name"
  "$CF" convert "$report" --format cyclonedx --output "$WORK/17-$name"
  [[ $(jq -c "$counts" "$OUT/convert-$name") == "$(jq -c "$counts" "$WORK/17-$name")" ]] ||
    die "convert-$name lost components or crypto properties against 1.7"
done

"$CF" scan --no-remote-rules --rules-dir internal/cli/testdata/v3-ruleset --format cyclonedx16 \
  --output "$OUT/scan-java.json" internal/graphalgoguard/testdata/graph_algo_guard/java

start_stub
cat >"$WORK/sbom.cdx.json" <<'EOF'
{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":"node-forge","version":"1.3.1","purl":"pkg:npm/node-forge@1.3.1"}]}
EOF
"$CF" cbom "$WORK/sbom.cdx.json" --format cyclonedx16 --output "$OUT/cbom.json" \
  --api-url "http://127.0.0.1:$(cat "$WORK/stub.port")" --api-key stub-key

# An empty CBOM validates trivially: each command must have written assets.
for f in "$OUT/scan-java.json" "$OUT/cbom.json" "$OUT/convert-all_asset_types.json"; do
  [[ $(jq '[.components[]? | select(.type == "cryptographic-asset")] | length' "$f") -gt 0 ]] ||
    die "$(basename "$f") has no cryptographic-asset component"
done

failed=0
for f in "$OUT"/*.json; do
  if "$CLI" validate --input-file "$f" --input-format json --input-version v1_6 --fail-on-errors >"$WORK/validate.log" 2>&1; then
    printf 'valid    %s\n' "$(basename "$f")"
  else
    printf 'INVALID  %s\n' "$(basename "$f")"
    cat "$WORK/validate.log"
    failed=1
  fi
done
[[ $failed -eq 0 ]] || die "the official CycloneDX CLI rejected a 1.6 CBOM"

# Control: the padding value the 1.6 enum lacks must be rejected, or the CLI validates nothing.
jq '(first(.components[] | select(.cryptoProperties.algorithmProperties?)) | .cryptoProperties.algorithmProperties.padding) = "NoPadding"' \
  "$OUT/convert-all_asset_types.json" >"$WORK/control.json"
grep -q '"NoPadding"' "$WORK/control.json" || die "control: no algorithm component to corrupt"
if "$CLI" validate --input-file "$WORK/control.json" --input-format json --input-version v1_6 --fail-on-errors >/dev/null 2>&1; then
  die "control: the CLI accepted a padding outside the 1.6 enum"
fi
echo "control  a NoPadding CBOM is rejected"
