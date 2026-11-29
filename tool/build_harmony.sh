#!/usr/bin/env bash
set -euo pipefail

project="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
sdk_root="${DEVECO_HOME:-/Applications/DevEco-Studio-26.app/Contents}"
flutter="${NADAGO_OHOS_FLUTTER:-$HOME/.local/share/nadago-toolchain/flutter-ohos/bin/flutter}"
export DEVECO_SDK_HOME="${DEVECO_SDK_HOME:-$sdk_root/sdk}"
export PATH="$sdk_root/tools/ohpm/bin:$sdk_root/tools/hvigor/bin:$sdk_root/tools/node/bin:$DEVECO_SDK_HOME/default/openharmony/toolchains:$PATH"

# Keep the Harmony Flutter toolchain, plugin resolution and signing material
# out of the upstream Flutter project's build state.
stage="$(mktemp -d "${TMPDIR:-/tmp}/nadago-harmony.XXXXXXXX")"
if [[ "${NADAGO_KEEP_OHOS_STAGE:-0}" == 1 ]]; then
  printf 'DevEco project: %s/ohos\n' "$stage"
else
  trap 'rm -rf "$stage"' EXIT
fi
cp "$project/pubspec.yaml" "$project/pubspec.lock" "$project/.metadata" "$stage/"
rsync -a "$project/lib/" "$stage/lib/"
rsync -a --exclude build --exclude .hvigor --exclude oh_modules \
  --exclude local.properties --exclude GeneratedPluginRegistrant.ets \
  "$project/ohos/" "$stage/ohos/"

if [[ -n "${NADAGO_OHOS_SIGNING_PROFILE:-}" ]]; then
  cp "$NADAGO_OHOS_SIGNING_PROFILE" "$stage/ohos/build-profile.json5"
fi

cat > "$stage/pubspec_overrides.yaml" <<'YAML'
dependency_overrides:
  bonsoir: 7.1.1
  path_provider:
    git:
      url: https://gitcode.com/CPF-Flutter/flutter_packages.git
      ref: d4e49daa0acbd0bc419d58b1da27d64d44fab54b
      path: packages/path_provider/path_provider
  shared_preferences:
    git:
      url: https://gitcode.com/CPF-Flutter/flutter_packages.git
      ref: 143d83e7669a359a1ab1ee6558c4a2e4f7f4c53f
      path: packages/shared_preferences/shared_preferences
YAML

cd "$stage"
"$flutter" build hap --debug --target-platform ohos-arm64 "$@"
output="$project/build/harmony"
mkdir -p "$output"
shopt -s nullglob
haps=("$stage"/ohos/entry/build/default/outputs/default/*.hap
      "$stage"/build/ohos/hap/*.hap)
if (( ${#haps[@]} == 0 )); then
  echo 'The build finished without an entry HAP.' >&2
  exit 1
fi
cp "${haps[@]}" "$output/"
printf 'Harmony HAPs written to %s\n' "$output"
