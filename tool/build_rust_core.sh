#!/usr/bin/env bash
# Cross-platform build helper for nadago-core Rust C-ABI shared/static libraries.
# Supports host macOS, iOS (aarch64-apple-ios), Android (aarch64-linux-android),
# Windows (x86_64-pc-windows-msvc), and HarmonyOS (aarch64-unknown-linux-ohos).
set -euo pipefail

project="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
crate="$project/rust/nadago_core"
target="${1:-host}"
target_dir="${CARGO_TARGET_DIR:-$crate/target}"

export PATH="$HOME/.cargo/bin:$PATH"
cd "$crate"

case "$target" in
  host)
    cargo build --release
    if [[ "$target_dir" != "$crate/target" ]]; then
      mkdir -p "$crate/target/release"
      cp "$target_dir/release/libnadago_core."* "$crate/target/release/" 2>/dev/null || true
    fi
    echo "Built host library: $target_dir/release/libnadago_core.*"
    ;;
  ios)
    rustup target add aarch64-apple-ios aarch64-apple-ios-sim
    cargo build --release --target aarch64-apple-ios
    cargo build --release --target aarch64-apple-ios-sim
    if [[ "$target_dir" != "$crate/target" ]]; then
      mkdir -p "$crate/target/aarch64-apple-ios/release" "$crate/target/aarch64-apple-ios-sim/release"
      cp "$target_dir/aarch64-apple-ios/release/libnadago_core.a" "$crate/target/aarch64-apple-ios/release/"
      cp "$target_dir/aarch64-apple-ios-sim/release/libnadago_core.a" "$crate/target/aarch64-apple-ios-sim/release/"
    fi
    echo "Built iOS static libraries under $target_dir/*/release/libnadago_core.a"
    ;;
  android)
    rustup target add aarch64-linux-android
    ndk_root="${ANDROID_NDK_HOME:-$(ls -d "$HOME/Library/Android/sdk/ndk/"* 2>/dev/null | sort -V | tail -n 1)}"
    if [[ -z "$ndk_root" || ! -d "$ndk_root" ]]; then
      echo "Android NDK not found. Set ANDROID_NDK_HOME." >&2
      exit 1
    fi
    # NDK clang 前缀因宿主系统而异：macOS(darwin-x86_64/darwin-arm64)、Linux(linux-x86_64)
    prebuilt_dir="$(ls -d "$ndk_root"/toolchains/llvm/prebuilt/*/ 2>/dev/null | head -n 1)"
    linker="${prebuilt_dir}bin/aarch64-linux-android24-clang"
    export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$linker"
    export CC_aarch64_linux_android="$linker"
    cargo build --release --target aarch64-linux-android
    mkdir -p "$project/android/app/src/main/jniLibs/arm64-v8a"
    cp "$target_dir/aarch64-linux-android/release/libnadago_core.so" \
       "$project/android/app/src/main/jniLibs/arm64-v8a/"
    echo "Embedded Android ARM64 library: android/app/src/main/jniLibs/arm64-v8a/libnadago_core.so"
    ;;
  ohos)
    rustup target add aarch64-unknown-linux-ohos
    ohos_native="${OHOS_NATIVE_HOME:-/Applications/DevEco-Studio-26.app/Contents/sdk/default/openharmony/native}"
    if [[ ! -d "$ohos_native/llvm/bin" ]]; then
      echo "OpenHarmony Native SDK not found. Set OHOS_NATIVE_HOME." >&2
      exit 1
    fi
    wrapper="$(mktemp "${TMPDIR:-/tmp}/ohos-clang-XXXXXX.sh")"
    trap 'rm -f "$wrapper"' EXIT
    cat > "$wrapper" <<EOF
#!/usr/bin/env bash
exec "$ohos_native/llvm/bin/clang" --target=aarch64-linux-ohos --sysroot="$ohos_native/sysroot" "\$@"
EOF
    chmod +x "$wrapper"
    export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_OHOS_LINKER="$wrapper"
    export CC_aarch64_unknown_linux_ohos="$wrapper"
    export AR_aarch64_unknown_linux_ohos="$ohos_native/llvm/bin/llvm-ar"
    cargo build --release --target aarch64-unknown-linux-ohos
    mkdir -p "$project/ohos/entry/libs/arm64-v8a"
    cp "$target_dir/aarch64-unknown-linux-ohos/release/libnadago_core.so" \
       "$project/ohos/entry/libs/arm64-v8a/"
    echo "Embedded HarmonyOS ARM64 library: ohos/entry/libs/arm64-v8a/libnadago_core.so"
    ;;
  *)
    echo "Usage: $0 [host|ios|android|ohos]" >&2
    exit 1
    ;;
esac
