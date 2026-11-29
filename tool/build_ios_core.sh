#!/bin/bash
# Build exactly the architectures requested by Runner, including simulator slices.
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
crate="$SRCROOT/../rust/nadago_core"
target_dir="${CARGO_TARGET_DIR:-$crate/target}"
output="$BUILT_PRODUCTS_DIR/libnadago_core.a"
slices=()
for arch in $ARCHS; do
  case "$PLATFORM_NAME/$arch" in
    iphoneos/arm64) target=aarch64-apple-ios ;;
    iphonesimulator/arm64) target=aarch64-apple-ios-sim ;;
    iphonesimulator/x86_64) target=x86_64-apple-ios ;;
    *) echo "Unsupported Apple target: $PLATFORM_NAME/$arch" >&2; exit 1 ;;
  esac
  cargo build --locked --release --manifest-path "$crate/Cargo.toml" --target-dir "$target_dir" --target "$target"
  slices+=("$target_dir/$target/release/libnadago_core.a")
done
xcrun lipo -create "${slices[@]}" -output "$output"
