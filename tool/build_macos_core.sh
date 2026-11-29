#!/bin/bash
# Build and embed libnadago_core.dylib into macOS Runner.app/Contents/Frameworks.
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
crate="$SRCROOT/../rust/nadago_core"
target_dir="${CARGO_TARGET_DIR:-$crate/target}"

cargo build --locked --release --manifest-path "$crate/Cargo.toml" --target-dir "$target_dir"

frameworks_dir="$BUILT_PRODUCTS_DIR/$FRAMEWORKS_FOLDER_PATH"
mkdir -p "$frameworks_dir"
dest="$frameworks_dir/libnadago_core.dylib"
cp -f "$target_dir/release/libnadago_core.dylib" "$dest"
install_name_tool -id "@rpath/libnadago_core.dylib" "$dest"

if [[ "${CODE_SIGNING_ALLOWED:-YES}" != "NO" && -n "${EXPANDED_CODE_SIGN_IDENTITY:-}" && "${EXPANDED_CODE_SIGN_IDENTITY}" != "-" ]]; then
  codesign --force --sign "$EXPANDED_CODE_SIGN_IDENTITY" --timestamp=none "$dest"
fi
