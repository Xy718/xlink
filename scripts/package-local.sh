#!/usr/bin/env bash
#Xlink本机双端(macOS arm64/x64 + Windows x64)一键校验与打包脚本
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

export DEVELOPER_DIR="${DEVELOPER_DIR:-/Library/Developer/CommandLineTools}"
export CARGO_TERM_COLOR=always

VER="$(node -p "require('./crates/xlink-gui/tauri.conf.json').version")"
CARGO_VER="$(node -e '
  const fs = require("fs");
  const m = fs.readFileSync("Cargo.toml", "utf8").match(/\[workspace\.package\][\s\S]*?version\s*=\s*"([^"]+)"/);
  if (!m) process.exit(1);
  console.log(m[1]);
')"

if [ "$VER" != "$CARGO_VER" ]; then
  echo "版本号不一致: tauri.conf.json=$VER, Cargo.toml=$CARGO_VER" >&2
  exit 1
fi

echo "==> [1/5] 执行全仓隐私脱敏扫描、前端四合一UI门禁与Rust全工作区测试 (v${VER})"
if grep -rnEI --exclude='package-local.sh' '(/Users/[A-Za-z0-9._-]+|ghp_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+|gho_[A-Za-z0-9_]+|AKIA[0-9A-Z]{12,}|BEGIN [A-Z ]*PRIVATE KEY|xlk1:[A-Za-z0-9_-]{24,}|xlknet[12]:[A-Za-z0-9_-]{24,})' crates/ scripts/ README.md xlink.example.toml AGENTS.md Cargo.toml || (grep -rnEI 'C:\\Users\\[A-Za-z0-9._-]+' crates/ scripts/ README.md xlink.example.toml AGENTS.md Cargo.toml | grep -vE 'C:\\Users\\(Alice|demo)\b'); then
  echo "隐私脱敏检查未通过，请清理上述敏感信息后重试" >&2
  exit 1
fi

node scripts/lint-ui.mjs
node --test scripts/lint-ui.test.mjs
! grep -rnI $'\xc2\xb7' crates/ scripts/ README.md xlink.example.toml AGENTS.md
cargo test --offline --workspace

echo "==> [2/5] 校验并准备Windows官方签名wintun.dll缓存"
WINTUN_CACHE_DIR="$ROOT_DIR/.cache/wintun"
WIN_RES_DIR="$ROOT_DIR/crates/xlink-gui/win-resources"
mkdir -p "$WINTUN_CACHE_DIR" "$WIN_RES_DIR"

if [ ! -f "$WINTUN_CACHE_DIR/wintun.dll" ]; then
  curl -fsSL "https://www.wintun.net/builds/wintun-0.14.1.zip" -o "$WINTUN_CACHE_DIR/wintun.zip"
  WINTUN_SHA="$(shasum -a 256 "$WINTUN_CACHE_DIR/wintun.zip" | awk '{print $1}')"
  if [ "$WINTUN_SHA" != "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51" ]; then
    echo "wintun-0.14.1.zip SHA256校验失败: $WINTUN_SHA" >&2
    rm -f "$WINTUN_CACHE_DIR/wintun.zip"
    exit 1
  fi
  unzip -qo "$WINTUN_CACHE_DIR/wintun.zip" -d "$WINTUN_CACHE_DIR/extract"
  cp "$WINTUN_CACHE_DIR/extract/wintun/bin/amd64/wintun.dll" "$WINTUN_CACHE_DIR/wintun.dll"
  rm -rf "$WINTUN_CACHE_DIR/wintun.zip" "$WINTUN_CACHE_DIR/extract"
fi

rm -rf "$ROOT_DIR/dist"
mkdir -p "$ROOT_DIR/dist"

build_macos_target() {
  local target="$1"
  local label="$2"
  local dmg_arch="$3"

  echo "==> [3/5] 构建并封装macOS安装包 (${label} / ${target})"
  cargo build --offline --release --target "$target" -p xlink-cli
  (
    cd "$ROOT_DIR/crates/xlink-gui"
    npx --yes @tauri-apps/cli@^2.10.0 build --target "$target" --bundles app
  )

  local stage_dir="$ROOT_DIR/dist/_stage_${label}"
  local dmg_root="$ROOT_DIR/dist/_dmg_${label}"
  rm -rf "$stage_dir" "$dmg_root"
  mkdir -p "$stage_dir" "$dmg_root"

  cp -R "$ROOT_DIR/target/${target}/release/bundle/macos/Xlink.app" "$stage_dir/Xlink.app"
  cp "$ROOT_DIR/target/${target}/release/xlink" "$stage_dir/Xlink.app/Contents/MacOS/xlink"
  chmod 755 "$stage_dir/Xlink.app/Contents/MacOS/xlink" "$stage_dir/Xlink.app/Contents/MacOS/xlink-gui"
  codesign --force --deep --sign - "$stage_dir/Xlink.app"

  COPYFILE_DISABLE=1 tar -C "$stage_dir" -czf "$ROOT_DIR/dist/xlink-${label}.tar.gz" Xlink.app

  cp -R "$stage_dir/Xlink.app" "$dmg_root/Xlink.app"
  ln -s /Applications "$dmg_root/Applications"
  hdiutil create -volname "Xlink" -srcfolder "$dmg_root" -ov -format UDZO "$ROOT_DIR/dist/Xlink_${VER}_${dmg_arch}.dmg" >/dev/null
  rm -rf "$stage_dir" "$dmg_root"
}

build_macos_target "aarch64-apple-darwin" "macos-arm64" "aarch64"
build_macos_target "x86_64-apple-darwin" "macos-x64" "x64"

echo "==> [4/5] 交叉编译并封装Windows x64 NSIS安装程序与在线热更新便携包"
WIN_TARGET="x86_64-pc-windows-gnu"
cargo build --offline --release --target "$WIN_TARGET" -p xlink-cli
cp "$WINTUN_CACHE_DIR/wintun.dll" "$WIN_RES_DIR/wintun.dll"
cp "$ROOT_DIR/target/${WIN_TARGET}/release/xlink.exe" "$WIN_RES_DIR/xlink.exe"

(
  cd "$ROOT_DIR/crates/xlink-gui"
  npx --yes @tauri-apps/cli@^2.10.0 build --target "$WIN_TARGET" --bundles nsis --config tauri.windows.bundle.json
)

NSIS_EXE="$(find "$ROOT_DIR/target/${WIN_TARGET}/release/bundle/nsis" -maxdepth 1 -name "Xlink_${VER}_x64-setup.exe" | head -n 1)"
if [ -z "$NSIS_EXE" ] || [ ! -f "$NSIS_EXE" ]; then
  echo "未找到生成的Windows NSIS安装程序" >&2
  exit 1
fi
cp "$NSIS_EXE" "$ROOT_DIR/dist/Xlink_${VER}_x64-setup.exe"

WIN_PORTABLE_DIR="$ROOT_DIR/dist/_win_portable"
rm -rf "$WIN_PORTABLE_DIR"
mkdir -p "$WIN_PORTABLE_DIR"
cp "$ROOT_DIR/target/${WIN_TARGET}/release/xlink-gui.exe" "$WIN_PORTABLE_DIR/xlink-gui.exe"
cp "$WIN_RES_DIR/xlink.exe" "$WIN_PORTABLE_DIR/xlink.exe"
cp "$WIN_RES_DIR/wintun.dll" "$WIN_PORTABLE_DIR/wintun.dll"
if [ -f "$ROOT_DIR/target/${WIN_TARGET}/release/WebView2Loader.dll" ]; then
  cp "$ROOT_DIR/target/${WIN_TARGET}/release/WebView2Loader.dll" "$WIN_PORTABLE_DIR/WebView2Loader.dll"
fi
cp "$ROOT_DIR/xlink.example.toml" "$WIN_PORTABLE_DIR/xlink.example.toml"
cp "$ROOT_DIR/README.md" "$WIN_PORTABLE_DIR/README.md"

(
  cd "$WIN_PORTABLE_DIR"
  /usr/bin/zip -q -9 "$ROOT_DIR/dist/xlink-windows-x64-portable.zip" \
    xlink-gui.exe xlink.exe wintun.dll WebView2Loader.dll xlink.example.toml README.md
)
rm -rf "$WIN_PORTABLE_DIR"

echo "==> [5/5] 生成并校验SHA256SUMS.txt"
(
  cd "$ROOT_DIR/dist"
  rm -f SHA256SUMS.txt
  shasum -a 256 * | sed 's/  /  /' > SHA256SUMS.txt
  shasum -a 256 -c SHA256SUMS.txt
)

echo "==> 打包完成: $ROOT_DIR/dist"
ls -lh "$ROOT_DIR/dist"
