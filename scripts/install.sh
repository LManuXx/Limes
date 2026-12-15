#!/usr/bin/env sh
# LIMES deterministic installer (POSIX sh, fail-closed SHA-256 verification).
# Installs `limes` into ~/.limes/bin and `liblimes_cabi` into ~/.limes/lib.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/LManuXx/Limes/main/scripts/install.sh | sh
#   LIMES_VERSION=v0.1.0 sh scripts/install.sh
#   sh scripts/install.sh --dry-run
#   sh scripts/install.sh --local-dir ./target/release --prefix /tmp/limes-test

set -eu

REPO="${LIMES_REPO:-LManuXx/Limes}"
VERSION="${LIMES_VERSION:-latest}"
PREFIX="${LIMES_HOME:-$HOME/.limes}"
LOCAL_DIR=""
DRY_RUN=0

while [ $# -gt 0 ]; do
  case "$1" in
    --version)
      VERSION="$2"
      shift 2
      ;;
    --prefix)
      PREFIX="$2"
      shift 2
      ;;
    --local-dir)
      LOCAL_DIR="$2"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift 1
      ;;
    -h|--help)
      cat <<'EOF'
LIMES installer
Usage: install.sh [--version vX.Y.Z|latest] [--prefix ~/.limes] [--local-dir <dir>] [--dry-run]
EOF
      exit 0
      ;;
    *)
      printf "limes install: unknown argument '%s'\n" "$1" >&2
      exit 2
      ;;
  esac
done

detect_target() {
  os="$(uname -s)"
  arch="$(uname -m)"
  case "$os" in
    Linux)
      case "$arch" in
        x86_64|amd64) echo "x86_64-unknown-linux-gnu" ;;
        aarch64|arm64) echo "aarch64-unknown-linux-gnu" ;;
        *) printf "limes install: unsupported Linux arch '%s'\n" "$arch" >&2; exit 1 ;;
      esac
      ;;
    Darwin)
      case "$arch" in
        arm64|aarch64) echo "aarch64-apple-darwin" ;;
        x86_64) echo "x86_64-apple-darwin" ;;
        *) printf "limes install: unsupported macOS arch '%s'\n" "$arch" >&2; exit 1 ;;
      esac
      ;;
    *)
      printf "limes install: unsupported OS '%s' (use GitHub Releases for Windows)\n" "$os" >&2
      exit 1
      ;;
  esac
}

fetch_to_stdout() {
  url="$1"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO- "$url"
  else
    printf "limes install: curl or wget is required\n" >&2
    exit 1
  fi
}

fetch_to_file() {
  url="$1"
  out="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$url" -o "$out"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$out" "$url"
  else
    printf "limes install: curl or wget is required\n" >&2
    exit 1
  fi
}

verify_sha256() {
  file="$1"
  expected="$2"
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$file" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "$file" | awk '{print $1}')"
  else
    printf "limes install: sha256sum/shasum not found; refusing unverified binary\n" >&2
    exit 1
  fi
  if [ "$actual" != "$expected" ]; then
    printf "limes install: SHA-256 mismatch!\n  expected: %s\n  actual:   %s\n" "$expected" "$actual" >&2
    exit 1
  fi
}

BIN_DIR="$PREFIX/bin"
LIB_DIR="$PREFIX/lib"

if [ -n "$LOCAL_DIR" ]; then
  if [ ! -f "$LOCAL_DIR/limes" ]; then
    printf "limes install: '%s/limes' not found\n" "$LOCAL_DIR" >&2
    exit 1
  fi
  if [ "$DRY_RUN" -eq 1 ]; then
    printf "dry-run: would install '%s/limes' -> '%s/limes'\n" "$LOCAL_DIR" "$BIN_DIR"
    exit 0
  fi
  mkdir -p "$BIN_DIR" "$LIB_DIR"
  cp "$LOCAL_DIR/limes" "$BIN_DIR/limes"
  chmod 0755 "$BIN_DIR/limes"
  for lib in liblimes_cabi.so liblimes_cabi.dylib; do
    if [ -f "$LOCAL_DIR/$lib" ]; then
      cp "$LOCAL_DIR/$lib" "$LIB_DIR/$lib"
    fi
  done
  printf "Installed LIMES from '%s' into '%s'\n" "$LOCAL_DIR" "$PREFIX"
  "$BIN_DIR/limes" --version
  exit 0
fi

TARGET="$(detect_target)"

if [ "$DRY_RUN" -eq 1 ]; then
  printf "dry-run: repo=%s version=%s target=%s prefix=%s\n" "$REPO" "$VERSION" "$TARGET" "$PREFIX"
  exit 0
fi

if [ "$VERSION" = "latest" ]; then
  VERSION="$(fetch_to_stdout "https://api.github.com/repos/$REPO/releases/latest" | sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
  if [ -z "$VERSION" ]; then
    printf "limes install: failed to resolve latest release tag from GitHub (pass --version v0.1.0)\n" >&2
    exit 1
  fi
fi

ARCHIVE="limes-${VERSION}-${TARGET}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

printf "Downloading %s (%s)...\n" "$ARCHIVE" "$VERSION"
fetch_to_file "${BASE_URL}/${ARCHIVE}" "$TMP_DIR/$ARCHIVE"
fetch_to_file "${BASE_URL}/SHA256SUMS.txt" "$TMP_DIR/SHA256SUMS.txt"

EXPECTED_SHA="$(awk -v f="$ARCHIVE" '$2 == f || $2 == ("*" f) { print $1; exit }' "$TMP_DIR/SHA256SUMS.txt")"
if [ -z "$EXPECTED_SHA" ]; then
  printf "limes install: checksum entry for '%s' missing in SHA256SUMS.txt\n" "$ARCHIVE" >&2
  exit 1
fi

verify_sha256 "$TMP_DIR/$ARCHIVE" "$EXPECTED_SHA"
printf "SHA-256 verified (%s)\n" "$EXPECTED_SHA"

mkdir -p "$BIN_DIR" "$LIB_DIR"
tar -xzf "$TMP_DIR/$ARCHIVE" -C "$TMP_DIR"
cp "$TMP_DIR/limes" "$BIN_DIR/limes"
chmod 0755 "$BIN_DIR/limes"
for lib in liblimes_cabi.so liblimes_cabi.dylib; do
  if [ -f "$TMP_DIR/$lib" ]; then
    cp "$TMP_DIR/$lib" "$LIB_DIR/$lib"
  fi
done

"$BIN_DIR/limes" --version

printf "\nLIMES %s installed successfully!\n" "$VERSION"
printf "  CLI:     %s/limes\n" "$BIN_DIR"
printf "  C-ABI:   %s\n" "$LIB_DIR"
printf "\nAdd to your shell profile if not already on PATH:\n"
printf "  export PATH=\"%s:\$PATH\"\n" "$BIN_DIR"
printf "\nNext steps:\n"
printf "  limes hooks . --preset coding-safe\n"
printf "  limes doctor .\n"
printf "  limes wrap ~/.config/claude/claude_desktop_config.json --preset coding-safe --apply\n"
