#!/usr/bin/env bash
# Builds EcclesiaMail.app and a compressed UDZO macOS disk image (.dmg) from a release build.
#
# Usage:
#   ./platforms/macos/build-dmg.sh --release 1 [--exe target/release/ecclesiamail] [--out-dir dist]
#                                  [--arch arm64|x86_64|universal] [--date YY-MM-DD]
#                                  [--sign-identity "Developer ID Application: ..."]
#                                  [--notary-profile "AC_PASSWORD"]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"

RELEASE=""
EXE_PATH="${ROOT_DIR}/target/release/ecclesiamail"
OUT_DIR="${ROOT_DIR}/dist"
ARCH="$(uname -m)"
DATE_STR="$(date +%y-%m-%d)"
SIGN_IDENTITY="${MACOS_SIGN_IDENTITY:-}"
NOTARY_PROFILE="${MACOS_NOTARY_PROFILE:-}"
MAX_BYTES=$((20 * 1024 * 1024))

while [[ $# -gt 0 ]]; do
    case "$1" in
        --release)        RELEASE="$2"; shift 2 ;;
        --exe)            EXE_PATH="$2"; shift 2 ;;
        --out-dir)        OUT_DIR="$2"; shift 2 ;;
        --arch)           ARCH="$2"; shift 2 ;;
        --date)           DATE_STR="$2"; shift 2 ;;
        --sign-identity)  SIGN_IDENTITY="$2"; shift 2 ;;
        --notary-profile) NOTARY_PROFILE="$2"; shift 2 ;;
        -h|--help)
            sed -n '2,8p' "$0"
            exit 0
            ;;
        *)
            echo "error: unknown argument '$1'" >&2
            exit 1
            ;;
    esac
done

if [[ -z "${RELEASE}" ]]; then
    echo "error: --release <N> is required (for example: --release 1)" >&2
    exit 1
fi

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "error: build-dmg.sh must run on macOS (requires sips, iconutil, plutil, and hdiutil)" >&2
    exit 1
fi

if [[ ! -x "${EXE_PATH}" ]]; then
    echo "error: executable not found or not executable: ${EXE_PATH}" >&2
    exit 1
fi

VERSION="$(awk '
    /^\[workspace\.package\][[:space:]]*$/ { in_pkg = 1; next }
    /^\[/ { in_pkg = 0 }
    in_pkg && /^[[:space:]]*version[[:space:]]*=[[:space:]]*"[0-9]+\.[0-9]+\.[0-9]+"/ {
        split($0, parts, "\"")
        print parts[2]
        exit
    }
' "${ROOT_DIR}/Cargo.toml")"
if [[ -z "${VERSION}" ]]; then
    echo "error: failed to parse [workspace.package].version from ${ROOT_DIR}/Cargo.toml" >&2
    exit 1
fi

ICON_1024="${SCRIPT_DIR}/ecclesiamail-1024.png"
ICON_512="${SCRIPT_DIR}/ecclesiamail-512.png"
if [[ ! -f "${ICON_1024}" ]]; then
    echo "error: missing master macOS icon: ${ICON_1024}" >&2
    exit 1
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/ecclesiamail-dmg.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT

STAGE_DIR="${WORK_DIR}/stage"
APP_BUNDLE="${STAGE_DIR}/EcclesiaMail.app"
CONTENTS_DIR="${APP_BUNDLE}/Contents"
MACOS_DIR="${CONTENTS_DIR}/MacOS"
RESOURCES_DIR="${CONTENTS_DIR}/Resources"
ICONSET_DIR="${WORK_DIR}/EcclesiaMail.iconset"

mkdir -p "${MACOS_DIR}" "${RESOURCES_DIR}" "${ICONSET_DIR}" "${OUT_DIR}"

# Generate multi-resolution EcclesiaMail.icns from the 1024px / 512px PNG masters.
make_icon_size() {
    local px="$1"
    local out_name="$2"
    local src="${ICON_1024}"
    if [[ "${px}" -le 512 && -f "${ICON_512}" ]]; then
        src="${ICON_512}"
    fi
    sips -z "${px}" "${px}" "${src}" --out "${ICONSET_DIR}/${out_name}" >/dev/null
}

make_icon_size 16   "icon_16x16.png"
make_icon_size 32   "icon_16x16@2x.png"
make_icon_size 32   "icon_32x32.png"
make_icon_size 64   "icon_32x32@2x.png"
make_icon_size 128  "icon_128x128.png"
make_icon_size 256  "icon_128x128@2x.png"
make_icon_size 256  "icon_256x256.png"
make_icon_size 512  "icon_256x256@2x.png"
make_icon_size 512  "icon_512x512.png"
cp "${ICON_1024}" "${ICONSET_DIR}/icon_512x512@2x.png"

iconutil -c icns "${ICONSET_DIR}" -o "${RESOURCES_DIR}/EcclesiaMail.icns"

# Populate bundle executable, optional CLI binary, and Info.plist.
cp "${EXE_PATH}" "${MACOS_DIR}/ecclesiamail"
chmod 0755 "${MACOS_DIR}/ecclesiamail"

CLI_CANDIDATE="$(dirname "${EXE_PATH}")/ecclesiamail-cli"
if [[ -x "${CLI_CANDIDATE}" ]]; then
    cp "${CLI_CANDIDATE}" "${MACOS_DIR}/ecclesiamail-cli"
    chmod 0755 "${MACOS_DIR}/ecclesiamail-cli"
fi

cp "${SCRIPT_DIR}/Info.plist" "${CONTENTS_DIR}/Info.plist"
/usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString ${VERSION}" "${CONTENTS_DIR}/Info.plist" 2>/dev/null \
    || /usr/libexec/PlistBuddy -c "Add :CFBundleShortVersionString string ${VERSION}" "${CONTENTS_DIR}/Info.plist"
/usr/libexec/PlistBuddy -c "Set :CFBundleVersion ${VERSION}.${RELEASE}" "${CONTENTS_DIR}/Info.plist" 2>/dev/null \
    || /usr/libexec/PlistBuddy -c "Add :CFBundleVersion string ${VERSION}.${RELEASE}" "${CONTENTS_DIR}/Info.plist"
STAMPED_VERSION="$(/usr/libexec/PlistBuddy -c "Print :CFBundleShortVersionString" "${CONTENTS_DIR}/Info.plist")"
if [[ "${STAMPED_VERSION}" != "${VERSION}" ]]; then
    echo "error: failed to stamp CFBundleShortVersionString=${VERSION} (got '${STAMPED_VERSION}')" >&2
    exit 1
fi
plutil -lint "${CONTENTS_DIR}/Info.plist" >/dev/null

printf 'APPL????' > "${CONTENTS_DIR}/PkgInfo"

# Code signing (Developer ID with hardened runtime if supplied; otherwise ad-hoc local signature).
if [[ -n "${SIGN_IDENTITY}" ]]; then
    codesign --force --deep --options runtime --timestamp --sign "${SIGN_IDENTITY}" "${APP_BUNDLE}"
    codesign --verify --deep --strict --verbose=2 "${APP_BUNDLE}"
else
    codesign --force --deep --sign - "${APP_BUNDLE}"
fi

ln -s /Applications "${STAGE_DIR}/Applications"

DMG_NAME="EcclesiaMail-v${DATE_STR}.${RELEASE}-v${VERSION}-macos-${ARCH}.dmg"
DMG_PATH="${OUT_DIR}/${DMG_NAME}"
rm -f "${DMG_PATH}"

hdiutil create \
    -volname "EcclesiaMail" \
    -srcfolder "${STAGE_DIR}" \
    -ov \
    -format UDZO \
    -imagekey zlib-level=9 \
    "${DMG_PATH}" >/dev/null

if [[ -n "${SIGN_IDENTITY}" ]]; then
    codesign --force --timestamp --sign "${SIGN_IDENTITY}" "${DMG_PATH}"
fi

if [[ -n "${NOTARY_PROFILE}" ]]; then
    xcrun notarytool submit "${DMG_PATH}" --keychain-profile "${NOTARY_PROFILE}" --wait
    xcrun stapler staple "${DMG_PATH}"
fi

DMG_BYTES="$(stat -f%z "${DMG_PATH}")"
DMG_MB="$(awk -v b="${DMG_BYTES}" 'BEGIN { printf "%.2f", b / 1048576 }')"
echo "Built DMG: ${DMG_NAME} (${DMG_MB} MB) -> ${DMG_PATH}"

if [[ "${DMG_BYTES}" -gt "${MAX_BYTES}" ]]; then
    echo "error: DMG size (${DMG_MB} MB) exceeds the 20.00 MB core installer budget" >&2
    exit 1
fi
