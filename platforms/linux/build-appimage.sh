#!/usr/bin/env bash
# Builds a self-contained Linux AppImage for EcclesiaMail from a release binary.
#
# Usage:
#   ./platforms/linux/build-appimage.sh --release 1 [--exe target/release/ecclesiamail]
#                                       [--out-dir dist] [--arch x86_64|aarch64] [--date YY-MM-DD]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"

RELEASE=""
EXE_PATH="${ROOT_DIR}/target/release/ecclesiamail"
OUT_DIR="${ROOT_DIR}/dist"
ARCH="$(uname -m)"
DATE_STR="$(date +%y-%m-%d)"
MAX_BYTES=$((20 * 1024 * 1024))

while [[ $# -gt 0 ]]; do
    case "$1" in
        --release) RELEASE="$2"; shift 2 ;;
        --exe)     EXE_PATH="$2"; shift 2 ;;
        --out-dir) OUT_DIR="$2"; shift 2 ;;
        --arch)    ARCH="$2"; shift 2 ;;
        --date)    DATE_STR="$2"; shift 2 ;;
        -h|--help)
            sed -n '2,6p' "$0"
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

if [[ ! -x "${EXE_PATH}" ]]; then
    echo "error: executable not found or not executable: ${EXE_PATH}" >&2
    exit 1
fi

if ! command -v appimagetool >/dev/null 2>&1; then
    echo "error: appimagetool not found in PATH (install AppImageKit appimagetool)" >&2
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

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/ecclesiamail-appimage.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT

APPDIR="${WORK_DIR}/EcclesiaMail.AppDir"
mkdir -p \
    "${APPDIR}/usr/bin" \
    "${APPDIR}/usr/share/applications" \
    "${APPDIR}/usr/share/metainfo" \
    "${APPDIR}/usr/share/icons/hicolor/256x256/apps" \
    "${APPDIR}/usr/share/icons/hicolor/512x512/apps" \
    "${APPDIR}/usr/share/icons/hicolor/scalable/apps" \
    "${OUT_DIR}"

install -m 0755 "${EXE_PATH}" "${APPDIR}/usr/bin/ecclesiamail"

CLI_CANDIDATE="$(dirname "${EXE_PATH}")/ecclesiamail-cli"
if [[ -x "${CLI_CANDIDATE}" ]]; then
    install -m 0755 "${CLI_CANDIDATE}" "${APPDIR}/usr/bin/ecclesiamail-cli"
fi

install -m 0644 "${SCRIPT_DIR}/com.ecclesiamail.app.desktop" \
    "${APPDIR}/usr/share/applications/com.ecclesiamail.app.desktop"
install -m 0644 "${SCRIPT_DIR}/com.ecclesiamail.app.metainfo.xml" \
    "${APPDIR}/usr/share/metainfo/com.ecclesiamail.app.metainfo.xml"
install -m 0644 "${SCRIPT_DIR}/ecclesiamail-256.png" \
    "${APPDIR}/usr/share/icons/hicolor/256x256/apps/com.ecclesiamail.app.png"
install -m 0644 "${SCRIPT_DIR}/ecclesiamail-512.png" \
    "${APPDIR}/usr/share/icons/hicolor/512x512/apps/com.ecclesiamail.app.png"
install -m 0644 "${SCRIPT_DIR}/ecclesiamail.svg" \
    "${APPDIR}/usr/share/icons/hicolor/scalable/apps/com.ecclesiamail.app.svg"

cp "${SCRIPT_DIR}/com.ecclesiamail.app.desktop" "${APPDIR}/com.ecclesiamail.app.desktop"
cp "${SCRIPT_DIR}/ecclesiamail-256.png" "${APPDIR}/com.ecclesiamail.app.png"
ln -sf "com.ecclesiamail.app.png" "${APPDIR}/.DirIcon"

cat > "${APPDIR}/AppRun" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
HERE="$(dirname "$(readlink -f "$0")")"
export PATH="${HERE}/usr/bin:${PATH}"
exec "${HERE}/usr/bin/ecclesiamail" "$@"
EOF
chmod 0755 "${APPDIR}/AppRun"

if command -v desktop-file-validate >/dev/null 2>&1; then
    desktop-file-validate "${APPDIR}/usr/share/applications/com.ecclesiamail.app.desktop"
fi
if command -v appstreamcli >/dev/null 2>&1; then
    appstreamcli validate --no-net "${APPDIR}/usr/share/metainfo/com.ecclesiamail.app.metainfo.xml"
fi

OUT_NAME="EcclesiaMail-v${DATE_STR}.${RELEASE}-v${VERSION}-linux-${ARCH}.AppImage"
OUT_PATH="${OUT_DIR}/${OUT_NAME}"
rm -f "${OUT_PATH}"

ARCH="${ARCH}" appimagetool --no-appstream "${APPDIR}" "${OUT_PATH}"
chmod 0755 "${OUT_PATH}"

IMG_BYTES="$(stat -c%s "${OUT_PATH}")"
IMG_MB="$(awk -v b="${IMG_BYTES}" 'BEGIN { printf "%.2f", b / 1048576 }')"
echo "Built AppImage: ${OUT_NAME} (${IMG_MB} MB) -> ${OUT_PATH}"

if [[ "${IMG_BYTES}" -gt "${MAX_BYTES}" ]]; then
    echo "error: AppImage size (${IMG_MB} MB) exceeds the 20.00 MB core installer budget" >&2
    exit 1
fi
