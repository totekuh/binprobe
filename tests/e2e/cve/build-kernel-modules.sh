#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
DOCKERFILE="${SCRIPT_DIR}/Dockerfile.kernel-build"

build_module() {
    local name="$1"
    local kernel_tag="$2"
    local module_path="$3"
    local config_extras="$4"
    local output_dir="$5"
    local ko_name="$6"

    echo "=== Building ${ko_name} from kernel ${kernel_tag} ==="
    echo "    module path: ${module_path}"
    echo "    config extras: ${config_extras}"

    local tmpdir
    tmpdir=$(mktemp -d)
    trap "rm -rf ${tmpdir}" RETURN

    DOCKER_BUILDKIT=1 docker build \
        --file "${DOCKERFILE}" \
        --build-arg "KERNEL_TAG=${kernel_tag}" \
        --build-arg "MODULE_PATH=${module_path}" \
        --build-arg "CONFIG_EXTRAS=${config_extras}" \
        --target export \
        --output "type=local,dest=${tmpdir}" \
        "${SCRIPT_DIR}"

    local ko_path="${tmpdir}/${ko_name}"
    if [ ! -f "${ko_path}" ]; then
        echo "ERROR: ${ko_name} not found in build output" >&2
        ls -la "${tmpdir}" >&2
        return 1
    fi

    cp "${ko_path}" "${output_dir}/${ko_name}"
    echo "    output: ${output_dir}/${ko_name}"

    echo "    validating..."
    file "${output_dir}/${ko_name}"
    if readelf -S "${output_dir}/${ko_name}" | grep -q '\.debug_info'; then
        echo "    DWARF: present"
    else
        echo "    ERROR: no .debug_info section" >&2
        return 1
    fi
    echo ""
}

echo "Building kernel modules with CONFIG_DEBUG_INFO=y"
echo ""

# mwifiex.ko — kernel v5.5 (CVE-2020-12653, CVE-2020-12654)
build_module \
    "mwifiex" \
    "v5.5" \
    "drivers/net/wireless/marvell/mwifiex" \
    "module:CONFIG_CFG80211 module:CONFIG_MWIFIEX module:CONFIG_MWIFIEX_SDIO" \
    "${SCRIPT_DIR}/CVE-2020-12653" \
    "mwifiex.ko"

# Copy to CVE-2020-12654 (same binary)
cp "${SCRIPT_DIR}/CVE-2020-12653/mwifiex.ko" "${SCRIPT_DIR}/CVE-2020-12654/mwifiex.ko"
echo "Copied mwifiex.ko to CVE-2020-12654/"

# bluetooth.ko — kernel v5.7 (CVE-2020-24490)
build_module \
    "bluetooth" \
    "v5.7" \
    "net/bluetooth" \
    "module:CONFIG_BT enable:CONFIG_BT_BREDR enable:CONFIG_BT_LE enable:CONFIG_CRYPTO" \
    "${SCRIPT_DIR}/CVE-2020-24490" \
    "bluetooth.ko"

echo "=== All modules built ==="
echo ""
echo "Next steps:"
echo "  1. ghidra-decomp --combined --pcode --alloc-map --struct-map -o /tmp/mwifiex-debug ${SCRIPT_DIR}/CVE-2020-12653/mwifiex.ko"
echo "  2. ghidra-decomp --combined --pcode --alloc-map --struct-map -o /tmp/bluetooth-debug ${SCRIPT_DIR}/CVE-2020-24490/bluetooth.ko"
echo "  3. Inspect struct_map.json for mwifiex_private and hci_dev"
echo "  4. make e2e (with BINPROBE_CVE=1)"
