#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "$0")/../.." && pwd)
binary=$(realpath "${1:-$repo_root/target/release/netsentinel}")
output_dir=$(realpath -m "${2:-$repo_root/dist}")
version=$(python3 -c 'import sys, tomllib; print(tomllib.load(open(sys.argv[1], "rb"))["package"]["version"])' "$repo_root/Cargo.toml")

if [[ ! -x "$binary" ]] || ! LC_ALL=C readelf -h "$binary" | grep -F 'Advanced Micro Devices X86-64' >/dev/null; then
    echo "Expected an executable Linux x86-64 binary: $binary" >&2
    exit 1
fi

abi_report=$(LC_ALL=C readelf --version-info "$binary")
# Only numeric GLIBC symbol versions are permitted on the Ubuntu 24.04 base.
glibc_versions=$(awk '
    /Version needs section/ { imports = 1 }
    imports && /Name: GLIBC_/ {
        sub(/^.*Name: GLIBC_/, "")
        print $1
    }
' <<< "$abi_report" | sort -uV)
if [[ -z "$glibc_versions" ]]; then
    echo "Could not determine the required glibc ABI: $binary" >&2
    exit 1
fi
while IFS= read -r glibc_version; do
    if [[ ! "$glibc_version" =~ ^[0-9]+(\.[0-9]+)+$ ]] || dpkg --compare-versions "$glibc_version" gt 2.39; then
        echo "Unsupported glibc symbol GLIBC_$glibc_version. Build with Ubuntu 24.04 (glibc 2.39)." >&2
        exit 1
    fi
done <<< "$glibc_versions"

mkdir -p "$output_dir"
stage=$(mktemp -d)
trap 'rm -rf -- "$stage" "${output_stage:-}"' EXIT
output_stage=$(mktemp -d "$output_dir/.netsentinel.XXXXXX")
package="$stage/package"

install -Dm755 "$binary" "$package/usr/bin/netsentinel"
strip --strip-unneeded "$package/usr/bin/netsentinel"
install -Dm644 "$repo_root/packaging/linux/netsentinel.desktop" "$package/usr/share/applications/netsentinel.desktop"
install -Dm644 "$repo_root/assets/netSentinel-logo.png" "$package/usr/share/pixmaps/netsentinel.png"
install -Dm644 "$repo_root/LICENSE" "$package/usr/share/doc/netsentinel/copyright"

mkdir -p "$stage/debian" "$package/DEBIAN"
cat > "$stage/debian/control" <<'CONTROL'
Source: netsentinel
Section: net
Priority: optional
Maintainer: Daniel Mira Restrepo

Package: netsentinel
Architecture: amd64
Description: Desktop network inventory and security auditing
CONTROL
depends=$(cd "$stage" && dpkg-shlibdeps -O -e"$package/usr/bin/netsentinel")
depends=${depends#shlibs:Depends=}

cat > "$package/DEBIAN/control" <<CONTROL
Package: netsentinel
Version: $version
Section: net
Priority: optional
Architecture: amd64
Maintainer: Daniel Mira Restrepo
Depends: $depends, libegl1, libwayland-client0, libx11-6, libxcursor1, libxi6, libxrandr2, libxkbcommon0, libxkbcommon-x11-0, xdg-desktop-portal, xdg-desktop-portal-gtk
Recommends: libvulkan1
Description: Desktop network inventory and security auditing
 Includes local scan history and CSV and JSON export.
CONTROL

artifact="netsentinel_${version}_amd64.deb"
dpkg-deb --threads-max=2 --root-owner-group --build "$package" "$output_stage/$artifact"
(cd "$output_stage" && sha256sum "$artifact" > "$artifact.sha256")
mv -- "$output_stage/$artifact" "$output_stage/$artifact.sha256" "$output_dir/"
