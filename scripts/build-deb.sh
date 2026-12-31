#!/usr/bin/env bash
set -euo pipefail
umask 022

cd "$(dirname "$0")/.."

VERSION="${1:-0.1.3-1}"
ARCH="${2:-arm64}"
PKG="fs-admin"
OUT_DEB="dist/${PKG}_${VERSION}_${ARCH}.deb"

mkdir -p dist
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

echo "Building ${PKG} ${VERSION} (${ARCH})..."
CGO_ENABLED=0 GOOS=linux GOARCH="${ARCH}" go build -trimpath -ldflags="-s -w" -o "${STAGE}/usr/local/bin/${PKG}" .
chmod 0755 "${STAGE}/usr/local/bin/${PKG}"

install -D -m 0644 deploy/fs-admin.service "${STAGE}/lib/systemd/system/fs-admin.service"
install -D -m 0600 deploy/fs-admin.default "${STAGE}/etc/default/fs-admin"

mkdir -p "${STAGE}/DEBIAN"
chmod 0755 "${STAGE}" "${STAGE}/DEBIAN"
INSTALLED_KB="$(du -sk "${STAGE}/usr" "${STAGE}/lib" "${STAGE}/etc" | awk '{s+=$1} END {print s}')"

cat > "${STAGE}/DEBIAN/control" <<EOF
Package: ${PKG}
Version: ${VERSION}
Architecture: ${ARCH}
Maintainer: rasygreen
Section: net
Priority: optional
Depends: systemd
Recommends: freeswitch-minimal
Installed-Size: ${INSTALLED_KB}
Description: FreeSWITCH LAN IPv4 Web Admin Panel
 Lightweight single-binary Go web administration UI for FreeSWITCH.
 Listens strictly on private RFC1918 IPv4 addresses by default.
EOF

cat > "${STAGE}/DEBIAN/conffiles" <<EOF
/etc/default/fs-admin
EOF
chmod 0644 "${STAGE}/DEBIAN/control" "${STAGE}/DEBIAN/conffiles"

cat > "${STAGE}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "configure" ]; then
    CONF=/etc/default/fs-admin
    if [ -f "$CONF" ]; then
        chown root:root "$CONF" || true
        chmod 0600 "$CONF" || true
        if ! grep -qE '^FS_ADMIN_TOKEN=.+' "$CONF"; then
            RAND_TOKEN="$(LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 24 || true)"
            if [ -n "$RAND_TOKEN" ]; then
                if grep -qE '^#?[[:space:]]*FS_ADMIN_TOKEN=' "$CONF"; then
                    sed -i "s|^#*[[:space:]]*FS_ADMIN_TOKEN=.*|FS_ADMIN_TOKEN=${RAND_TOKEN}|" "$CONF"
                else
                    printf '\nFS_ADMIN_TOKEN=%s\n' "$RAND_TOKEN" >> "$CONF"
                fi
                echo "fs-admin: generated initial admin password in $CONF"
                echo "fs-admin: inspect with: sudo grep ^FS_ADMIN_TOKEN= $CONF"
            fi
        fi
    fi
    if [ -d /run/systemd/system ]; then
        systemctl daemon-reload || true
        systemctl enable fs-admin.service || true
        systemctl restart fs-admin.service || true
    fi
fi
exit 0
EOF
chmod 0755 "${STAGE}/DEBIAN/postinst"

cat > "${STAGE}/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "remove" ] || [ "$1" = "deconfigure" ]; then
    if [ -d /run/systemd/system ]; then
        systemctl stop fs-admin.service || true
        systemctl disable fs-admin.service || true
    fi
fi
exit 0
EOF
chmod 0755 "${STAGE}/DEBIAN/prerm"

cat > "${STAGE}/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
fi
exit 0
EOF
chmod 0755 "${STAGE}/DEBIAN/postrm"

dpkg-deb --root-owner-group --build "${STAGE}" "${OUT_DEB}"

echo "=== Package Info ==="
dpkg-deb -I "${OUT_DEB}"
echo "=== Package Contents ==="
dpkg-deb -c "${OUT_DEB}"
echo "=== Checksum ==="
sha256sum "${OUT_DEB}"
