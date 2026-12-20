#!/usr/bin/env bash
# Build the pinned PHP 8.2 CLI/FPM pair into a private staging tree.
set -euo pipefail
umask 077

if [[ $# != 1 || ! -d "$1" || $EUID == 0 ]]; then
    echo "Usage (unprivileged): bash build_php82.sh EXISTING_OUTPUT_DIRECTORY" >&2
    exit 2
fi

version=8.2.37
digest=aa378de49f461ec66f17e9f6ed6df755452744680fad67275df60e70b40c4263
prefix="/opt/phpsys/php-${version}"
base_dir="$(realpath -- "$1")"
work_dir="$(mktemp -d -- "$base_dir/phpsys-${version}.XXXXXXXX")"
archive="php-${version}.tar.xz"
printf 'Build workspace: %s\n' "$work_dir"
cd -- "$work_dir"
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --max-time 180 --output "$archive" "https://www.php.net/distributions/$archive"
printf '%s  %s\n' "$digest" "$archive" | sha256sum --check
tar --extract --xz --file "$archive" --no-same-owner --no-same-permissions
cd -- "php-$version"
./configure --prefix="$prefix" --with-config-file-path="$prefix/etc" \
    --with-config-file-scan-dir="$prefix/etc/conf.d" \
    --enable-cli --enable-fpm --disable-cgi --disable-phpdbg \
    --with-fpm-systemd --with-openssl --with-curl --with-zlib --with-zip \
    --enable-mbstring --enable-intl --enable-opcache \
    --with-mysqli=mysqlnd --with-pdo-mysql=mysqlnd
jobs="$(nproc)"
if (( jobs > 4 )); then
    jobs=4
fi
make -j"$jobs"
stage="$work_dir/stage"
make install INSTALL_ROOT="$stage"
runtime="$stage$prefix"
mkdir -p "$runtime/etc/conf.d" "$runtime/etc/php-fpm.d"
cp -- php.ini-production "$runtime/etc/php.ini"

"$runtime/bin/php" -n -r 'exit(PHP_SAPI === "cli" && PHP_VERSION === "8.2.37" ? 0 : 1);'
"$runtime/sbin/php-fpm" -n -v | grep -F 'PHP 8.2.37 (fpm-fcgi)'
smoke_config="$work_dir/fpm-smoke.conf"
cat > "$smoke_config" <<EOF
[global]
error_log = $work_dir/fpm-smoke.log
[smoke]
user = nobody
listen = $work_dir/fpm-smoke.sock
pm = static
pm.max_children = 1
EOF
if ! "$runtime/sbin/php-fpm" -n -t -y "$smoke_config"; then
    if [[ -f "$work_dir/fpm-smoke.log" ]]; then
        cat -- "$work_dir/fpm-smoke.log" >&2
    fi
    exit 1
fi
echo "PHP $version FPM configuration test passed"

artifact="$work_dir/php-${version}-cli-fpm.tar.gz"
tar -czf "$artifact" -C "$stage" "opt/phpsys/php-$version"
sha256sum "$artifact"
printf 'Artifact: %s\n' "$artifact"
