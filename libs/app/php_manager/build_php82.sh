#!/usr/bin/env bash
# Build a pinned PHP CLI/FPM pair into a private staging tree.
set -euo pipefail
umask 077

if [[ $# -lt 1 || $# -gt 2 || ! -d "$1" || $EUID == 0 ]]; then
    echo "Usage (unprivileged): bash build_php82.sh EXISTING_OUTPUT_DIRECTORY [pinned PHP version]" >&2
    exit 2
fi

version="${2:-8.2.37}"
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
if [[ ! "$version" =~ ^[1-9][0-9]?\.[0-9]{1,2}\.[0-9]{1,3}$ ]]; then
    echo "Invalid PHP version: $version" >&2
    exit 2
fi
read -r digest apcu_version apcu_digest prefix_name opcache_module < <(
    awk -F '\t' -v version="$version" '$1 == version { print $2, $3, $4, $6, $7 }' "$script_dir/build_profiles.tsv"
) || {
    echo "Unsupported pinned PHP source version: $version" >&2
    exit 2
}
series="${version%.*}"
if [[ ! "$digest" =~ ^[0-9a-f]{64}$ || ! "$apcu_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ || ! "$apcu_digest" =~ ^[0-9a-f]{64}$ ||
      ! "$prefix_name" =~ ^php-[0-9]+\.[0-9]+(\.[0-9]+)?$ ||
      ( "$prefix_name" != "php-$series" && "$prefix_name" != "php-$series."* ) ]]; then
    echo "Invalid pinned source profile for PHP $version" >&2
    exit 2
fi
opcache=()
prefix="/opt/phpsys/$prefix_name"
if [[ "$opcache_module" != - ]]; then
    if [[ ! "$opcache_module" =~ ^lib/php/extensions/no-debug-non-zts-[0-9]{8}/opcache\.so$ ]]; then
        echo "Invalid shared OPcache path for PHP $version" >&2
        exit 2
    fi
    opcache=(--enable-opcache)
fi
base_dir="$(realpath -- "$1")"
work_dir="$(mktemp -d -- "$base_dir/phpsys-${version}.XXXXXXXX")"
config="$prefix/etc"
extra=()
if [[ "${PHPSYS_PROFILE:-}" = apt82 ]]; then
    source "$script_dir/apt_profile.sh"
fi
archive="php-${version}.tar.xz"
printf 'Build workspace: %s\n' "$work_dir"
cd -- "$work_dir"
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --max-time 180 --output "$archive" "https://www.php.net/distributions/$archive"
printf '%s  %s\n' "$digest" "$archive" | sha256sum --check
tar --extract --xz --file "$archive" --no-same-owner --no-same-permissions
apcu_archive="apcu-${apcu_version}.tgz"
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --max-time 180 --output "$apcu_archive" "https://pecl.php.net/get/$apcu_archive"
printf '%s  %s\n' "$apcu_digest" "$apcu_archive" | sha256sum --check
mkdir -- "php-$version/ext/apcu"
tar --extract --gzip --file "$apcu_archive" --no-same-owner --no-same-permissions \
    --strip-components=1 --directory "php-$version/ext/apcu" "apcu-$apcu_version"
cd -- "php-$version"
./buildconf --force
./configure --prefix="$prefix" --with-config-file-path="$config" \
    --with-config-file-scan-dir="$config/conf.d" "${extra[@]}" \
    --enable-cli --enable-fpm --disable-cgi --disable-phpdbg \
    --with-fpm-systemd --with-openssl --with-curl --with-zlib --with-zip \
    --enable-mbstring --enable-intl "${opcache[@]}" --enable-apcu \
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

opcache_ini=()
if [[ "$opcache_module" != - ]]; then
    test -f "$runtime/$opcache_module"
    opcache_ini=(-d "zend_extension=$runtime/$opcache_module")
fi
"$runtime/bin/php" -n -r 'exit(extension_loaded("Zend OPcache") === ($argv[1] === "-") ? 0 : 1);' -- "$opcache_module"
"$runtime/bin/php" -n "${opcache_ini[@]}" -d apc.enable_cli=1 -r '
    exit(PHP_SAPI === "cli" && PHP_VERSION === $argv[1] && extension_loaded("Zend OPcache")
         && phpversion("apcu") === $argv[2] && apcu_store("smoke", 42) && apcu_fetch("smoke") === 42 ? 0 : 1);
' -- "$version" "$apcu_version" 2>"$work_dir/cli-startup.log"
if [[ -s "$work_dir/cli-startup.log" ]]; then
    cat -- "$work_dir/cli-startup.log" >&2
    exit 1
fi

"$runtime/sbin/php-fpm" -n -v | grep -F "PHP $version (fpm-fcgi)"
"$runtime/sbin/php-fpm" -n "${opcache_ini[@]}" -m > "$work_dir/fpm-modules.log" 2>"$work_dir/fpm-startup.log"
if [[ -s "$work_dir/fpm-startup.log" ]]; then
    cat -- "$work_dir/fpm-startup.log" >&2
    exit 1
fi
grep -ix apcu "$work_dir/fpm-modules.log"
awk '/^\[Zend Modules\]$/ { zend = 1; next } zend && /^Zend OPcache$/ { count++ } END { exit count != 1 }' \
    "$work_dir/fpm-modules.log"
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
if ! "$runtime/sbin/php-fpm" -n "${opcache_ini[@]}" -t -y "$smoke_config"; then
    if [[ -f "$work_dir/fpm-smoke.log" ]]; then
        cat -- "$work_dir/fpm-smoke.log" >&2
    fi
    exit 1
fi
echo "PHP $version FPM configuration test passed"

if command -v cgi-fcgi >/dev/null; then
    cat > "$work_dir/fpm-smoke.php" <<'PHP'
<?php
if (PHP_SAPI !== "fpm-fcgi" || !extension_loaded("Zend OPcache")
    || !apcu_store("smoke", 42) || apcu_fetch("smoke") !== 42) {
    http_response_code(500);
    exit;
}
echo PHP_VERSION, " APCu=", phpversion("apcu"), PHP_EOL;
PHP
    "$runtime/sbin/php-fpm" -n "${opcache_ini[@]}" -F -y "$smoke_config" > "$work_dir/fpm-console.log" 2>&1 &
    smoke_pid=$!
    finish_smoke() {
        kill "$smoke_pid" 2>/dev/null || true
        wait "$smoke_pid" 2>/dev/null || true
    }
    trap finish_smoke EXIT
    for attempt in {1..60}; do
        [[ ! -S "$work_dir/fpm-smoke.sock" ]] || break
        kill -0 "$smoke_pid"
        sleep 0.1
    done
    test -S "$work_dir/fpm-smoke.sock"
    REQUEST_METHOD=GET SCRIPT_FILENAME="$work_dir/fpm-smoke.php" SCRIPT_NAME=/fpm-smoke.php \
        cgi-fcgi -bind -connect "$work_dir/fpm-smoke.sock" | tr -d '\r' | grep -xF "$version APCu=$apcu_version"
    finish_smoke
    trap - EXIT
fi

if [[ "${PHPSYS_PROFILE:-}" = apt82 ]]; then
    verify_modules
fi
artifact="$work_dir/php-${version}-cli-fpm.tar.gz"
tar -czf "$artifact" -C "$stage" "${prefix#/}"
sha256sum "$artifact"
printf 'Artifact: %s\n' "$artifact"
