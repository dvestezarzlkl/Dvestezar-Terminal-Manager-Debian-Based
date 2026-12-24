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
read -r digest apcu_version apcu_digest < <(
    awk -F '\t' -v version="$version" '$1 == version { print $2, $3, $4 }' "$script_dir/build_profiles.tsv"
) || {
    echo "Unsupported pinned PHP source version: $version" >&2
    exit 2
}
if [[ ! "$digest" =~ ^[0-9a-f]{64}$ || ! "$apcu_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ || ! "$apcu_digest" =~ ^[0-9a-f]{64}$ ]]; then
    echo "Invalid pinned source profile for PHP $version" >&2
    exit 2
fi
opcache=()
prefix="/opt/phpsys/php-${version}"
if [[ "$version" == 8.2.* ]]; then
    opcache=(--enable-opcache)
    # Existing ISPConfig registrations, extension_dir and php.ini use this ABI prefix.
    # Keep it stable for the entire 8.2 line, including the upgrade test baseline.
    prefix="/opt/phpsys/php-8.2.37"
fi
config="$prefix/etc"
extra=()
if [[ "${PHPSYS_PROFILE:-}" = apt82 ]]; then
    source "$script_dir/apt_profile.sh"
fi
base_dir="$(realpath -- "$1")"
work_dir="$(mktemp -d -- "$base_dir/phpsys-${version}.XXXXXXXX")"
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

"$runtime/bin/php" -n -r 'exit(PHP_SAPI === "cli" && PHP_VERSION === $argv[1] ? 0 : 1);' -- "$version"
"$runtime/bin/php" -n -d apc.enable_cli=1 -r 'exit(apcu_store("smoke", 42) && apcu_fetch("smoke") === 42 ? 0 : 1);'
"$runtime/sbin/php-fpm" -n -v | grep -F "PHP $version (fpm-fcgi)"
"$runtime/sbin/php-fpm" -n -m | grep -ix apcu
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

if [[ "${PHPSYS_PROFILE:-}" = apt82 ]]; then
    verify_modules
fi
artifact="$work_dir/php-${version}-cli-fpm.tar.gz"
tar -czf "$artifact" -C "$stage" "${prefix#/}"
sha256sum "$artifact"
printf 'Artifact: %s\n' "$artifact"
