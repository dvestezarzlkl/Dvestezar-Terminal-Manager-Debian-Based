#!/usr/bin/env bash
# Build shared modules from upstream sources for a specific verified managed CLI/FPM pair.
set -euo pipefail
umask 077
if [[ $EUID == 0 || $# != 3 || ! -d "$1" || ! -f "$2" ]]; then
    echo "Usage (unprivileged): bash build_modules.sh OUTPUT_DIRECTORY VERIFIED_PHP_TAR_GZ PHP_VERSION" >&2
    exit 2
fi
project="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
dest="$(realpath "$1")"
archive="$(realpath "$2")"
work="$(mktemp -d "$dest/php-modules.XXXXXXXX")"
cd "$work"
version="$3"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
read -r php_hash prefix opcache < <(awk -F '\t' -v v="$version" '$1==v {print $2,$6,$7}' "$project/build_profiles.tsv")
[[ $php_hash =~ ^[0-9a-f]{64}$ && $prefix =~ ^php-[0-9.]+$ ]]
ubuntu="$(. /etc/os-release && printf '%s' "$VERSION_ID")"
[[ "$(uname -m)" == x86_64 && "$ubuntu" =~ ^(20|22|24)\.04$ ]]
tar -xzf "$archive" --no-same-owner
runtime="$work/opt/phpsys/$prefix"
php="$runtime/bin/php"
[[ "$("$php" -n -r 'echo PHP_VERSION;')" == "$version" ]]
api="$("$php" -n -i | awk '$1=="PHP" && $2=="API" && $3=="=>" {print $4}')"
[[ "$api" =~ ^[0-9]{8}$ ]]
[[ "$("$runtime/bin/php-config" --extension-dir)" == */no-debug-non-zts-"$api" ]]
# Relocate the two build tools in the disposable SDK, leaving the published runtime intact.
for tool in phpize php-config; do
    sed -i "s|^prefix=.*|prefix='$runtime'|" "$runtime/bin/$tool"
done
test "$("$runtime/bin/php-config" --include-dir)" = "$runtime/include/php"
mkdir -p modules
fetch() {
    curl -fsSL --retry 3 --proto '=https' --proto-redir '=https' --max-time 180 "$1" -o "$2"
    printf '%s  %s\n' "$3" "$2" | sha256sum --check
}
fetch "https://www.php.net/distributions/php-$version.tar.xz" php.tar.xz "$php_hash"
tar -xf php.tar.xz --no-same-owner
python3 "$project/module_sources.py" "$version" > sources
while read -r name module_version digest url folder; do
    package="$name-$module_version"
    fetch "$url" "$package.tgz" "$digest"
    tar -xzf "$package.tgz" --no-same-owner "$folder"
    # PHP 8.4+ still ships IMAP tests after moving its implementation to PECL.
    if [[ "$name" == imap && -d "php-$version/ext/imap/tests" ]]; then
        test "$(ls -A "php-$version/ext/imap")" = tests
        mv "php-$version/ext/imap" "$work/upstream-imap-tests"
    fi
    test ! -e "php-$version/ext/$name"
    mv "$folder" "php-$version/ext/$name"
done < sources
failures=()
compile_one() (
    name="$1"
    shift
    cd "php-$version/ext/$name" || exit 1
    echo "Compiling $name for PHP $version API $api on Ubuntu $ubuntu"
    if ! { "$runtime/bin/phpize" && ./configure --with-php-config="$runtime/bin/php-config" "$@" &&
            make -j3 && install -m 0644 "modules/$name.so" "$work/modules/"; } >"$work/$name.log" 2>&1; then
        tail -n 40 "$work/$name.log" >&2
        exit 1
    fi
)
build() {
    compile_one "$@" || failures+=("$1")
}
build bcmath --enable-bcmath
build bz2 --with-bz2
build gd --enable-gd --with-external-gd
build imap --with-imap=/usr --with-kerberos --with-imap-ssl
build ldap --with-ldap --with-libdir=lib/x86_64-linux-gnu
build pgsql --with-pgsql
build pdo_pgsql --with-pdo-pgsql
build readline --with-libedit
build soap --enable-soap
build tidy --with-tidy
build xsl --with-xsl
build igbinary --enable-igbinary
build imagick --with-imagick
build memcache --enable-memcache
build redis --enable-redis --disable-redis-igbinary
# PHP 8.6 retired the XtOffsetOf alias. XMLRPC uses it to address its zend_object.
if ! grep -Eq 'define[[:space:]]+XtOffsetOf' "$runtime/include/php/Zend/zend_portability.h" &&
        ! grep -RqE 'define[[:space:]]+XtOffsetOf' "$runtime/include/php"; then
    CFLAGS="-O2 -DXtOffsetOf=offsetof" build xmlrpc --with-xmlrpc
else
    build xmlrpc --with-xmlrpc
fi
build xdebug --enable-xdebug
if (( ${#failures[@]} )); then
    echo "Failed modules: ${failures[*]}" >&2
    exit 1
fi

args=(-n)
if [[ "$opcache" != - ]]; then
    [[ "$opcache" == "lib/php/extensions/no-debug-non-zts-$api/opcache.so" ]]
    args+=(-d "zend_extension=$runtime/$opcache")
fi
names=()
for mod in modules/*.so; do
    flag=extension
    if [[ "$mod" == modules/xdebug.so ]]; then flag=zend_extension; fi
    args+=(-d "$flag=$work/$mod")
    names+=("$(basename "$mod" .so)")
done
test "${#names[@]}" -eq 17
for bin in "$php" "$runtime/sbin/php-fpm"; do
    "$bin" "${args[@]}" -m > output 2> error || { cat output error; exit 1; }
    if [[ -s error ]]; then cat error; exit 1; fi
    grep -ixq 'Zend OPcache' output
    for name in "${names[@]}"; do grep -ixq "$name" output || { cat output; exit 1; }; done
done
"$php" "${args[@]}" -r '
  foreach (file("sources", FILE_IGNORE_NEW_LINES) as $line) {
    [$name, $expected] = explode("\t", $line);
    if (phpversion($name) !== $expected) {
      fwrite(STDERR, "$name expected $expected got ".phpversion($name).PHP_EOL);
      exit(1);
    }
  }
  $i = new Imagick(); $i->newImage(1,1,"white");
  if (!$i->getImageWidth() || !in_array("Xdebug",get_loaded_extensions(true),true)) exit(1);
  echo PHP_VERSION, " Imagick ",phpversion("imagick")," Xdebug ",phpversion("xdebug"),PHP_EOL;'
output="$dest/php-$version-ubuntu$ubuntu-x86_64-modules.tar.gz"
tar --sort=name --owner=0 --group=0 -czf "$output" modules
sha256sum "$output"
