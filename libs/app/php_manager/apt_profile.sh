# Sourced only for the separate 8.2 transition artifact. Optional extensions
# stay shared so the machine's CLI and pool configuration can differ.
[[ "$version" = 8.2.37 ]] || exit 2
# Ubuntu packages c-client in /usr/lib while LDAP uses the multiarch libdir.
mkdir -p "$work_dir/imap/lib"
ln -s /usr/include "$work_dir/imap/include"
ln -s /usr/lib "$work_dir/imap/lib/x86_64-linux-gnu"
extra=(
    --with-libdir=lib/x86_64-linux-gnu --with-external-pcre
    --enable-bcmath=shared --with-bz2=shared --enable-calendar=shared
    --enable-exif=shared --with-ffi=shared --enable-ftp=shared
    --enable-gd=shared --with-external-gd --with-gettext=shared
    --with-imap=shared,"$work_dir/imap" --with-imap-ssl --with-kerberos
    --with-ldap=shared --enable-pcntl=shared --with-pdo-pgsql=shared
    --with-pgsql=shared --with-pspell=shared --with-readline=shared
    --enable-shmop=shared --enable-soap=shared --enable-sockets=shared
    --with-sodium=shared --enable-sysvmsg=shared --enable-sysvsem=shared
    --enable-sysvshm=shared --with-tidy=shared --with-xsl=shared
)
config=/opt/phpsys/apt82/current/cli
verify_modules() {
    local module
    local -a args=(-n)
    for module in bcmath bz2 calendar exif ffi ftp gd gettext imap ldap pcntl \
        pdo_pgsql pgsql pspell readline shmop soap sockets sodium sysvmsg sysvsem sysvshm tidy xsl; do
        args+=(-d "extension=$runtime/lib/php/extensions/no-debug-non-zts-20220829/$module.so")
    done
    "$runtime/bin/php" "${args[@]}" -r '
        foreach (array_slice($argv, 1) as $name) {
            if (!extension_loaded($name)) {fwrite(STDERR, "Missing $name\n"); exit(1);}
        }
    ' -- bcmath bz2 calendar exif ffi ftp gd gettext imap ldap pcntl pdo_pgsql pgsql \
        pspell readline shmop soap sockets sodium sysvmsg sysvsem sysvshm tidy xsl
}
