# PHP Manager – read-only bootstrap

Project: Redmine #3550, first analysis #3551, inventory #3552.

This phase is a **read-only inventory**. CLI and CGI binaries with verified
distribution/Surý package origin are inspected for version/modules/ini;
verified FPM binaries are queried for version only. `/opt/phpsys` builds are
recognized as metadata but remain unverified and are never executed in this
phase. FPM service units and pool files are listed as separate observations.
No package management, php.ini writes, FPM/service control, ISPConfig DB/API
access or configuration synchronization is implemented.

Usage:

```bash
python3 php_mng.py
python3 php_mng.py --json
python3 -m unittest tests/test_php_manager_discovery.py
python3 php_mng.py --plan 8.5 --enable imagick --enable media_mpeg
python3 php_mng.py --export 8.5 --yaml
```

The committed `templates/php-runtime.yaml` is a versioned capability
template, not an installation script. It targets Ubuntu 24.04 on x86_64 and
keeps PHP 7.4 as explicit legacy while cataloging 8.2–8.6 as supported. The
8.5 and 8.6 profiles intentionally resolve to the same capability set:
Redis/Memcached are client extensions with local-or-remote services, Xdebug is
development-only and opt-in, Imagick requires ImageMagick ABI verification,
and MPEG transcode requires the separate `ffmpeg` and `ffprobe` tools.

`--plan` produces `phpsys-plan/v1` review data only. It reports the selected
runtime's observed ABI and typed dependency states; it never emits apt,
shell, SQL or service commands. `--export` produces
`phpsys-ispconfig-export/v1` only after confirmed ISPConfig, an active
version-matching FPM unit and a sanitized pool socket are observed. An
authorized count-only provider may add `server_php_id` and `web_count`; in its
absence the export says `not_collected` and never infers zero.

The discovery intentionally keeps CLI/CGI/FPM, services, pools and ownership
separate. PHP CLI modules cannot be assumed to equal PHP-FPM modules,
configured FPM pools or ISPConfig web assignments. Every path found through
`PATH` or a search directory is metadata-only until it has explicit installed
package origin evidence. Unverified candidates are never executed. Installed
dpkg ownership proves that a package is installed, not which repository
provided it; an origin is classified as distribution or Surý only when the
installed evidence contains an explicit marker. Otherwise the candidate stays
`unknown`.

Managed builds use a bounded manifest named `build.json` or
`phpsys-build.json` in the build directory. The bounded metadata must contain
`schema: phpsys-build/v1`, a `build_id`, a full `php_version` and a relative
`binary` path that resolves to the discovered executable. A build below
`/opt/phpsys` without this evidence remains `unknown`; even with it, the
candidate remains metadata-only until a separate verifier proves the binary
hash and root-owned, non-writable manifest/build path. A manifest hash is not
trusted merely because it was read from the managed tree.

Installed Debian package evidence comes from the installed dpkg database only;
the APT `Candidate` value is never used. Versions or explicit origin fields
containing the `deb.sury.org`/`sury` marker are classified as Surý; Ubuntu,
Debian, Raspbian or an explicit Debian release suffix such as `~deb12u1`
classify a distribution package. Merely finding dpkg ownership is
insufficient, so missing or conflicting origin evidence remains `unknown`.

ISPConfig detection has the states `confirmed-present`, `confirmed-absent` and
`unknown`. Probe errors remain `unknown`, and neither an absent nor an unknown
result enables standalone ownership. Webs and per-website FPM pools remain
ISPConfig-owned when confirmed. The inventory may use an explicitly injected
authorized read-only usage provider to return only `server_php_id` and
`web_count`; malformed or unavailable mapping stays `unknown`, and no
`dbispconfig` connection is opened by this backend. Systemd observation is
also read-only (`systemctl show` with an allow-list of state properties), and
unit state remains `unknown` if that probe is unavailable. Pool reads are
bounded and only safe metadata/ownership markers are returned; SysApps
configuration is proposal-only and read-only in this phase.

The SysApps menu lists observed PHP series and their CLI, CGI and FPM details.
Each series has an ISPConfig field preview. Registration comparison reads
only the selected columns for the local server from `server_php` via the local
database socket. It reports unavailable evidence, differing values and
multiple matches separately. It also retains inventory JSON, the dependency
plan and the review-only export. ISPConfig owns per-website pools.

## PHP 8.2 source build

The prerelease build workflow compiles the pinned upstream PHP 8.2.37 tarball
on Ubuntu 24.04 and Ubuntu 20.04 x86-64. It builds CLI and FPM for a side-by-side installation
under `/opt/phpsys/php-8.2.37`, validates both binaries and checks an isolated
FPM configuration. The workflow retains the staged archive as an artifact.
Run `bash libs/app/php_manager/build_php82.sh OUTPUT_DIRECTORY` as an
unprivileged user on a matching build host with the workflow dependencies.

The archive is staged output for review. Deployment on a target requires
checking OS/architecture and shared libraries, choosing a distinct FPM unit,
configuring a site-appropriate pool and socket, and verifying the resulting
runtime before adding it in ISPConfig. The build itself makes no systemd or
ISPConfig changes.
