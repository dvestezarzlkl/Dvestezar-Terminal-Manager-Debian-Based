# PHP Manager

Project: Redmine #3550, first analysis #3551, inventory #3552.

The inventory observes PHP builds, SAPIs, FPM services and pools. The menu
also offers explicit APT planning and Apply for a single PHP series, local
ISPConfig registration comparison and service controls for verified managed
builds. Standalone PHP hosts can use APT and managed service controls.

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

The menu and inventory JSON expose separate views for system PHP and verified
managed builds. ISPConfig registration is resolved from the local server's
Additional PHP Versions records. The website count requires a confirmed
registration and counts unique website IDs assigned to that server and
`server_php_id`. The Apache count independently describes enabled virtual
hosts with observed PHP Unix FPM routing to the selected installation's pool
sockets. When the loaded configuration or ownership is ambiguous, the count
is unknown. Neither count measures traffic. The series overview displays the
registration checked against each SAPI's observed field. The FPM row shows the
registration's associated sites and the Apache vhosts separately. For CLI,
the configured binary is an ISPConfig association. The number of CLI jobs
stays unverified without a source that enumerates them.

## PHP module templates and Hub

The package editor lists APCu, Xdebug and other supported extensions using
the selected PHP series. APT distinguishes an installed version from an
available repository candidate. An unversioned package such as `php-apcu`
does not establish which SAPI loaded APCu. Check module evidence for the
target runtime before choosing a JBCore deployment.

With Hub schema 017, use **t · Manage PHP modules – templates** in the PHP Manager to
create, edit, rename or synchronize the shared catalog. A rename selects an
existing template and changes the name in one revision. Conflicting names
and stale revisions are rejected. The catalog revision is read separately
from the local cache.

Loading a template into an APT or source-build draft shows the proposed
additions, extensions already in the draft and extensions unavailable
for that target. Confirming only adds the applicable extensions. APT Apply
simulates the current plan, shows its dependency effects and requires
confirmation. A source build draft selects requirements of a pinned source
profile and shows the build dependencies and supported artifact targets.

The **Source build requirements** item reports runtime capabilities and ABI
checks for a proposed build. The **Manage PHP modules (APT)** menu owns the
APT dependency simulation and package transactions.

### YAML profiles and lifecycle CLI

Use SysApps' Python environment from its installation directory. The module
and source-build screens export the current draft with **x** and import with
**i**. Import uses the same preview and confirmation as a Hub template. It
adds applicable choices to the draft while preserving its existing selection.
The package screen shows the APT simulation before its separate Apply.

```bash
./venv310/bin/python php_mng.py 8.2 -l php82-modules.yaml
./venv310/bin/python php_mng.py --export-profile 8.2 --source-build 8.2.37 --enable apcu -l php82-build.yaml
./venv310/bin/python php_mng.py --import-profile php82-build.yaml
./venv310/bin/python php_mng.py --import-profile php82-modules.yaml -l php82-copy.yaml
```

`phpsys-profile/v1` carries a PHP minor, name, extension choices and optional
PHP source and APCu pins. Import checks the exact pinned build against the
catalogue in this installation. The preview reports unavailable choices and
the APT simulation or the source profile's build targets and dependencies.
An exported profile is portable between hosts of the declared PHP minor.
Runtime state and ISPConfig fields have their own inventory and export formats.
`-l` creates a new owner-only YAML file. `--export-profile` without a file
prints YAML.

The CLI selects **managed** for standalone m8.2 or **migrated** for a PHP 8.2
runtime already transferred from APT. The migrated operation takes a
loopback HTTP probe. Managed PHP can also use its CLI/FPM/socket checks alone.
The update and rollback commands preview by default. `--apply` runs the same
fresh review, guarded switch, FPM and web checks, and recovery as the menu.
Run lifecycle commands as root.

```bash
sudo ./venv310/bin/python php_mng.py --verify migrated --web example.test/health.php
sudo ./venv310/bin/python php_mng.py --update migrated --artifact php82.zip --web example.test/health.php --dry-run
sudo ./venv310/bin/python php_mng.py --update migrated --artifact php82.zip --web example.test/health.php --apply
sudo ./venv310/bin/python php_mng.py --rollback migrated --web example.test/health.php --apply
```

Check the selected FPM unit, sockets, and affected websites in the preview.
The JSON result distinguishes `preview`, `verified`, `applied`, `blocked`,
and `failed`. A failed switch still exits nonzero when the previous build was
successfully restored. The rollback action selects the retained managed build.
Original APT package restoration and return to distribution PHP remain
separate actions in the menu.

## Terminal workflow

Choose a PHP installation to review configured use, CLI/CGI/FPM and
packages. APT extension edits keep a draft and load templates into the
same draft. **Updates** separates a read-only candidate check from a
reviewed APT transaction. The top-level overview compares all observed
installations. Managed PHP uses the pinned catalog for the host's OS
and architecture. The managed update action prepares a build draft.

**Manage service** under FPM opens the same controls for both package and
managed builds. The effective unit, binary and FPM configuration must match
the installation. The confirmation shows the exact unit, its origin and
the last observed site counts. Start, restart and supported reload test the
selected configuration first. The menu reads back the resulting systemd
state after the operation. Separate actions display full systemd status,
test the FPM configuration, read recent journal entries, or follow the
journal until Ctrl+C. Boot enablement changes only the startup policy.
Choose **Edit php.ini** in the respective CLI, CGI or FPM view to edit its
verified main configuration. The editor uses the first installed program
from mcedit, nano and vi, saves an owner-only backup first, and leaves
configuration checks and service reload as explicit operations.

**ISPConfig – setup instructions** shows the fields for the selected
installation and can save the associated YAML reference. Diagnostics
can refresh local inventory or save a sanitized owner-only JSON file.
The configured usage counts describe inventory, not live traffic.

## Pinned PHP source builds

The build workflow reads the source hashes, module profile, stable slot path
and OPcache capability from `build_profiles.tsv`. PHP 8.2 through 8.6 are built
for Ubuntu 20.04 and Ubuntu 24.04 x86-64. The newest source patch of each
series is offered by the build planner. The install picker reads
`published_builds.json` for the one published patch, exact release asset,
hashes and compatible platforms in each series.

Each managed series has one stable directory. New installations from 8.3
through 8.5 use `/opt/phpsys/php-<major.minor>`. The existing 8.2 and 8.6
directories, service names and ISPConfig paths are preserved. PHP 8.2
through 8.4 load the pinned shared OPcache module. PHP 8.5 and 8.6 have
OPcache built in and use their normal INI settings. The builds share the
same extension profile, including APCu.

CI checks the CLI and FPM versions and modules, FPM configuration and an
actual private FastCGI request that writes and reads APCu. To run the same
source recipe, use
`bash libs/app/php_manager/build_php82.sh OUTPUT_DIRECTORY 8.5.14` as an
unprivileged user on a matching build host with the workflow dependencies.

### Standalone managed PHP updates and rollback

Open a managed row, for example **PHP Manager → m8.5 → u**. Each row shows the PHP version and
the first 12 characters of the CLI SHA-256. For example, an installed
8.2.36 can move to the pinned 8.2.37. Different builds of the same patch
are also supported. The backend checks full hashes for CLI, FPM and
the entire runtime tree.

1. Choose **u** and download the pinned release build or select its verified local archive.
   The updater rejects older archives. **r** selects the previous verified
   build without an archive, including a previous patch release.
2. Enter a local HTTP probe as `example.test/health.php` or press Enter for
   CLI, FPM and socket checks only. Check affected sites before confirming.
3. Preview and Apply both verify the receipt, runtime libraries, APCu and
   modules, the actual FPM config and a temporary FPM on its own socket.
   If available, `cgi-fcgi` verifies the temporary pool's ping response.
   The service must be running. A changed plan cancels Apply.
4. Confirm a brief FPM restart. CLI, FPM and the optional website must
   report the exact patch being activated. On failure PHP Manager restores
   the original runtime, links and receipt, then checks them against the
   original PHP and APCu versions. This also covers a failed manual return.
   If recovery cannot be verified,
   inspect the active link, receipt and service before retrying.

Runtime directories live in `/opt/phpsys/builds/8.2/<CLI SHA-256>`.
The stable prefix `/opt/phpsys/php-8.2.37` keeps its own `etc` and `var`.
Its runtime directories point through one atomically replaced `current` link.
The unit, boot policy, ISPConfig registrations, pool paths and packaged PHP
remain in place. The active receipt records one previous revision. The menu
does not delete retained builds. The first conversion needs write access
to the existing runtime directories on the same filesystem.

When adding an 8.2 patch, keep earlier source profiles in the TSV for
rollback. Build it with the same prefix and ABI, verify both host archives
and update the target version, run, commit and artifact pins in
`managed_install.py`. Exercise a failing HTTP probe on the candidate,
then a successful update and a manual return with the same site.
The installed patch is identified by its receipt and running binaries.
The prefix name stays unchanged throughout.

For a real website check, a local-only PHP endpoint must return a 200 JSON
object. The request uses the given Host on 127.0.0.1 port 80 without redirects.
A matching worker must be a child of the selected FPM master. A minimal
temporary endpoint for the test vhost can use the following PHP.

```php
<?php
if (($_SERVER['REMOTE_ADDR'] ?? '') !== '127.0.0.1') {
    http_response_code(404);
    exit;
}
$key = 'sysapps-health-' . bin2hex(random_bytes(12));
$ok = function_exists('apcu_store') && apcu_store($key, 42, 10) && apcu_fetch($key) === 42;
if ($ok) { apcu_delete($key); }
header('Content-Type: application/json');
echo json_encode(['version' => PHP_VERSION, 'sapi' => PHP_SAPI,
    'apcu' => phpversion('apcu'), 'cache' => $ok, 'pid' => getmypid(),
    'modules' => get_loaded_extensions()]);
```

Restrict access in the web server too when a reverse proxy is present.
Remove a temporary probe after the last rollback check. The manager never
writes into the site directory.

### Move an APT/Surý 8.2 service to managed PHP

Use the **system 8.2 → Updates → m** entry. This changes every pool served
by `php8.2-fpm.service`, including sites outside ISPConfig. Check the socket
list and website assignments. Unknown Apache usage does not imply zero sites.
Select the verified **apt-transition** ZIP for this x86-64 host from
[Ubuntu 20.04](https://github.com/dvestezarzlkl/Dvestezar-Terminal-Manager-Debian-Based/actions/runs/52115275498/artifacts/17978438983) or
[Ubuntu 24.04](https://github.com/dvestezarzlkl/Dvestezar-Terminal-Manager-Debian-Based/actions/runs/52115275498/artifacts/17977923530).
Original tar.gz files also work. Both artifacts use PHP 8.2.37, APCu 5.1.28
and a separate set of optional shared extensions. Source CI commit
`fca74fc211e2cd08746990fb78a9bd5c75ffea3b`. The manager checks the exact digest
before extraction. For future releases retain both original archives before
CI retention expires.

1. Prepare the local-only health endpoint above **on the APT pool**. Its
   `modules` array is required here. Use the same URL for both directions.
2. Check the preview and confirm. SysApps repeats the review and rejects a
   changed plan. The protected `transition.json` in the selected build records
   the complete installed 8.2 package list, CLI and FPM extensions, checksums,
   registration, site names and listeners. Local ini settings are captured
   separately per SAPI. Review these settings again after later changes.
3. The service uses a single owned override in
   `/etc/systemd/system/php8.2-fpm.service.d/80-sysapps-php82.conf`.
   It restarts with the same pools, sockets and boot state. Only the PHP
   runtime and its local ini change. The manager checks the worker's parent
   PID and all FPM modules on the website. Failure restores the previous
   link and unit override and verifies the website again.
4. Use `/opt/phpsys/apt82/current/bin/php` for CLI jobs that should follow
   the switch. Existing system CLI paths, CGI, ISPConfig records and the
   independent m8.2 service stay unchanged. Packages and repositories remain
   installed. Avoid external APT or pool edits during the rollback window.
5. For a manual return use **system 8.2 → Updates → r**, enter the probe
   and confirm. The saved manifest, original APT installation and live web
   must still match. No archive is required. The CLI link then resolves to
   `/usr/bin/php8.2`. A failed return reactivates the managed runtime.
   Preserve the checked tree under `/opt/phpsys/apt82/builds` for audit.

The return validates the original artifact hash in the protected, fingerprinted
schema-1 manifest together with the freshly observed package, configuration,
service and site baseline. It does not resolve the next release's build profile.
This keeps an installed runtime recoverable when a later SysApps release changes
its download pin or APCu version. The website must still report the same APCu
version as the checked managed CLI, all expected FPM extensions, the selected
master's worker and a working cache. Malformed manifests, drift and failed
health checks continue to stop or reverse the operation.

#### Update a migrated PHP 8.2 installation

Open **PHP Manager → k**. Select **u · Update from verified archive**
and choose the pinned apt-transition archive above. This is the same
entry with all original packages installed or with the standalone
`phpsys-apt82-fpm.service` in use. The preview identifies the current and
target build, owning service, sockets, modules and required local HTTP
probe. Confirm after checking the preview. The review runs again under
the PHP migration lock before switching.

Both PHP ini files and the loaded CLI/FPM module sets are carried over.
Versioned PECL modules imported by migration come from the verified
active build, including after package removal. The manager checks the
staged CLI/FPM ABI, extensions and effective pool configuration before
switching. It restarts the same service with the existing pools and
checks the HTTP worker, modules and APCu. Failure restores the original
build and service metadata and verifies the website again.

**k → r** restores the last verified managed build without a download.
It runs the same checks and keeps the build just replaced available for
return. The small protected `previous.json` record is bound to the active
build. Immutable trees under `/opt/phpsys/apt82/builds` retain the original
APT baseline. Before and after removal, the package list and original
recovery route stay available. After removal, **k → b** restores the
saved packages and the original FPM unit on whichever managed build
is active. **System 8.2 → Updates → r** then returns to distributed PHP.

For another 8.2 patch, build the apt-transition profile on each supported
host OS, pin the original archive and binaries in `apt_runtime.py`, and
test installation, update and both recovery paths. The current 8.2.37
archive is a newer build of the same upstream PHP release. The menu
compares build identity as well as patch version.

See [the PHP main acceptance checklist](../../../docs/php-manager-readiness.md).

#### Optional package removal and repository repair

Leave the packages installed while testing. Open **PHP Manager → k** after
the transfer, or **system 8.2 → Updates → k**. Each action needs separate
confirmation. The top-level entry stays available after removal.

* **i** offers the optional `setup.sh --php-repack` if dpkg-repack is missing.
  Normal SysApps updates do not install it. **d** shows the exact installed
  8.2 packages and versions after checking the website and APT simulation.
  Move cron jobs to the managed CLI and check external scripts, CGI callers,
  ISPConfig registrations and custom vhosts first. Unknown Apache usage
  requires operator review. Default alternatives, assigned ISPConfig sites,
  extra removals, changed plans and held packages block removal.
* The private `/opt/phpsys/apt82/backups/<SHA256>/` contains `packages.tsv`
  and locally reconstructed packages. Protect these files like host
  configuration. Keep a separate host backup. The standalone
  `phpsys-apt82-fpm.service` takes over copied pools and existing sockets.
  A restart briefly interrupts requests. The manager checks the site before
  removal and after restart, keeps conffiles and never runs autoremove.
  Failure triggers restoration and verification. Inspect both units, the
  archive and the drop-in if the recovery check reports an incomplete return.
* **b** restores package versions offline and hands pools back to the
  original service, still on managed PHP. **8.2 → Updates → r** then returns
  to the distro runtime. Keep the health endpoint until verification ends.
* **s1**, **s2** etc. check a single dedicated Ondřej PHP PPA or Surý PHP
  file against private APT lists. Only repeated missing Release errors
  with HTTP 404 allow disabling it. This affects **all** PHP series using
  that file. Mixed files and uncertain errors are left alone. Selecting
  the disabled source again restores its original contents from
  `/opt/phpsys/apt82/sources/` if the disabled copy still matches.
  This does not refresh the global APT cache.

The profile needs an active stock unit without other drop-ins, local Unix
sockets, matching CLI/FPM versions and the 20220829 NTS ABI. It accepts
versioned, dpkg-verified local PECL modules (igbinary, msgpack, memcached,
Redis, Xdebug and Imagick) after staging and a load test. Bundled optional
modules come from the target source. Missing modules, unsupported loader
paths, a newer installed patch, changed source or an unverifiable web stop
the transfer. Review the service, current link and manifest before retrying
an incomplete restore. No package removal or repository changes are made.

### Add parallel managed PHP

1. Open **PHP Manager → a · Add managed PHP**. Select the compatible
   CLI/FPM build for PHP 8.2.37, 8.3.38, 8.4.29, 8.5.14 or 8.6.1. The published
   builds cover Ubuntu 20.04, 22.04 and 24.04 x86-64 for all five series.
2. Keep the bundled modules or select a PHP module template. Check the
   required additions and libraries. For each series SysApps prefers its
   own verified PHP and PECL builds when they cover the selection.
   Other combinations can download the exact matching
   series from configured APT repositories without installing a package or
   running its maintainer scripts. If a candidate or library is missing,
   resolve it before retrying. The source build planner is a separate preview.
3. Choose **d · Download verified build**. SysApps fetches the original tarball
   from the development release into private staging. It verifies the pinned
   length and SHA-256, runtime libraries, CLI, FPM and APCu. A local original
   CI ZIP or tarball is also accepted under **f**.
4. Review the paths and confirm. PHP gets its own CLI, configuration, enabled
   FPM unit and socket. It leaves the distribution's PHP and active websites
   in place. The root-owned receipt records the CI run, source commit, archive
   digest and exact executable hashes.

Module downloads are separate from the PHP tarball, including when you select
a local tarball. The preview and Apply both recheck the package identity,
SHA-256, native NTS API, library links and actual CLI and FPM module lists.
Imagick must create an image. Xdebug must load as a Zend module. Only select
Xdebug where needed. No remote debugging settings are added.

### Update private modules

Choose the managed slot **m8.2** through **m8.6** in PHP Manager,
then **m**. Select **t** to add a template, **u** to
refresh the installed additional modules or **r** for an offline rollback.
The PHP runtime and its built-in modules, including APCu, have their own
update path. A distribution upgrade does not refresh these private copies.

The module preview checks the current service, affected sites where known,
API, library links, CLI, FPM and an isolated pool. Confirm the source and
before/after package versions. Apply rebuilds the preview under the slot lock,
switches only the managed block in php.ini, restarts that FPM and verifies its
PID, executable, sockets and module set. On failure it restores the original
ini and restarts the previous set. Keep the original `etc/sysapps-modules`
and the digest-named directories for recovery. No system APT packages change.

### Build and release without Surý

For each PHP patch the SDK and the module archive are separate per-Ubuntu
x86-64 artifacts. `build-php82-jammy.yml` builds the 22.04 SDKs from the shared
profiles. The matrix in `build-php-modules.yml` runs
`build_modules.sh OUTPUT_DIRECTORY VERIFIED_PHP_TAR_GZ PHP_VERSION`
as an unprivileged user on 20.04, 22.04 and 24.04 with Ubuntu build dependencies.
It verifies the exact PHP core archive, PHP sources from `build_profiles.tsv`
and the upstream sources in `module_sources.tsv`. PHP Manager and CI use
`module_sources.py` to resolve the same inclusive minor ranges. IMAP comes
from PHP through 8.3 and from PECL starting at 8.4. The preview calls out
pre-release modules before confirmation. In particular, PHP 8.6 uses Xdebug
3.6.0alpha1 and igbinary 3.2.18-dev. PHP 8.5 uses igbinary 3.2.17RC1.
XMLRPC 1.0.0RC3 is common to all five
series. Evaluate these versions on a test site first.

Each SDK uses its own phpize and php-config. CI checks the module versions
in the running PHP interpreter. Record `recipe_digest(module_sources(version))`
as `recipe_sha256` for the module set. It binds the displayed versions and
source revisions to the release. Publish the original tarballs and record their run, commit, OS,
size and SHA-256 in `published_builds.json` and `published_modules.json`.
When changing a PECL pin, rebuild and verify all targets before publishing
the corresponding catalog. The host downloads the precompiled files and
checks the target and actual loadability. Missing runtime libraries must be
provided separately. Keep the source pins and module archives in sync.

### Distribution packages

A separate APT module installation checks newly added modules in each
installed CLI, CGI and FPM binary after dpkg completes. If PHP does not load
a requested module, check the reported SAPI and the saved package list.
The APT transaction has already run at that point.

The managed row's **Updates** menu uses the same published source for
standalone updates. It keeps stable ISPConfig paths and the verified module
profile. The saved previous build can be restored without downloading it.
The CLI uses the same lifecycle with an exact slot such as
`php_mng.py --verify m8.5`, `--update m8.5 --artifact FILE` or
`--rollback m8.5`. The legacy selector `managed` still selects PHP 8.2.

### Remove and reinstall managed PHP

In the managed PHP row, choose **r · Remove managed PHP**. Review the
receipt, build, active paths, FPM socket and any known consumers before
confirming. A registration in ISPConfig, an assigned website, another pool,
a live PHP process or unverifiable use blocks removal. For an ISPConfig
registration, first reassign its sites. Remove an owned entry using
**PHP Manager → managed version → i → r**. For external entries use
**System → Additional PHP Versions** in ISPConfig, then choose
**PHP Manager → d → r** to refresh the inventory.

An unused slot is stopped, disabled and taken out of the managed inventory.
Its owned runtime tree, configuration, receipt and unit definition are
preserved in a root-only backup under `/opt/phpsys/.removed`. A previously
retained update build stays in its build store. The vacant slot is again
available in **PHP Manager → a · Add managed PHP**, using the same verified
catalog and installer. In CLI, preview and apply with the same checks.

```bash
sudo ./venv310/bin/python php_mng.py --remove m8.4
sudo ./venv310/bin/python php_mng.py --remove m8.4 --apply
```

### ISPConfig Additional PHP Versions

**PHP Manager → i · ISPConfig** reads the local panel catalog for this server when
ISPConfig is detected. It lists all its additional PHP registrations (including
client-specific and inactive records), website vhosts and database assignments by
website ID. A database can belong to a different database server. Use **r** for
registrations, **w** for websites and **d** for their databases. A website with the
panel's default PHP selection or with PHP disabled is shown with that setting.

The local connection uses the existing read-only database socket and works without
a Remote API account. A missing database association is shown as zero only after a
successful read. The overview keeps site and database metadata local. PHP Manager
uses the configured FPM/CGI endpoint and the website's registration ID to count
explicit assignments across multiple client registrations.

After successful installation on a host with ISPConfig, SysApps shows the
fields for the selected PHP installation. The same form is available under
the PHP row's **ISPConfig fields** and in its YAML export. For CLI export,
specify the exact slot, for example `php_mng.py --export m8.2 --yaml`,
`php_mng.py --export m8.6 --yaml` or `php_mng.py --export apt:8.2 --yaml`.
Site assignment remains a separate operation in ISPConfig.

Enter the form through **System → Additional PHP Versions**. The report
includes the local server, Client, Active, Sort Priority, CLI, FPM and any
supported FastCGI paths. Leave both FastCGI fields empty for a CLI/FPM-only
build. After saving, refresh PHP Manager and check the matching record ID
and assigned website count.

### Jailkit for managed PHP

When /etc/jailkit/jk_init.ini exists, a successful managed install creates
a phpsys_phpXY section for the selected PHP CLI. Build and module changes
and both rollback paths refresh it under the same PHP lock. Removal deletes
only the owned block. A clean server without Jailkit requires no setup.
For existing installations use **PHP Manager → j · Check and repair Jailkit
for managed PHP**. Review all verified versions and confirm once. The
original file is backed up by SHA-256 with mode 0600 under
/etc/jb_sys_apps/php-builds/jailkit-backups. A name collision, changed
managed block or stale preview stops the operation. Failed verification
restores the original file. Repeat the check to verify no further changes.

The CLI field and YAML propose the matching section, such as phpsys_php84.
A valid existing custom selection is preserved. The optional _links
section prepares the stable command path for an active versioned build.
Only publicly accessible php.ini, OPcache and active verified modules are
included alongside the executable. A private php.ini remains private.
Jailkit resolves shared libraries. ISPConfig supplies a writable temporary
directory for the jailed account. Check the actual CLI as that account,
including extensions, after building or refreshing a jail. A successful
jk_init exit alone cannot demonstrate that the CLI works.

This action changes only the section definitions. ISPConfig owns website
assignment and rebuilding existing website jails.

### Automatic registration through ISPConfig Remote API

ISPConfig 3.4.1 on dev-vm has a native reader (server_get_php_versions).
The optional SysApps module adds sysapps_php_list, sysapps_php_site and
sysapps_php_apply, to the existing HTTPS JSON service. The write path uses
the ISPConfig datalog for replication and history. It is local to the panel
on the same server as the managed PHP installation. A standalone server
requires no ISPConfig setup. The manual form and YAML remain available.

1. On the panel host open **PHP Manager → p → i**. Review and confirm the
   installation under /usr/local/ispconfig/interface/web/sysapps_php.
   The module uses the standard ISPConfig module loader and remote permission
   list. No panel core files, security settings or accounts are changed by
   this action. Recheck this option after an ISPConfig upgrade.
2. An authorized ISPConfig administrator must enable Remote API according
   to local policy and allow server PHP administration. In **System →
   Remote Users** use a dedicated user with external access off and only
   the **SysApps PHP Manager** permission. The module checks the ISPConfig
   session, permission, local server ID and loopback source. Do not grant the
   general server functions group for this integration.
3. Under **p → e** save the local HTTPS /remote/json.php endpoint, username,
   password and optionally the trusted panel CA file. Use a certificate name
   that resolves locally. **p → t** checks TLS, login, list and logout.
   **p → r** removes local credentials only. Existing readers without the
   module can still use the standard server_get permission for global rows.
4. Choose **m8.4 → i** or another managed series. **i** shows the fields,
   **c** selects client and priority, **n** edits the name and **v** toggles
   active status in the proposal. **a** previews an insert or update.
   Confirm to submit the exact change. A new managed installation can also
   offer registration after successful installation. Declining leaves PHP
   installed. **p** compares the current proposal with the remote record.
5. **r** in this submenu removes only the owned registration. Retype its
   server_php_id and confirm. PHP, its FPM service and its Jailkit definition
   stay installed. Move any assigned websites before changing or removing
   a registration.

A short-lived root-approved request under /etc/jb_sys_apps/ispconfig-php
binds the local host, slot UUID, server, ID, revision, action and exact fields.
The API accepts a random reference, never arbitrary PHP paths from a caller.
It checks for collisions and website usage while locking the rows, writes
through ISPConfig, then verifies before commit. SysApps reads the new state
again via API and local inventory. Keep the root-only per-series ownership
receipts on this host. A manual change, lost receipt or uncertain result
requires checking the panel before retrying. Do not delete an existing
receipt to bypass a conflict.

The local connection file is /etc/jb_sys_apps/ispconfig-api.json, mode 0600.
Credentials are stored only in the local settings file and used in HTTPS
login. Exports, Hub data and command output carry no credentials or sessions.

### Adopting a manual registration

In **PHP Manager → mX.Y → i**, the header shows whether this host has an
ownership receipt. Use **s** on an existing manual registration of a managed
CLI/FPM installation. This requires the local Remote API module and account
described above. APT installations and ambiguous matches are ineligible.

1. Check the host, installation UUID, PHP build, panel server, registration ID,
   CLI and FPM paths, Jailkit section, client, priority and assigned websites.
   A name alone never establishes ownership. The proposal must match the
   current record exactly. Discard unsaved edits before adoption.
2. Retype the displayed server_php_id and confirm. Esc, a different ID or
   declining confirmation leaves the registration unmanaged.
3. SysApps rechecks the installation, remote revision, local catalog and exact
   website assignments under the installation lock. It writes only the local
   root-owned receipt (0600) in /etc/jb_sys_apps/ispconfig-php, verifies it
   and checks the panel again. A failed verification rolls back its own receipt.
   No API write, reassignment, FPM restart or Jailkit change is involved.

A registration may already serve websites. Adoption leaves them in place.
Changes and removal still require verified zero website usage. A conflicting
receipt or panel change must be investigated before trying again.

### Switching PHP for a single website

1. After upgrading to PHP Manager 0.24.0, refresh the local ISPConfig
   module through **PHP Manager → p → i**. Keep the dedicated local account
   and its existing permission. **p → t** verifies login and PHP listing.
2. Open **i → w → website → p**. The first screen lists the current
   registration and database assignments. Only active FPM vhosts with a
   standard ISPConfig web directory and per-user Unix socket are eligible.
   Review sites with active shell users or cron jobs separately in ISPConfig.
   Both registrations must be active on this server. At least one must
   belong to a locally managed PHP installation. The other can be a
   registered distribution or Surý package, even for the same PHP series.
   The system default without a registration and APT-to-APT changes are
   outside this operation.
3. Check the source, PHP version, registration ID and FPM service in the
   target table. APT requires installed dpkg evidence, canonical CLI and
   FPM paths, /run/php, and a running package master. A unit redirected
   to managed PHP by a host-wide migration is excluded. No packages,
   registrations, system defaults or other websites are changed.
   Verify the hostname, domain, site ID and both versions before accepting.
   Esc or declining leaves
   both the website and its files untouched. After confirmation SysApps
   creates an exclusive, randomly named PHP file under the selected web
   directory. It only returns version, SAPI and PID over loopback, expires
   in ten minutes and is removed when the operation finishes. Redirects
   are refused. The existing site must pass the HTTP check before a switch.
4. The local API locks the registrations and vhost and updates only
   web_domain.server_php_id via ISPConfig datalogUpdate. The tables must
   support InnoDB transactions. The normal ISPConfig worker updates the
   pool and vhost. SysApps waits up to 150 seconds for the queue, checks
   the web socket, worker UID, parent FPM process and PHP version, then
   rechecks the local catalog and API. This tests the PHP route. Check
   application-specific behavior separately.
5. On a failed check SysApps attempts the reverse operation and verifies
   it too. To undo a successful change open **i → w → website → p → r**
   and confirm the proposed return. The root-only local receipt in
   /etc/jb_sys_apps/ispconfig-php/site-ID.json identifies the exact
   assignment, its public datalog marker and the full package version
   for a mixed change. A different package revision, conflicting edit,
   missing history or lost ownership invalidates the undo. Check the panel
   queue, registration and actual website if recovery cannot be verified.
   Keep the receipt until resolved. Never copy it between servers.
