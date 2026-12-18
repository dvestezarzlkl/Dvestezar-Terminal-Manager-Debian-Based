# PHP Manager – read-only bootstrap

Project: Redmine #3550, first analysis #3551, inventory #3552.

This phase is a **read-only inventory**. CLI and CGI binaries with verified
origins are inspected for version/modules/ini; verified FPM binaries are
queried for version only. FPM service units and pool files are listed as
separate observations. No package management, php.ini writes, FPM/service
control, ISPConfig DB/API access or configuration synchronization is
implemented.

Usage:

```bash
python3 php_mng.py
python3 php_mng.py --json
python3 -m unittest tests/test_php_manager_discovery.py
```

The discovery intentionally keeps CLI/CGI/FPM, services, pools and ownership
separate. PHP CLI modules cannot be assumed to equal PHP-FPM modules,
configured FPM pools or ISPConfig web assignments. Every path found through
`PATH` or a search directory is metadata-only until it has explicit installed
package evidence or a validated phpsys build manifest. Unverified candidates
are never executed.

Managed builds use a bounded manifest named `build.json` or
`phpsys-build.json` in the build directory. The manifest must contain
`schema: phpsys-build/v1`, a `build_id`, a full `php_version` and a relative
`binary` path that resolves to the discovered executable. A build below
`/opt/phpsys` without this evidence remains `unknown`.

Installed Debian package evidence comes from the installed dpkg database only;
the APT `Candidate` value is never used. Versions containing the explicit
`deb.sury.org`/`sury` marker are classified as Surý; other verified installed
packages are classified as distribution packages. Missing or conflicting
evidence remains `unknown`.

ISPConfig detection has the states `confirmed-present`, `confirmed-absent` and
`unknown`. Probe errors remain `unknown`, and neither an absent nor an unknown
result enables standalone ownership. Webs and per-website FPM pools remain
ISPConfig-owned when confirmed; SysApps configuration is proposal-only and
read-only in this phase.

Planned design: shared backend in libs/app/php_manager, thin php_mng.py CLI,
optional c_menu app_* frontend. Owned PHP builds will live under /opt/phpsys;
ISPConfig keeps authority over per-website pools. Managed records will use
visible `sys_app PHP 8.2 FPM` names plus durable ownership identities.
