# Dvestezar Terminal Manager – Debian-Based
<!-- cspell:ignore submoduly,submodul,symlinku,pipx,venv,pipreqs,ensurepath,pushurl,utilitku,standartní -->

v2.26.26-rc.5

[Read-only status CLI and Zabbix autodiscovery](docs/zabbix-monitoring.md)

[CZ](readme.md)

[Preview](preview_v1-3-1.mp4)

[OpenVPN Manager – clients, certificates, profiles, backup, restore and Hub inventory (Czech)](libs/app/menus/app_46_openvpn_manager/README.md)

## Resuming a terminal session

On a plain terminal, `sys_apps` and `sys_apps --local-settings` run the menu in a private GNU Screen session. HOME shows the session status. Press **Ctrl+A**, then **D** to detach. Menu state and running operations survive a dropped SSH connection when the host keeps user processes alive at logout.

Reconnect to the same host with the same account and sudo context, start `sys_apps` and choose **a**. If the original terminal is still attached, both displays control the same menu. Exit normally from HOME to release the menu lock. A detached session also ends itself after 15 idle minutes when every open menu explicitly declares its state safe to discard. Reattaching resets the deadline. Actions and input prompts are never interrupted.

Local `MENU_DETACHED_IDLE_SECONDS` defaults to 900 and is excluded from centralized settings. All built-in applications, settings and Hub menus use the shared idle policy. SFTP protects the whole pending configuration, Firewall protects rule and port drafts, and Node-RED checks its actual changed state. Failed global-settings and UART saves preserve pending values. Exit hooks can veto closing without repeating menu entry. Input and selection dialogs stay protected. See the [complete menu map](docs/menu-idle.md). Confirmation deadlines and rollback timers keep running.

Setup attempts to install `screen`. Without it the menu runs directly. Inside an existing Screen or tmux session use that session's controls. CLI and scheduled jobs run directly. A reboot or application crash ends the session.

## Application Description

Dvestezar Terminal Manager is a terminal-based administration tool for Debian-based systems such as Ubuntu, Debian, Raspbian, or Orange Pi. The application is built around a modular menu system where individual features are loaded as standalone plugins from `libs/app/menus/app_*`.

The main menu automatically loads every plugin that contains a `menu.py` entry point, so the project can be extended without modifying the main menu implementation.

## Current Menu Plugins

### Firewall Manager (UFW) — desired-state editor + guarded manual Apply

- Versioned local `/etc/jb_sys_apps/firewall.json` supports standard INPUT/FORWARD/OUTPUT rules, source/destination IP/CIDR, TCP/UDP source and destination ports, and interfaces.
- The editor supports named source/destination network lists and named port groups, including predefined services, `ssh_cfg` from the effective sshd configuration, and a local custom catalog; all references are materialized into concrete rules before Apply.
- Node-RED ports can be bound to the instance system-user identity and allowed from multiple IPv4/IPv6 CIDRs or explicit ANY; the destination port is always resolved from the current instance configuration and live UFW changes only through guarded manual Apply.
- VPN BAN management is server-scoped: select an OpenVPN server, then manage only that server's BAN rules and expiry.
- Preview and Apply use the same pure compiler. SysApps owns only marked OpenVPN, Hard Source Allow and Standard Firewall blocks while preserving all unrelated `before.rules` / `before6.rules` content.
- Manual Apply creates a backup, pre-arms an independent systemd rollback, validates generated actions and UFW dry-run, performs atomic file replacement, then reloads or guarded-enables UFW.
- The administrator must acknowledge that the management connection survived the live change; missing/rejected acknowledgement or any failure restores the previous files and previous active/inactive state automatically.
- Active `NO_CHANGE` performs no write/reload; Disable is a separate confirmed operation.
- Hub schema 008 synchronizes host-local VPN servers/rules, but Hub/hourly synchronization never auto-applies UFW in this release.

### Disk manager

- list physical disks, partitions, and image files
- mount and unmount partitions or `.img` files through loop devices
- validate and manage mountpoints
- perform disk and partition operations including format, shrink, and expand
- support backup-related filesystem work

### Swap manager

- create new SWAP image files
- enable, disable, and manage existing SWAP files
- display RAM and SWAP usage including active SWAP devices
- show processes currently using SWAP
- resize SWAP images according to system state

### Node-RED manager

- install new Node-RED instances for system users
- edit existing instances including title, port, and dashboard users
- start, stop, restart, enable, and disable instance systemd services
- create instance backups, full backups, list backups, and verify backup integrity
- manage service templates, sudoers rules, and HTTPS certificates
- run an instance directly as an application, including SAFE MODE
- manage global Node.js and npm installation, including LTS update and uninstall

### SSH manager

- read-only administrator-account audit (root/UID0/sudo), actual `authorized_keys`, password state, Google Authenticator/PAM state, and effective `sshd -T -C` authentication
- root reuses the existing user detail, while destructive user/sudo/dialout actions and the legacy unguarded root SSH-policy toggle are blocked
- shared named IPv4/IPv6 CIDR lists (for example work/home/VPN) are centrally revisioned through Hub schema 013 with a local cache, optimistic revision guard and explicit `Sync now`; synchronization itself never applies SSH or UFW. The guarded root source policy remains key-only from the allowlist and denies root SSH outside it
- root-policy Apply requires `sshd -t` + `sshd -T -C`, a pre-armed systemd rollback and acknowledgement from a fresh direct-root SSH transport
- the cyan **Administrator SSH security wizard** provides idempotent `PASSWORD + TOTP`, `KEY ONLY`, and `PASSWORD + TOTP OR KEY` profiles; the combined profile may use independent CIDR/source lists for password+TOTP and key. An already-correct `OK` profile only offers optional CIDR hardening, while `OK+` exits without mutation.
- optional Google Authenticator/TOTP management preserves the historical `jb-ssh-totp` key+TOTP mode and adds `jb-ssh-pwd-totp` for password+TOTP; legacy globally-required `pam_google_authenticator.so` reached through the PAM include chain is recognized without forced migration
- the administrator audit is a 25-row paged/filterable table using compact `LOCK/SET/NONE/N/A`, `K/P/I/M/R` and `OK+/OK/WARN/CRIT/UNK` states to distinguish secure profiles, CIDR hardening, drift, and actually unsafe login paths
- Unix passwords can be safely locked/unlocked (`passwd -l/-u`) without removing SSH keys; password changes preserve an existing `LOCK`, and `passwd -d` is intentionally not exposed as a security action
- SysApps Hub publishes aggregate health plus schema-011 sanitized per-user effective SSH inventory across hosts; no key material, password hashes, TOTP secrets or IP/CIDR allowlists are exported
- list relevant system users for SSH administration
- create a new system user
- manage user SSH keys and `authorized_keys`
- change password, sudo privileges, and `dialout` group membership
- open a dedicated submenu for a selected user

### SFTP manager

- manage SFTP users defined in configuration
- create and delete SFTP users
- add and remove mountpoints inside the SFTP jail
- manage public keys and display them in readable form
- toggle mountpoints to read-only mode
- save and apply system changes only when explicitly confirmed

See also [sftp_manager_readme.md](sftp_manager_readme.md).

### UART tester

- detect relevant serial ports through sysfs filtering
- run transmitter, receiver, and saved test-command modes
- configure port, baudrate, parity, data bits, stop bits, and timeout
- persist UART settings and reload them on next start
- generate test commands in the form `test{len}n{repeat}`
- configure test text length and repeat count directly from the menu

See also [uart_tester.md](uart_tester.md).

### ZLKL plugin

- `app_50_zlkl` currently contains an external or proprietary module snapshot
- because it does not provide `menu.py`, it is not loaded into the main application menu

## What The Application Covers

- a unified terminal menu for multiple administrative tools
- storage, swap, Node-RED, SSH, SFTP, and UART testing workflows in one place
- persisted configuration for selected plugins
- localized UI texts using `lng` files
- simple extension through additional menu plugins

### Call for Contributions

The application is designed to be expandable with new modules and sub-applications. If you have ideas for new features or want to add support for a specific service, contributions are welcome!

New modules can be added as sub-applications to the `libs/app/menus/<app_dir>` directory. This structure allows easy integration into the main menu and clean code organization.

## Menu Application Structure

The main menu is built dynamically by scanning `libs/app/menus/<app_dir>`, where `app_dir` must include:

- `menu.py`, which must define:
  - A `_MENU_NAME_` property for the display name in the main menu.
  - A `menu` class that serves as the default entry point when the app is launched from the menu.

## Key Files

### `run.sh`

Main launcher script. It is created or completed by `setup.sh` and used to start the application.

### `setup.sh`

Initial setup script that installs required packages, Python environment dependencies, submodules, Node.js, and other runtime tools.

> ⚠️ Must be run as **root** or with **sudo**.  
> ⚠️ Node.js will be installed globally as v22.x unless already present in PATH.

### `update_from_git.sh`  
Updates local repo to match Git. Local changes will be discarded. Only runs if repo is in **readonly** mode:

```sh
git config remote.origin.pushurl no_push
```

## Requirements

### Required Files

- `config.ini` – Must be created before the first run (see `cfg.py` for options). Example:

```ini
[globals]
LANGUAGE = "cs-CZ"
SERVER_URL = "my.domain.com"
DEFAULT_JS_CONFIG = "my-config.js"
TEMP_DIRECTORY = "/tmp/default_node"
BACKUP_DIRECTORY = "/var/backups"
MIN_WIDTH = 60
```

Optional SSL:
```ini
httpsKey = '/path/to/key'
httpsCert = '/path/to/cert'
```

- `/home/defaultNodeInstance.7z` – Optional pre-packed Node-RED instance archive.

### System Requirements

- Ubuntu 22+  
- Python 3.10+  
- Python dependencies: see [requirements.txt](requirements.txt)

Run the installer as root. The physical `venv310` directory in the project root can use Python 3.10 or later. A healthy environment stays in place. New installations and repairs prefer the explicit `SYS_APPS_PYTHON_BIN`, then the system Python, then the isolated interpreter. See [runtime checks and recovery](docs/scheduler-runtime.md#physical-python-environment).

```sh
sudo ./setup.sh --no-run
test -d venv310 && test ! -L venv310
./venv310/bin/python -I -m pip check
```

### APT Applications

Install required tools:

```sh
apt install p7zip-full
```

For Node.js v22:

```sh
curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash -
sudo apt install -y nodejs
```

### Git Submodules

This app uses the `JBLibs-python` submodule. After cloning, run:

```sh
git submodule update --init --recursive
```

Or add manually:

```sh
git submodule add -b <branch> https://github.com/dvestezarzlkl/JBLibs-python.git libs/JBLibs
```

### Root Directory Files

- `sys_apps.sh` – Global launch helper script. `setup.sh` verifies on every run that `/usr/local/bin/sys_apps` points to the current installation and repairs a stale/broken symlink after the application directory is moved. It never overwrites a non-symlink object at that path.

```sh
ln -s /path/to/sys_apps.sh /usr/local/bin/sys_apps
```

Then launch with:

```sh
sys_apps
```

- `rq.sh` – Auto-generates `requirements.txt` using `pipreqs`

  > Requires `pipx` and `pipreqs`. Install with:
  ```sh
  apt install python3-pip pipx
  pipx install pipreqs
  pipx ensurepath
  ```

- `update_from_git.sh` – Git auto-sync script (readonly mode only)  
- `makeRelease.py` – Creates ZIP archive for release (ignores `release/` and cache/logs)

### File Permissions

Make sure the main scripts are executable:

```sh
chmod +x 'setup.sh' 'sys_apps.sh' 'run.sh' 'update_from_git.sh'
```

