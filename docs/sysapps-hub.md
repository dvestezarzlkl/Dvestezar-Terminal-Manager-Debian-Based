# SysApps Hub

## OpenVPN inventory (schema 018)

[OpenVPN Manager](../libs/app/menus/app_46_openvpn_manager/README.md#inventura-v-hubu)
registers a one-way `openvpn_inventory` provider. Hub → `vpn` reads reports
across hosts. Regular, manual and headless sync share the same collector.
Only server instances are included. No management commands or policy changes
are sent. The firewall VPN catalog remains independent.

- `openvpn_servers` is keyed by host ID and systemd unit. Networks come from
  server directives. Times are UTC. Check both `observed_at` and `status_at`,
  plus the last provider result in `sync_sources`. A failed sync preserves
  the last successful observation. A verified empty scan clears only that host.
- `openvpn_clients` adds the exact case-sensitive CN. Nullable `online` is
  known only for a complete, fresh status matched by CN. `vpn_ips` contains
  comma-separated virtual addresses at observation time. `fixed_ip` and
  `ccd_state` distinguish an active profile from a retained reservation.
  There is no inferred mapping from CN to a Hub machine or to a serial.
- `openvpn_certificates` stores all observed client serials, index state,
  expiry, optional revocation time and nullable signed CRL membership. Join by
  host ID, unit and CN. Inspect the CRL validity window separately. The source
  item count is the number of servers. All three tables and the provider
  result are committed in one transaction. Reading incomplete CA or CCD data
  must not erase the previous inventory.

**Rollout order** — Deploy a release that knows 018 to every Hub-enabled client
first. Keep the shared database at 017 during this step. The provider is skipped
before local inspection on earlier schemas. Check the fleet, verify a current
database backup and obtain approval before the standard, central schema upgrade.
Older clients reject unknown ledger entries. After migration, verify the next
sync for each reporting host and compare a sample with the local VPN status.

## PHP inventory and extension templates (schema 017)

The Hub menu lists PHP by host with the observation time, observed runtime
versions and SAPIs, managed builds, CLI module evidence and APT metadata.
APT keeps installed versions separate from repository-backed cache candidates.
Host sync sends only those fields and the standard host identity.

The PHP package editor publishes named sets of extension names with an
expected catalog revision. Hub sync downloads that catalog into the host
cache. Loading a template adds extensions to a local draft. Package changes
go through the local APT plan and explicit confirmation. Roll out compatible
clients and take a verified database backup before applying optional
migration 017 to a shared Hub.

### N:M host groups (schema 016)

Migration 016 backfills the legacy primary group and retains it as a compatibility/display mirror. After migration, `host_group_memberships` is the only membership authority. Before migration, the shared resolver uses the legacy single group. Host sync never writes membership. `HubHostGroupAdmin` requires authenticated `hub.groups.read`/`hub.groups.write` and an exact membership snapshot SHA for replacement. Firewall targeting includes every assigned group; same-scope VPN UID ambiguity is rejected. Break-Glass resolves memberships only at issuance and never expands existing grants. The policy revision lock serializes central writes and desired-state delivery. Membership changes refresh desired state only; no remote UFW Apply is allowed. Coordinate fleet upgrade and backup before applying schema 016.

SysApps Hub je centrální inventář instalací Terminal Manageru. MySQL/MariaDB slouží jako přenosová a úložná vrstva; lokální funkce aplikace musí zůstat použitelné i při výpadku Hubu.

## Konfigurace

Globální nastavení se ukládá do `/etc/jb_sys_apps/config.ini` přes běžné `cfg.save()`:

```ini
HUB_ENABLED = true
HUB_DB_HOST = "db.internal.example"
HUB_DB_PORT = 3306
HUB_DB_USER = "sysapps"
HUB_DB_PASSWORD = "..."
HUB_DB_NAME = "sys_apps"
HUB_DB_PREFIX = "sysapps_"
HUB_CONNECT_TIMEOUT = 3
HUB_AUTO_SYNC = true
```

Prefix musí začínat malým písmenem a smí obsahovat pouze malá písmena, číslice a podtržítko. Název databáze smí obsahovat pouze písmena, číslice a podtržítko.

Lokální `SERVER_URL` je historický kompatibilní klíč pro **Service host / FQDN / IP**. Není součástí centrálního settings balíku. Hub jej ukládá do `hosts.service_host` odděleně od systémových `hostname` a `fqdn`, protože systémový název stroje a adresa používaná pro přístup ke službám přes VPN nemusí být stejné.

Původní balíky `SYSHUB1E:` lze dál ručně importovat. Nový obecný export/import používá dynamický balík `SYSAPP1E:` popsaný v [central-settings.md](central-settings.md) a společně přenáší Hub a SMTP.

## Schéma a migrace

Schéma je uloženo ve verzovaných souborech `libs/app/hub/migrations/NNN_name.sql`.

- jediný podporovaný placeholder je `{{PREFIX}}`,
- SQL příkazy odděluje samostatný řádek `-- statement`,
- runtime skládá názvy pouze z validovaného prefixu a pevné allowlist přípony,
- hodnoty se zapisují parametrizovaným SQL,
- provedené migrace ukládají verzi, název a SHA-256 původní šablony,
- checksum mismatch zastaví upgrade a vyžaduje ruční kontrolu.

Akce **Inicializovat/aktualizovat schéma Hubu** může vytvořit nakonfigurovanou databázi a aplikuje pouze migrace dodané s aplikací.

Aktuální migrace:

- `001_initial_schema.sql`: host, adresy, služby, zdroje synchronizace a Node-RED,
- `002_disk_inventory.sql`: globální registr disků a vazby disk-host-device,
- `003_service_host_identity.sql`: samostatná lokální service host/FQDN/IP identita hostu.
- `004_host_metadata_timer.sql`: centrálně editovatelná metadata hostu a hlášené zapnutí hodinového timeru.
- `005_host_groups.sql`: centrální skupiny serverů a volitelné přiřazení právě jedné skupiny hostu; `group_id NULL` = nepřiřazeno.
- `006_firewall_rules.sql`: typovaný katalog firewall pravidel s cílem `host/group/all` a odděleným vlastnictvím `host_local/central`.
- `007_firewall_port_specs.sql`: nezávislé source/destination port expressions.
- `008_firewall_vpn_servers.sql`: katalog VPN serverů a reference pravidel na stabilní VPN UID.
- `009_firewall_rule_order.sql`: explicitní `position` pro deterministické pořadí central policy.
- `010_firewall_policy_state.sql`: central policy revision metadata a per-host desired/delivered/applied stav pro bezpečný web/UI lifecycle bez vzdáleného Apply.
- `011_ssh_security_accounts.sql`: sanitizovaný per-host/per-user efektivní SSH administrátorský audit a risk metadata bez secrets.
- `012_policy_host_decisions.sql`: obecná per-host evidence lokálního Apply/Reject rozhodnutí nad konkrétním policy hash+revision.
- `013_network_lists.sql`: centrálně verzované pojmenované IPv4/IPv6 CIDR seznamy a revision metadata.
- `014_managed_user_profiles.sql`: revisioned Managed User Profiles, per-host ownership/cache/observed drift a auditní Detach stav.
- `015_break_glass.sql`: immutable Break-Glass grants a materializovaný per-host target snapshot s delivery/report stavem.

## Datové sady

- `hosts`: machine-id, systémový hostname/FQDN, samostatný `service_host`, OS, kernel, architektura, hardware a verze sys_apps/JBLibs; navíc `name`/`description` spravované uživatelem a `auto_sync_enabled` hlášené strojem,
- `host_addresses`: samostatný řádek pro každou IPv4/IPv6 adresu a rozhraní,
- `host_services`: SSH, Webmin a ISPConfig včetně zjištěného portu/stavu,
- `sync_sources`: poslední stav každého zdroje,
- `node_red_instances`: instance, služby, URL, Node-RED/Node.js verze, projekt a sanitizovaný Git remote,
- `node_red_editor_users`: uživatelé `adminAuth` a jejich RW/R oprávnění,
- `disks`: globální disk podle jedinečného PTUUID, sdílený název a čas změny,
- `host_disks`: aktuální vazba disku na host, `/dev` zařízení, velikost, partitiony, mounty a systémový příznak.
- `firewall_rules` / `firewall_vpn_servers`: host-local i centrální desired-state s explicitním ownership/target scope.
- `firewall_policy_meta`: globální central writer revision a audit identity posledního writeru.
- `firewall_policy_host_state`: pro každý host desired/delivered/applied hash+revision+čas, poslední Apply status/error; tento stav je určen i pro budoucí web UI.
- `ssh_security_accounts`: sanitizovaný efektivní SSH stav administrátorských účtů hostu včetně role, key count, password/TOTP stavu, efektivních autentizačních metod a risk klasifikace.
- `policy_host_decisions`: aktuální lokální rozhodnutí konkrétního hostu nad přesným `policy_key + hash + revision`, dnes zejména Reject centrální firewall revize.
- `network_lists_meta` / `network_lists`: globální revision a centrální katalog pojmenovaných IPv4/IPv6 CIDR seznamů používaných SSH i Firewallem.

Pole `hosts.name` a `hosts.description` jsou **user-owned**, v budoucím centrálním UI editovatelná, ale lokální SysApps je nikdy neposílá ani nepřepisuje. `name = NULL` znamená zobrazit `COALESCE(NULLIF(name,''),NULLIF(fqdn,''),hostname)`; FQDN se tedy nekopíruje do uživatelského názvu. `description` ukládá surový Markdown jako `TEXT`, při převodu do HTML jej UI musí bezpečně sanitizovat. Pole `auto_sync_enabled` hlásí skutečný stav `systemctl is-enabled jb-sysapps-hub.timer`, nikoli legacy `HUB_AUTO_SYNC`, a samo neprokazuje úspěšný hodinový běh. Při chybě detekce je hodnota neznámá (`NULL`) a dříve známá hodnota v DB se nemaže. Při změně režimu přes menu proběhne best-effort synchronizace core inventáře, aby vypnutí timeru nezůstalo bez zpětné aktualizace.

**Koordinace migrace 004:** starší SysApps 2.3.3 předpokládá přesnou verzi schématu 003; po globální migraci 004 začne hlásit `SCHEMA OUTDATED` a neprovede synchronizaci. Rozšíření tabulky je aditivní, ale kvůli klientské kontrole verze je nutné před migrací připravit sjednocenou aktualizaci ostatních sběrných klientů a zálohu DB. Akce `Inicializovat/aktualizovat schéma Hubu` spustí migraci až explicitně; samotný Update me ji nespouští.

### Skupiny serverů (schema 005)

`host_groups` je centrální, uživatelsky editovaný katalog `id INT UNSIGNED`, unikátní `code` (stabilní klíč pro policy), `name` a Markdown `description`. V `hosts` je jeden `group_id INT UNSIGNED NULL DEFAULT NULL`, s indexem a FK do `host_groups.id`. Nový i existující host je standardně bez skupiny, žádný default group se automaticky nevytváří. V případě vědomého smazání skupiny FK nastaví `hosts.group_id` na NULL. Stejně jako `hosts.name` a `hosts.description` je i `hosts.group_id` **USER-OWNED**: žádný lokální collector jej nesmí poslat ani změnit při core upsertu.

Skupiny hostů slouží pro budoucí cílení pravidel `host` / `group` / `all`. **Nejsou** to skupiny zdrojových IP adres (`home`/`office`/`vpn_admin`); ty mají budoucí samostatný katalog. Tato migrace zatím neobsahuje firewall pravidla ani nespouští UFW. Viz [firewall-manager-design.md](firewall-manager-design.md).

**Koordinovaný rollout 005/006:** SysApps 2.7.0 toleruje známé aditivní migrace 005 a 006 ještě neaplikované, takže může dál synchronizovat core a starší datasety proti v004/v005. Každý provider deklaruje minimální potřebné schéma; lokální `firewall_rules` se před schema 006 pouze přeskočí bez zápisu. Před ručním spuštěním čekajících migrací nejprve aktualizuj **všechny** klienty používající sdílenou DB na 2.7.0 a zazálohuj DB. Starší klient, který nezná 006, vyšší schéma odmítne. DDL spouští výhradně ruční akce `Inicializovat/aktualizovat schéma Hubu`, nikoli běžný Update me; menu vyžaduje dodatečné potvrzení koordinace flotily a zálohy.

### Centrální firewall policy lifecycle (schema 010)

Centrální UI/API smí měnit pouze desired-state přes typovaný trusted writer. Policy hash je deterministický SHA-256 efektivního central rulesetu pro konkrétní host a je autoritou pro stav; globální revision slouží pro optimistic concurrency, audit a zobrazení.

Per-host stav:
- `desired_hash != delivered_hash` = čeká na doručení/cache hostem,
- `desired_hash == delivered_hash && desired_hash != applied_hash` = doručeno, čeká na **ruční lokální Apply**,
- `desired_hash == applied_hash` = aktuální central policy byla úspěšně aktivována nebo při explicitním Apply potvrzena jako NO_CHANGE,
- failed/rolled_back nikdy neposune `applied_hash`.

Delivery ACK vzniká až po úspěšném lokálním validovaném atomickém cache zápisu. Web/Hub/timer nemá a nesmí získat endpoint/capability pro UFW Apply/reload/enable/disable ani pro fresh-SSH token. Jedinou aktivační cestou je explicitní lokální Firewall Manager Apply na cílovém hostu se stávajícím preview/backup/rollback/dry-run/token guardem. Detailní UI kontrakt je v [firewall-central-policy-ui-contract.md](firewall-central-policy-ui-contract.md).

### Policy rozhodnutí a Reject (schema 012)

Schema 012 je společná vrstva pro lokální rozhodnutí nad centrálním desired-state. Rozhodnutí je vždy vázané na přesný `policy_key + policy_hash + policy_revision`. Firewall Manager může aktuální doručenou revizi lokálně odmítnout s povinným důvodem; Hub potom stav hostu zobrazí jako `rejected`, ale centrální desired pravidla se nemažou ani neupravují. Jakmile vznikne nová revize nebo hash, starý Reject se na ni nevztahuje a host je znovu `waiting_for_apply`.

Reject není vzdálený bezpečnostní zásah. Nevolá UFW, sshd, PAM ani rollback/ACK mechaniku. Úspěšný lokální Apply aktuální revize příslušné Reject rozhodnutí vyčistí.

### Sdílené síťové seznamy (schema 013)

Schema 013 drží jednu centrální revision pojmenovaných IPv4/IPv6 CIDR seznamů, například `work`, `home` a `vpn`. Runtime konzumenti dál čtou lokální `/etc/jb_sys_apps/network_lists.json`; Hub synchronizace pouze bezpečně aktualizuje tuto cache a samostatná metadata `network_lists_hub_state.json`.

Firewall Manager config v4 používá stejný katalog pro Node-RED firewall bindings: `source_lists` jsou pojmenované reference vedle přímých CIDR, ne kopie jejich obsahu. Enabled binding rozbalí reference přes existující NetworkLists resolver, jednou načtenou cache a aktuální port instance před Preview, chráněným Apply i publikací host-local pravidel. Neznámý/prázdný/neplatný seznam nebo /0 v rozbalené referenční politice blokuje kandidáta; ANY je samostatná explicitní volba. Po změně rozbalených zdrojů je Apply pending; změna po Preview zruší Apply. Běžná standardní pravidla mimo VPN mohou také nést `source_lists` a přímý CIDR. Společná read-only materializace `resolve_local_firewall_config` využívá jediný snapshot katalogu pro standardní pravidla i Node-RED, zachovává pořadí pravidel, první UID a kontroluje kolize odvozených UID. Při pevném cíli musí rodina všech zdrojů odpovídat cíli. Kompilátor odmítá nerozbalené aktivní reference. Schema 008 nadále publikuje konkrétní host-local pravidla; vypnuté nerozbalené reference zůstávají v lokální konfiguraci. Centrální definice referencí a dynamické host groups zůstávají navazující etapou #3693.

Lokální edit seznamu nejprve uloží funkční lokální konfiguraci, označí ji jako `dirty` a best-effort ji publikuje do Hubu s `expected_revision`. Pokud mezitím centrální revision pokročila, publish skončí konfliktem a **nepřepíše** ani novější Hub data ani lokální neodeslanou změnu. Explicitní `Sync now` synchronizuje pouze dataset síťových seznamů, nikoli celý Hub.

Změna nebo synchronizace seznamu sama nikdy neaktivuje root SSH source-policy ani UFW pravidla. Tyto subsystémy pouze následně uvidí změněný desired vstup a jejich vlastní lokální preview/guarded Apply zůstává povinný.

### SSH security inventář (schema 011)

Schema 011 přidává `ssh_security_accounts` jako čistě read-only inventář efektivního administrátorského SSH stavu. Headless provider `ssh_security_accounts` publikuje pouze sanitizovaná metadata: username, roli UID0/sudo, počet aktivních `authorized_keys`, stav Unix hesla, managed TOTP stav, efektivní `PubkeyAuthentication` / `PasswordAuthentication` / `KbdInteractiveAuthentication` / `AuthenticationMethods`, u UID0 také `PermitRootLogin`, managed sudo NOPASSWD a odvozený risk `OK/WARN/CRIT/UNK` s krátkým důvodem. U TOTP se `READY` a `ON` záměrně liší: `READY` znamená připravený secret/PAM, zatímco `ON` potvrzuje, že je uživatel skutečně v `jb-ssh-totp` a TOTP je pro něj vyžadované.

Do Hubu se neposílá obsah klíčů ani fingerprinty, password hash, TOTP secret, recovery codes ani obsah root source allowlistů. Úspěšný snapshot nahrazuje pouze řádky daného hostu; chyba collectoru zachová poslední úspěšná data stejně jako ostatní providery. Provider deklaruje `min_schema_version=11`, takže klient se schema 010 dál synchronizuje bez tohoto datasetu.

Interaktivní Hub menu nabízí read-only přehled napříč servery, primárně řazený `CRIT -> WARN -> UNK -> OK`, s filtrem a stránkováním. Je to auditní povrch; žádná položka z něj nemění sshd, PAM, účet ani heslo.

Hesla, password hashe, bcrypt hashe, TOTP secrety/recovery codes, SSH key material, Node-RED credentials, SMTP hesla a privátní klíče se do Hubu neukládají.

## Neinteraktivní sběr a plánovač

V hodinovém režimu se v hlavičce menu vedle stavu `systemd timer` uvádí i **Poslední běh služby** (čas startu a výsledek). Jde o poslední systemd spuštění, ať už hodinovým timerem nebo ručně, nikoli o potvrzení posledního automatického triggeru. Údaj se načítá read-only přes `systemctl show` při zobrazení menu; při chybě systemd se zobrazí „nedostupné“ a ostatní ovládání zůstává funkční. V režimech startup/off se tato informace ani nezjišťuje.

V hodinovém režimu se v Hub menu zobrazí také **Ověřit/otestovat systemd synchronizaci**. Nejprve pouze čte skutečný systemd stav obou jednotek (spravované soubory, enabled/active, poslední plánovaný trigger, poslední dokončení služby a exit status, příští trigger). Kontrola času používá u hodinového kalendáře toleranci 65 min kvůli nastavení RandomizedDelaySec=2min a AccuracySec=1min. Čerstvý ruční sběr není důkazem, že se již spustil samotný timer: oba časy se evidují zvlášť. Pokud ještě plánovaný běh nenastal, diagnostika to přizná. Po výpisu se nabídne potvrzený jednorázový běh přes systemctl start jb-sysapps-hub.service; timer se nemění a žádná služba se nespouští před souhlasem uživatele. Čeká se na dokončení oneshot (do limitu služby) a následně se ověří exit status i čerstvý výsledek. Neúspěch lze dohledat v journalctl -u jb-sysapps-hub.service.

Hlavní aplikace nabízí lokální volbu: **startup**, **timer** (každou hodinu) nebo **off**; ruční synchronizace zůstává dostupná vždy, pokud je Hub zapnutý. Výběr režimu je přes JBLibs `select()` (šipky/Enter nebo zkratky S/T/O, ESC bez změny). Prázdná hodnota nového lokálního `HUB_SYNC_MODE` zachovává historickou politiku `HUB_AUTO_SYNC` bez zásahu do stávajících instalací. `HUB_SYNC_MODE` se nikdy nedistribuuje centrálním balíkem `SYSAPP1E`.

Volba **timer** z menu vytvoří spravované jednotky `/etc/systemd/system/jb-sysapps-hub.service` a `jb-sysapps-hub.timer`, aktivuje časovač a teprve pak uloží režim. Timer spouští `run.sh --hub-sync` přes stejný Python virtualenv a bez grafického/terminálového menu. Všechna spuštění sdílejí procesní lock pro synchronizaci, nezávislý na zámku otevřeného menu. Manuální a automatické spouštění mohou koexistovat; při souběhu druhý sběr bezpečně skončí chybou/skipped, ne paralelním zápisem.

Pro ruční ověření lze použít `sudo /opt/sys_apps/run.sh --hub-sync` a `systemctl status jb-sysapps-hub.timer` / `journalctl -u jb-sysapps-hub.service`. V reálné instalaci se cesta určí podle umístění aplikace. Při nedostupnosti centrální DB neproběhne schema upgrade ani změna lokální konfigurace.

## Managed User Profiles – schema 014 / první auditní vrstva

Schema 014 připravuje centrální správu běžných (non-root) `identity.user` profilů bez AD-style slepého push. Profil má stabilní `profile_key` a append-only revision historii. Každá revision ukládá portable `identity.user-template` dokument a dva rozdílné SHA-256: `document_sha256` chrání přesný kanonický dokument, zatímco `state_sha256` reprezentuje semantický stav účtu a záměrně ignoruje volatilní exportní metadata (např. `exported_at`, warnings/binding). Díky tomu opakovaný audit stejného účtu nevytváří falešný drift jen změnou času exportu.

Dokument smí obsahovat veřejné SSH klíče, ale password hash, privátní klíč ani TOTP secret do Hubu nepatří. Password/TOTP `secret_policy` musí zůstat `keep-local`. Centrální zápis jde pouze přes typovaný `HubManagedUserProfileAdmin` s optimistic `expected_revision` a oprávněními `identity.profile.read/write`; přímé plugin SQL není součástí kontraktu.

Per-host stav je oddělený od obsahu profilu a používá ownership režimy:

- **LOCAL** – profil není autoritou; po Detach může zůstat poslední `profile_key`/revision jen jako auditní historie, ale lokální desired cache se odstraní.
- **TEMPLATE-AUDIT** – Hub doručí požadovanou revision pouze do lokální 0600 auditní cache. Host read-only exportem aktuálního účtu vypočte semantic state SHA a hlásí observed SHA nebo bounded audit error. Žádná změna účtu se neprovádí.
- **TEMPLATE-SYNC** – Hub je autoritou pro profilová pole. Desired revision se doručuje do stejné validované 0600 cache, běžné lokální editory profile-owned polí se zamknou a Identity/User menu nabídne přesný Hub plan + výslovný lokální guarded Apply. Lokální password/TOTP secret a kontaktní metadata zůstávají mimo ownership (`KEEP_LOCAL`). `sync_enabled=true` centrální writer nadále odmítá, protože současný `identity.user` handler nemá žádné `SAFE` změny; všechny skutečné identity změny jsou `GUARDED`.

Provider `managed_user_profiles` vyžaduje schema >=014. Jeho `hub_apply_remote` je záměrně pouze **cache applier**: validuje celý desired set a atomicky nahradí lokální soubor `managed_user_profiles_hub_cache.json` s módem 0600. Až po úspěšném zápisu runtime ACKne do Hubu `cached_profile_key/revision/SHA`. Lokální Detach se nejdřív perzistentně zapíše do `detach_requests`; provider jej při příštím úspěšném syncu pošle Hubu, Hub přepne pouze daný host/user na `LOCAL`, vrátí replacement desired set bez odpojeného profilu a teprve cache ACK request odstraní. Výpadek Hubu tedy požadavek neztratí.

Drift se odvozuje z `state_sha256` požadované revision a hostem reportovaného observed SHA (`unknown` / `in_sync` / `drift`); `LOCAL` se vždy zobrazuje jako lokální ownership. `last_applied_revision` je pouze auditní pole rezervované pro budoucí guarded sync, nikoli povolení k aplikaci.

Bezpečnostní hranice této vrstvy: hodinový/startup/manual Hub sync smí měnit pouze validovanou desired **cache**, Detach ownership a centrální audit metadata. Provider ani cache applier nesmí volat `identity.user` plan/apply, `usermod/passwd`, měnit `authorized_keys`/TOTP ani reloadovat sshd.

V `TEMPLATE-SYNC` používá lokální Identity/User menu cached desired revision jako autoritativní zdroj, bindne ji na aktuální `machine_id`, sestaví standardní Desired-State plan a dovolí pouze explicitní `ApplyPolicy(allow_guarded=True, allow_destructive=False)`. SSH změny tím zachovávají existující fresh-session ACK a rollback ochranu. Přímé editory profile-owned polí (sudo/dialout/shell, active `authorized_keys`, SSH access policy, password lock state a TOTP policy) jsou zamčené přes společný ownership guard. Password secret, TOTP secret/enrollment prerequisites a kontakt zůstávají lokální.

Dnešní `identity.user` handler klasifikuje všechny identity změny jako `GUARDED`; nemá žádnou `SAFE` změnu. Proto se `TEMPLATE-SYNC` **nesmí** interpretovat jako unattended Apply z hodinového timeru. Budoucí auto-apply smí vzniknout pouze pro plán, u kterého jsou všechny změny skutečně `SAFE`; žádná `GUARDED` změna se nesmí degradovat na safe jen proto, že profil vlastní Hub.

Hub settings od schema 014 obsahuje read-only cross-host přehled Managed User Profiles: počet profilů, host/user assignment, ownership mode, desired/cache/applied revision, drift a audit error. Lokální CLI actor má pouze `identity.profile.read`. Centrální změny profilu/assignmentu zůstávají za typovaným `HubManagedUserProfileAdmin` a vyžadují autentizovaného caller actor s `identity.profile.write`; lokální read-only menu si write permission samo nepřiděluje.


## Emergency / Break-Glass Access – schema 015

Break-Glass je samostatná aditivní bezpečnostní doména, nikoliv Managed User Profile. Vydání grantu vytváří nový unikátní dočasný účet odvozený z celé 128bit identity grantu; existující účet se nikdy neadoptuje ani neupravuje. Účet je od prvního vytvoření password-locked, přístup je pouze jedním veřejným SSH klíčem, public-key cesta má povinný omezený IPv4/IPv6 CIDR allowlist a účet dostává pouze po dobu grantu SysApps-managed sudo NOPASSWD. Private key do Hubu ani lokálního desired dokumentu nepatří.

Centrální issuance používá actor-gated `HubBreakGlassAdmin`:

- `identity.break_glass.read` dovoluje preview scope a sanitizovaný audit,
- `identity.break_glass.write` vydává immutable grant,
- `identity.break_glass.revoke` označí grant jako revokovaný; host jej odstraní přes replacement desired set.

Scope `host/group/all` se před vydáním vždy materializuje na konkrétní `machine_id`. Preview vrací target count + SHA-256 snapshotu. Issuance znovu načte scope pod DB lockem a při změně membership failne jako TOCTOU konflikt. Pro `group/all` je navíc povinné explicitní `confirm_blast_radius=True`; samotný snapshot SHA není potvrzení blast radius. Aktivní grant se tedy nikdy automaticky nerozšíří na host přidaný později do skupiny.

TTL je povinné kladné celé číslo a typed model jej omezuje na maximálně 7 dní. Hub neposílá už expirovaný grant. Host navíc před první mutací ověří expiry a pozdně doručený expirovaný grant uloží jen jako `REJECTED_EXPIRED`; účet se nevytvoří.

Lokální lifecycle je crash-safe a nezávislý na dostupnosti Hubu:

1. desired grant se atomicky uloží do machine-bound 0600 store,
2. před první systémovou mutací se fsyncne stav `APPLYING`,
3. teprve poté se vytvoří nový locked účet, sudo/NOPASSWD, public key a SSH policy `password=OFF / public_key=CIDR`,
4. po verify se stav změní na `ACTIVE`,
5. persistentní systemd scanner běží po bootu i periodicky offline a expiraci/revoke opakuje idempotentně,
6. revoke nejprve whole-account expiruje, ukončí logind session a zbývající procesy uživatelského UID, odstraní public key/NOPASSWD, smaže přesně vlastněný účet/home a uklidí jeho SysApps SSH policy.

`PENDING` znamená, že žádná systémová mutace nezačala; expirovaný PENDING se pouze odmítne. `APPLYING` znamená možný částečný stav po pádu a po TTL se proto revokuje stejně jako ACTIVE. Neúspěšný cleanup zůstává retryable a lokální stav se nesmí označit jako `REVOKED`, dokud není celý cleanup úspěšný.

Provider dataset `break_glass` vyžaduje schema >=015. Hub posílá vždy jeden **full replacement** desired set pro konkrétní host; prázdný set znamená, že všechny dříve lokálně živé granty mají být revokovány. Provider ACK se provede až po úspěšném lokálním reconcile. Hub sync a offline expiry timer používají stejný lifecycle lock, takže store/account cleanup nemůže probíhat souběžně.

Sanitizovaný audit přes `HubBreakGlassAdmin.list_grants()` vrací grant ID, username, původní scope, requester, reason, CIDR, key fingerprint, created/expires/revoke metadata a per-host delivery/report/applied/completed stav. **Nevrací public key ani žádný private key material.** Při čtení se ověřuje také target count a snapshot SHA proti materializovaným targetům; nekonzistentní auditní DB stav failne.


## Headless provider a sběrné pluginy

Samostatné sběrné moduly jsou interní, důvěryhodné soubory v `libs/app/hub/sys_hub_plg/` a neobjevují se jako další terminálová menu. Jeden modul implementuje `HUB_PROVIDER_KEY` a `hub_collect(context)` a vrací `HubProviderSnapshot` pro aktuálně podporovaný `dataset`. Načítání je sdílené v headless i interaktivním režimu. Stávající `app_*` poskytovatelé zůstávají funkční přes `hub_provider.py` a starší `menu.py` kontrakt, včetně oprávnění v PluginRegistry.

Příklad rozhraní (až po přidání datasetu do centrálního writeru):

```python
HUB_PROVIDER_KEY = "bacula_fd"

def hub_collect(context):
    # Pouze read-only lokální detekce; bez SQL a DB credentials.
    return HubProviderSnapshot("bacula_fd", "inventory_items", items)
```

### Samostatný jednoduchý service collector bez SQL migrace

Od verze 2.4.0 lze v `sys_hub_plg` přidat jediný Python modul, který deklaruje `HUB_PROVIDER_KEY` a `hub_collect(context)`, vracející `HubProviderSnapshot(HUB_PROVIDER_KEY, "service", (HubService(HUB_PROVIDER_KEY, detected=..., status=..., version=...),))`. Tento kontrakt je záměrně úzký: nejvýše jedna služba na plugin, stabilní unikátní klíč shodný s `service_key`, bez rezervovaných klíčů `ssh`, `webmin` a `ispconfig`. Typované údaje zapíše jen pevný centrální writer do stávající `host_services`, a to výhradně pod klíčem příslušného pluginu. Prázdný úspěšný snapshot smaže pouze vlastní záznam, výjimka/selhání ponechá poslední úspěšná data. Core synchronizace nyní maže jen své tři pevné služby, takže nemůže odstranit výsledek sběrného pluginu.

První pilot `sys_hub_plg/bacula_fd.py` bezpečně detekuje Bacula FD pomocí systemd, instalované binárky a verze dpkg; neotevírá `bacula-fd.conf`, neukládá hesla ani nevymýšlí FD port (9102 není zaručené nastavení). Stav `active` neznamená, že funguje centrální zálohování.

Od v2.6.0 přibývá vestavěná podaplikace `app_40_firewall` s read-only UFW providerem. Od v2.7.0 vlastní lokální desired-state soubor `/etc/jb_sys_apps/firewall.json` a editor přes standardní `c_menu`/JBLibs input framework. Import starého JSON/JS používá `selectFile()`; běžné porovnání již nevyžaduje cestu a pracuje s kanonickým lokálním souborem. Lokální editor smí vytvořit jen pravidla tohoto hostu. Samostatný headless collector `firewall_rules` je v schema 006 ukládá jako `origin=host_local,target_kind=host`; nikdy nemaže ani nepřepisuje budoucí centrální `host/group/all` záznamy. Provider deklaruje `min_schema_version=6`, takže před migrací 006 je bezpečně přeskočen. Editace a synchronizace desired-state **stále nikdy** neprovádějí Apply, zápis do /etc/ufw ani UFW reload.

**Důležitá hranice:** obecný dataset `inventory_items`, více služeb/endpointů na jeden collector, plugin-local SQL migrace ani správa firewall/SSH desired-state zatím nejsou implementovány. Pro tyto složitější případy bude v další etapě potřeba samostatný typovaný dataset a centrální kontrola SQL schématu. Plugin nemá SQL spojení ani libovolný writer.

## Provider kontrakt

Dynamická podaplikace může v `menu.py` nabídnout jednosměrný provider:

```python
_HUB_PROVIDER_KEY_ = "node_red"

def hub_collect(context):
    return typed_snapshot
```

Obousměrný provider navíc nabídne applier změn vrácených centrálním writerem:

```python
_HUB_PROVIDER_KEY_ = "disks"

def hub_collect(context):
    return typed_snapshot

def hub_apply_remote(updates):
    apply_validated_updates(updates)
```

Provider nedostává DB spojení, kurzor, SQL ani názvy tabulek. Centrální runtime ověří zdroj a datovou sadu a zavolá pevně známý writer. Zpětné změny se aplikují až po úspěšném commitu databázové transakce.

Každý provider běží odděleně. Chyba provideru:

- nezruší úspěšný core host snapshot,
- nezablokuje ostatní providery,
- zapíše stav `error` do `sync_sources`, pokud je DB dostupná,
- zachová poslední úspěšná data provideru.

Staré záznamy se mažou pouze po kompletním úspěšném snapshotu daného provideru.

## Disk Manager a PTUUID

PTUUID je globální identita celého disku. Název zařízení jako `sda` nebo `nvme0n1` je pouze aktuální lokální vazba.

- tabulka `disks` má nad PTUUID unikátní klíč,
- tabulka `host_disks` drží jedinou aktuální vazbu disku; synchronizace na novém hostu automaticky nahradí starý host a dovolí sledovat fyzický přesun,
- lokální názvy se ukládají s UTC časem změny,
- novější název vyhraje v obou směrech, včetně úmyslného vymazání názvu,
- starý `diskNames` JSON zůstává kompatibilní a při prvním načtení dostane čas podle mtime souboru,
- dva fyzické disky se stejným PTUUID na jednom hostu synchronizaci odmítnou jako pravděpodobně špatně dokončený klon,
- loop zařízení se do globálního registru neposílají.

## Synchronizace

Při startu se provede krátký health-check. Stav je vidět v hlavní hlavičce:

- `DISABLED`,
- `NOT CONFIGURED`,
- `OFFLINE`,
- `DATABASE MISSING`,
- `SCHEMA MISSING`,
- `SCHEMA OUTDATED`,
- `READY`,
- `ERROR`.

Pokud je Hub `READY` a `HUB_AUTO_SYNC=true`, proběhne jeden startup `Sync all`. Ruční synchronizace je přímo v hlavním menu, pokud je Hub zapnutý; položka je aktivní pouze ve stavu `READY`. `HUB_AUTO_SYNC=false` vypíná jen automatiku a ruční synchronizaci neblokuje.

Node-RED Save a změna názvu nebo ID disku spouští best-effort synchronizaci svého provideru. Chyba Hubu nikdy nezmění úspěšnou lokální operaci na chybu.
