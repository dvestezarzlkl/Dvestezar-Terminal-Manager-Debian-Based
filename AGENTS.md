# info pro agenty

## inicializace práce

- Pro dlouhodobý technický kontext, rozhodnutí a stabilní issue identity používej sdílenou ZLKL AI Memory. Stabilní identita problému je `memory.issueIdentity` / Memory `context_key`, ne interní databázové ID.
- Aktuální task, workflow, prioritu a stav práce ber z Redmine, pokud pro práci existuje autoritativní Redmine úkol. Aktuální rozpracovaný checkpoint drž ve Workstate; pro předávání ChatGPT <-> Codex nebo mezi vlákny použij Cowork/DataStore. Git a aktuální source zůstávají autoritou pro přesné chování kódu.
- Scheduler #3843: one 5min tick, separate local release-check (15/30/60/120/360/720/1440min) and Hub (30/60/120/360/720/1440min) intervals plus release-check/auto-install flags; local channel selection and exact release tag, Hub schema gate, root-owned pending marker, early runtime/Hub locks, fresh-process verification and explicit manual repair for partial install. Verify isolated CI and canary acceptance before fleet rollout; never kill active menu sessions or silently run DB migrations.
- `todo_md` není součást aktivního sys_apps workflow a nesmí se používat jako runtime paměť ani task tracker. Historický obsah lze číst pouze jako legacy zdroj, pokud je potřeba dohledat staré rozhodnutí.
- Před zahájením pokračující práce načti relevantní AI Memory issueIdentity, aktuální Workstate/Cowork checkpoint a případný autoritativní Redmine úkol; potom načti kořenový a všechny bližší `AGENTS.md` pro upravované soubory.
- Chat není jediná historie práce. Nové trvalé rozhodnutí nebo technický kontext zapisuj do AI Memory, aktuální rozpracovaný bod do Workstate/Cowork a změny task stavu do Redmine.
- Hlavní repozitář a `dvestezarzlkl/JBLibs-python` používají pro společnou práci cílovou větev `main`.
- Obecně použitelná funkčnost patří do `JBLibs-python`; následně aktualizuj odkaz submodulu `libs/JBLibs` v tomto repozitáři.
- Desired-State architektura má pevnou hranici: reusable parser/typed model/target matching/resources/handler registry/Plan-diff core patří do `JBLibs-python/desired_state`; `sys_apps` vlastní host orchestration, guarded Apply/verify/rollback/audit, Hub distribuci a konkrétní capability handlery. Hub nesmí Desired-State degradovat na vzdálený shell. Historický `cfg_agent_executor` je pouze legacy vstup/reference a jeho opcodes se překládají explicitně do typed modelu.
- Break-Glass je samostatná aditivní bezpečnostní doména, ne varianta Managed User Profile. Grant používá deterministický unikátní účet odvozený z celé 128bit identity grantu, výhradně veřejný SSH klíč, zamčené Unix heslo, povinný omezený CIDR allowlist a konečné TTL. Expirace se musí ověřit před každým Apply a lokální cleanup musí fungovat bez Hubu. `group/all` scope se při vydání materializuje na konkrétní hosty, aby se po potvrzení blast radius aktivní grant nerozšířil na nově přidané členy. Audit smí obsahovat requester/reason/scope/čas/fingerprint, nikdy private key.
- Lokální Break-Glass lifecycle musí persistovat `PENDING -> APPLYING` atomicky/0600 a fsyncnout jej před první systémovou mutací. `PENDING` znamená, že mutace ještě nezačala; expirovaný PENDING se pouze odmítne. `APPLYING` znamená, že po pádu mohl zůstat částečný účet/policy, proto jej expiry cleanup po TTL revokuje stejně jako ACTIVE. Revoke musí být idempotentní a neúspěch musí zůstat v lokálním stavu pro další offline retry.
- Break-Glass revoke musí ukončit i aktivní session: po `expire_system_user()` použij JBLibs `terminate_system_user_sessions()` ještě před odstraněním klíče/usera. Tím TTL neznamená jen zákaz nového loginu. Selhání session/process cleanupu se zapisuje jako neúplný revoke a musí zůstat retryable; neimplementuj vlastní `loginctl`/`pkill` v SysApps.
- SysApps Desired-State executor nesmí mít univerzální shell/command handler. Každá mutující capability musí být explicitně registrovaný typed handler se snapshot/precondition/apply/verify/rollback kontraktem. `precondition()` musí pod executor lockem potvrdit, že snapshot stále odpovídá naplánovanému Change; změněný stav abortuje před první mutací. Veřejný plan/audit nesmí serializovat operation params ani Change before/after a audit nesmí persistovat libovolný text handler exception; secrets patří za external resource reference. Guarded/destructive změny vyžadují explicitní policy gate, Apply používá vlastní headless flock a selhání verify nebo finálního auditního zápisu musí vyvolat reverse rollback. Headless `desired-state` CLI zůstává pouze `validate/inspect/plan`; production mutace se zpřístupňuje jen přes explicitní lokální guarded UI konkrétní capability, dokud nebude samostatně navržen bezpečný remote/automatic Apply kontrakt.

## runtime prostředí, lokální data a testy

- Integrační a fyzické testy na cílovém terminálu může provést uživatel. Připrav přesný scénář nebo příkazy, výsledek nepovažuj za fyzicky ověřený, dokud jej uživatel nepotvrdí; potvrzený trvalý technický výsledek zapiš do AI Memory, aktuální checkpoint do Workstate/Cowork a případný stav úkolu do Redmine.
- Zdrojový kód `sys_apps` se na cílovém ani vývojovém/testovacím stroji přes SSH nikdy neupravuje, nepatchuje ani lokálně necommituje. Source změna musí nejdřív vzniknout v kanonickém Git repozitáři a na každý cílový, vývojový i testovací stroj se nasazuje pouze standardním SysApps Update mechanismem. Přímý přístup na zařízení používej jen pro diagnostiku, konfiguraci nebo runtime test chování. Standardní Update je povinná součást integračního ověření, protože současně testuje updater, Git historii, submoduly a instalační/update kontrakt aplikace.
- Živá konfigurace v `/etc/jb_sys_apps` a provozní logy v `cfg.LOG_DIR` nejsou součástí repozitáře. Používej společné funkce pro konfiguraci a logování. Nevytvářej v kořeni pomocné symlinky `etc_jb_sys_apps` ani `log`. Neodvozuj živé hodnoty z Gitu.
- Podle rozhodnutí Jana v [#3843](https://plan.zlkl.tech/issues/3843#note-12910) je `venv310` fyzický adresář v kořeni aplikace, ignorovaný Gitem. Název neurčuje verzi Pythonu. Setup vybírá pro daný systém podporovaný interpreter, ověřuje pip a závislosti a oznamuje každou výměnu. Funkční podporované prostředí zachová. Závislosti řeš přes `requirements.txt`, `setup.sh` a `venv_install_step.py`.
- Na main nevytvářej symlink na venv ani prostředí či zálohy v `.git`. Příprava a návrat při chybě smějí použít jen dočasný pracovní adresář mimo `.git`. Po úspěchu nezůstávají nové kopie. Neodstraňuj staré adresáře v `.git` podle vzoru jména. Zálohy pro opakované scénáře a zkoušky rollbacku patří do izolace nebo na dev-vm. Před vydáním ověř v obou kanálech skutečný typ a cestu venv, pip, návrat po chybě a úklid. Změnu tohoto kontraktu předem projednej s Janem.
- Systémové utility potřebné za běhu musí instalovat `setup.sh`. Volitelná funkce nesmí kvůli chybějící utilitě ukončit celou aplikaci už při importu; konkrétní a bezpečnou chybu má vrátit až při použití dané funkce.
- Přenositelné globální konfigurace přidávej jako samostatně verzované handlery v `libs/app/settings_package.py`; handler musí mít export, úplnou validaci/normalizaci, apply bez vlastního `cfg.save()`, seznam měněných config klíčů pro rollback a bezpečný preview bez tajných hodnot.
- Bootstrap `SETTINGS_URL`, `SETTINGS_PASSWORD`, volitelné `SETTINGS_AUTH_USER`/`SETTINGS_AUTH_PASSWORD`, `SETTINGS_IMPORT_POLICY`, auto-update, lokální revision, SHA-256 a podpis aplikovaných sekcí se nikdy nesmí stát importovatelnou sekcí centrálního balíku. HTTP credentials patří pouze do Authorization hlavičky, ne do URL; klient z centrální URL pouze čte a export/upload na URL neimplementuj.
- `SERVER_URL` je kompatibilní historický klíč pro lokální service host/FQDN/IP, nikoli centrální settings URL. Nové hodnoty neobsahují scheme, port ani path; synchronizace Hubu bez platné hodnoty skončí stavem NOT CONFIGURED. Tento lokální údaj se nikdy nepřenáší v SYSAPP1E. V Hub host inventáři se ukládá jako samostatné `hosts.service_host`, odděleně od systémových `hostname` a `fqdn`.
- Lokální centralizovaná importní politika musí být dynamická podle registru sekcí: každá sekce podporuje celé `Skip`, handler může deklarovat jemnější `policy_fields`; změna politiky musí zneplatnit lokální podpis aplikace, aby se stejná revision znovu vyhodnotila.
- Centrally managed lokální editory určuj z posledního úspěšného `SETTINGS_LAST_APPLIED`: aplikovaná sekce je běžně skrytá, `:skip` není managed a `keep=...` pole zůstává lokální. Procesní flag `--local-settings` musí být zpracovaný před central download/decode, nesmí se persistovat ani exportovat a na jeden běh odemkne managed editory i při rozbité centrále. Změna managed hodnoty v override režimu vymaže pouze `SETTINGS_LAST_APPLIED`, aby se při příštím úspěšném startu znovu aplikovala i stejná revision. Bootstrap Centralized settings a `SERVER_URL` zůstávají vždy lokálně dostupné.
- SMTP import nesmí tiše přepsat již nastavený odlišný host nebo již nastavenou From adresu. Ruční import vyžaduje potvrzení a automatický import konfliktní SMTP sekci přeskočí jako celek s varováním, zatímco ostatní sekce mohou pokračovat.
- Obousměrný Hub provider může vedle `hub_collect(context)` nabídnout `hub_apply_remote(updates)`. Provider nedostává DB/SQL a zpětné změny se smějí aplikovat až po úspěšném databázovém commitu.
- Společný editor pojmenovaných IP/CIDR seznamů vlastní `libs/app/menu_network_lists.py`. HOME, SSH, Firewall a Hub používají stejný `c_menu` submenu a `NetworkLists`/Hub sync; žádný editor nesmí implicitně provést Apply.
- Sdílený policy-control kontrakt odděluje central desired/cache od lokálního Apply. Reject je lokální rozhodnutí svázané s přesným hash+revision a synchronizuje se do Hubu bez změny desired policy. Pojmenované síťové seznamy jsou od schema 013 centrálně verzované přes Hub, ale `/etc/jb_sys_apps/network_lists.json` zůstává lokální runtime cache; sync seznamů nikdy sám neaplikuje SSH ani UFW. Konflikt revision musí zachovat lokální neodeslanou změnu i centrální novější stav.
- Hub inventarizace má i neinteraktivní spuštění `--hub-sync`; nemá importovat c_menu ani používat jeho session lock. Nové read-only sběrné pluginy patří do `libs/app/hub/sys_hub_plg` podle provider kontraktu. SQL migrace zůstávají výhradně centrální, s checksumy a pevnou allowlist tabulek; žádný collector neprovádí SQL přímo.
- Lokální režim HUB_SYNC_MODE (startup/timer/off) není součástí SYSAPP1E, výchozí prázdná hodnota zachovává HUB_AUTO_SYNC. Timer změny vyžadují úspěšné systemd enable/disable dříve, než se režim uloží.
- Disk Hub rozlišuje globální katalog PTUUID/názvů a aktuální host-device vazby. Lokálně známý pojmenovaný disk se synchronizuje i odpojený, ale pouze fyzicky nalezený disk smí vytvořit `host_disks` vazbu nebo aktualizovat velikost a čas posledního nalezení. Starší util-linux (ověřeně Ubuntu 18.04) nemusí v `lsblk` podporovat `MOUNTPOINTS` ani `PTUUID`; obecný fallback patří do JBLibs `fs_utils`: singular `MOUNTPOINT` normalizovat a whole-disk PTUUID read-only doplnit přes `blkid`, ne shodit celý Disk/Hub provider.
- Disk Manager příprava Machine ID pro první boot záměrně nevytváří nové ID okamžitě. Prázdný `/etc/machine-id` a jednotka s `ConditionFirstBoot=yes` zachovávají first-boot stav také pro další projektové služby; neměnit na okamžitou generaci bez vědomé změny tohoto kontraktu.
- Systémový disk se v Disk Manageru zobrazuje kompletní včetně partition a mountpointů, ale je read-only s výjimkou uživatelského názvu. Celodisková záloha/obnova, přímá změna PTUUID za běhu, mount/umount systémových partition a operace měnící filesystem nebo layout musí být zakázané nejen v menu, ale také obrannou kontrolou v callbacku. Jediná povolená výjimka pro PTUUID je explicitně připravený one-shot initramfs workflow: dvojí potvrzení včetně opsání nového UUID, GPT backup, kontrola původního PTUUID/velikosti/PARTUUID, změna výhradně přes `sgdisk --disk-guid` před mountem rootu a povinná kontrola po bootu. V initramfs ověřuj PARTUUID přes `lsblk`, ne přes `blkid -p -s PARTUUID`, protože na některých Ubuntu Server/eMMC kombinacích vrací druhý způsob prázdnou hodnotu; finalizační systemd unit musí před armingem projít `systemd-analyze verify`. `lsblkDiskInfo.isSystemDisk` v JBLibs musí stav dědit z child partition.
- `assets/tokens/readme.md` dokumentuje lokální přístupové tokeny. Soubory `assets/tokens/*.cd` jsou ignorované Gitem, obsahují citlivé údaje a nesmí se vypisovat do logu, chatu, diffu ani commitu.
- Plugin systém má čtyři oddělené zdroje stavu: `.gitmodules` pro Git cestu/URL, `pluginy.jsonc` pro katalog a výchozí politiku, `/etc/jb_sys_apps/plugins.jsonc` pro lokální enable/disable a `assets/tokens/<id>.cd` pro přístup. Formát a postupy udržuj v `docs/plugin-system.md`; token nikdy nesmí implicitně přebít lokální `enabled: false`.
- Startup kontrola dostupné aktualizace je pouze best-effort core check: používá read-only `git ls-remote --refs` pro `main` a immutable lightweight tagy `sys-apps-vX.Y.Z`, stávající bezpečné credentials, krátký timeout a krátkou cache. `main` je pouze diagnostický development HEAD; instalovatelný update určuje nejnovější platný release tag. Při startu nikdy nesmí spouštět fetch/pull, submodule update, plugin update ani `setup.sh`; síťová chyba pouze nastaví stav `check unavailable`.
- Core release je autoritativně přesný commit hlavního sys_apps repozitáře označený lightweight tagem `sys-apps-vX.Y.Z`. Tento commit už nese gitlinky JBLibs a plugin submodulů, proto jejich SHA neduplikuj do release metadat. `release.json` je explicitní release trigger a musí mít stejnou verzi jako `cfg.VERSION`, README a changelog. Updater smí fetch/fast-forward pouze přesný release tag/SHA; nesmí znovu zavést `git pull` pohyblivého `main`, nesmí downgrade a non-FF/divergentní stav musí odmítnout. Pokud už Git/submodul stav změnil a následný setup selže, update je nekompletní a proces musí skončit nenulovým exit kódem; samotný posun HEAD není úspěch.
- `setup.sh` / `venv_install_step.py` vlastní globální launcher `/usr/local/bin/sys_apps` pouze jako symlink. Každý setup musí ověřit, že míří na `sys_apps.sh` aktuální instalace a stale/broken symlink po přesunu rootu atomicky opravit. Normální soubor, adresář nebo jiný non-symlink objekt stejného jména se nikdy automaticky nepřepisuje.
- Startup bootstrap musí mít INFO milestone logy s elapsed časem přes hlavní blokující hranice: cfg/load, logger/jazyk/terminal/import hlavního menu, runtime preflight, discovery/import dynamických `app_*`, update-check, central settings, Hub a handoff do `c_menu`. Startup nesmí obsahovat umělý pevný splash delay. Logy mají diagnostikovat čekání bez vypisování credentials nebo obsahu konfigurace.
- Obrázky vložené do Markdown dokumentů přes VSCode Office Viewer se ukládají relativně jako `image/<nazev_md>/resources.*`; tuto strukturu zachovej při úpravách dokumentace.

## GitHub konektor a malé změny ve velkých souborech

- GitHub konektor při přímé úpravě existujícího souboru vyžaduje kompletní nový obsah. Nepřepisuj proto velký soubor z neúplného nebo zkráceného výpisu.
- Pro malé změny ve velkých souborech použij `.github/scripts/apply_repo_changes.py`, `.github/workflows/apply-repo-patch.yml` a JSON manifest v `.github/changes/`.
- GitHub Actions manifest runner cannot push changes to .github/workflows/ with its GITHUB_TOKEN (missing workflows permission). Apply workflow-file changes separately through the authorized GitHub connector from complete current small workflow files, using exact replacements and a guarded branch update. Keep application source patches in the manifest.
- Vytvoř větev `automation/<nazev>` z aktuálního `main`, přidej manifest a otevři draft PR do `main`. Workflow ověří přesné výskyty, zachová LF/CRLF, provede náhrady, odstraní manifest a commitne výsledek do stejné větve.
- Po proběhnutí Actions zkontroluj výsledný diff a teprve potom PR sluč.
- Manifest používá `version`, `commit_message` a pole `replacements`; každá náhrada obsahuje `path`, přesné `old`, `new` a obvykle `expected: 1`.

## changelog

Po každé změně kódu je potřeba aktualizovat `changelog.md` v poslední verzi na začátku. Changelog je řazen nejnovější verzí nahoře.

## verze

- Větší změna, která patří pouze do hlavní aplikace `sys_apps` / hlavního menu a není samostatnou změnou pluginu ani JBLibs, má běžně zvýšit verzi hlavní aplikace.
- Kompatibilní oprava nebo menší provozní změna používá patch verzi; větší nová funkce hlavní aplikace minor verzi; nekompatibilní nebo zásadní architektonická změna major verzi.
- Drobné změny uvnitř právě rozpracované a dosud nevydané verze nemusí zakládat další verzi, ale musí být uvedené v jejím changelogu.
- Hlavní verze je uvedená v `changelog.md`, `libs/app/cfg.py` a badge v `readme.md`. Všechny tři hodnoty musí být stejné, jinak může vzniknout problém při update.
- Verze pluginů a JBLibs se spravují samostatně; jejich změna sama o sobě automaticky neznamená zvýšení hlavní verze, pokud nejde zároveň o větší uživatelskou změnu `sys_apps`.
- SysApps nastavuje `c_menu.globalTitle` na aktuální FQDN/hostname, aby identita spravovaného stroje zůstala viditelná ve všech podmenu; hlavní HOME používá `showGlobalTitle=False`, protože FQDN už obsahuje ve vlastním systémovém souhrnu. Nové podaplikace tento globální kontext standardně neskrývají.

## verze knihoven

pokud má scritp v sobě někde na začátku `version` nebo `__VERSION__` tak je potřeba aktualizovat i tuto verzi, changelog by měl mít stejný název jako je název souboru s knihovnou, pokud neexistuje tak jej vytvoříme`

## aplikace

- Před návrhem nové funkce v podaplikaci načti [mapu sdíleného frameworku](docs/shared-framework.md) a použij existující společný vstup. Obecné chování doplňuj v JBLibs a nepřidávej jeho druhou implementaci do spotřebitele.
- Zaškrtávací výběr patří do `JBLibs.input.select_check()`. Porty, síťové seznamy a rozšíření PHP jej volají přímo.
- Tabulku v menu skládej přes [společný vzor JBLibs](libs/JBLibs/table.md#stránkovaná-tabulka) a `render_table_rows()`. Nevolitelná hlavička sloupců patří těsně nad data v menu, akce pod data. V `select(itemsOnPage=...)` mají hlavička, legenda a akce `still=True`. Pořadí určuje jejich polohu.
- Barvy a práci s terminálem ber z JBLibs `term` a `c_menu`. Ve spotřebitelích nepoužívej vlastní ANSI/CSI sekvence. Uživatelské texty podaplikací načítej dynamicky z `lng` přes `loadLng()`.

Aplikace i pomocná výběrová menu jsou založená na `c_menu`. Hlavním prostorem pro menu a podaplikace je `libs/app/menus`.

`libs/app/menus/menuBoss.py` obsahuje hlavní dynamickou menu class. Vyhledává podadresáře začínající `app_`; pokud podadresář obsahuje správně definovaný `menu.py`, načte jej jako položku hlavního menu.

`libs/app/menus/menu.md` je dokumentace struktury a funkcí menu, nikoliv hlavní wrapper nebo hlavní menu class.

Pokud během vývoje vznikne potřeba samostatného nástroje nebo rozsáhlejšího submenu, navrhni jej jako novou podaplikaci, aktuální task/evidenci veď v Redmine nebo Workstate a trvalé architektonické rozhodnutí v AI Memory; potom vytvoř nový adresář `libs/app/menus/app_<poradi>_<nazev>` se souborem `menu.py`.

Aktuální podaplikace zahrnují mimo jiné UART tester, SSH manager, SFTP manager, Node-RED instance manager a self-updater.

## struktura

- sys_app je název a vstupní bod do app
- libs je složka s knihovnami, které jsou volány z app a z jednotlivých instancí
  - libs/app je hlavní knihovna pro tuto app
    - libs/app/menus je složka s menu pro app, jednotlivá menu nemusí být jen menu jako takové, ale mohou tvořit vlastní celou podaplikaci
- libs/JBLibs jsou vlastní knihovny - takový malý framework
  - libs/JBLibs/c_menu je hlavní knihovna a class pro práci s menu
  - libs/JBLibs/term.py je knihovna pro práci s terminálem, print, klávesový vstup, barevný výpis, atd.
  - libs/JBLibs/input.py je knihovna pro práci s klávesovým vstupem, čtení znaků, atd., confirm, select z voleb, selectDir, selectFile atd.
  - libs/JBLibs/fs_utils.py je knihovna pro práci se souborovým systémem, čtení, zápis, rozložení disku a jiné fs příkazy, atd.
  - libs/JBLibs/fs_swap.py je knihovna pro práci s swapem, zjištění velikosti, zapnutí/vypnutí, atd., tvorba atp
  - libs/JBLibs/systemdService.py je knihovna pro práci se systemd service, tvorba, editace, restart, status, atd. v jedné class s info classy, včetně timerů
  - libs/JBLibs/format.py je knihovna pro formátování textu, jako převod na jednotky kB, datetime, řešeno přes class pro daný formát
  - libs/JBLibs/jbjh.py je knihovna s pomocnými funkcemi pro různé účely, převážně pro validaci a normalizaci hodnot, např. is_int, is_float, is_bool, atd. víc viz libs/JBLibs/jbjh.md
  - libs/JBLibs/git.py je knihovna pro práci s git repozitářem, zjištění stavu, update z gitu atp
  - libs/JBLibs/sftp je knihovna pro práci s SFTP konfigurací v systému, jako uživatelé přístup, certifikáty userů, mountpointy přes sambu (sandboxy) atd.
  - SFTP SambaVault dostupnost má dvě rovnocenné cesty nad jedním JBLibs invariantem: runtime Apply a managed post-boot reconcile service. Úspěch vyžaduje přesnou shodu app-owned managed CIFS ve finálním `/etc/fstab` s live mount tabulkou; žádná cesta nesmí považovat samotný `smbd=active`, úspěšný návrat `mount` ani pouze batch-affected subset za důkaz kompletní dostupnosti.
  - libs/JBLibs/sftp/ssh.py je knihovna pro práci se SSHD démonem a pomocné funkce jako generování certifikátů a jiná správa SSHD
- `libs/app/cfg.py` je runtime konfigurace celé aplikace načtená z `config.ini`; je to jiný kontext než `libs/app/c_cfg.py`, které patří k dynamické konfiguraci node-red instancí.
- Aplikační nastavení patří do hlavního `menuBoss.py` a ukládá se do globálního `config.ini`; zahrnuje `SERVER_URL` i mailing a malé související submenu klidně nech v jednom `menu.py`, pokud není rozsáhlé.
- `libs/app/cfg.py` má mít jednoduché `load()` a `save()` wrappery; `save()` je nová nadstavba nad dříve read-only app configem a interně používá sdílený helper v `libs/JBLibs/helper.py`.
- Pro nápovědu ve vstupních polích používej `get_input(..., titleNote=...)`, klidně s víc řádky přes `\n`; nepřidávej kvůli tomu nový prompt helper, pokud už to stačí.
- Pro výběr z konečného seznamu možností (režimy, stavy, akce) používej JBLibs `select()` a `select_item`, nikoli číselný `get_input()`; ESC má výběr zrušit bez zápisu do konfigurace či volání systémových změn.
- U SMTP měj režim a port svázané dohromady; výchozí porty jsou `plain=25`, `starttls=587`, `ssl=465` a port `993` je obvykle IMAPS, ne SMTP.
- V mailovém submenu používej ESC jako návrat a neschovávej to za vlastní `b` back položku.
- `SERVER_URL` je aplikační adresa bez portu; v menu je lepší nabídnout FQDN, lokální IPv4 a ruční zadání.
- Záhlaví menu skládaj přes `c_menu_block_items` podobně jako `appHelper._setAppHeader`: jeden titulkový řádek a samostatné stavové řádky přes `append(("label", "value"))`, ne mix všeho do jediné hlavičky.
- Pokud submenu má jen pár souvisejících akcí nebo vlastních podsubmenu, nech je klidně v jednom `menu.py`; rozděluj až ve chvíli, kdy už je to fakt větší nebo sdílené napříč více místy.

- Interaktivní SysApps single-instance guard používá autoritativní `flock` nad `/tmp/jb_sys_apps.lock`; metadata v lock souboru jsou pouze diagnostická. Při blokaci se recovery UI staví výhradně přes JBLibs `select()`/`confirm()`, ne přes ruční `print/getKey/input`. Soft/force stop je povolen pouze po opakovaném ověření stejného PID + process start identity + stejného lock holderu + SysApps command identity; nikdy se nesmí killovat automaticky.
- Dlouhé interaktivní operace používají `runtime_operation(...)`/ `tracked_operation(...)` a `touch_runtime_operation()` pouze při skutečném postupu mezi bezpečnými kroky. Heartbeat není periodický timer: pokud se operace uvnitř kroku zasekne, heartbeat musí zestárnout a po ochranném okně umožnit recovery. Headless/oneshot cesty bez interaktivního locku mají tracker jako no-op.

- All SysApps code that places or removes managed `sshd` policy must use the shared `JBLibs.sshd_config` backend. If the validated global `sshd_config` actively Includes the managed `sshd_config.d` directory, dedicated drop-ins are mandatory; the main-config backend is only a legacy compatibility fallback and must use clearly marked `# BEGIN/END SysApps managed SSHD: <id>` blocks before the first `Match`. When active Include later appears, explicit Apply must migrate the managed block out of the main config into a drop-in. Do not select this behavior from Ubuntu/OpenSSH version strings and do not maintain a parallel backend in an app module.
