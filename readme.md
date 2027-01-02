# Dvestezar Terminal Manager - Debian Based
<!-- cspell:ignore submoduly,submodul,symlinku,pipx,venv,pipreqs,ensurepath,pushurl,utilitku,standartní -->

v2.26.26-rc.4

[ENG](readme_en.md)

[Náhled](preview_v1-3-1.mp4)

- [OpenVPN Manager – klienti, certifikáty, profily, zálohy, obnova a inventura v Hubu](libs/app/menus/app_46_openvpn_manager/README.md)
- [PHP Manager – výchozí moduly, šablony a zdroj balíku](docs/php-manager-readiness.md)
- [Stavové CLI, SambaVault/CIFS/Node-RED a Zabbix autodiscovery](docs/zabbix-monitoring.md)

## Návrat po výpadku terminálu

Interaktivní `sys_apps` i `sys_apps --local-settings` na běžném terminálu spustí menu v soukromé relaci GNU Screen. Řádek v HOME ukazuje, zda je tato ochrana aktivní.

- **Odpojení** — stiskněte Ctrl+A a pak D. Menu i rozpracovaná operace zůstávají spuštěné. Stejně se zachová výpadek SSH, pokud systém při odhlášení neukončuje procesy uživatele.
- **Návrat** — přihlaste se na stejný stroj pod stejným účtem se stejným způsobem použití sudo. Spusťte `sys_apps` a vyberte `a`. Pokud je původní terminál stále připojený, oba terminály zobrazují i ovládají totéž menu.
- **Ukončení** — skončete běžně v HOME. Odpojené menu se po 15 minutách nečinnosti ukončí samo, pokud lze bezpečně opustit všechna otevřená menu. Zámek se tím uvolní pro automatickou aktualizaci. Připojení terminálu čekání zruší. Běžící operace se nepřerušuje a po jejím návratu začíná nový interval. Časové limity potvrzení i automatický rollback dál běží.

Limit určuje místní `MENU_DETACHED_IDLE_SECONDS` v config.ini, výchozí hodnota je 900. Do centrálních balíků nastavení se nepřenáší. Automatické ukončení používají všechny vestavěné podaplikace i menu nastavení a Hubu. SFTP chrání rozpracovanou konfiguraci celého stromu, Firewall návrhy pravidel a portů a Node-RED změněnou konfiguraci instance. Selhání uložení globálního nastavení nebo UART také zachová rozpracovaný stav. Exit hook může odchod odmítnout bez znovunačtení menu. Vstupní a výběrové dialogy zůstávají chráněné. [Mapa všech menu a jejich kontrol](docs/menu-idle.md) ukazuje přesné zapojení. Nová menu používají [společný kontrakt JBLibs](libs/JBLibs/c_menu.md#ukončení-nečinného-menu).

Setup se pokusí zajistit balík `screen`. Bez něj poběží menu přímo. V existujícím Screen nebo tmux použijte ovládání vlastní relace. Příkazy CLI a plánovač běží přímo. Restart stroje ani pád samotného programu tato ochrana nepokrývá.

## Instalace

Viz níže sekce [Soubory v root adresáři](#soubory-v-root-adresáři) a [Requires](#requires)

**setup.sh**

## Popis aplikace

Dvestezar Terminal Manager je terminálový správce pro Debian-based systémy jako Ubuntu, Debian, Raspbian nebo Orange Pi. Aplikace staví na modulárním menu systému, kde se jednotlivé části načítají jako samostatné pluginy z adresáře `libs/app/menus/app_*`.

Hlavní menu automaticky načte každý plugin, který obsahuje `menu.py`, takže je možné aplikaci rozšiřovat o další systémové nebo servisní nástroje bez zásahu do hlavního menu.

## Aktuální pluginy v menu

### Disk manager

- výpis fyzických disků, partací a image souborů
- mount a unmount partací i `.img` souborů přes loop zařízení
- práce s mountpointy a kontrola, zda je adresář vhodný pro připojení
- operace nad disky a partacemi včetně formátování, shrink a rozšíření partice
- pomocné operace pro zálohování a práci se souborovými systémy

### Swap manager

- vytvoření nového SWAP image souboru
- aktivace, deaktivace a správa existujících SWAP souborů
- zobrazení vytížení RAM a SWAP včetně aktivních SWAP zařízení
- výpis procesů využívajících SWAP
- změna velikosti SWAP image podle stavu systému

### Firewall Manager (UFW) — desired-state editor + chráněný ruční Apply

- lokální verzovaná konfigurace `/etc/jb_sys_apps/firewall.json`: standardní INPUT/FORWARD/OUTPUT pravidla, source/destination IP/CIDR, TCP/UDP zdrojové i cílové porty a rozhraní
- editor podporuje pojmenované source/destination síťové seznamy a pojmenované skupiny portů včetně předdefinovaných služeb, `ssh_cfg` z efektivní konfigurace sshd a vlastního lokálního katalogu; před Apply se vše rozvine na konkrétní pravidla
- Node-RED porty lze svázat se stabilní identitou systémového uživatele instance a povolit z více IPv4/IPv6 CIDR nebo explicitního ANY; port se vždy bere z aktuální konfigurace instance a živý UFW se mění jen ručním guarded Apply
- VPN BAN správa po serverech: seznam OpenVPN serverů -> BAN pravidla konkrétního serveru, včetně expirace a legacy forward-isolation vazby
- preview a Apply pracují se stejným pure compilerem; SysApps vlastní pouze označené OpenVPN, Hard Source Allow a Standard Firewall bloky a ostatní obsah `before.rules`/ `before6.rules` zachovává
- ruční Apply vytváří zálohu, předem aktivuje nezávislý systemd rollback, provede syntax/dry-run validaci, atomický zápis a teprve potom `ufw reload` nebo chráněné `ufw enable`
- po živé změně musí správce potvrdit, že správcovské spojení stále funguje; bez potvrzení nebo při chybě se automaticky obnoví původní soubory i active/inactive stav
- aktivní firewall s `NO_CHANGE` se nereadloaduje; Disable je samostatná potvrzovaná akce
- Hub schema 008 synchronizuje host-local VPN servery a pravidla; schema 010 drží desired/delivered/applied central policy a schema 012 také lokální Reject rozhodnutí. Firewall Manager 0.16.0 ukáže před Apply přesný sémantický `+/-` diff a Reject odešle do Hubu; Hub/hourly sync UFW nikdy automaticky neaplikuje. Node-RED firewall bindings mohou odkazovat na stejné pojmenované IPv4/IPv6 CIDR seznamy jako SSH (schema 013), bez kopírování jejich hodnot.

### Node-RED manager

- instalace nové Node-RED instance pro systémového uživatele
- editace existující instance včetně názvu, portu a dashboard uživatelů
- start, stop, restart, enable a disable systemd služby instance
- zálohy instancí, full backup, seznam záloh a kontrola integrity
- správa service template, sudoers pravidel a HTTPS certifikátů
- spuštění instance jako aplikace, včetně SAFE MODE
- správa globální instalace Node.js a npm, včetně LTS update a uninstallu

### SSH manager

- read-only přehled administrátorských účtů (root/UID0/sudo), skutečných `authorized_keys`, stavu hesla, Google Authenticator/PAM a efektivní `sshd -T -C` autentizace
- root používá existující detail uživatele, ale destruktivní user/sudo/dialout operace a stará nechráněná změna SSH politiky jsou pro root blokované
- pojmenované sdílené IPv4/IPv6 CIDR seznamy (např. práce/domov/VPN) jsou od schema 013 centrálně verzované přes Hub s lokální cache, optimistic revision ochranou a explicitním `Sync now`; jejich synchronizace sama nikdy neaplikuje SSH ani UFW. Root source-policy zůstává key-only z allowlistu a mimo něj root SSH zakázané
- root policy se aplikuje pouze přes `sshd -t` + `sshd -T -C`, předem aktivovaný systemd rollback a potvrzení z nového přímého root SSH spojení
- cyan **Průvodce zabezpečením administrátorského účtu** nabízí idempotentní profily `PASSWORD + TOTP`, `KEY ONLY` a `PASSWORD + TOTP OR KEY`; kombinovaný profil může mít oddělené CIDR/source-listy pro password+TOTP a key. Již správný `OK` profil nabízí jen volitelné CIDR, `OK+` končí bez změny.
- volitelná instalace a per-user správa Google Authenticator/TOTP zachovává historický `jb-ssh-totp` režim key+TOTP a přidává `jb-ssh-pwd-totp` pro password+TOTP; legacy globální `pam_google_authenticator.so` přes PAM include chain je rozpoznán bez nucené migrace
- administrátorský audit je tabulkový, stránkovaný po 25 a filtrovatelný; krátké stavy `LOCK/SET/NONE/N/A`, `K/P/I/M/R` a `OK+/OK/WARN/CRIT/UNK` rozlišují bezpečný profil, CIDR hardening, drift a skutečně slabou login cestu
- Unix password lze bezpečně zamknout/odemknout (`passwd -l/-u`) bez smazání SSH klíčů; změna hesla zachová existující `LOCK` a `passwd -d` se jako bezpečnostní akce nenabízí
- SysApps Hub publikuje agregovaný health i schema 011 sanitizovaný per-user efektivní SSH inventář napříč hosty; neposílá key material, password hash, TOTP secret ani IP/CIDR allowlist
- přehled systémových uživatelů relevantních pro SSH správu
- vytvoření nového systémového uživatele
- správa SSH klíčů uživatele a `authorized_keys`
- nastavení hesla, sudo oprávnění a skupiny `dialout`
- otevření detailního submenu pro správu konkrétního uživatele

### SFTP manager

- správa SFTP uživatelů definovaných v konfiguraci
- vytváření a mazání SFTP uživatelů
- přidávání a odebírání mountpointů do SFTP jailu
- správa veřejných klíčů a jejich přehled v čitelném tvaru
- přepínání mountpointů do read-only režimu
- uložení a aplikace změn do systému až ve chvíli, kdy je správce potvrdí

Podrobněji viz také [sftp_manager_readme.md](sftp_manager_readme.md).

### UART tester

- detekce relevantních sériových portů přes sysfs
- režim vysílač, příjem a rychlé spuštění uloženého testovacího příkazu
- nastavení portu, baudrate, parity, datových bitů, stop bitů a timeoutu
- uložení konfigurace do souboru a její opětovné načtení při dalším spuštění
- generování testovacího příkazu ve tvaru `test{len}n{repeat}`
- nastavení délky testovacího textu a počtu opakování přímo z menu
- diagnostický UART loopback test běžných rychlostí od 9600 do 2 000 000 Bd
- testovací rámce s indexem a Modbus CRC16, kontrola timeoutů, CRC, dat a cizích bajtů
- průběžný stav testu se na obrazovce přepisuje na jednom řádku a po každé rychlosti zůstane souhrn
- plný verbose výpis každého rámce se ukládá do časově označeného logu v globálním `LOG_DIR`

Podrobněji viz také [uart_tester.md](uart_tester.md).

### ZLKL plugin

- v adresáři `app_50_zlkl` je přítomen externí nebo proprietární modul
- protože neobsahuje `menu.py`, hlavní menu ho aktuálně nenačítá a není součástí běžně dostupných položek

## Co aplikace celkově umí

- sjednotit více administrátorských nástrojů do jednoho terminálového menu
- spravovat storage, swap, Node-RED, SSH, SFTP i UART testování z jednoho místa
- ukládat konfiguraci vybraných pluginů do souborů mimo samotný kód
- udržovat globální runtime konfiguraci aplikace v `/etc/jb_sys_apps/config.ini` přes `libs.app.cfg.load()` a `libs.app.cfg.save()`
- konfigurovat hlavní `SERVER_URL` bez portu a mailing pro celou aplikaci v jednom `App settings` menu
- synchronizovat přes SysApps Hub 2.1 identitu hosta, síťové adresy, administrační služby, Node-RED instance a fyzické disky podle PTUUID do centrální MySQL/MariaDB databáze
- přenášet společné Hub a SMTP nastavení šifrovaným balíkem, ručně nebo read-only z centrální HTTPS URL s revision/SHA ochranou
- používat lokalizované texty přes `lng` soubory
- rozšiřovat systém o další pluginy bez úprav hlavního menu

### Technická dokumentace

- [SysApps Hub 2.1](docs/sysapps-hub.md)
- [Centralizovaná nastavení SysApps](docs/central-settings.md)
- [Plugin systém](docs/plugin-system.md)

### Výzva k rozšíření

Aplikace je připravena na rozšiřování o další moduly a podaplikace. Pokud máš nápad na novou funkcionalitu nebo chceš přidat podporu pro specifickou službu, jsi vítán!

Každý nový modul může být jednoduše přidán jako nová podaplikace do adresáře `libs/app/menus/<app_dir>`. Tato struktura umožňuje snadnou integraci do hlavního menu a přehlednou správu kódu.

## Popis vytváření menu aplikací

Hlavní menu se vytváří tak, že projde `libs/app/menus/<app_dir>` kde `app_dir` je adresář aplikace, který musí obsahovat`:
- `menu.py` tento soubor musí obsahovat:
  - property `_MENU_NAME_` které obsahuje text zobrazený pro volbu v hlavním neu
  - class `menu` které bude z hlavního menu voláno jako výchozí menu aplikace

## Hlavní soubor/y


### `run.sh`

Spouštíme pomocí `run.sh` - spouští aplikaci, tento soubor ale neexistuje dokud se neprovede `setup.sh`


### `setup.sh`

Spusťte `sudo ./setup.sh --no-run` z kořene instalace. Setup vytvoří přímo v kořeni fyzický adresář `venv310`. Číslo v názvu je historické. Spouštěč `/usr/local/bin/sys_apps` zůstává odkazem na `sys_apps.sh`.

- Funkční prostředí s Pythonem 3.10 nebo novějším, použitelným pip a konzistentními závislostmi se zachová. Pro novou instalaci nebo obnovu má přednost výslovný `SYS_APPS_PYTHON_BIN`, pak systémový `/usr/bin/python3`. Na starším systému slouží izolovaný Python v `/opt/python/3.10`. Setup nepřepisuje systémový Python a nepřidává PPA.
- Setup předem zkontroluje balíky podle `requirements.txt`. Během výměny používá dočasné místo vedle `venv310`. Po úspěchu přípravu odstraní. Původní cíl známého starého odkazu v `.git` se nemaže. Cizí odkaz se odmítne.
- Pokud chybí Node.js, instalátor může nainstalovat systémový Node.js 22. Chcete-li používat vlastní instalaci, zajistěte dostupnost příkazu `node` před spuštěním setupu.
- Při přerušené aktualizaci po opravě prostředí spusťte `sudo sys_apps --update`. Teprve Update ověří instalaci a dokončí přerušenou operaci. [Podrobnosti](docs/scheduler-runtime.md#physical-python-environment).

### `update_from_git.sh`

Poslední 'neméně' hlavním souborem je `update_from_git.sh` který aktualizuje lokální repo podle aktuálního stavu na GITu. Pokud tu budeme mít nějaké změny tak budou anulovány.  
Script kontroluje jestli je repo v módu readonly, pokud není tak se nespustí a zobrazí hlášení o nutnosti přepnutí do readonly.  
Toto lze provést příkazem z terminálu

```sh
git config remote.origin.pushurl no_push
```
### `assets/portInUse.json` - Seznam instancí v JSON a PHP site

- Pokud je nastaveno tak se soubor JSON a PHP generují vždy při vstupu do menu `Nová/úprava instance`
- Tento soubor je v adresáři `assets` a obsahuje seznam instancí node-red, které jsou aktuálně spuštěny na serveru.
- Kopie tohoto souboru lze nastavit v `config.info` v proměnné `INSTANCE_INFO` např: `INSTANCE_INFO = "/var/www/web"`. Kopie je read pro všechny uživatele, a takto ji lze uložit do webu aby k ní mohlo PHP přistupovat protože u PHP bývá omezeno opendir a nemůže číst soubory mimo web adresář.

Tento soubor se generuje a updatuje pokaždé když se navštíví menu se seznamem instancí, je to json seznam portů které jsou použity pro instance node-red. Lze ho použít kdekoliv je potřeba, např i pro zobrazení pomocí PHP na stránku pro názvy instancí, jejich porty a url

**Příklad:**

```json
{
	"instances": [
		[
			55551,
			"node_instance_1"
		],
		[
			55552,
			"node_instance_2"
		],
      // ...
	],
	"url": "http://moje.domena.url"
}
```

Kopie tohoto souboru lze nastavit v config proměnné `INSTANCE_INFO`, pokud do ní nastavíme adresář, tak se bude tento soubor kopírovat do tohoto adresáře. Např pokud chceme na web umístit info o instancích tak nastavíme kopii do web adresáře, ve kterém např pomocí PHP zobrazíme seznam instancí a jejich porty.

**!!! POZOR !!!** JSON dokáže generovat PHP script pro zobrazení, pro něj jsou v config.ini určeny tyto proměnné:

- **INSTANCE_INFO_COPY_PHP** (bool default `False`) - pokud je `True` tak se bude kopírovat z `assets/php/node_red_instances.php` do adresáře jako je **JSON**
- **SITE_NAME** (string default `"Dvestezar Terminal Manager"`) - název stránky, pro hlavičku a titulky
- **PHP_SCRIPT_CIDRS** (string default `"[ "192.168.0.0/24", "127.0.0.1" ]"`) seznam CIDR adres, které budou mít přístup k PHP skriptu, zadáváme jako JSON string pole string-ů !!! Pokud zadáme `"[]"` nebude omezení zapnuto  
   **V ini souboru zadáváme takto !!! :**
   ```ini
   PHP_SCRIPT_CIDRS = "["10.8.88.0/23"]"
   ```
   Protože config načítá string od první uvozovky do poslední, uvozovky mezi nimi jsou považovány za string
- **PHP_SCRIPT_RENAME** (string default None) - pokud není None tak se použije pro přejmenování PHP skriptu, např. 'index' na index.php, zapisuje se jméno bez přípony .php

## Requires

Co je potřeba ke spuštění ? Hlavně **config.ini** který musíme vytvořit ručně, jinak viz dále ...

### Soubory


#### Nutné pro běh

- `config.ini` je potřeba vytvořit před prvním spuštěním podle `cfg.py` v root aplikace  
  Příklad:
  ```ini
   [globals]
   LANGUAGE                = "cs-CZ"
   SERVER_URL              = "moje.domena.real"
   DEFAULT_JS_CONFIG       = "muj-node-config.default.js"
   TEMP_DIRECTORY          = "/tmp/default_node"
   BACKUP_DIRECTORY        = "/var/backups"
   MIN_WIDTH               = 60
   INSTANCE_INFO           = "/var"        # kam se budou ukládat informace o instancích, pro vypnutí nastavíme "" nebo null


   # Pokud vynecháme bude ssl vypnuto, viz default hodnoty v cfg.py
   # vynecháme zakomentováním nebo nastavením na null None
   # httpsKey = '/root/.acme.sh/moje.domena.real/moje.domena.real.key'
   # httpsCert = '/root/.acme.sh/moje.domena.real/fullchain.cer'

  ```

#### Doporučené

- `/home/defaultNodeInstance.7z` výchozí zabalený adresář s instancí, (není povinné)  
  Tento soubor může obsahovat kompletní instanci node-red v dané verzi, nainstalovanými moduly a základní flow  
  Uvnitř musí být jako root dir adresář se jménem `defaultNodeInstance` a v něm je vpodstatě zabalený (jen potřebný obsah) home uživatelského adresáře  
  ![root](image/readme/Screenshot_11.jpg)  
  ![root](image/readme/Screenshot_10.jpg)  

### Systém

Testováno na Ubuntu 20.04 LTS (s python 3.8) a Ubuntu 22.04 LTS (s python 3.10)

### Python

Používá se Python 3.10 nebo novější. Instalaci balíků z [requirements.txt](requirements.txt) zajišťuje `setup.sh`. Verzi a stav prostředí ověříte přímo v kořeni aplikace.

```sh
test -d venv310 && test ! -L venv310
./venv310/bin/python -V
./venv310/bin/python -I -m pip check
```

### Aplikace z apt

#### 7zip

Postará se o to `setup.sh`, ale pokud to chceme ručně tak ...

```sh
apt install p7zip-full
```

#### Node.js

Postará se o to `setup.sh`, ale pokud to chceme ručně tak ...

Pro bezproblémovou funkčnost musí být node.js instalován globálně, pro aktuální LTS 22 je to takto:

Provádíme pod sudo nebo se sudo příkazem

```sh
curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash -
sudo apt-get install -y nodejs
```


### Submoduly

Postará se o to `setup.sh`, ale pokud to chceme ručně tak ...

Tato app používá submodul 'JBLibs-python', takže po naklonování tohoto repo je potřeba:

```sh
git submodule update --init --recursive
```

Nebo přímé přidání, pokud by nic se submoduly nefungovalo

```sh
git submodule add -b <branch> https://github.com/dvestezarzlkl/JBLibs-python.git libs/JBLibs
```

## Soubory v root adresáři

### `run.sh`

Hlavní soubor kterým se app spouští viz [výše](#runpy)

Tento soubor vytváří soubor `setup.sh` na konci běhu.

### `sys_apps.sh`

Postará se o to `setup.sh`. Při každém setupu ověří, že `/usr/local/bin/sys_apps` míří na `sys_apps.sh` právě této instalace; stale nebo broken symlink po přesunu adresáře automaticky opraví. Existující normální soubor stejného jména nepřepisuje.

Pokud to chceme udělat ručně:

Soubor kterým lze spustit `run.sh` z linku.

**Př. globální spuštění bez modifikace PATH:**

např:

```sh
ln -s /cesta/k/tvemu_skriptu/sys_apps.sh /usr/local/bin/sys_apps
```

Toto vytvoří symlink pro příkaz `sys_apps` který lze potom odkudkoliv spustit příkazem

```sh
sudo sys_apps
``` 

### `setup.sh`

Instaluje potřebné programy, knihovny, submoduly a další související věci vč. **node.js**, **zip** a knihoven potřebných pro aplikaci. Jak bylo uvedeno výše.

### `rq.sh`

Generuje requirements.txt, knihovny které nejsou standartní součástí pythonu

**Soubor:**

- `requirements.txt` obsahuje seznam potřebných knihoven, které můžeme doinstalovat
  - `pip install -r requirements.txt` pro venv
- `rq.log` - poslední log i verzí pythonu pro které bylo generováno

#### Co potřebuje

utilitku `pipreqs`

Pokud máme např čistý ubuntu server kde je python3, a chceme nainstalovat globálně, kde nefunguje pip kvůli externí správě (apt), tak budeme potřebovat `pipx`

Ve virtual env je to jednoduché, stačí mít nainstalovaný pip a pipreqs
Pokud nemáme nainstalovaný pip tak je potřeba ho nainstalovat, např. na ubuntu serveru:

```sh
apt install python3-pip
```

Pokud nemáme nainstalovaný pipreqs tak je potřeba ho nainstalovat, např. na ubuntu serveru:

```sh
pipx install pipreqs

# čteme info co zobrazí a popřípadě, pokud potřebujeme tak nainstalujeme

pipx ensurepath

```

**PO TOMTO KROKU je nutné restartovat terminál !!!!**

Pokud chceme instalovat v prostředí venv tak postup je viz. venv prostředí.

### `update_from_git.sh`

Script pro update, pokud repo používáme jako aplikace a nebudeme nic vyvíjet.

!!! Script má základní ochranu na test přepnutí lokálního repo do readonly, pokud není provedeno, script se nespustí !!!

!!! Script může zrušit nebo přepsat lokální změny v případě ručních změn !!!

Aktualizuje lokální repo podle aktuálního stavu na GITu. Pokud tu budeme mít nějaké změny tak budou anulovány.

#### Přepnutí do readonly - mód aplikace

Lokální repo přepneme do readonly pomocí příkazu z terminálu

```sh
git config remote.origin.pushurl no_push
```

### `makeRelease.py`

Zabalí tento adresář do ZIP, jen se soubory a adresáře, které jsou potřeba a výsledný soubor uloží do podadresáře `release`.

Adresář `release` nebude součástí ZIP a je v `gitignore`.

### logy, __pycache__

Tyto nebudou součástí `release` a  jsou v `gitignore`

## Práva souborů

Spustitelné soubory musí mít samozřejmě práva pro spuštění

Např. pro základní skripty

```sh
chmod +x 'setup.sh' 'sys_apps.sh' 'run.sh' 'update_from_git.sh' 
```

## Aktivace venv

Pro ruční práci v terminálu lze po instalaci aktivovat prostředí aplikace.

```sh
source venv310/bin/activate
```

Zrušení venv je jednouše

```sh
deactivate
```
