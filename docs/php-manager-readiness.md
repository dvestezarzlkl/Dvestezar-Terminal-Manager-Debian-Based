# PHP Manager – přejímka před main

Tento přehled vychází z živého [Redmine #3550](https://plan.zlkl.tech/issues/3550)
a všech osmi podúkolů. Navazuje na [revizi 12449](https://plan.zlkl.tech/issues/3550#note-12449)
a pozdější přejímky RC.17–RC.28. Aktuální workflow řídí Redmine.
Vývojové RC samo neznamená schválení stabilního vydání.

## Jak vybrat moduly při přidání vlastního PHP

V **PHP Manager → a Přidat vlastní PHP vedle stávajících** vyberte řadu.
Pokud máte uložené šablony, průvodce zobrazí verzi a seznam modulů jejího
připraveného balíku CLI/FPM. Pro PHP 8.2.37 profil obsahuje APCu, cURL,
Intl, Mbstring, MySQL, OPcache, SQLite3, XML a ZIP.

- **d** použije jen výchozí moduly z archivu.
- **Číslo šablony** zobrazí už přítomné a požadované moduly, jejich zdroj
  a případné překážky. Šablony upravíte v **t → Správa modulů PHP – šablony**.
- **Potvrzení stažení** dovolí vyzkoušet kombinaci před instalací. Kontroluje
  se verze PHP, Ubuntu, velikost, SHA-256, PHP API, knihovny, CLI a FPM.
  Xdebug se musí načíst jako Zend modul, Imagick musí vytvořit obrázek.
  Závěrečné potvrzení instalace je samostatné. Esc návrh zahodí.

### PHP 8.2 až 8.6 bez repozitáře Surý

Na **Ubuntu 20.04, 22.04 i 24.04 x86-64** lze použít PHP **8.2.37,
8.3.38, 8.4.29, 8.5.14 a 8.6.1**. Běhové prostředí a doplňkové moduly
se sestavují v CI z ověřených zdrojů PHP a jednotlivých projektů. Volba
**d → Stáhnout ověřený build** stáhne přesnou verzi pro daný systém.
Šablona `is_zlkl_tech` využije 9 základních a 16 přidaných modulů.
PostgreSQL přidává také PDO ovladač. Na serveru není potřeba kompilátor
ani repozitář PHP. I místní archiv PHP potřebuje přístup ke stažení doplňků.
Chybějící systémové knihovny oznámí kontrola před přepnutím. Například
Imagick vyžaduje knihovny ImageMagick. Správce je automaticky neinstaluje.

U sestavy bez odpovídajícího archivu modulů může správce použít přesné
balíky z dostupného APT pro stejnou řadu. Zdroj uvidíte v náhledu.
Pokud chybí povinný modul nebo jeho knihovna, instalace se zastaví.

Před potvrzením zkontrolujte žlutě označené testovací verze modulů.
PHP 8.6 používá Xdebug 3.6.0alpha1 a igbinary 3.2.18-dev. Pro PHP 8.2 až
8.5 se používá Xdebug 3.5.3. PHP 8.5 vyžaduje novější igbinary 3.2.17RC1.
Šablona se zapnutým XMLRPC používá na všech
řadách 1.0.0RC3. Testovací verze nejprve vyzkoušejte na samostatném webu.
Pro každou kombinaci se ověřuje přesná verze PHP i Ubuntu, kontrolní součet
archivu a shoda se zdroji modulů. Soubory mezi řadami nekopírujte.

### Aktualizace přidaných modulů bez výměny PHP

V **PHP Manager → vlastní PHP (m8.2 až m8.6) → m Správa modulů vlastního PHP** máte tyto volby.

- **t** přidá požadavky další šablony ke stávajícím. Žádné dříve požadované moduly neodebírá.
- **u** zkontroluje dostupný ověřený balík pro už přidané moduly.
  U shodné sady služba pokračuje bez restartu. Základní moduly včetně
  APCu se aktualizují s PHP. Výpis uvádí verze zdrojů nebo balíků.
- **r** po změně vrátí předchozí sadu přímo z disku, také bez připojení k síti.

Před potvrzením zkontrolujte zdroj, verze a dotčené weby. Po potvrzení
správce zopakuje kontrolu, přepne svůj blok v `php.ini` a restartuje jen
FPM zvolené řady. Její weby se mohou krátce přerušit. Při chybě obnoví
původní konfiguraci a znovu ověří FPM. Neúspěšnou obnovu výslovně ohlásí.
Soubory v `etc/sysapps-modules*` včetně manifestů patří dané instalaci.
Jejich ruční úprava může znemožnit přepnutí nebo návrat.

Načtení Xdebugu samo nezapne vzdálené ladění. Pro web bez ladění použijte
odpovídající šablonu.

## Kde vzít balík a jak ověřit výběr

V kroku **Odkud získat balík PHP?** zůstává nahoře verze, platforma, seznam
modulů a výsledek výběru šablony. Zelená zvýrazní výchozí postup. Uvedená
verze pochází z katalogu nainstalovaných SysApps. Výběr zdroje ji nezmění.

- **d** stáhne přesný balík z uvedeného vydání SysApps na GitHubu.
  Po ukončení operace se dočasná kopie odstraní. Další spuštění ji nepoužije.
- **f** je pro ručně uloženou kopii stejného balíku. Cestu zadávejte na
  spravovaném serveru. Enter otevře prohlížeč souborů v `/var/tmp`.
  Lze vybrat originální ZIP z GitHub Actions nebo odpovídající tar.gz.

Obě cesty kontrolují očekávaný SHA-256. Pokud selže samotné stažení,
průvodce nabídne přechod na soubor. Při neshodě kontrolního součtu
se zastaví. Krok **b** v hlavním menu slouží pouze k naplánování kompilace.

Průvodce před instalací znovu ukáže zdroj, moduly, cílový adresář, službu a socket
FPM a vyžádá si potvrzení. Esc ukončí výběr. Profil každé verze je v
[build_profiles.tsv](../libs/app/php_manager/build_profiles.tsv).

## Doložený rozsah a otevřené body

| Úkol | Doložený výsledek | Co ještě uzavřít před main |
| --- | --- | --- |
| [3551 – architektura](https://plan.zlkl.tech/issues/3551) | Jedno c_menu, sdílené select_check, barvy, service helpery, typy a mapa JBLibs. | Uživatelská přejímka konečného rozsahu. Nevytvářet další framework. |
| [3552 – inventura](https://plan.zlkl.tech/issues/3552) | Přesné buildy, SAPI, registrace a přiřazené weby. CLI úlohy a nejednoznačné Apache vazby zůstávají neověřené. | Znovu ověřit finální sestavení, včetně odlišení zachovaných APT balíků od aktivního migrovaného FPM. |
| [3553 – YAML a CLI](https://plan.zlkl.tech/issues/3553) | Verzovaný YAML profil modulů a source buildu, náhled importu a CLI verify/update/rollback nad backendem menu v RC.28. Inventura a ISPConfig export mají samostatný formát. | Uživatelská přejímka YAML a provozního CLI. |
| [3554 – moduly PHP](https://plan.zlkl.tech/issues/3554) | APT výběr a Apply backend, zachování 65 CLI/FPM modulů při migraci a doplnění APCu. U vlastní instalace doplnění modulů z APT pro stejné API, kontrola CLI/FPM, Xdebugu a Imagicku. | Skutečná běžná APT změna, plošné per-SAPI/Imagick/ImageMagick ověření, ABI a reprodukovatelný export na schválených OS. |
| [3555 – ISPConfig](https://plan.zlkl.tech/issues/3555) | Ověřená pole, YAML, Jailkit a [místní modul Remote API](../libs/app/php_manager/README.md#automatic-registration-through-ispconfig-remote-api) pro správu vlastních CLI/FPM. | Před nasazením ověřit konkrétní verzi panelu, lokální HTTPS a omezený účet. Ruční registraci vlastní řady lze [výslovně převzít](../libs/app/php_manager/README.md#adopting-a-manual-registration). Používaný záznam zůstává chráněný. [Změna PHP jednoho webu](../libs/app/php_manager/README.md#switching-php-for-a-single-website) má vlastní náhled, ověření přes HTTP a návrat. V PHP Manageru 0.24.0 obnovte modul přes p → i. Jedna registrace musí být vlastní, druhá může být i aktivní balíkové PHP-FPM (APT/Surý) s ověřenou binárkou. Je potřeba funkční místní HTTP bez přesměrování. Přechod v obou směrech mění jen vybraný web. Volba r kontroluje i revizi balíku. |
| [3556 – lifecycle](https://plan.zlkl.tech/issues/3556) | Instalace prvního managed 8.2, update dvou buildů i 8.2.36/37, automatický a ruční návrat. APT migrace, samostatné odebrání balíků a offline obnova v izolaci. | RC.27 pokrývá update již migrované instalace s balíky i samostatnou službou. Zbývá uživatelská přejímka tohoto postupu a CLI z RC.28. |
| [3557 – UI a Hub](https://plan.zlkl.tech/issues/3557) | Atomická menu, R/W přehledy, sdílené tabulky, Hub 017 a verzované šablony s náhledem před převzetím. | Konečná UI přejímka, uzavření desired/observed rozsahu a čerstvý report finálního kandidáta po schválení. |
| [3558 – integrace](https://plan.zlkl.tech/issues/3558) | Dev-vm 24.04, skutečný web/FPM/APCu, rollbacky a čisté izolované instalace; samostatné buildy 20.04 a 24.04. | Celá runtime matice 20.04/22.04/24.04, další větve a scénáře CGI/Jailkit/Imagick, knihovny, chybějící modul a drift. CI build se nerovná úplné runtime přejímce. |

### Přesný stav po APT migraci

Na dev-vm byl podle [přejímky 12533](https://plan.zlkl.tech/issues/3556#note-12533)
ponechán aktivní vlastní 8.2.37 v původní službě php8.2-fpm.
Původních 29 balíků a repo zůstávají. V menu je dostupný návrat a samostatná
správa odebrání/obnovy. Samostatná instalace m8.2 má vlastní lifecycle.

V RC.27 je **PHP Manager → k → u** aktualizace již migrovaného
`/opt/phpsys/apt82/current`, a **k → r** ruční návrat mezi vlastními buildy.
Stejné volby zůstávají dostupné po odebrání balíků a předání FPM
`phpsys-apt82-fpm.service`. Při chybě se znovu ověří obnovený build i web.
Původní návrat k distribuci přes obnovu balíků `k → b` a následné
`8.2 → u → r` zůstává samostatný.

### Oprava rollbacku v RC.26

Původní návrat přepočítával transition.json z právě dostupného artifact pinu
a kontroloval APCu podle nového source profilu. Změna budoucího releasu
tak mohla odmítnout návrat funkčního dříve instalovaného buildu.

Nový návrat ověřuje původní artifact identitu v chráněném fingerprintovaném
schema-1 manifestu. Všechny ostatní baseline a runtime hodnoty se musí stále
přesně shodovat s čerstvou inventurou. Nevyhledává budoucí build profil.
Web musí potvrdit APCu aktuálního ověřeného CLI, shodné moduly FPM,
worker správného master procesu a funkční cache. První migrace dál
vyžaduje současný připnutý a ověřený artefakt.

Regrese je v tests/test_php_manager_transition_release.py.
Změněná konfigurace, balíky, weby, sockety, práva či manifest nejsou
touto kompatibilitou omluvené. Při chybě návratu se ověřuje obnovení
původního funkčního managed runtime.

## Pořadí dokončení

1. Uživatelská přejímka lifecycle v 3556 a YAML/CLI v 3553 s RC.28.
2. Doložit zbytek per-SAPI, modulové a OS matice v 3554/3558.
3. Uzavřít podporovaný ISPConfig API a Hub desired/observed rozsah,
   poslední UI přejímku a čerstvý report schváleného finálního kandidáta.
4. Po Janově schválení sloučit ověřenou prerelease do main
   a vydat nový stabilní tag standardním procesem.

## Provozní meze přejímky

- Každá změna má samostatný plán, čerstvou kontrolu a potvrzení.
  Uložený návrh ani Hub sync neprovádí runtime Apply.
- U starého Ubuntu 18.04 nelze používat artefakty pro 20.04/24.04.
- new21 zůstává striktně read-only. V tomto kroku se nepoužívá ani jeho SSH.
- Sdílený Hub, produkční katalog, stable a ostatní stroje se nemění.
  Timer dev-vm zůstává disabled/inactive.
- Zdroj se vyvíjí v Git checkoutu a na dev-vm se dostává výhradně
  standardním SysApps Update. Testovací kopie mají oddělené konfigurace,
  runtime a sítě. Trvalý detail výsledků patří do Redmine a workstate.

