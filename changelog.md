# Changelog

## v2.26.26-rc.5

- JBLibs 1.3.12 opravuje společný `c_unit.stop()` pro služby i časovače: úspěch vyžaduje návrat příkazu bez chyby a ověřený stav inactive. Neznámý stav a stále běžící/deactivating jednotka nejsou úspěch. Oprava odhalená skutečným stop/start testem monitoringu platí i pro ostatní správce služeb, bez per-use workaroundu (#3893).

## v2.26.26-rc.4

- Headless `sys_apps status --json` pro SambaVault/SMB, úplný CIFS invariant a Node-RED; explicitní lokální minutový collector a veřejná atomická cache pro neprivilegovaného agenta (#3893). Šablona Zabbix 7.0 má LLD, položky a triggery, rozlišení neznámého stavu a kontrolu stáří dat. Sdílí původní parsery/služby i identitu hostu, neprovádí Apply. Nečitelný sběrač má pevný timeout a nezruší dosavadní inventuru.

## v2.26.26-rc.3
- OpenVPN Manager 0.10.1 opravuje cestu WorkingDirectory v jednotce automatické obnovy. Před instalací provádí skutečný systemd-analyze verify nad službou a časovačem. Regresní test ověřuje i odmítnutí chybné varianty s uvozovkami. Změny z neúspěšné aktivace RC.2 se vrátily bez zápisu CA či certifikátů (#3853).

## v2.26.26-rc.2

- OpenVPN Manager 0.10.0 nabízí schválenou hodinovou obnovu CRL a serverového certifikátu se stejnou CA a serverovým klíčem. Zachovává odvolání, klientské profily a CCD. Výměna serverového certifikátu zahrnuje výslovně schválený restart konkrétní instance, vrácení po chybě a zotavení z přerušeného zápisu (#3853).
- Katalog pojmenovaných CCD tras rozlišuje push a LAN za klientem (iroute), kontroluje kolize a existující serverové trasy. Přidání klienta a jeho detail používají společný checkbox výběr. Obnova klientského certifikátu nadále ponechává celý CCD beze změny.
- Logrotate má audit souborů, kapacity a konfliktních pravidel, náhled, dry-run a potvrzenou instalaci bez restartu a bez rotace stavového souboru. Obecný backend a metadata velkých souborů vlastní JBLibs 1.3.11.

## v2.26.26-rc.1

- OpenVPN Manager 0.9.0 vytváří novou serverovou instanci s vlastní CA na 5, 10, 15 nebo 20 let, serverovým certifikátem, CRL a výchozím klientským profilem (#3853). Používá stejné vydávání klientů, volbu IP a CCD. Ověřuje konflikt cest, sítě a portu, vazbu CA na server i návrat souborů při chybě.
- Detail OpenVPN serveru nabízí společnou správu služby JBLibs se spuštěním, zastavením, boot politikou, úplným statusem a živým žurnálem. Nový server se vytváří zastavený.

## v2.26.25

- Hub ukládá stav `OK+` z auditu SSH, takže účty s přístupem omezeným na povolené IP rozsahy projdou synchronizací a lze je vyhledat stejným filtrem (#3758).

## v2.26.25-rc.1

- Hub při synchronizaci auditu SSH přijímá stav `OK+` pro bezpečné účty s přístupem omezeným na povolené IP rozsahy. Zápis i filtr používají stejný seznam platných stavů (#3758).

## v2.26.24

- OpenVPN Manager na Ubuntu 20.04 díky JBLibs 1.3.10 rozpozná i klientské instance ve výpisu systemd s odsazeným záhlavím. Host s pouhými klienty úspěšně nahlásí Hubu nula serverů. Při chybě výčtu se dosavadní inventura zachová (#3853).
- Potvrzení migrace Hubu v češtině i angličtině zalamuje varování a dotaz na ověření klientů a zálohy podle šířky terminálu. Rámeček má nejvýše 78 sloupců (#3853).

## v2.26.24-rc.1

- JBLibs 1.3.10 opravuje výčet instancí systemd na Ubuntu 20.04 (#3853). OpenVPN Manager rozpozná i běžící klienty při odsazeném záhlaví. Stroj se samotnými klienty ohlásí do Hubu nulový počet serverů. Při neúplném výčtu se dosavadní inventura zachová.
- Potvrzení aktualizace schématu Hubu (#3853) mají v češtině i angličtině vlastní rámeček do 78 sloupců. Varování před ztrátou synchronizace a dotaz na klienty a zálohu jsou na samostatných řádcích. V užším terminálu se každý z nich rozdělí na dva.

## v2.26.23

- OpenVPN Manager 0.8.0 (#3853) přináší fulltextový filtr F3, obnovu certifikátu se zachováním IP a CCD, odeslání jednoho profilu a šifrovanou zálohu 7z. Obnova kontroluje odvolané certifikáty a rezervace adres proti živému stavu.
- Na Hubu 017 pokračuje běžná synchronizace bez inventury OpenVPN. Sběr serverů, sítí, klientů a certifikátů se aktivuje od schématu 018. Centrální migraci provede správce jednou po ověření všech klientů a aktuální zálohy. Aktualizace aplikace schéma nemění.
- Setup i plánovač (#3843) zachovávají fyzický adresář `venv310` v kořeni a ověřují funkčnost pip. Příprava prostředí probíhá mimo `.git`.

## v2.26.23-rc.4

- OpenVPN Manager 0.8.0 (#3853) a Hub přidávají jednosměrnou inventuru serverů, sítí, klientů a všech sériových čísel certifikátů. Přehled `vpn` odliší aktivní VPN IP od rezervace CCD, neověřený stav od odpojení a odvolání v indexu CA od výskytu v podepsaném CRL.
- Volitelné schéma 018 se zavádí centrálně až po aktualizaci všech klientů Hubu a kontrole zálohy. Na 017 zůstává Hub funkční, nový sběr se přeskočí před čtením VPN.

## v2.26.23-rc.3

- OpenVPN Manager 0.7.0 (#3853) přidává šifrované zálohy 7z serverové instance, kontrolu, náhled rozdílů a potvrzenou obnovu s předchozí bezpečnostní kopií. Starší záloha nesmí vrátit odvolaný přístup, snížit čítače CA ani uvolnit rezervovanou IP.
- JBLibs 1.3.9 sjednocuje vytvoření, výpis a kontrolu archivů jednotlivých instancí Node-RED a OpenVPN. Formát dosavadních záloh Node-RED zůstává zachovaný.

## v2.26.23-rc.2

- OpenVPN Manager 0.6.0 (#3853) přidává v detailu klienta obnovu certifikátu a klíče se stejným CN, IP a beze změny CCD. Kontroluje CA a CRL, odpojí jen zvoleného klienta a chrání stav při přerušení zápisu.
- Volba `m` po kontrole a potvrzení odešle jediný profil `.ovpn` přes SMTP SysApps na hlavní adresu správce nebo jednu zadanou adresu. Přehled klientů po obnově zobrazuje aktuální certifikát a detail zachová historii.

## v2.26.23-rc.1

- Při obnově prostředí zachována oprava inicializace pip z lokálního balíku a kontrola spouštěčů po přechodu ze staršího plánovače (#3843).

- Setup i plánovaný Update používají fyzický `venv310` v kořeni. Ověřují funkčnost pip a připnuté balíky. Dočasná příprava a obnova při chybě probíhají mimo `.git`. Nové prostředí se vytvoří pro dostupný Python 3.10+ (#3843).
- Oprava spuštěná přes `sys_apps --update` pozná vlastníka obou zámků i při jiném názvu instalačního adresáře (#3843).
- První setup doplní povinný submodul JBLibs také po obyčejném klonování. Před výměnou kontroluje totožnost původního adresáře a při aktivaci použije výhradně předem připravené balíky (#3843).
- Při přechodu ze staršího plánovače ověří instalátor přesnou cílovou revizi i připravené verze balíků. Při aktivaci už nepotřebuje přístup k jejich zdroji (#3843).
- Odstraněny pomocné odkazy `etc_jb_sys_apps` a `log` z kořene repozitáře. Test UART ukládá protokol přímo do `cfg.LOG_DIR`. Konfigurace i logy zůstávají na svých systémových cestách.

- OpenVPN Manager 0.5.0 (#3853) přizpůsobí počet klientů výšce terminálu až do 50 řádků a zobrazí až 48 znaků CN. Rozliší stavy certifikátů, relací, souhrny a neověřenou konfiguraci CA. Diagnostika uvádí prošlé záznamy v indexu.
- JBLibs 1.3.8 sjednocuje F3 v přehledech OpenVPN, SSH a Hubu. Hledá všechna zadaná slova včetně zkrácených buněk bez ohledu na pořadí, velikost písmen a diakritiku. Regulární výrazy lze zadat přes re:.
- Rozsah F3 (#3853) lze ve společném menu omezit na popisek a vybrané veřejné sloupce tabulky. Výchozí chování zahrnuje i hodnotu vpravo. Klienti OpenVPN zůstávají prohledatelní ve všech pěti sloupcích.

## v2.26.22

- Ověření přechodu funguje i se starším run.sh, který spouští Python bez exec. Kontroluje konkrétní spouštěč, cíl aktualizace a vlastníka obou zámků před převodem i po něm (#3843).

- Přechod z 2.26.20 a 2.26.21 zachovává instalační soubory a závislosti 2.26.20. U nově připravené transakce 2.26.21 vrátí původní fyzický adresář venv310 do kořene. Starší odkaz převede na fyzické prostředí. Ověření proběhne před potvrzením instalace (#3843).
- Další automatické aktualizace připravují prostředí mimo .git. Zrušeny pomocné odkazy log a etc_jb_sys_apps, UART používá cfg.LOG_DIR. Obnoveno přímé spuštění Screen a instalační volba pro dpkg-repack.

## v2.26.21

- Scheduler #3843 automaticky připraví přesný commit, JBLibs a případně nové Python prostředí. Ověří původ, po neúspěšné aktivaci vrátí a zkontroluje předchozí verzi.
- Přechod z 2.26.17 zachovává instalační soubory a přímé spuštění menu této verze. Stroje s 2.26.20 vyčkají na druhé vydání. Pořadí a přejímka jsou v docs/scheduler-runtime.md.
- Ruční Update zobrazuje ověření instalace a následný průběh synchronizace Hubu včetně sběru PHP.

## v2.26.21-rc.3

- CI používá pro testy updateru zapisovatelný adresář logů na dočasném runneru stejně jako testy Hubu. Ověřuje celý runtime z requirements.txt. RC.1 a RC.2 skončily před vytvořením tagu.
- Scheduler #3843 automaticky připraví přesný commit, JBLibs a případně nové Python prostředí. Ověří původ, po neúspěšné aktivaci vrátí a zkontroluje předchozí verzi.
- Přechod z 2.26.17 zachovává instalační soubory a přímé spuštění menu této verze. Stroje s 2.26.20 vyčkají na druhé vydání. Pořadí a přejímka jsou v docs/scheduler-runtime.md.
- Ruční Update zobrazuje ověření instalace a následný průběh synchronizace Hubu včetně sběru PHP.

## v2.26.20

- CI po vydání ověřuje shodu metadat SysApps a přesný gitlink JBLibs. U menu kontroluje minimální kompatibilní verzi, u swapu testuje editaci souboru a ochranu oddílu (#3758).
- SSH Manager opravuje import veřejných klíčů z jbssh v JBLibs 1.3.6 (#3758). U uživatele otevřete keys → i, zadejte název bez přípony (např. moje_pc) a vložte celý řádek OpenSSH. Komentář je volitelný. Import zachová existující klíče a přístup aktivujete zvlášť.
- PHP Manager 0.24.0 spravuje vlastní PHP 8.2 až 8.6, moduly, Jailkit a registrace ISPConfig. Pro přepínání jednotlivých webů mezi balíkovým a vlastním PHP-FPM a návrat na předchozí verzi obnovte místní modul ISPConfig přes p → i (#3555).
- OpenVPN Manager propojuje certifikáty, IP, CCD a stav klientů. Přidání využívá stávající Webmin CA. Odvolání ověřuje CN, aktualizuje CRL a podporuje cílené odpojení (#3853).
- Vydání zahrnuje změny menu SSH, SFTP a Firewallu a podporu obnovení relace přes GNU Screen. U uživatelské SSH politiky zachovává postup potvrzení z verze 2.26.19.

## v2.26.20-rc.17

- SSH Manager v JBLibs 1.3.6 opravuje pád importu veřejného klíče při zadání platného názvu jako moje_pc (#3758).
- V detailu uživatele otevřete keys → i. Nejprve zadejte místní název bez přípony, pak vložte celý řádek OpenSSH z jbssh. Komentář je volitelný.
- Import zachová existující i neúplné páry a odmítne odkazy. Položka PUB se ukládá do správce klíčů. Aktivaci v authorized_keys volíte samostatně.

## v2.26.20-rc.16

- PHP Manager 0.24.0 přepíná jeden web mezi balíkovým PHP-FPM a vlastním PHP v obou směrech (#3555). V PHP Manageru obnovte modul ISPConfig přes p → i, pak otevřete i → w → web → p.
- Výběr ukazuje původ PHP, verzi, ID registrace a službu. Balíková služba musí spouštět skutečnou binárku APT. Dříve přesměrovaná služba se jako balíkové PHP nenabízí.
- Po změně se ověří fronta ISPConfigu, socket a odpověď webu včetně procesu FPM. Při chybě se zkusí ověřený návrat. Volba r vrací poslední změnu jen při shodě webu, obou registrací a revize balíku.

## v2.26.20-rc.15

- PHP Manager 0.23.1 opravuje zápis změny PHP webu v ISPConfigu 3.4.1 (#3555). V PHP Manageru obnovte modul přes p → i. Při kontrole webu, klienta a skupiny se používá dotaz s jednoznačným výsledkem, který nepřidá neplatný LIMIT za FOR UPDATE.
- Pokud panel zápis odmítne a přiřazení zůstane beze změny, menu zobrazí i známý důvod odmítnutí.

## v2.26.20-rc.14

- PHP Manager 0.23.0 umí přes místní ISPConfig Remote API změnit přiřazení PHP-FPM u jednoho webu (#3555). Obnovte modul přes p → i, potom otevřete i → w → web → p.
- Náhled ukáže doménu, obě verze, ID registrací a cílovou službu. Po potvrzení se kontroluje výsledek ve frontě, webový socket a skutečná odpověď přes HTTP včetně verze PHP, vlastníka procesu a služby FPM.
- Selhání vyvolá kontrolovaný návrat původního přiřazení. Poslední ověřenou změnu lze vrátit volbou r v nabídce cílového PHP. Souběžnou změnu v panelu SysApps nepřepíše.

## v2.26.20-rc.13

- PHP Manager 0.22.0 umí převzít ručně vytvořenou registraci vlastní řady v ISPConfigu (#3555). V detailu řady otevřete i → s. Náhled ukáže službu, cesty CLI/FPM, Jailkit a přiřazené weby.
- Po opsání ID a potvrzení se znovu ověří registrace a konkrétní weby. Ukládá se pouze místní doklad vlastnictví. ISPConfig, přiřazení webů a běžící PHP se nemění.
- Hlavička rozlišuje místní správu a registrace bez dokladu. U používané registrace zůstávají změny a odebrání blokované.

## v2.26.20-rc.12

- PHP Manager 0.21.0 a volitelný modul ISPConfig Remote API umožňují přes HTTPS registrovat vlastní CLI/FPM, změnit název, aktivitu, klienta a prioritu a odebrat samostatnou registraci (#3555). Automaticky sestavený návrh je dostupný i po instalaci.
- Zápis vyžaduje místní potvrzení, speciální oprávnění a kontrolu skutečné řady, hosta, UUID, ID a revize. Změny blokuje ruční zásah nebo používaný záznam. Po zápisu následuje nové čtení z API i místní inventury. Bez doplňku zůstává formulář a YAML.
- Instalace doplňku v PHP Manageru → p → i sama nezapíná API ani nemění účty. Stávající instalace PHP i ruční registrace zůstávají beze změny.

## v2.26.20-rc.11

- PHP Manager 0.20.1 zachová původní jk_init.ini po přidání a odebrání vlastních sekcí přesně po bajtech i u souboru bez koncového odřádkování. Ověřeno na kopii konfigurace dev-vm a v regresním testu (#3555).

## v2.26.20-rc.10

- PHP Manager 0.20.0 spravuje sekce Jailkitu pro vlastní PHP při instalaci, změně buildu i modulů, návratu a odebrání. Volba j zkontroluje všechny existující vlastní instalace a po potvrzení zálohuje jk_init.ini a opraví sekce (#3555).
- Formulář a YAML pro ISPConfig nabízejí ověřenou sekci CLI také pro verze s odkazem na aktivní build. Změny spravovaných bloků mimo SysApps hlásí konflikt. Registrace v ISPConfigu a uživatelské jaily se automaticky nemění.

## v2.26.20-rc.9

- PHP Manager 0.19.0 nabízí pro vlastní PHP 8.3.38, 8.4.29, 8.5.14 a 8.6.1 stejný postup jako pro 8.2.37. Všechny řady na Ubuntu 20.04, 22.04 i 24.04 x86-64 umí doplnit šablonu is_zlkl_tech bez repozitáře Surý, aktualizovat moduly a obnovit předchozí sadu (#3554, #3556).
- Náhled instalace i změny sady upozorní na testovací verze modulů. PHP 8.6 používá Xdebug 3.6.0alpha1 a igbinary 3.2.18-dev, PHP 8.5 igbinary 3.2.17RC1. XMLRPC 1.0.0RC3 je společný všem řadám.
- CI sestavuje CLI/FPM pro Ubuntu 22.04 podle společného katalogu. Pro doplňkové moduly vybírá zdroje podle řady, odděluje zbylé testy IMAP od implementace PECL od PHP 8.4 a ověřuje ABI, OPcache, verze modulů a načtení v CLI i FPM. Katalog ověřuje shodu se zdroji podle SHA-256.

## v2.26.20-rc.8

- PHP Manager 0.18.0 nabízí ve vlastní řadě správu přidaných modulů. Zobrazí zdroj, verze před změnou a po ní, dotčené weby a před přepnutím ověří CLI i FPM. Podporuje obnovu z disku a návrat při selhání restartu nebo kontroly. Vlastní úpravy php.ini mimo spravovaný blok zůstanou zachované (#3554, #3556).
- U PHP 8.2.37 lze použít všech 25 požadavků šablony is_zlkl_tech bez zdroje balíků PHP. Základ s APCu doplní ověřený archiv obsahující i Xdebug 3.5.3 a Imagick 3.8.1. Balíky distribuce zůstávají beze změny (#3554).

- Pro vlastní PHP 8.2.37 vznikají oddělené balíky modulů ze zdrojů PHP a PECL na Ubuntu 20.04, 22.04 a 24.04 bez závislosti na repozitáři PHP. Modul readline používá libedit. Každý cíl ověřuje načtení v CLI a FPM (#3554).
- PHP Manager sestavuje PHP 8.2 CLI a FPM také pro Ubuntu 22.04 x86_64 ze stejných ověřených zdrojů jako ostatní cíle. Sestavení modulů ověřuje přesný archiv CLI a FPM podle SHA-256 i v dočasném podadresáři CI (#3554).

## v2.26.20-rc.7

- PHP Manager 0.17.0 umí při přidání vlastního PHP doplnit z šablony moduly dostupné pro stejné PHP API v APT. Ověří původní archiv, kontrolní součty doplňků, knihovny a načtení v CLI i FPM včetně funkčního testu Imagicku a Xdebugu. Systémové PHP se nemění. Ověření se opakuje před aktualizací i návratem (#3554, #3556).
- Volba t otevírá správu šablon modulů PHP. Samostatná instalace přes APT ověřuje nově přidané moduly v instalovaných CLI, FPM a CGI (#3554).

## v2.26.20-rc.6

- OpenVPN Manager 0.4.0 přidává odvolání a odebrání podle přesně opsaného CN, ověření CRL a cílené odpojení přes místní management. Zachovává historii CA a rezervaci IP. Při přidání ukazuje dosavadní volby a zvýrazní první volnou IP i výchozí platnost (#3853).
- PHP Manager 0.16.1 ukazuje výchozí moduly vybraného PHP před volbou šablony. Průvodce rozliší stažení stejného vydání z GitHubu a soubor na serveru. Zobrazí verzi, šablonu a skutečný zdroj před potvrzením. U aktualizace i návratu ukáže výchozí a cílovou verzi (#3556).

## v2.26.20-rc.5

- OpenVPN Manager 0.3.0 přidává klienta přes stávající Webmin CA. Ověří volnou nebo ručně zadanou IP, po potvrzení vytvoří certifikát, profil bez ZIP a CCD a uloží název, pobočku a popis. Přidává přehled základní konfigurace a ochranu ruční obnovy přesným opsáním CN (#3853).

## v2.26.20-rc.4

- OpenVPN Manager 0.2.0 propojuje certifikáty, CCD, pevné IP a online klienty v jedné stránkované tabulce. Detail ukazuje všechny sériové záznamy CN a serverové menu přidává kontrolu veřejné CA (#3853).

## v2.26.20-rc.3

- OpenVPN Manager zobrazuje běžící instance s víceslovným popisem jednotky systemd a přiřazuje jim jejich konfiguraci přes opravené JBLibs (#3853).

## v2.26.20-rc.2

- Hlavní nabídka přiděluje podaplikacím volné klávesy. Zachovává systémové volby při přidání OpenVPN Manageru (#3853).

## v2.26.20-rc.1

- Vývojové vydání přebírá potvrzení uživatelské SSH politiky ze stabilní 2.26.19. Po potvrzení ověřuje konfiguraci sshd a při chybě obnoví původní stav.
- OpenVPN Manager čte jednotky, konfiguraci a startovací strukturu legacy i standardních instalací. Přidává přehled CCD, CA a čerstvého statusu a místní diagnostiku (#3853).

## v2.26.19

- Při aplikaci SSH politiky uživatele nebo sudoera stačí potvrzení v menu.
  SysApps ověří konfiguraci sshd a při chybě obnoví předchozí stav.

## v2.26.18-rc.33

- PHP Manager 0.16.0 čte z místní evidence ISPConfigu skutečné registrace pro daný server, weby a databáze přiřazené podle ID webu. Přehled v menu ukáže stav, klienta a přesné vazby včetně výchozí nebo vypnuté volby PHP.
- Přehledy FPM a CGI počítají weby všech záznamů odkazujících na ověřený endpoint. Podrobný přehled je lokální a prokazatelné čtení funguje i bez účtu Remote API (#3555).

## v2.26.18-rc.32

- PHP Manager 0.15.0 umí po kontrole použití odebrat vlastní PHP podle řady přímo z menu i v CLI. Odebrání uvolní slot k nové instalaci, odpojí vlastní FPM a uloží spravované soubory do chráněné zálohy. Registrace ISPConfigu a použití PHP jsou vidět už v náhledu (#3556).
- Hlavní nabídka PHP Manageru přidává nastavení a test ISPConfig Remote API. Stejný ověřený klient porovnává existující globální registrace PHP. Přihlašovací údaje zůstávají v lokální konfiguraci serveru (#3555).

## v2.26.18-rc.31

- PHP Manager 0.14.0 přidává vlastní PHP 8.3.38, 8.4.29 a 8.5.14 pro Ubuntu 20.04 a 24.04 x86-64. Instalace, CLI/FPM, aktualizace, návrat a ISPConfig používají jeden slot podle řady. Cesty existujících instalací 8.2 a 8.6 zůstávají platné.
- Katalog vybírá přesný kompatibilní vydaný artefakt podle řady a platformy. Build profil určuje načtení OPcache. PHP 8.2–8.4 používá sdílený modul a od 8.5 je OPcache vestavěný. CI ověřuje APCu i skutečným FastCGI požadavkem.
- Ověření, aktualizace a návrat v CLI přijímají přesnou vlastní řadu, například `php_mng.py --verify m8.5`.

## v2.26.18-rc.30

- PHP Manager 0.13.1 přebírá řadu vlastního PHP z ověřené instalace i pro její FPM pooly. Export ISPConfig tím funguje už pro čerstvě přidané PHP. Instalace i aktualizace používají stejné ověřené artefakty RC.29.

## v2.26.18-rc.29

- PHP Manager selects a compatible, pinned PHP 8.2.37 or 8.6.1 artifact for Ubuntu 20.04 and 24.04 x86-64. The development release carries the original verified CLI/FPM builds.
- Parallel managed installations use separate CLI and FPM endpoints. Install and update can fetch the release asset from the menu, with a verified local archive as a fallback.
- The ISPConfig form and export describe the exact selected installation, server, client, priority, SAPI paths and registration. The optional JSON API connection can compare global FPM registrations.

## v2.26.18-rc.28

- PHP Manager 0.12.0 umí vyexportovat výběr rozšíření i připnutý source build do verzovaného YAML profilu. Import do návrhu ukazuje dostupné volby před potvrzením. Katalog Hubu a runtime používají dosavadní samostatné formáty (#3553).
- CLI `php_mng.py` nabízí kontrolu, náhled aktualizace a návratu i explicitní Apply pro samostatné a APT-migrované PHP 8.2. Používá stejné ověření, přepnutí a obnovu jako terminálové menu.

## v2.26.18-rc.27

- PHP Manager 0.11.0 přidává aktualizaci už migrovaného PHP 8.2 a návrat na předchozí vlastní build v nabídce `k`. Používá stejný postup v původní službě i po odebrání APT balíků ve vlastní službě (#3556).
- Aktualizace zachovává nastavení a přesnou sadu rozšíření CLI/FPM včetně PECL. Při chybě obnoví aktivní build a ověří FPM i web. Ruční návrat používá uložený build bez archivu ke stažení. U samostatné služby blokuje přepnutí nedokončené odebrání nebo obnovení balíků PHP 8.2.
- Nový připnutý výstup CI pro PHP 8.2.37, Ubuntu 20.04 a 24.04. Samostatná offline obnova distribučních balíků a návrat na jejich PHP zůstávají dostupné.

## v2.26.18-rc.26

- PHP Manager 0.10.3 ověřuje návrat z APT migrace podle chráněného záznamu skutečně nainstalovaného buildu. Změna pinu nového vydání už nezneplatní původní rollback; kontrola balíků, konfigurace, webů a fingerprintu zůstává přesná (#3556).
- HTTP kontrola migrovaného a osamostatněného FPM používá verzi APCu ověřovaného runtime, nikoli budoucího build profilu. Zachovává kontrolu skutečného workeru, modulů i zápisu a čtení cache.
- Doplněny regrese změny release pinu, metadat a neúplného runtime a přehled doložených i otevřených podmínek před mainem v docs/php-manager-readiness.md.

## v2.26.18-rc.25

- Sdílený idle odchod je zapojený do všech vestavěných menu včetně SSH, SFTP, Firewallu, disku, swapu, Node-REDu, UART, konfigurace a Hubu. Kontrola celého řetězce zachová rozpracovaný stav v rodiči i dítěti (#3859).
- JBLibs 1.3.4 při bezpečném odchodu volá existující exit hooky. Veto nebo chyba zachová dané menu bez opakovaného onEnterMenu. Callbacky a vstupní dialogy se nepřerušují.
- SFTP porovnává načtenou konfiguraci, Firewall návrh pravidla a portů, Node-RED skutečné changed příznaky. Nastavení aplikace a UART zůstávají chráněné i při chybě uložení. Serializace globální konfigurace sdílí jeden helper s jejím zápisem.
- Přidána mapa všech 77 tříd menu a jejich ochrany. Verze dotčených podaplikací zvýšeny, výchozí limit zůstává 900 sekund.

## v2.26.18-rc.24

- Odpojené menu se po 15 minutách nečinnosti samo ukončí v bezpečném bodě a uvolní zámek pro aktualizace (#3859). Připojený terminál se neukončuje. Návrat z operace začíná nový interval.
- JBLibs 1.3.3 přidává společnou idle politiku nad řetězcem menu. Rozpracované editory, potvrzení a vstupy zůstávají chráněné. HOME a přehledy PHP potvrzují bezpečný stav, PHP Manager 0.10.1 kontroluje i změněný výběr rozšíření. Lokální limit `MENU_DETACHED_IDLE_SECONDS` má výchozích 900 sekund.

## v2.26.18-rc.23

- Interaktivní SysApps uchová v GNU Screen menu a rozpracovanou operaci i při výpadku SSH. Ctrl+A a potom D odpojí terminál, druhé spuštění nabídne pod `a` návrat nebo sdílení živého okna (#3859).
- Před připojením se znovu ověří držitel zámku, proces Screenu a soukromý socket téhož správce. Příkazy z CLI a plánovač se nemění. Setup zajistí dostupný balík screen, na minimálních instalacích zůstává přímý běh.

- Při návratu se porovnává spuštěný interpreter. Přístup přes odkaz `venv310` i přímo přes aktivní runtime po aktualizaci vede ke stejné instanci.

## v2.26.18-rc.22

- PHP Manager 0.10.0 přidává po ověřeném přechodu z APT volbu `k`. Balíky PHP 8.2 umí samostatně zazálohovat včetně seznamu verzí a odebrat až po převzetí poolů vlastní službou. Kontroluje CLI, FPM a web. Při chybě vrací balíky i původní službu. Ruční obnova je dostupná i po zmizení řady z APT (#3556).
- Samostatná kontrola zdroje Surý používá dočasnou mezipaměť. Vypnutí vyžaduje opakované potvrzení chybějícího souboru Release a souhlas správce. Původní definici lze obnovit. Běžná úprava balíků a přepnutí FPM mají opět vlastní potvrzovací texty.

## v2.26.18-rc.21

- PHP Manager 0.9.0 umožňuje u balíkového PHP 8.2 po kontrole a potvrzení převést celou službu FPM na vlastní 8.2.37. Zachová původní pooly a sockety, uloží seznam balíků a ověří moduly zvlášť pro CLI i FPM. Samostatné CLI je v `/opt/phpsys/apt82/current/bin/php`. Systémové PHP, CGI, balíky, repozitáře a registrace ISPConfig zůstávají beze změny (#3556).
- Po restartu se ověřuje i skutečný web. Při chybě se znovu aktivuje předchozí stav. Ruční návrat k APT nepotřebuje archiv. Změny balíků z PHP Manageru jsou během přechodu pozastavené.
- CI sestavuje pro Ubuntu 20.04 a 24.04 samostatný profil s volitelnými moduly včetně IMAP, LDAP, PostgreSQL, Sodium a PCNTL. Pro podporovaná lokální rozšíření PECL se kontroluje původ, ABI a načtení.

## v2.26.18-rc.20

- PHP Manager 0.8.0 rozlišuje aktivní, nabízenou a uloženou verzi vlastního PHP 8.2 včetně otisků. Aktualizaci 8.2.36 → 8.2.37 i návrat lze spustit v nabídce Aktualizace. Pro ruční návrat stačí uložené sestavení.
- Při přepnutí se ověřuje přesná verze CLI a FPM, odpovídající profil rozšíření a volitelně také skutečná odpověď webu. Při chybě se zkontroluje obnovení původní verze včetně APCu. Platí i pro chybu během ručního návratu.
- CI sestavuje i PHP 8.2.36 pro ověření přechodu na 8.2.37. Všechny sestavy řady 8.2 zachovávají cestu k nastavení a poolům. Pro nový build nabízí menu nejvyšší připnutou verzi v každé řadě (#3556).

## v2.26.18-rc.19

- PHP Manager 0.7.0 umí aktualizovat vlastní PHP 8.2.37 mezi ověřenými sestaveními, včetně původní instalace s pevnými cestami. Před potvrzením vypíše obě identity, rozšíření a dopad na weby. Kandidáta ověří včetně samostatného FPM socketu.
- Přepnutí zachová php.ini, pooly ISPConfigu a nastavení startu služby. Po selhání kontrol se obnoví předchozí build. V nabídce Aktualizace je i ruční návrat bez archivu. Kontrolu webu přes místní HTTP lze přidat k oběma operacím (#3556).
- Nové artefakty pro Ubuntu 20.04 a 24.04 x86-64 z CI 51642478192. Stejná verze PHP se odlišuje zkráceným SHA-256 binárky CLI.

## v2.26.18-rc.18

- PHP Manager 0.6.9 přijme pro první instalaci PHP 8.2.37 původní ZIP z GitHub Actions i vnitřní tar.gz. Enter otevře výběr souboru na serveru. Ještě před potvrzením se ověří archiv, běhové knihovny, CLI a APCu. Instalace kontroly zopakuje (#3556).
- JBLibs 1.3.2 ponechávají záhlaví a akce se `still=True` na každé stránce. Patička ukazuje stránku, rozsah a dostupné směry. Na jediné stránce PgUp/PgDn cyklicky posouvají výběr po položkách (#3856, #3858).

## v2.26.18-rc.17

- PHP Manager 0.6.8 přidává první vlastní PHP 8.2.37 z ověřeného artefaktu pro Ubuntu 20.04 nebo 24.04 x86-64. Před instalací zobrazí plán, po potvrzení ověří CLI, FPM a vlastní socket a zapíše příjemku pro inventuru (#3556).

## v2.26.18-rc.16

- SFTP Manager 1.3.13 používá tabulky JBLibs pro katalog šablon, jejich mountpointy i přiřazení (#3557).
- Firewall Manager 0.16.6 používá stejné barvy stavů, akcí, směrů a protokolů v přehledu a v editoru pravidel (#3557).

## v2.26.18-rc.15

- SFTP Manager 1.3.12 používá tabulky JBLibs pro účty, mountpointy a klíče. Číselné volby předávají původní záznamy (#3557).
- Firewall Manager 0.16.5 používá tabulky JBLibs pro standardní pravidla a katalog vlastních skupin portů. Volby pravidel zachovávají pořadí a stabilní ID (#3557).

## v2.26.18-rc.14

- SSH Manager 1.5.12 provede výslovné Apply politiky běžného účtu bez dalších dotazů. Ověření sshd a obnova při chybě jsou součástí operace. Změny správcovských účtů a účtů s neověřenými právy vyžadují potvrzení z nové SSH relace (#3557).

## v2.26.18-rc.13

- SSH Manager 1.5.11 dovolí před Apply zadat cestu ke klíči ve Windows. JBLibs 1.2.75 ji přidá do potvrzovacího příkazu pro PowerShell pomocí `-i` a `IdentitiesOnly=yes` (#3557).

## v2.26.18-rc.12

- SSH Manager 1.5.10 člení detail uživatele do klíčů, přístupu a oprávnění, historie, účtu a Samby. Generování a import patří přímo nad tabulku spravovaných klíčů (#3557).
- Potvrzení změny SSH vypisuje zkopírovatelný příkaz s cílovým účtem, adresou, portem a jednorázovým ACK. Apply uživatelské politiky, wizard, root a TOTP používají stejný výpis nad JBLibs (#3557).

## v2.26.18-rc.11

- SSH Manager 1.5.9 používá tabulky JBLibs v seznamu uživatelů a auditu administrátorů.
- Audit má stručnou patičku. Úplná legenda kódů je v samostatné volbě pod tabulkou (#3557).

## v2.26.18-rc.10

- Disk Manager 3.6.9 používá tabulky JBLibs pro seznam disků a oddílů.
- Swap Manager 2.5.3 používá stejný renderer pro aktivní swap i výpis procesů.
- Node-RED Manager 1.1.1 zobrazuje název instance, systémového uživatele, stav služby a port ve společné tabulce.
- JBLibs 1.2.74 podporuje zarovnání sloupců vpravo (#3557).

## v2.26.18-rc.9

- PHP Manager předává výběrovému menu přímo vykreslené řádky z JBLibs 1.2.73. Textový výstup pro výpis používá stejný renderer (#3557).

## v2.26.18-rc.8

- Přehled PHP Manageru používá společný renderer JBLibs 1.2.72 s definicí sloupců, formátováním, callbackem pro barvy a volitelnou maximální šířkou sloupce (#3557).

## v2.26.18-rc.7

- Přehled PHP ukazuje dvojici registrací a přiřazených webů pro FPM a CGI. Detail uvádí domény a jejich stav v ISPConfigu. CGI počítá přiřazení FastCGI ke konkrétní registraci; CLI uvádí počet registrací (#3552, #3557).

## v2.26.18-rc.6

- Počty registrací zůstávají ve sloupcích FPM, CLI a CGI. Samostatný sloupec Weby FPM počítá weby přiřazené k registraci s režimem PHP-FPM v ISPConfigu (#3552, #3557).
- Tabulka PHP Manageru rozlišuje vyšší verzi PHP od aktualizace balíků při stejné verzi. Aktuální stav je zelený, dostupné aktualizace žluté a nulové počty registrací šedé (#3557).

## v2.26.18-rc.5

- Hlavní tabulka PHP Manageru uvádí počty registrací ISPConfigu pro FPM, CLI a CGI, přesnou nainstalovanou verzi a stav aktualizace s dostupným cílem z místní mezipaměti APT nebo profilu vlastního buildu. Balíčkové a vlastní instalace mají samostatné řádky (#3552, #3557).

## v2.26.18-rc.4

- PHP Manager ukazuje přímo u CLI, CGI a FPM doloženou vazbu na registraci ISPConfig. U FPM uvádí zvlášť weby ISPConfigu a vhosty Apache, u CLI ponechává neznámý počet úloh neověřený (#3552, #3557).
- Správa PHP-FPM má oddělený plný stav služby, kontrolu konfigurace, poslední záznamy a živý log s návratem Ctrl+C. Zobrazení stavu a živého journalu sdílí s Node-RED (#3557).
- Ověřený hlavní php.ini lze upravit přímo pro zvolený režim PHP. Před otevřením editoru se uloží záloha a služba se automaticky nenačte znovu (#3557).

## v2.26.18-rc.3

- PHP Manager ověřuje dpkg vlastnictví skutečného spustitelného souboru balíčkové PHP-FPM jednotky. Správa služby se správně zpřístupní pro ověřené jednotky typu php8.2-fpm se souborem php-fpm8.2 (#3557).

## v2.26.18-rc.2

- PHP Manager odděluje režimy PHP, balíky, šablony, kontrolu dostupnosti aktualizací a potvrzenou aktualizaci řady. Inventuru ukládá jako soubor JSON a podklady pro ISPConfig exportuje pro vybranou instalaci (#3557).
- Správa ověřených balíčkových i vlastních PHP-FPM jednotek používá stejné systemd ovládání. Zobrazuje stav, logy a dopad podle inventury. Před startem, restartem a podporovaným reloadem ověří FPM konfiguraci (#3556, #3557).
- CI ověřuje přesný gitlink při checkoutu JBLibs. Vývojový RC používá JBLibs 1.2.71 s jednotnou klávesou F3 pro filtrování.

## v2.26.18-rc.1

- PHP Manager ukazuje rozdíl před převzetím šablony do APT nebo vlastního buildu. APT Apply znovu ověří závislosti a vyžádá potvrzení (#3557).
- Katalog PHP šablon umožňuje vytvoření, úpravy a atomické přejmenování vybrané šablony s kontrolou kolizí a revize (#3557).
- Menu a JSON rozlišují registraci v ISPConfigu, přiřazené weby a vhosty Apache podle konfigurace pro konkrétní instalaci PHP. Nedoložené počty zůstávají neověřené (#3552).
- Build workflow PHP Manageru ověřuje připnutý PHP 8.6.1 CLI/FPM s APCu 5.2.0 vedle 8.2.37 pro Ubuntu 20.04 a 24.04 (#3556).

## v2.26.17-rc.2

- Kandidát pro ověření automatického přechodu mezi vývojovými vydáními přes systemd a okamžitého reportu do Hubu 016. Přechod ověří přípravu odděleného Python prostředí se stejnými verzemi závislostí (#3843).

## v2.26.17-rc.1

- Automatická změna závislostí připraví venv s interpreterem mimo přepínanou cestu. Verifier umí ještě před aktivací opravit oddělený venv připravený starším updaterem a log rozliší přípravu, ověření instalace a fázi případného selhání (#3843).
- Pokud vybraná aktualizace čeká na uvolnění zámku, scheduler odloží novou plánovanou synchronizaci Hubu. Při dalším ticku má stejný kandidát přednost (#3843).

- Vývojový kanál používá větev `release` a přijímá dosavadní lokální nastavení. Hub 016 dostává skutečný výsledek aktualizace s verzí a SHA, včetně kódu chyby a rollbacku (#3843).

## v2.26.16

- Po ověřené aktualizaci se Hub v režimu timer synchronizuje mimo běžný interval. Při chybě se požadavek zachová pro opakování (#3843).

## v2.26.15

- Po uvolnění zámku zopakuje scheduler odloženou instalaci při nejbližším ticku a znovu ověří přesný cíl a původ vydání (#3843).
- Plánovaný updater podporuje Ubuntu 26.04 LTS (#3843).
- Nevydaný kandidát #3843 obnovuje připnutý PyYAML 6.0.2. Odstraňuje soubor s příznakem pro automatické vydání. Klienti se starým updaterem přejdou standardním ručním Update.

## v2.26.14

- Nevydaný přechodový kandidát #3843 na historii stable 2.26.13. Staré instalace mohou použít původní requirements.txt. Přechodová metadata čte pouze již nainstalovaný starý updater.
- Pro běžnou změnu připnutých Python závislostí připraví scheduler nové virtuální prostředí mimo živý venv a ověří kandidáta samostatným procesem. Po chybě během přepnutí nebo setupu obnoví ověřený předchozí checkout a venv, pokud identita instalace stále odpovídá.

## v2.26.13

- Stabilní vydání ověřeného RC.11 s PHP Managerem 0.4.0, správou APT
  rozšíření, vlastními PHP buildy s APCu a sdílenými prvky JBLibs 1.2.70.
- Hub funguje se schématem 016. Volitelná migrace 017 zpřístupňuje inventuru
  PHP a katalog šablon rozšíření po aktualizaci všech připojených klientů.

## v2.26.13-rc.11

- PHP Manager 0.4.0 přidává APCu a další rozšíření do APT výběru a umožňuje
  načítat a publikovat pojmenované šablony přes Hub.
- Volitelné schéma Hub 017 přidává inventuru zjištěných PHP verzí a SAPI,
  kandidáty z místní APT cache a revizovaný katalog rozšíření. Synchronizace
  šablon ukládá data do místní mezipaměti, změny balíků zůstávají potvrzované
  v PHP Manageru.
- Vlastní PHP 8.2.37 pro Ubuntu 20.04 a 24.04 se v CI sestavuje s APCu 5.1.28.

## v2.26.13-rc.10

- PHP Manager 0.3.3 nabízí Xdebug ve výběru APT rozšíření podle řady PHP
  a zobrazuje nainstalovanou verzi nebo kandidáta z APT cache.

## v2.26.13-rc.9

- PHP Manager 0.3.2 zahrnuje do inventury a plánu aktualizace i nainstalovaný
  metabalík stejné řady, například `php8.2`, a ověřuje jeho cílovou verzi.

## v2.26.13-rc.8

- PHP Manager 0.3.1 umožňuje potvrdit výběr APT rozšíření a upgrade
  instalovaných balíků jedné řady PHP. Před spuštěním znovu ověří simulaci,
  odmítne nevyžádané odstranění balíků a uloží seznam původních verzí.
  APT správa funguje i na hostech bez ISPConfigu.
- Vlastní PHP-FPM a Node-RED používají společné SysApps ovládání služby nad
  JBLibs `c_service`. PHP Manager ovládá pouze jednotku ověřeného vlastního buildu.
- Výběr rozšíření PHP, skupin portů a síťových seznamů sdílí jeden checkbox
  výběr nad JBLibs `select()`.
- JBLibs 1.2.70 dokumentuje mapu produkčních modulů, jejich API a hranice
  odpovědnosti. Nabídky SSH a Hub používají společné typy terminálových
  kláves. PHP Manager načítá popisky a hlášky dynamicky přes `loadLng()`.

## v2.26.13-rc.7

- PHP Manager 0.3.0 rozlišuje přesnou verzi balíčkového PHP a samostatný
  spravovaný build s ověřeným potvrzením instalace. U balíčkových řad ukazuje
  APT kandidáty, seznam instalovaných balíků a náhled změn podle výběru rozšíření.

## v2.26.13-rc.6

- FIX živý stav FPM v PHP Manageru funguje i pro názvy systemd jednotek
  s tečkou, například `php8.2-fpm.service`.

## v2.26.13-rc.5

- FIX ověření ISPConfig čte skutečnou cestu k `php.ini` u důvěryhodných CGI
  a FPM binárek. Inventura uchovává jen povolené konfigurační cesty.
- ADD samostatný build PHP 8.2.37 CLI/FPM pro Ubuntu 20.04 x86-64.

## v2.26.13-rc.4

- ADD sestavení PHP 8.2.37 CLI a FPM z ověřeného upstream archivu v izolovaném
  CI na Ubuntu 24.04. Sestavení připravuje samostatný prefix v `/opt/phpsys`
  a archiv pro následnou instalaci a kontrolu na cílovém hostu.

## v2.26.13-rc.3

- PHP Manager 0.2.0 používá společné menu verze a odvozená menu CLI/CGI/FPM.
  V detailu verze ukazuje podložené hodnoty pro ISPConfig a ověřuje je proti
  místním registracím read-only přes databázový socket.

- UX PHP Manager 0.1.2 při otevření ohlásí inventuru a nabídne pozorované
  řady PHP s detaily CLI, CGI a FPM a živým stavem FPM služby. Návrat z detailu
  používá stejnou inventuru. Stav registrace ISPConfig se bez důkazu neodhaduje.

## v2.26.13-rc.2

- ADD PHP Manager v hlavním menu SysApps: read-only inventura PHP a FPM,
  plán závislostí z verzované šablony a export pro ISPConfig.

## v2.26.13-rc.1

- FIX Disk Hub ignores eMMC boot0/boot1/RPMB pseudo-disks and loop devices
  before PTUUID normalization/deduplication, so the real `mmcblk0` remains the
  only reported disk when firmware exposes the same PTUUID on those rows.

## v2.26.12

- Firewall Manager 0.16.4: pojmenované cílové IPv4/IPv6 seznamy a zdrojové i cílové portové skupiny; ověřené vytvoření, úprava a odebrání pravidla na dev-vm (#3693).
- Updater ověřuje původ přesného release tagu ve schválené větvi. Scheduler a další neinteraktivní cesty mají rozšířenou diagnostiku bez vypisování citlivé konfigurace (#3843).

## v2.26.12-rc.4

- Firewall Manager 0.16.4: pojmenované cílové IPv4/IPv6 seznamy a zdrojové i cílové portové skupiny v editoru pravidel. Efektivní pravidla zachovávají pořadí a mají deterministická ID. Hub přebírá konkrétní pravidla po rozvinutí seznamů. Skupina `ssh_cfg` používá efektivní porty z `sshd -T`. Invertovaný listový cíl není podporován.

## v2.26.12-rc.2

- Testovací prerelease je povolen pro automatickou instalaci kompatibilním schedulerem, aby se dal ověřit na dev-vm.

## v2.26.12-rc.1

- Scheduler uvádí bezpečné souhrnné kódy pro záměrné přeskočení pluginu, volitelné selhání a chybu katalogu, bez citlivého textu.
- Scheduler zaznamenává start, rozhodnutí a výsledek jednotlivých úloh bez obsahu konfigurace; další headless vstupy používají sjednocený startovací řádek. Interaktivní menu zachovává původní záznam kvůli kompatibilitě unattended update.
- FIX #3843: před změnou checkoutu updater znovu ověří přesný release tag proti čerstvé schválené remote větvi (`main` pro stable, `prerelease` pro RC), stáhne větev do `FETCH_HEAD` bez posunu lokální větve a fail-closed odmítne změněný tag, větev nebo tag mimo její původní historii. Kandidát ponechává unattended instalaci vypnutou.

## v2.26.11

- CLI vstup je oddělený do launcheru a lehkého bootstrap modulu, takže `-v`/`--version`, `-h`/`--help` a `--update` fungují bez menu a změna neblokuje unattended update starších instalací přes chráněný `venv_run.py`.
- Po ověření na dev VM je release výslovně povolen pro automatickou instalaci schedulerem.

## v2.26.11-rc.3

- CLI bootstrap podporuje `-v`/`--version`, `-h`/`--help` a přímý `--update` bez spuštění interaktivního menu. Přímý update používá stejný exact-release, submodule, plugin, setup a ověřovací kontrakt jako položka v menu.

## v2.26.11-rc.2

- UX Firewall Manager: standardní pravidlo se nyní upravuje v návratném submenu s aktuálními hodnotami, volbou povoleno/zakázáno a samostatným read-only Apply/Test před uložením desired-state. Hranice chráněného živého UFW Apply zůstává beze změny.
- Update kanál `main/prerelease` je lokální nastavení; prerelease používá pouze immutable `-rc.N` tagy a nepřechází na pohyblivý branch HEAD.
- Hub podporuje main/local DB profil s automatickým TCP probe lokálního endpointu; v nastavení je vždy vidět efektivní `Source: main/local`.
- Hub nastavení explicitně označuje `Zdroj MySQL` a zobrazuje také main profil; centrálně spravované hodnoty jsou viditelné read-only.

## v2.26.9

- DEV #3843: finalized the scheduled updater release with one 5-minute base tick, independent release-check and Hub cadences, active-menu deferral, exact-release verification, protected pending-install state, process-group cleanup and explicit repair handling for partial installs.

## v2.26.8

- FIX #3842: SSH Manager 1.5.8 / JBLibs 1.2.69: effective sudo distinguishes an explicit denial (including sudo list-mode exit 0) from an actual permission or failed query; SMB ONLY conversion remains fail-closed.
- DEV #3843: single 5-minute base scheduler with independently configurable release-check (15/30/60/120/360/720/1440 min) and Hub (30/60/120/360/720/1440 min) cadences, shared persisted due display, process-group timeout cleanup, protected exact-release unattended install and manual recovery; release opt-in remains false until real canary acceptance.

## v2.26.7

- ADD #3842: SSH Manager 1.5.7 / JBLibs 1.2.68: UNIX, UNIX+SMB and persistent SMB ONLY profiles. SMB-only accounts retain their ordinary UID/GID, home and ACL groups, but have a nologin shell, locked Unix password and independent managed SSH denial. Common account actions (group editing, Samba, contact, profile transition and confirmed removal) live in a base menu with separate terminal and SMB-only siblings. Explicit transitions verify identity, permissions and SSH configuration; incomplete profiles remain restricted and visibly marked.
- FIX Samba passdb supports root-local operations with global unix password sync enabled or disabled, without changing smb.conf. Samba-only and explicit combined password changes are separate actions. Main user table displays the profile, based on a single passdb inventory plus stored restriction intent; unsafe group changes and terminal identity-template apply are guarded.

## v2.26.6

- ADD #3842: SSH Manager 1.5.6 / JBLibs 1.2.67: local Samba account status and explicit create/password update/delete for ordinary system users. Unix create/password change can opt in to one entered password for both backends; partial failures are reported, existing Unix lock preserved. Confirmed Unix deletion verifies backup, removes the Samba identity first and verifies userdel; protected or unknown accounts are not modified. No share/ACL/service/config changes, no secret export or Hub migration.

## v2.26.5

- UX SSH Manager 1.5.5 / Firewall Manager 0.16.3 / JBLibs 1.2.66: unified fresh SSH ACK one-liners, all usable IPv4/IPv6 addresses, actual ports, profile-specific auth, no multiplexing; remote command exits automatically. Existing rollback and token checks unchanged.
- ADD Firewall Manager: live IPv4/IPv6 kernel rule report (all iptables tables, counters, optional nft ruleset) and private atomic export /tmp/cur_fw.rules; incomplete sources are explicitly reported. No firewall mutation. Shared list count displays without double parentheses.
- DEV #3843: shared declarative Hub schema compatibility contract, read-only exact-target Git tree preflight foundation. No scheduler or automatic update activation yet, no DB migration.

## v2.26.4

- UX JBLibs 1.2.65: informační a nedostupné položky nemají falešnou značku /VYP/. `select()` zobrazuje a filtruje i nevolitelné informační řádky. SSH Manager 1.5.4 používá jediný stránkovaný seznam členství a dovoluje potvrzenou změnu primární skupiny ověřeného lokálního nesudo účtu přes společný JBLibs helper. Změna GID může ovlivnit oprávnění a skupinové vlastnictví v home; následná kontrola sudo hlásí změnu nebo neověřitelný stav.

- UX Firewall Manager 0.16.2: krátký stav blokované aktivace, důvod na samostatných informačních řádcích; dynamická šířka menu zachována, ochrana SSH/rollback beze změny.

## v2.26.3

- UX SSH Manager 1.5.3 / JBLibs 1.2.64: společný `select()` s volitelným stránkováním a filtrem, použitý ve výběru Unix skupin (25 řádků). Odebrání nedostupné bez upravitelné doplňkové skupiny. Oprava izolace registrovaných kláves `c_menu`; stará volání `select()` zůstávají kompatibilní.

## v2.26.2

- UX SSH Manager 1.5.2: hlavní seznam uživatelů jako zarovnaná tabulka ve stylu Disk Manageru (User, Primary group, Grp+, Sudo, Mgd, Auth), s původním proklikem, legendou a bez změny systémových oprávnění.

## v2.26.1

- ADD SSH Manager 1.5.1: primární skupina a počet doplňkových skupin v seznamu a detailu; samostatný potvrzovaný editor doplňkového členství přes JBLibs, s ochranou UID 0, centrálních profilů, SFTP a skupin spravovaných SSH politikou. Primární skupina pouze read-only.

- FIX Firewall Manager 0.16.1: inactive UFW zpřístupňuje přípravu pravidel a náhledy; aktivace vyžaduje explicitní povolení skutečných SSH TCP portů (managed/native), kontrolu aktuálního zdroje, revalidaci a původní rollback/fresh SSH ACK.

- UX Společný editor IP/CIDR seznamů je přímo dostupný z HOME, SSH, Firewall Manageru a Hubu. Jeden katalog, stejná synchronizace a žádný automatický SSH/UFW Apply.

## v2.26.0

- TEST Koordinované vydání: změna release.json spouští všechny existující regresní workflow; Hub CI navíc zahrnuje dříve vynechané Hub/Firewall testovací moduly. Migrace 014–016 zůstávají explicitní až po ověřeném fleet upgrade a záloze. První runtime akceptace na izolovaném dev-vm; žádný automatický UFW/SSH Apply.

- Hub schema 016: additive N:M host group memberships with legacy backfill, shared firewall/Break-Glass scope resolution and actor-gated optimistic membership replacement. Existing issued grants remain immutable; membership updates refresh desired policy only.

- ADD Desired-State phase 6: `node_red.instance` spravuje pouze existující Node-RED instanci přes frameworkové `cfg_data` + `c_service_node`: typed title/port/enabled/running, collision guard mezi instancemi, GUARDED plan/apply, TOCTOU precondition, verify a exact rollback title+port+service state. Editor/UI credentialy, arbitrary JS config, HTTPS secrets, firewall binding, install/remove/update a Node.js/npm lifecycle nejsou součástí capability.

- ADD Firewall Manager 0.16.0 / Desired-State phase 6: `firewall.policy` je pouze GUARDED bridge na existující efektivní local+central policy. Desired-State nepřenáší pravidla ani druhý config; nese jen `expected_policy_hash` přesně zkompilovaného managed IPv4/IPv6 candidate. `apply.py` nově nabízí read-only inspection a ověřené obnovení vlastního Apply backupu pro transakční rollback. Default registry nemá firewall acknowledgement callback, takže Headless/Hub/timer/web umí plánovat, ale UFW Apply bez explicitního lokálního guarded wiring fail-closed. #3834 WAN SSH port rotation zůstává samostatný workstream.

- DEV Desired-State phase 6 adds `systemd.service` and `systemd.timer` for existing non-template units. Both are guarded ensure-only handlers with explicit enabled/running booleans, raw reversible-state planning (`enabled|disabled` x `active|inactive`), TOCTOU precondition, read-back after every existing JBLibs systemdService mutation, verify and exact rollback. JBLibs 1.2.63 `resetFailed()` is used only when rollback must recover a failed state caused by the attempted Apply. Static/masked/failed/transitional input states, unit-file mutation, restart/generic systemctl and unattended Apply fail closed or remain out of scope.

- DEV Desired-State phase 6 adds the first capability pack: `filesystem.file` and `filesystem.directory`. Both are guarded ensure-only handlers backed by JBLibs 1.2.62 `managed_fs`: fd-based no-follow parent traversal, bounded exact snapshots, atomic file replacement, explicit file/directory ownership+mode, SHA-only plan state, TOCTOU precondition, verify and exact/non-recursive rollback. No generic delete/tree-sync/shell path and no unattended Apply are introduced.

- DEV Standard non-VPN Firewall rules can reference the same named source networks as Node-RED and SSH. Shared read-only local materialization uses one catalog snapshot, preserves rule order and identity/collision checks, and blocks unresolved enabled references before compilation. Hub host-local report remains concrete; no automatic Apply or schema migration.

- ADD Firewall Manager 0.15.0 / firewall.json v4: Node-RED port bindings accept shared named IPv4/IPv6 `source_lists` references from the existing SSH/Hub network-list catalog, alongside direct CIDRs or explicit ANY. One catalog snapshot is resolved through the shared resolver before Preview/Apply/Hub publish. Missing/empty/invalid references, /0 in referenced sources and excessive expansion fail closed; an effective-source change after Preview cancels guarded Apply. Legacy v1/v2/v3 configs migrate in memory; older clients reject saved v4. No Hub migration or automatic SSH/UFW Apply.

- SAFE Break-Glass local state is machine-bound, bounded and atomically persisted 0600. A grant is fsync-persisted as `APPLYING` before the first system mutation; an expired `PENDING` grant is rejected without revoke, while expired `APPLYING/ACTIVE` grants use idempotent offline revoke and retain failure state for retry. This makes crash recovery and delayed Hub delivery fail closed before account mutation.

- DEP Break-Glass používá JBLibs 1.2.61 pro striktní non-interactive lifecycle dočasného systémového účtu: vytvoření pouze nového účtu s locked heslem od prvního `useradd`, whole-account expiry, ukončení aktivních logind session + ověřený TERM/KILL procesů podle UID a fail-closed odstranění podle očekávaného home bez adopce existujícího usera.

- DEV Break-Glass phase 5 starts with a pure typed grant model: host/group/all scope, deterministic 32-character `jb-bg-` username derived from the full 128-bit grant UUID, public-key-only credential with shared SHA256 fingerprint validation, mandatory restricted IPv4/IPv6 CIDR allowlist, bounded mandatory TTL, expiry-before-apply rejection and audit-safe metadata without public key material. Group/all blast radius will be materialized to a host snapshot at issuance rather than expanding dynamically later.

- DEV Hub Managed User Profiles phase 4 adds schema 014 with append-only portable `identity.user-template` revisions, exact-document + semantic-state SHA-256, LOCAL / TEMPLATE-AUDIT / TEMPLATE-SYNC ownership, optimistic typed central writer, per-host desired/cache/observed drift, durable host-side Detach requests and a read-only cross-host Hub inventory. Hub/timer transport can only replace the validated local 0600 desired cache, ACK delivery, report live semantic SHA/error and relay Detach ownership; it never mutates identity. TEMPLATE-SYNC locks profile-owned local editors and offers explicit local guarded Desired-State preview/Apply with existing fresh-SSH ACK/rollback. Password/TOTP secrets stay KEEP_LOCAL. Current identity changes are all GUARDED, so `sync_enabled=true` remains fail-closed and unattended identity Apply is not enabled.

- DEV SSH user detail now includes a read-only recent-login view backed by JBLibs 1.2.56. It shows normalized successful login time, source IP/port and authentication method without exposing raw auth/journal lines or key fingerprints; collection runs only when opening the history submenu.
- DEV Identity/User templates serialize the current non-root account into an inert typed `identity.user` Desired-State document and can now be exported/imported through the user menu. Local canonical templates are validated, atomic 0600 files under `/etc/jb_sys_apps/identity_templates/<user>.json`, bind explicitly to the current `machine_id`, and can be previewed/applied only through guarded local UI. Password hashes/private keys/TOTP secrets never enter the document; public keys/groups are additive and TOTP prerequisites remain local/wizard-owned.
- SAFE production `identity.user` composes JBLibs 1.2.58 group/authorized_keys primitives with the existing guarded SSH access backend. Apply uses snapshot/precondition/verify/reverse rollback, fresh-session ACK for SSH access changes, rejects TOTP drift, refuses username/machine binding ambiguity and aborts any plan that would leave the account without a supported SSH login path. Headless Desired-State remains read-only.
- DEV Desired-State host executor navazuje na JBLibs 1.2.55: bezpečné načtení dokumentu + SHA-256, redacted inspect/plan, risk gate, dedikovaný headless flock, snapshot/precondition/apply/verify/reverse-rollback kontrakt a JSONL audit bez params/before/after. Produkční registry zatím neobsahuje mutující capability a CLI záměrně vystavuje jen `validate`, `inspect` a `plan`.
- SAFETY žádný generic shell/command handler; neznámé capability failují. Guarded/destructive Change vyžaduje explicitní povolení, precondition pod lockem chrání proti stale preview/TOCTOU a selhání verify nebo finálního auditního zápisu vrací aplikované změny reverse rollbackem. Audit ukládá typ chyby, ne libovolný handler exception text.

## v2.25.9

- AUDIT non-root sudo účet bez aktivního `authorized_keys`, se zamčeným/neexistujícím Unix heslem a vypnutým keyboard-interactive se už nehlásí jako `WARN` jen proto, že nemá ověřenou SSH cestu. V SSH auditu jde o záměrně nedostupný účet, takže je `OK` s důvodem `SSH login unavailable: no active supported credentials`.
- SAFE nejasné nebo rozbité přístupové cesty zůstávají `WARN`; existující klíč blokovaný sshd se tímto neschová. SysApps-managed `sudo NOPASSWD` zůstává `WARN` i u jinak bezpečného `OK/OK+` SSH profilu.
- TEST regrese pokrývá reálný stav `modbus_client_test` (SUDO, Keys=0, Pwd=LOCK, K:Y P:Y I:N M:any) i zachování WARN pro bezpečný CIDR+TOTP profil se sudo NOPASSWD.

## v2.25.8

- FIX JBLibs 1.2.54: rychlé opakované šipky přes SSH se dekódují jako samostatné ANSI CSI/SS3 klávesy; neznámé nebo nedokončené escape sekvence neresetují výběr ani neopouštějí menu. Samostatný ESC má omezené rozlišovací okno 350 ms, kompletní šipka nečeká.
- TEST reálný pseudo-terminál a rychlý výběr v existujícím SFTP menu; změna je společná pro všechny c_menu nabídky.

## v2.25.7

- ADD SFTP Manager 1.3.11: přejmenování šablony zachovává stabilní mountpoint ID, individuální oprávnění a aktualizuje všechny uživatelské reference.
- SAFE používanou šablonu nelze smazat ani přes helper; uživatel ji musí nejprve explicitně odebrat.
- UX přehled šablon ukazuje počet mountpointů a přiřazených uživatelů; z detailu šablony lze přes existující c_menu přejít do správy konkrétního uživatele a zpět bez ztráty pending konfigurace.

## v2.25.6

- FIX Ubuntu 18.04/systemd 237: `jb-sftp-cifs-reconcile.service` je čistý `Type=oneshot` bez systemd `Restart=`; bounded retry se přesunul do headless boot příkazu nad stejným JBLibs 1.2.52 reconcile. Tím se zachovává jedna mount logika a service projde legacy parserem.
- FIX updater po posunu Git/submodulu už neukončí proces kódem 0, pokud následný `setup.sh --no-run` selže. Changed-but-failed update má explicitní non-zero exit a summary upozorní na nekompletní runtime instalaci.
- FIX instalační `/usr/local/bin/sys_apps` launcher se při každém setupu ověří proti aktuálnímu rootu aplikace. Stale nebo broken symlink po přesunu adresáře se atomicky opraví; normální soubor/jiný objekt stejného jména se bezpečně nepřepisuje a setup failne.
- TEST přidán regresní scénář přesunu SysApps instalace a opravy launcheru, bounded CIFS retry a legacy-compatible oneshot render.

## v2.25.5

- SAFE SFTP Manager 1.3.9 + JBLibs 1.2.52 zavádějí hard availability invariant všech SysApps-managed loopback CIFS: finální app-owned `/etc/fstab` musí přesně odpovídat živým managed mountům před návratem Apply=OK. Mount/umount se ověřují read-backem a global reconcile opravuje i původně nezměněné pointy shozené Samba reload/restartem.
- FIX produkční incident na new21 při přidání `zavodsky_l`: SFTP/Samba konfigurace zůstala funkční, ale existující loopback CIFS mounty byly dole a uživatelé viděli prázdné jail adresáře; ruční `mount -av -t cifs` provoz obnovil. Nový invariant tento stav nesmí propustit jako úspěšný Apply.
- ADD post-boot `jb-sftp-cifs-reconcile.service` používá stejný JBLibs reconcile jako runtime Apply, čeká za `remote-fs.target`/network/smbd a při transientním failure má bounded systemd retry. Update službu idempotentně enable/disable podle skutečných managed CIFS z `/etc/fstab`.
- SAFE závěrečná app-level kontrola běží i po restartu SSHD a po instalaci systemd unit; konfigurace se nepersistuje, dokud invariant není znovu potvrzen.

## v2.25.4

- FIX SSH security profile detection is source-aware for verified managed CIDR policies. The raw `AUTH` columns still show the explicit localhost probe, but PASSWORD+TOTP/public-key path detection probes a representative allowed address for each managed axis instead of treating intentionally denied localhost as the whole profile.
- AUDIT a verified secure CIDR-managed profile now remains `OK+` locally and in Hub even when the localhost `AUTH` probe is `K:N P:N I:N`. This fixes the post-ACK false `Výsledný efektivní SSH profil ... neznámý` seen in the 2.25.3 runtime test without changing sshd/PAM writer behavior.

## v2.25.3

- FIX guarded SSH ACK nyní funguje i na systémech, kde `sudo` odstraní `SSH_CONNECTION`/`SSH_TTY`. JBLibs 1.2.51 při chybějící runtime proměnné obnoví transport metadata pouze z reálného `/proc` parent chainu a akceptuje je jen tehdy, když stejná větev dojde ke skutečnému `sshd`/`sshd-session` předku; lokálně podstrčená SSH env bez sshd ancestry neprojde.
- TEST SysApps headless `ssh-ack` pokrývá reálný spotřebitelský scénář: nový SSH transport jako cílový uživatel, `sudo sys_apps ssh-ack TOKEN`, root-only ACK a identita přes `SUDO_USER`. Runtime test 2.25.2 zároveň potvrdil, že při nepotvrzeném ACK časovaný rollback správně obnoví původní SSH politiku.

## v2.25.2

- UX všechny SSH obrazovky zobrazují port(y) SSH ze sdíleného read-only resolveru JBLibs 1.2.50; wizard používá tentýž zdroj, takže port se nedetekuje podruhé ani nepřenáší přes skrytý UI stav.
- UX guarded SSH wizard při čekání na ACK vypíše hotové copy/paste one-linery pro všechny detekované non-loopback IPv4 interface a SSH porty. Příkaz otevře nový transport bez multiplexingu a rovnou spustí `sys_apps ssh-ack`; pro PASSWORD+TOTP vynutí keyboard-interactive, pro KEY ONLY publickey a kombinovaný profil nabízí obě cesty. Root varianta nepřidává zbytečné `sudo`.

## v2.25.1

- FIX JBLibs 1.2.49 rozlišuje u `passwd -S` stavu `L/LK` zamčený účet se zachovaným shadow hashem od zamčeného účtu bez hesla. Shadow hodnota se nevrací ani neloguje; pouze pro nejednoznačný LOCK se přes NSS `getent shadow` odvodí boolean existence hashe. SSH security wizard proto po změně hesla už falešně netvrdí, že hash chybí.
- SAFE SSH wizard reset hesla nabízí pouze při potvrzeném `has_password=False`. Neznámý stav `None` fail-closed zastaví přípravu bez změny hesla. Po změně hesla se `passwd -l` volá jen tehdy, pokud účet není už zamčený; zachovaný LOCK se nedubluje.
- UX prompt pro chybějící heslo jasně říká, že nové heslo zůstane dočasně zamčené a odemkne se až po úspěšném nastavení TOTP.

## v2.25.0

- SAFE self-updater odděluje vývojový `main` od instalovatelného release. Startup přes read-only `git ls-remote --refs` porovnává lokální `release.json` s nejnovějším immutable lightweight tagem `sys-apps-vX.Y.Z`; v menu je vidět konkrétní přechod verze a případný stav `development ahead`.
- UPDATE samotný už nepoužívá `git pull` pohyblivého `main`. Fetchne přesný release tag, ověří jeho SHA a ancestry, povolí pouze fast-forward na release commit a odmítne downgrade i divergentní historii. Následný stávající submodule checkout použije gitlinky z tohoto přesného sys_apps commitu.
- RELEASE nový `release.json` je explicitní release trigger. Po merge do `main` workflow znovu ověří metadata a updater testy a vytvoří neměnný lightweight tag `sys-apps-v2.25.0`; další commity v `main` bez změny release metadata nejsou klientům nabízené jako update.
- BOOTSTRAP starší instalace získají 2.25.0 ještě jednou dosavadním updaterem; od restartu 2.25.0 už další core aktualizace používají výhradně release tag/SHA.

## v2.24.0

- ADD v Administrator SSH security je cyan **Průvodce zabezpečením administrátorského účtu**. Nabízí idempotentní profily `PASSWORD + TOTP`, `KEY ONLY` a `PASSWORD + TOTP OR KEY`; nejdřív detekuje efektivní stav a prerequisite, již správný `OK` profil nabízí jen volitelné CIDR a při `OK+` končí bez mutace hláškou, že je vše správně nastaveno. U kombinovaného profilu lze password+TOTP a key omezit rozdílnými CIDR/source-listy. Apply používá stávající SSH backend a fresh-session ACK/rollback; root zůstává chráněný `KEY ONLY` případ.
- UX inicializace Google Authenticatoru používá pevnou SysApps politiku (TOTP 30 s, zákaz reuse, normální ±30 s okno, rate-limit 3/30 s) a ponechává jen naskenování QR + potvrzení jednoho aktuálního kódu. Detail TOTP účtu nabízí `PASSWORD + TOTP` přes stejný chráněný security wizard; nevzniká druhý PAM/sshd writer.

## v2.23.0

- ADD SSH security profile backend zavádí bezpečné profily `PASSWORD + TOTP`, `KEY ONLY` a `PASSWORD + TOTP OR KEY`; kombinovaný profil může mít oddělený CIDR/source-list rozsah pro password+TOTP a pro public key. Per-user Apply může použít fresh-session ACK s časovaným rollbackem a password+TOTP má samostatnou managed PAM skupinu bez změny stávajícího key+TOTP kontraktu.
- AUDIT `PASSWORD + required TOTP` a `KEY ONLY` jsou `OK`; pokud jsou všechny aktivní SSH login cesty omezené CIDR, stav je `OK+`. `WARN` zůstává pro drift/nejasný/provozní stav a `CRIT` pro skutečně slabou login cestu. Root s `LOCK` heslem a funkčním key loginem už není WARN jen kvůli permissive globálnímu `PermitRootLogin yes`.
- FIX JBLibs 1.2.48 + SSH audit: legacy Google Authenticator zapojený přes PAM include/substack (např. `sshd -> common-auth`) se při `UsePAM=yes`, bezpečném user secretu a `auth required/requisite pam_google_authenticator.so` počítá jako skutečně vynucené TOTP. Sudo účet s password+TOTP už není falešně `CRIT password-only`; zůstává `WARN` bez SSH klíče. Bez efektivního PAM/TOTP zůstává původní CRIT klasifikace.
- UX spuštění `sys_apps` bez root oprávnění skončí okamžitě s jasnou hláškou a doporučením `sudo sys_apps`; kontrola proběhne před načtením konfigurace a loggeru, takže už nevznikne zavádějící traceback na `/var/log/jb_sys_apps/app.log`.
- FIX JBLibs 1.2.46: nejstarší SFTP značky `# BEGIN/END SYS_APPS SFTP <user>` jsou podporované společným SSHD backendem. Již vnořená SSH politika je pending a její explicitní Apply ji oddělí bez změny SFTP pravidel. Následný SFTP Apply migruje starý marker na aktuální backend bez duplicit; odstranění vnějšího bloku s vnořenou politikou je odmítnuté. Update sám live konfiguraci nemění.
- FIX JBLibs 1.2.45: per-user SSH access policy probe ověřuje direktivu přímo v `Match` scope. OpenSSH 7.6 používá `KbdInteractiveAuthentication` uvnitř Match a globální `ChallengeResponseAuthentication` již neovlivní vyhodnocení efektivního příznaku. Zachován rollback; odmítnutí kandidáta backendem se vrátí jako standardní chyba menu bez tracebacku.
- HOTFIX SSH access policy Preview uses the same default runtime paths and runner as Apply/live status; regression tests exercise the real Preview callback with both modern and legacy keyboard-interactive directives.
- ADD SSH Manager 1.5.0 přejmenovává původní per-user password policy na obecnou **SSH přístupovou politiku uživatele**. Heslo a public key jsou dvě nezávislé osy, každá s režimy `INHERIT / OFF / ANY / CIDR`; podporované jsou tedy např. `Password=OFF + PublicKey=CIDR(vpn)` nebo `Password=CIDR(lan) + PublicKey=ANY`.
- POLICY root zůstává samostatná autoritativní `key-only + source allowlist` politika. Obě běžné metody explicitně `OFF` se nepovolí; plné zablokování loginu patří budoucímu Suspend/Resume workflow.
- COMPAT JBLibs 1.2.44 zavádí jediný shared `sshd_config` backend. Pokud validní globální `sshd_config` aktivně načítá `sshd_config.d`, SysApps používá výhradně modulární drop-in. Bez aktivního Include používá legacy fallback: jednoznačný `# BEGIN/END SysApps managed SSHD: <id>` blok v hlavním configu před prvním `Match`. Jakmile se Include později aktivuje, Apply blok z main configu odstraní a policy přesune do drop-inu.
- COMPAT keyboard-interactive se detekuje podle skutečné parser capability (`KbdInteractiveAuthentication` vs. `ChallengeResponseAuthentication`), nikoliv podle Ubuntu/OpenSSH verze; probe nevyžaduje podporu Include, takže funguje i na starších parser konfiguracích.
- SAFE user-access policy nevlastní `AuthenticationMethods`; tu ponechává silnějším politikám jako TOTP/SFTP. Apply ověřuje nejen `PasswordAuthentication`/`PubkeyAuthentication`, ale i efektivní `AuthenticationMethods`, takže neohlásí metodu jako dostupnou, pokud ji jiná policy reálně blokuje.
- TOTP aktivnímu uživateli nelze nastavit password `ANY/CIDR` ani public-key `OFF`; public-key `CIDR` je povolený a může zúžit zdroj, odkud lze key+TOTP zahájit.
- MIGRATE starý v1 desired stav se načítá bez ztráty semantiky: `SOURCES -> Password=CIDR + Key=ANY`, `DISABLED -> Password=OFF + Key=ANY`; existující v2 se načte s `password_totp=false`. Nový Save zapisuje v3 `/etc/jb_sys_apps/ssh_user_access/<user>.json`; legacy `02-jb-sys-apps-user-*` a `90-jb-user-*` live soubory se odstraní až explicitním Apply.
- ADD UI zobrazuje v user detailu krátký stav `PWD:<mode> KEY:<mode>` a v access-policy hlavičce také aktivní SSHD backend `DROP-IN` nebo `HLAVNÍ CONFIG (legacy)`. Parent menu dál zobrazuje jen režimy/počty; plné CIDR a Match bloky jsou v Preview.
- UPD SFTP Manager 1.3.8 používá stejný JBLibs SSHD backend místo paralelní implementace a key-only SFTP Match explicitně doplňuje `AuthenticationMethods publickey`, aby dřívější user-access pravidlo nemohlo omylem zpřístupnit password login.
- TEST regrese pokrývají obě autentizační osy, v1->v2 migraci, TOTP konflikt, `/0`, efektivní AuthenticationMethods, Ubuntu-legacy main-config blok, moderní drop-in, main->drop-in migraci a sdílený SFTP backend.
## v2.22.1

- FIX SFTP Manager 1.3.7 + JBLibs 1.2.43 podporují starší OpenSSH bez aktivního `sshd_config.d Include` přes capability-based hlavní `sshd_config` backend s `sshd -t`, `sshd -T -C` a rollbackem.
- FIX Samba RO/RW Apply po běžném reload + targeted close-share použije plný `smbd` restart pouze jako jednorázový recovery, když skutečný managed CIFS remount stále selže; po restartu čeká na aktivní službu i TCP/445 a zkouší jen dosud nepřipojené targety.
- ADD SFTP `Služby / diagnostika` zobrazuje `smbd`, `ssh/sshd`, validitu konfigurací a managed CIFS stav a nabízí explicitní restart Samba, SSH nebo obou služeb.

## v2.22.0

- UX SSH user detail přidává read-only `Show active authorized_keys`: seznam skutečně aktivních public klíčů z user home s typem, SHA256 fingerprintem a commentem; detail ukáže options a celý public řádek. Funguje i pro externě provisionované/root klíče mimo SSH Manager a před renderem escapuje terminal control znaky.
- HOTFIX SSH key UX znovu zpřístupňuje import existujícího public key přes sdílený JBLibs importer. User detail odděluje počet spravovaných klíčů od skutečně aktivních `authorized_keys`; bezpečnostní guard pro lock hesla používá aktivní `authorized_keys`, takže fungují i externě provisionované klíče.
- HOTFIX spravované klíče se v seznamu/detailu rozlišují jako `PUB` nebo `PUB+PRIVATE`. Public-only import nabízí jen zobrazení public key a správu Include/Remove/Delete; private key ani mail se nenabízí a mail helper public-only odeslání obranně odmítá.
- HOTFIX root Apply zobrazuje read-only preflight stav už v menu jako READY/BLOCKED a při nesplněném safety guardu je disabled; samotný Apply guard zůstává beze změny a znovu se validuje před mutací.
- ADD SSH Manager 1.4.0 zavádí per-user SSH password policy s režimy `INHERIT / DISABLED / SOURCES`. IP/CIDR omezení je obecná source policy, nikoliv vlastnost klíče: běžný účet může povolit heslo pouze z vybraných named/direct CIDR, zatímco mimo allowlist zůstane key-only.
- POLICY root zůstává záměrně autoritativně `key-only + source allowlist`; per-user password source policy není pro root dostupná a nemůže vrátit root password login.
- SAFE `SOURCES` generuje nejprve `Match User <user> Address <allowlist>` s `PasswordAuthentication yes` a následný obecný `Match User <user>` s password/keyboard-interactive disabled + `AuthenticationMethods publickey`. Aktivní managed key+TOTP má přednost a režim SOURCES se s ním odmítne kombinovat.
- UX user detail už neskrývá binární Enable/Disable password akci podle počtu klíčů; vždy zobrazuje stavové submenu `SSH password access policy` s aktuálním režimem. Named listy se vybírají standardním `select()`, direct CIDR přes sdílený JBLibs `edit_ip_cidr_list()` a parent/header zobrazuje pouze počty.
- SAFETY desired per-user policy je oddělená od live `sshd_config.d`. Změna shared network listu sama nerealoaduje sshd; pouze způsobí `PENDING APPLY`. Apply provede backup, atomickou změnu, `sshd -t`, reload a effective `sshd -T -C` validaci; při chybě obnoví původní managed soubor.
- COMPAT starý `90-jb-user-<user>.conf` vytvořený původním Disable SSH password login se při chybějícím desired souboru načte jako legacy `DISABLED` stav a při prvním Apply se převede na nový jednoznačný kontrakt.
- TEST regrese pokrývají render allowed/fallback bloků, zákaz `/0`, TOTP konflikt, desired round-trip, legacy adoption, key guard pro DISABLED, effective allowed/denied probe a odstranění managed override v režimu INHERIT.
## v2.21.1

- UX SSH Manager 1.3.1 převádí sdílené síťové seznamy na společný JBLibs 1.2.41 `edit_ip_cidr_list()`: jednotlivé IP/CIDR se přidávají a mažou samostatně, Save vrací normalizovaný tuple a top-level menu zobrazuje pouze počet položek místo dlouhého seznamu adres.
- UX Root SSH source policy už nepoužívá CSV textové inputy. Pojmenované seznamy se vybírají přes standardní `select()` toggle přehled s počtem CIDR; přímé zdroje používají stejný sdílený IP/CIDR editor. Parent menu i hlavička zobrazují kompaktní počty `selected lists / CIDR`, `direct CIDR` a `resolved CIDR`.
- FIX interaktivní single-instance guard zůstává založený na autoritativním `flock`, ale lock metadata nyní obsahují PID/start identity/session/TTY a sledovanou operaci s heartbeat. Při blokaci se zobrazí standardní `select()` recovery menu místo neurčitého `App running in another instance`.
- SAFETY recovery nabízí Soft stop (`SIGTERM`) a po potvrzení Force kill (`SIGKILL`) pouze pro znovu ověřený stejný SysApps PID+start identity držící tentýž lock. Čerstvý operation heartbeat (<5 min) kill volby zablokuje; žádný proces se neukončuje automaticky.
- DIAG interaktivní operation heartbeat sleduje minimálně Hub sync, network-list sync, SysApps Update, SFTP Apply, Firewall Apply a root SSH Apply. Headless Hub sync používá vlastní lock a interaktivní runtime tracker je pro něj no-op.
- UPD Firewall Manager 0.14.1 a SFTP Manager 1.3.6 pouze doplňují operation tracking kolem existujících Apply cest; jejich vlastní apply/rollback semantika se nemění.
- TEST regrese pokrývají PID/start guard, heartbeat freshness, standardní select/confirm recovery UI, count-only network-list menu, shared IP/CIDR editor integration a root-policy select/IP editor UX.

## v2.21.0

- ADD společná SysApps policy-control vrstva eviduje lokální rozhodnutí nad konkrétním `policy_hash + revision` a poskytuje omezený sémantický diff. Policy modul sám nic neaplikuje; mutaci runtime dál vlastní konkrétní manager.
- ADD Hub schema 012 `policy_host_decisions` ukládá per-host Reject rozhodnutí s důvodem, časem a přesnou identitou revize. Firewall Hub stav rozlišuje `rejected` pouze pokud rozhodnutí odpovídá aktuálnímu desired hash+revision; nová revize se proto znovu objeví jako čekající.
- UX Firewall Manager 0.14.0 před guarded Apply zobrazuje přesný sémantický `+/-` rozdíl SysApps-owned IPv4/IPv6 pravidel, nabízí samostatný read-only detail a explicitní Reject aktuální centrální revize s povinným důvodem. Reject nemění UFW ani centrální desired policy.
- SAFETY stávající guarded UFW Apply/rollback/fresh-SSH ACK zůstává jedinou aktivační cestou. Hub, timer, web ani synchronizace nemají remote Apply.
- ADD Hub schema 013 centrálně verzovuje pojmenované IPv4/IPv6 CIDR seznamy `work/home/vpn/...`. Lokální `/etc/jb_sys_apps/network_lists.json` zůstává runtime cache; sync metadata jsou oddělená, takže starý formát seznamů a jejich současní konzumenti se nemění.
- ADD SSH Manager 1.3.0 zobrazuje stav síťových seznamů `SYNCED / LOCAL CHANGES PENDING / LOCAL ONLY`, po lokální editaci provede best-effort publish do Hubu a nabízí samostatný `Sync now` pouze pro tento dataset. Push používá optimistic expected revision; při konfliktu se nepřepíše Hub ani lokální neodeslaná změna.
- SAFETY synchronizace síťových seznamů mění pouze centrální desired data a lokální cache. Změna seznamu nikdy sama neaplikuje root SSH policy ani firewall; jejich Apply zůstává explicitní lokální operace s vlastním preview/guardy.
- TEST Hub CI pokrývá policy decision roundtrip, sémantický firewall diff, dirty-cache ochranu síťových seznamů a MariaDB roundtrip migrací 012/013 včetně revision conflict.
- ROLLOUT migrace 012/013 jsou aditivní, ale ruční. Před jejich aplikací musí být všechny Hub-enabled klienty aktualizované na verzi, která je zná, a sdílená DB zazálohovaná. Existující schema 011 se zpětně nemění.

## v2.20.0

- UX SSH Manager 1.2.0 převádí administrátorský audit do jediné tabulky s krátkými stavy `LOCK/SET/NONE/N/A`, efektivním `AUTH` (`K/P/I/M/R`), risk klasifikací, stránkováním po 25 a filtrem. Duplicitní druhý seznam efektivní autentizace je odstraněn.
- ADD JBLibs 1.2.40 + SSH user detail přidávají bezpečné zamknutí/odemknutí Unix hesla přes `passwd -l/-u`. Lock nemaže `authorized_keys` ani nemění sshd `PasswordAuthentication`; zamknutí je dostupné pouze s aktivním SSH klíčem a u roota navíc vyžaduje non-root sudo fallback s klíčem. `Change password` u již zamčeného účtu stav `LOCK` zachová, takže odemknutí zůstává explicitní akcí. `passwd -d` se záměrně nenabízí, protože vytváří prázdný password hash místo bezpečného disable.
- ADD Hub schema 011 `ssh_security_accounts` ukládá sanitizovaný per-host/per-user efektivní SSH audit: user, role, počet klíčů, password/TOTP stav, PubKey/Password/KeyboardInteractive, AuthenticationMethods, PermitRootLogin, managed sudo NOPASSWD a `OK/WARN/CRIT/UNK` s důvodem. Neukládá password hash, key material, TOTP secret ani source allowlist.
- ADD headless provider `ssh_security_accounts` vyžaduje schema >=011; na starším schema se bezpečně přeskočí. Úspěšný snapshot nahrazuje pouze SSH-security řádky daného hostu.
- ADD SysApps Hub má read-only centrální submenu SSH security inventáře napříč servery, seřazené podle rizika, s filtrem, stránkováním a detailem řádku.
- RISK audit označí mimo jiné sudo účet bez SSH klíče, skutečně dostupné password přihlášení administrátora a požadovaný `keyboard-interactive` bez skutečně vynuceného managed TOTP. TOTP stav rozlišuje `READY` (secret/PAM připravené, účet jej nevyžaduje) a `ON` (pro účet opravdu vyžadováno přes `jb-ssh-totp`).
- SAFE schema 011 je aditivní a Update jej sám neaplikuje. Před ruční migrací sdílené Hub DB musí být aktualizovaní všichni Hub klienti a databáze zazálohovaná.

## v2.19.0

- ADD SSH Manager 1.1.0 / JBLibs 1.2.38: nový read-only přehled administrátorských účtů zahrnuje root/UID0 a sudo účty, skutečný počet aktivních řádků v `authorized_keys`, stav hesla, managed NOPASSWD, dostupnost Google Authenticator/PAM a efektivní autentizační stav z `sshd -T -C`.
- ADD sdílené pojmenované IPv4/IPv6 CIDR seznamy v `/etc/jb_sys_apps/network_lists.json` umožňují držet zdroje typu `work`, `home`, `vpn` odděleně od konkrétní SSH politiky. Neplatný CIDR, neznámý seznam nebo `/0` pro root fail-closed zablokuje Apply.
- ADD chráněná root SSH source-policy generuje vlastní drop-in v `/etc/ssh/sshd_config.d/`: root je z povolených IP/CIDR pouze `publickey`, heslo i keyboard-interactive jsou vypnuté a mimo allowlist je `PermitRootLogin no`.
- SAFETY root Apply vyžaduje existující root key, non-root SSH-key sudo fallback, aktuální management IP uvnitř nového allowlistu, `sshd -t`, efektivní `sshd -T -C` kontrolu povolených i zakázaného zdroje, předem ozbrojený systemd rollback a potvrzení z nového přímého root SSH transportu přes `sys_apps ssh-ack <token>`. Rollback zůstává ozbrojený až do poslední úspěšné verifikace/restore.
- ADD volitelný Google Authenticator/TOTP workflow: instalace `libpam-google-authenticator` je explicitní a sama nic neaktivuje; user secret se inicializuje interaktivně. Aktivace je zatím bezpečně omezená na non-root sudo administrátory s SSH klíčem.
- SAFETY TOTP používá samostatnou systémovou skupinu `jb-ssh-totp`. PAM větvení zachovává původní `common-auth` pro uživatele mimo skupinu, takže běžné SSH/SFTP účty nejsou přepnuty na TOTP. Pro člena skupiny se efektivně vyžaduje `publickey,keyboard-interactive:pam`; změna má vlastní zálohu, `sshd -t`, `UsePAM yes`/effective-state kontrolu, systemd rollback a fresh-login ACK přes `sudo sys_apps ssh-ack <token>`.
- SAFETY root používá existující user detail a správu klíčů, ale delete/sudo/dialout a staré přímé zapnutí/vypnutí SSH password policy jsou pro root zablokované i obranně v callbacku. Root TOTP se v této verzi záměrně neaktivuje; root zůstává na key-only + source allowlist politice.
- HUB nový read-only provider `ssh_security` publikuje pouze agregovaný stav `ok/warning/critical/unknown` a verzi auditu. Uživatelská jména, IP/CIDR, key material, hesla ani TOTP secret se do Hubu neposílají.
- REFACTOR Firewall Manager používá JBLibs 1.2.37 shared fresh-SSH acknowledgement guard; jeho existující `sys_apps ufw <token>` kontrakt, hash tokenu, fresh-transport kontrola a rollback workflow zůstávají kompatibilní.
- TEST JBLibs pokrývá shared session ACK včetně ověření konkrétního SSH uživatele přes přímý login i sudo a read-only SSH security audit. SysApps regression pokrývá CIDR resolver, root allow/deny efektivní stav, guarded root Apply/rollback, PAM TOTP větvení, guarded TOTP Apply/rollback a Hub health klasifikaci.

## v2.18.1

- FIX Firewall Manager 0.13.1: hlavní položka chráněného Apply nyní zobrazuje dynamický stav `ČEKAJÍ ZMĚNY` / `AKTUÁLNÍ` podle skutečného diffu efektivní lokální + Hub policy proti aktuálně načteným UFW `before.rules` / `before6.rules`. Uložení pravidla tím není zaměnitelné za jeho aplikaci.
- SAFETY stav Apply se nikam nepersistuje ani necachuje; při každém vykreslení menu se přepočítá stejnou read-only kompozicí a candidate diffem jako Preview/Apply. Neplatná efektivní policy (např. orphan Node-RED binding) se zobrazí jako `CHYBA / NELZE POROVNAT` a žádný UFW mutation se nespouští.

## v2.18.0

- ADD Firewall Manager 0.13.0 / Node-RED Manager 1.1.0: každá lokální Node-RED instance má bezpečnou firewall vazbu podle stabilního `system_user`; správce ji může otevřít jak z detailu instance, tak z Firewall Manager -> Node-RED porty.
- ADD `firewall.json` config v3 ukládá pouze enable/disable, explicitní ANY nebo seznam IPv4/IPv6 CIDR. Destination port se neukládá duplicitně; při Preview/Apply se vždy načte z aktuální konfigurace Node-RED instance. Config v1/v2 se migruje v paměti, Save zapisuje v3, takže starší klient fail-closed neodhodí nové vazby.
- SAFETY prázdný seznam CIDR nikdy neznamená ANY. Povolená vazba bez zdroje, chybějící Node-RED instance, neplatný port nebo kolize generovaného rule ID blokují materializaci fail-closed. Změna instance/portu mezi Preview a potvrzením Apply operaci zruší.
- SAFETY Node-RED editor ani Hub nikdy nevolají UFW Apply/reload. Vazba se materializuje na běžná TCP host-local pravidla a živý firewall se mění pouze přes stávající guarded Apply s preview, zálohou, dry-run, rollbackem a SSH ACK.
- HUB host-local `firewall_rules` publikuje už materializovaná Node-RED pravidla, takže Hub vidí skutečný aktuální port a CIDR bez druhého zdroje pravdy.
- TEST pokrývá migraci v2->v3, multi-CIDR IPv4/IPv6, explicitní ANY, změnu portu, disabled policy, orphan fail-closed, collision guard a Hub publish.

## v2.17.0

- FIX JBLibs 1.2.36 (#3685): lokální SambaVault CIFS mounty čekají při bootu na `smbd.service` (`x-systemd.requires=smbd.service`). Po běžném SysApps Update jednorázově použij SFTP Manager `a` (Apply aktuální konfigurace), který idempotentně doplní závislost do existujících spravovaných záznamů `/etc/fstab` bez odpojení funkčních pointů; cizí CIFS a bind mounty se nemění. Další restart již používá trvalou závislost systemd.

- ADD Firewall Manager 0.12.0 zavádí bezpečný lifecycle centrální firewall politiky `desired -> delivered -> waiting_for_apply -> applied` s deterministickým SHA-256 efektivní central policy pro každý host. Revision zůstává audit/UI metadata; hash je autorita pro stav.
- ADD Hub schema 010 přidává `firewall_policy_meta` a per-host `firewall_policy_host_state` s desired/delivered/applied hash/revision/time, apply status/error a read-only stavovým povrchem pro budoucí web UI.
- ADD trusted `HubFirewallPolicyAdmin` zapisuje pouze `origin=central` přes typované host/group/all targety, ACL capability `firewall.policy.write`, validaci pravidel/VPN referencí a optimistic `expected_revision`. Obecný SQL writer ani vzdálený Apply neexistuje.
- SAFETY Hub označí policy jako delivered až po úspěšném lokálním validovaném/atomickém cache zápisu. Web/Hub/timer nikdy nesmí spustit UFW Apply/reload ani potvrdit SSH token.
- SAFETY explicitní ruční Firewall Manager Apply nyní sestaví efektivní `firewall.json + cached central policy`, zobrazí exact preview a používá beze změny existující backup, pre-armed rollback, UFW dry-run a případný fresh-SSH `sys_apps ufw <token>` guard. Po úspěchu/NO_CHANGE se uloží/reportuje applied hash; failure/rollback předchozí applied hash neposune.
- UI hlavní Firewall Manager zobrazuje, zda centrální policy není stažena, je aplikovaná, nebo čeká na ruční Apply. Detailní budoucí web kontrakt je v `docs/firewall-central-policy-ui-contract.md`.
- TEST Hub/MariaDB pokrývá ACL writer, optimistic revision conflict, disabled host-target policy, delivery ACK, waiting_for_apply/applied přechody, hash stabilitu a zachování applied hash při failure/rollback.

## v2.16.2

- FIX JBLibs 1.2.35 opravuje Disk/Hub inventář na starších util-linux (ověřený případ Ubuntu 18.04), kde `lsblk` nezná sloupce `MOUNTPOINTS` a/nebo `PTUUID`. Nepodporovaný `MOUNTPOINTS` se bezpečně nahradí singular `MOUNTPOINT`; chybějící whole-disk PTUUID se read-only doplní přes `blkid`.
- HUB tím odpadá falešný provider warning `lsblk: unknown column: PTUUID`, kvůli kterému jinak úspěšný headless Hub sync končil korektně jako warning/`exit 2` a systemd oneshot byl označen jako failed. Semantika `exit 2 = provider warning` se nemění ani nemaskuje.
- TEST JBLibs regression simuluje legacy `lsblk` bez obou sloupců, ověřuje fallback přes `blkid`, zdědění PTUUID do partition a normalizaci mountpointu. SysApps updater/runtime CI očekává JBLibs 1.2.35.

## v2.16.1

- FIX Firewall Manager 0.11.1 odstraňuje chybný izolovaný preflight `iptables-restore --test` / `ip6tables-restore --test` nad samotným `before.rules`/`before6.rules`. Standardní UFW soubory mohou legitimně odkazovat na řetězce definované v jiných částech kompletního UFW rulesetu (např. `ufw-logging-deny`), takže izolovaný test falešně blokoval Apply, i když `ufw reload` byl platný.
- SAFETY autoritativní preflight zůstává `ufw --dry-run reload` nebo `ufw --dry-run --force enable` nad přesně atomicky stagingovaným kandidátem; před stagingem je vytvořena záloha a aktivován nezávislý rollback, živý reload/enable následuje až po úspěšném dry-run.
- TEST dry-run failure musí obnovit původní `before.rules`/`before6.rules`; případný recovery reload smí běžet až nad obnovenými soubory. Regression zároveň ověřuje, že Apply již nevolá standalone `iptables-restore`/`ip6tables-restore`.

## v2.16.0

- ADD Firewall Manager 0.11.0 přidává pure kompozici centrální Hub cache s host-local `firewall.json`; provenance každého pravidla zůstává zachována a žádný zdroj se nepřepisuje.
- POLICY běžná pravidla používají specificity precedence `host-local -> central host -> central group -> central all`; pořadí uvnitř central scope určuje schema 009 `position`. Existující compiler nadále drží bezpečnostní bloky `VPN BAN/izolace -> hard-source ALLOW -> standard`.
- SAFE nové menu `Náhled efektivní Hub + lokální politiky` sestaví a porovná kandidátní pravidla read-only. Apply stále používá výhradně lokální `firewall.json`; centrální cache nemůže spustit UFW reload ani změnu.

## v2.15.0

- ADD Hub schema 009 přidává explicitní `firewall_rules.position`, takže centrální `all/group/host` policy má deterministické pořadí nezávislé na DB `id` nebo pořadí SELECTu.
- ADD nový typed provider `firewall_central_policy` (schema >=009) čte pouze `origin=central` pravidla a VPN servery aplikovatelné na aktuální host (`all`, jeho group, jeho host) přes standardní Hub remote-update kontrakt.
- SAFE přijatá centrální policy se pouze validuje a atomicky ukládá do privátního `/etc/jb_sys_apps/firewall_hub_policy.json`; nemění lokální `firewall.json`, UFW, reload ani Apply. Merge/precedence a automatický Apply zůstávají samostatné další etapy.

## v2.14.1

- FIX `:ver` nyní z `ufw --version` používá jen první verzní řádek a normalizuje jej na `UFW: <verze>`; copyright Canonical se do konzole nevypisuje.
- UX konzolová nápověda nyní zapisuje příkaz `':help'` v apostrofech, aby byla dvojtečka jednoznačně vidět jako součást příkazu.
- UX Firewall Manager 0.9.1 přejmenovává položku menu na cyan `UFW Live Terminal` a konzole má vlastní horní hlavičku `UFW Live Terminal v...` s oddělenou sekcí aktuálních nativních pravidel.
- UX `:list` už neduplikuje pravidla do výsledkové části; dynamický header provede nový read-back a příkaz pouze potvrdí obnovení seznamu.

## v2.14.0

- ADD JBLibs 1.2.34 zavádí sdílené veřejné `terminal()` API pro plnohodnotné příkazové konzole: readline editace a historie, dynamický `header/footer`, statický `title`, aplikační context, deklarativní prefix dispatcher a automaticky generovaný help z `terminal_command` metadata.
- UX Firewall Manager 0.9.0 převádí nativní UFW konzoli na sdílené `terminal()` API. `:help`, `:srv`, `:info`, `:ver`, `:list` a `:list p` jsou deklarativní read-only příkazy; šipky nahoru/dolů procházejí vlastní historii konzole a Backspace/kurzorové klávesy používají readline.
- SAFETY `add ...` a číslované Delete zůstávají mimo read-only dispatcher a zachovávají existující confirm, stable-snapshot, rollback a fresh-SSH ACK ochrany.

## v2.13.1

- UX aktualizován submodul JBLibs na 1.2.33. Platná callable volba v `c_menu`, `select()` a `confirm()` nyní okamžitě před zahájením práce zobrazí lokalizovaný stav `Zpracovávám ... (zvoleno: ...)`; pomalá operace už nevypadá jako nezaregistrovaný stisk. Konkrétní volba může feedback vypnout nebo přepsat přes `processingText`, placeholder podporuje `{value}` i `%v%`.
- FIX Firewall Manager 0.8.1: read-only `:list` v nativní UFW konzoli už není pouze refresh zprávy, kterou následný redraw přepíše. Zobrazí samostatný aktuální číslovaný seznam a čeká na `anyKey`, teprve potom se vrátí do konzole.
- PROJECT sys_apps pracovní kontinuita je v `AGENTS.md` přesměrována z legacy `todo_md` na AI Memory + Workstate/Cowork a živý Redmine task state; `todo_md` zůstává pouze historický zdroj.

## v2.13.0

- ADD Firewall Manager 0.8.0 rozšiřuje `UFW pravidla` na malou bezpečnou konzoli. Číslo pravidla zachovává guarded Delete, `add p ...` přidává ALLOW port s volitelným source/destination/proto a `add srv <profile>` přidává existující UFW application profile. Přesný UFW příkaz se vždy zobrazí před potvrzením; před mutací proběhne `ufw --dry-run` a po ní read-back číslovaného seznamu.
- ADD read-only namespace: `:help`, `:srv` (`ufw app list`), `:info <profile>` (`ufw app info <profile>`), `:ver`, `:list` a `:list p <port|profile>`. Profil s mezerami je podporován jako celý zbytek příkazu.
- DIAG `:list p` spojuje skutečné listenery z `ss`, nativní UFW numbered rules a live IPv4/IPv6 filter pravidla z `iptables-save` / `ip6tables-save`; při názvu UFW profilu nejdřív načte `ufw app info` a rozpozná jeho TCP/UDP porty/rozsahy.
- SAFETY `:` příkazy jsou striktně read-only; native Edit se nezavádí. Přidávání je pouze ALLOW a používá argumentové pole bez shellu. Standardní dlouhodobá policy zůstává v `firewall.json`; nativní konzole slouží pro rychlou host-level UFW správu, profily a diagnostiku.

## v2.12.0

- ADD Firewall Manager 0.7.0 přidává jednoduchou položku `UFW pravidla` pro úklid nativních/legacy pravidel z `ufw status numbered`. Seznam používá přímo číslování UFW a podporuje pouze explicitně potvrzené mazání; Add/Edit zůstává výhradně v lokálním `firewall.json`.
- SAFETY před `ufw --force delete <number>` se znovu načte celý číslovaný snapshot a musí byte-semanticky odpovídat zobrazenému seznamu; jakákoli změna pořadí/obsahu delete zablokuje. Po smazání se stav znovu načte a ověří očekávaný zbytek, protože UFW pravidla okamžitě přečísluje.
- UX po úspěšném smazání se číslovaný seznam znovu zobrazí, takže lze bezpečně uklidit více nativních pravidel bez vytváření druhého firewall editoru.
- SAFETY fresh-SSH token už není vyžadován po každém aktivním Apply. Při zapnutí neaktivního UFW zůstává povinný vždy; při změně aktivního UFW se vyžaduje jen tehdy, když změněná SysApps pravidla mohou matchnout aktuální `SSH_CONNECTION`. Bez SSH runtime kontextu se použijí porty z `sshd -T`; pokud management cestu nelze spolehlivě určit, rozhodnutí je fail-closed a token se vyžádá.
- SAFETY mazání nativního `ALLOW/LIMIT IN` pravidla, které může krýt používaný SSH port, používá stejný cross-session token a předem armovaný rollback `/etc/ufw/user.rules` + `user6.rules`. Nesouvisející delete se po ověření dokončí bez tokenu, ale rollback je i tak armovaný po dobu samotné mutace; po zastavení timer/service se číslovaný stav ještě jednou načte, aby pozdní rollback nemohl být zaměněn za úspěšné smazání.

## v2.11.0

- SAFETY Firewall Manager 0.6.0 nahrazuje původní `Y/N` potvrzení po live Apply jednorázovým cross-session tokenem. Původní terminál zobrazí `sys_apps ufw <token>` a živý 90s odpočet; potvrzení přijme pouze nová SSH session, nikoli původní spojení ani lokální konzole.
- ADD `sys_apps ufw <token>` je lehká headless cesta spuštěná před interaktivním menu lockem. Pending stav je root-only v `/run/jb_sys_apps/firewall/pending_ack.json`, ukládá hash tokenu, deadline, rollback unit a identitu původní SSH session. Potvrzení vyžaduje jiné `SSH_CONNECTION` (nový SSH transport), nestačí pouze jiné TTY; posledních 5 s před rollbackem už token není přijat. Token je jednorázový a po expiraci neplatí.
- SAFETY rollback zůstává nezávislý systemd timer a autorita při ztrátě spojení/procesu. Token i živý odpočet používají stejný konzervativní deadline zachycený při armování systemd timeru, takže UI nikdy nepřidává nových 90 s až po dry-run/live enable. Při finalizaci/ručním restore se zastaví timer i případně již startující rollback service; teprve potom se znovu ověří live candidate a uloží finální apply state.
- UX čekání používá existující JBLibs terminal primitives pro přepis jednoho řádku s odpočtem; nevzniká druhý confirm/input framework.
- TEST CI nyní skutečně kompiluje a spouští Firewall Manager regresní testy (`test_hub_firewall`, `test_hub_firewall_apply`, `test_hub_firewall_ack`); předchozí Hub workflow firewall cesty sledoval, ale tyto testy v explicitním unittest seznamu chyběly.

## v2.10.4

- FIX Firewall Manager 0.5.3: neaktivní UFW dry-run používá syntakticky správné pořadí `ufw --dry-run --force enable`. UFW parser zpracovává `--dry-run` před `--force`; opačné pořadí z 0.5.2 skončilo na fyzickém VM testu chybou `ERROR: Invalid syntax` ještě před živým enable.
- TEST regresní test nyní vyžaduje přesné pořadí parametrů dry-run enable. Živý `ufw --force enable` zůstává beze změny a rollback/acknowledgement kontrakt se nemění.

## v2.10.3

- FIX Firewall Manager 0.5.2: dry-run pro aktivaci neaktivního UFW používá `--force`, aby `ufw --dry-run enable` nikdy nečekalo na interaktivní potvrzení a guarded Apply zůstal plně neinteraktivní až do vlastního potvrzovacího kroku SysApps.
- FIX Firewall Manager 0.5.2: IPv6 standard/trusted-source pravidla se v `/etc/ufw/before6.rules` generují do skutečných UFW řetězců `ufw6-before-input/output/forward`, ne chybně do IPv4 `ufw-before-*`. Fyzický VM test 0.5.1 chybu odhalil při Apply jako `ip6tables-restore: No chain/target/match by that name`.
- SAFETY Apply preflight už netestuje syntetický výřez managed pravidel s vlastními chain deklaracemi. `iptables-restore --test` / `ip6tables-restore --test` dostanou přesný celý kandidátní `before.rules` / `before6.rules`, který by se následně zapsal; chybějící řetězec nebo interakce s existujícím souborem se tak zablokují před první mutací.
- TEST realistický IPv6 UFW fixture používá `ufw6-before-*`, kontroluje family-neutral TCP/UDP pravidla, výsledný kandidát a byte-for-byte payload preflightu. Enable/Disable a Hub auto-apply kontrakt se nemění.

## v2.10.2

- UX SFTP Manager 1.3.5 přidává do mailu s klíčem i ZIP README kompletní připojovací blok: hostname z `machineInfo.hostname_full`, lokálně dostupnou veřejnou IPv4, `tun*` VPN IPv4 a efektivní SSH/SFTP port z `sshd -T`. Hostname je primární adresa; IP údaje jsou záložní/diagnostické. Zjišťování nepoužívá žádnou externí public-IP službu.

## v2.10.1

- SAFETY Firewall Manager 0.5.1: jediná akce dostupná při neaktivním UFW nyní nejdřív zobrazí přesný read-only IPv4/IPv6 Preview stejného kandidátu a teprve potom nabídne potvrzení Activate + Apply. Požadavek, že při inactive není aktivní žádná jiná položka menu, zůstává zachován.
- SAFE Aktivní UFW s `NO_CHANGE` po Preview rovnou skončí bez potvrzení, zápisu nebo reloadu. Pokud se `firewall.json` mezi Preview a potvrzením změní, Apply se fail-closed zruší a vyžádá nový Preview.

## v2.10.0

- ADD Firewall Manager 0.5.0 zavádí první explicitní mutační workflow UFW. Lokální `firewall.json` se kompiluje do vlastněných OpenVPN BAN/izolačních, Hard Source Allow a nového Standard Firewall bloku; běžná INPUT/OUTPUT/FORWARD pravidla podporují allow/drop/reject, protokol, src/dst CIDR, zdrojové/cílové porty a interface.
- SAFE Apply je pouze ruční z menu. Kandidát zachovává všechny nespravované řádky, před zápisem se semanticky kontroluje a generated akce procházejí `iptables-restore --test` / `ip6tables-restore --test`. Po atomickém zápisu proběhne `ufw --dry-run reload|enable` ještě před živou změnou.
- SAFE Před reload/enable se vytvoří úplná lokální záloha dotčených UFW souborů a aktivuje se nezávislý transient systemd rollback timer. Pokud správce po živé změně nepotvrdí funkční spojení, Apply se odmítne, proces selže nebo se spojení přeruší, původní soubory a původní active/inactive stav se obnoví.
- ADD Neaktivní UFW nabízí pouze chráněnou akci Aktivovat + Apply; aktivní UFW nabízí samostatný guarded Apply a explicitně potvrzované Disable. `NO_CHANGE` na aktivním firewallu neprovádí zápis ani reload.
- ADD IPv4 je spravováno v `before.rules`; pokud existuje `before6.rules`, family-neutral/IPv6 standardní pravidla se kompilují také do IPv6. Explicitní IPv6 pravidlo bez dostupného `before6.rules` failuje před změnou systému.
- SAFE Hub provider a hodinový Hub sync zůstávají striktně read-only vůči UFW; žádný automatický Apply není v 2.10.0 povolen. Fyzický enable/apply/rollback/disable test je určen pro testovací VM před jakýmkoli produkčním takeoverem.

## v2.9.2

- UX Firewall Manager 0.4.1: UDP se v seznamu pravidel i výběru protokolu zobrazuje cyan místo tmavě modré, aby zůstalo čitelné i na zvýrazněném řádku terminálového menu. TCP zůstává zelené; výběr protokolu používá stejný `color_protocol()` helper jako výsledný seznam pravidel.

## v2.9.1

- FIX SysApps Hub status keeps a pending optional schema upgrade visible even after a successful inventory sync; structured Hub status now carries both current and latest known schema versions.
- UX Hub settings shows the current database schema explicitly. A compatible pending additive upgrade such as `7 -> 8` is highlighted yellow while Hub remains operational/READY.
- SAFETY `Initialize/upgrade Hub schema` requires the fleet-updated + shared-DB-backup confirmation for every pending migration on an existing database, instead of the obsolete hard-coded `schema < 6` condition.

## v2.9.0

- FIX Firewall Manager 0.4.0: opraven pád editace existujícího pravidla kvůli nedefinovanému `context`; výběr síťových rozhraní používá krátké unikátní volby místo názvu interface, který JBLibs omezuje na 8 znaků.
- UX hlavní menu zvýrazňuje správu pravidel jako první cyan sekci; průvodce standardním pravidlem, VPN serverem i BANem překresluje před každým dalším krokem všechny dosud potvrzené hodnoty přes existující JBLibs `printBlock()`, stejně jako instalace nové Node-RED instance.
- ADD `firewall.json` config v2: samostatný katalog `vpn_servers` se stabilním `server_id`; VPN BAN a legacy forward-isolation pravidla jsou vázaná přes `vpn_server_id`. Starý v1 se migruje v paměti včetně `src_ports/dst_ports`; první Save zapisuje v2, takže starší klient v2 neotevře a nemůže tiše zahodit nová pole.
- ADD VPN BAN editor: **seznam VPN serverů -> pravidla vybraného serveru**, včetně přidání/editace serveru, BANů, expirace a vazby rozhraní. Opakovaný legacy import přidává další VPN server místo přepsání celé lokální konfigurace.
- ADD read-only parser/preview podporuje více unikátních OpenVPN BOF/EOF bloků a používá skutečné rozhraní konkrétního serveru; všechny OpenVPN bloky musí zůstat před jediným Hard Source Allow blokem.
- ADD Hub schema 008: host-scoped `firewall_vpn_servers` a `firewall_rules.vpn_server_uid`; VPN server UID není globálně UNIQUE, protože je identitou uvnitř cílového host scope. Oba lokální collectory vyžadují schema >=008 a nikdy nemění `central/group/all`.
- SAFE UFW zůstává read-only: žádný `ufw enable`, reload, zápis do `/etc/ufw` ani Apply. Migraci 008 aplikovat až po aktualizaci celé Hub flotily a ověřené DB záloze.

## v2.8.1

- ADD PHP Manager versioned `phpsys-template/v1` capability template for
  Ubuntu 24.04/x86_64 PHP 7.4 legacy and PHP 8.2–8.6 supported catalog
  entries. Profiles 8.5 and 8.6 share the same Redis/Memcached client,
  development-only Xdebug, Imagick/ImageMagick ABI and FFmpeg/ffprobe media
  capability model; the template contains no package-manager or shell recipe.
- ADD PHP Manager read-only dependency plans and sanitized ISPConfig exports.
  Plans select one runtime only after platform/version/ABI evidence and report
  typed missing or unverified dependencies. Exports require confirmed
  ISPConfig, an active FPM service and a bounded pool socket observation;
  `server_php_id` → `web_count` remains not collected unless an authorized
  provider supplies it. No Apply, package, service or dbispconfig write is
  implemented.
- ADD visible read-only `PHP Manager` menu entry (`app_45_php_manager`) so the
  inventory, dependency plan and ISPConfig export can be reviewed from the
  regular SysApps UI. The menu performs no package, service, configuration or
  ISPConfig mutation.
- ADD PHP Manager read-only inventory: verified distribution/Surý binaries
  with explicit installed-origin evidence are inspected with a minimal
  environment; `/opt/phpsys` manifests remain metadata-only until independent
  integrity/ownership verification exists. Installed dpkg ownership without
  repository evidence stays unknown, and bounded pool metadata never exposes
  configuration content. FPM service observations now use only an allow-listed
  read-only systemd state probe, and an authorized provider may contribute
  count-only `server_php_id` → web usage evidence. CLI/CGI/FPM, FPM
  services/pools and three-state ISPConfig detection stay separate and perform
  no package, service, database or configuration writes.
- UX Firewall Manager 0.3.1: barevné volby směru, akce a protokolu přímo ve frameworkovém `select()`, dynamický kontext dosud vyplněných hodnot.
- UX Rozhraní hostu přes JBLibs `getInterfaces()`, `select()` s IP adresami, možnost libovolného rozhraní nebo ručního vzoru `tun+`; původní neznámý interface při editaci zůstává dostupný.
- SAFETY Stav UFW je rozlišen jako aktivní / neaktivní / nedostupný / neznámý; při neaktivním a neznámém UFW se blokuje běžné menu, absent se vypisuje šedě. Aktivace UFW není povolena bez budoucího bezpečného rollback mechanismu; žádný nový UFW mutátor.

## v2.8.0

- ADD Firewall Manager 0.3.0: standardní firewall pravidla mají samostatné seznamy zdrojových/cílových TCP/UDP portů (`n,n-n,n`) se striktní validací a detekcí překryvů. Prázdný seznam znamená libovolný port.
- UX barevné směry/akce/protokoly, sekce menu a kompletní náhled pro nové/editované pravidlo před potvrzením přes JBLibs `confirm()`. Odmítnutí neukládá ani nesynchronizuje.
- COMPAT původní `vpn_ban` a legacy `port_from/port_to` zůstávají čitelné; starý rozsah se převádí na `dst_ports`. Pravidla s porty nejsou nesprávně považována za původní trusted-source all-port blok.
- ADD Hub migrace 007 (`src_ports`, `dst_ports`); provider používá schema >= 007, host-only `origin=host_local,target_kind=host`; při 004/005/006 se pravidla nesynchronizují, aby nedošlo k tiché ztrátě portových polí. Migrace vyžaduje ruční spuštění až po aktualizaci všech Hub klientů a záloze databáze.
- SAFETY bez automatického zápisu do UFW, reloadu či Apply; uložený JSON zůstává pouze požadovaný stav.

## v2.7.0

- ADD Firewall Manager používá kanonickou lokální požadovanou konfiguraci `/etc/jb_sys_apps/firewall.json`; soubor vzniká až při prvním uložení/importu, zapisuje se atomicky s mode 0600 a nesmí být symlink.
- ADD lokální editor pravidel přes existující JBLibs/c_menu framework: `Přidat` používá `select()` pro typ **VPN BAN** nebo **standardní firewall pravidlo**, existující pravidla lze editovat, povolit/zakázat a smazat.
- FIX import starého JSON/JS již nechce ručně napsanou absolutní cestu; používá standardní frameworkový `selectFile()` s výběrem souboru. Import umí převzít legacy VPN BAN/izolaci a známý Hard Source Allow blok do lokálního modelu.
- ADD `Porovnat pravidla` používá lokální `firewall.json`; OpenVPN BAN/izolaci a trusted-source pravidla porovnává semanticky s existujícími managed bloky. Obecná standardní pravidla zůstávají pouze v lokálním desired-state do implementace bezpečného Apply.
- ADD Hub migration 006 `firewall_rules`: scope `host/group/all` + ownership `host_local/central`; lokální collector synchronizuje výhradně `origin=host_local,target_kind=host` a nikdy nesmí smazat centrální/group/all pravidla. Po úspěšném lokálním Save/Importu se spustí best-effort sync tohoto provideru; nedostupný Hub nezneplatní lokální změnu a hodinový sync ji později dorovná.
- COMPAT klient 2.7.0 je READY i proti schématu 004/005; provider `firewall_rules` deklaruje `min_schema_version=6` a do aplikace 006 se bezpečně přeskočí. Migrace 005/006 zůstávají explicitně ruční a menu upozorňuje na nutnost aktualizovat celou flotilu a zazálohovat DB.
- SAFE stále není implementován žádný zápis do `/etc/ufw`, UFW reload ani remote Apply. Editace mění pouze lokální desired JSON; fyzický firewall zůstává nedotčený.
- TEST lokální config/normalizace/import/file picker, provider schema gate, migrace 006 a MariaDB ownership ochrana host-local vs central.
- UPD Firewall Manager 0.2.0; SysApps 2.7.0.

## v2.6.1

- ADD čisté, bezvedlejší reconcilační vyhodnocení Firewall Manageru: NO_CHANGE, PENDING_REVIEW, DRIFT a BLOCKED, s ochranou neověřeného prvního převzetí a změn mimo SysApps.
- SAFE každá kontrola posouvá pouze `last_checked_at`; `last_applied_at` a poslední ověřený `applied_hash` se nikdy nemění bez skutečného a ověřeného Apply. Ani expirovaný BAN sám nespustí UFW reload.
- TEST pokrytí shodných pravidel, cooldown BAN expirace, detekce driftu, prvního převzetí, neshodných BOF markerů a monotónního času; stále žádný zápis do /etc/ufw.
- NOTE trvalé ukládání stavů, centrální scoped desired-state a transakční Apply/rollback budou navazující etapy; tento release jen připravuje bezpečné rozhodování.
- UPD verze 2.6.1.

## v2.6.0

- ADD samostatná vestavěná podaplikace `Firewall Manager (UFW)` s bezpečným **read-only** menu (kontrola instalace/stavu UFW a původních BOF/EOF bloků v `/etc/ufw/before.rules`).
- ADD typovaný Hub `service` provider `ufw` do stávajícího `host_services`: `ufw status`/`ufw --version` bez `ufw reload`, zápisu firewall konfigurace či vlastní SQL migrace.
- ADD čistý UFW/OpenVPN policy parser a dry-run diff: kontrola samostatných BAN/izolačních a Hard Source Allow bloků včetně jejich pořadí, selhání při duplicitních/nekompletních markerech, deterministický SHA-256 digest účinných pravidel bez časových/auditních komentářů.
- ADD časová logika cooldown BAN: `banTo` platí do konce uvedeného dne, vypršení mění výsledný seznam pravidel bez změny zdrojového JSON; `NO_CHANGE` nepřipravuje žádné zásahy do služby.
- ADD manuální **náhled** porovnání proti zadanému legacy JSON/JS souboru (`p`) bez spuštění skriptu; `MISSING` a změna identity bloku vyžadují pozdější explicitní převzetí.
- TEST unit regresní testy BOF/EOF, pořadí, původních komentářů, expirace, validací, dry-run bez procesů/zápisů, Hub service a read-only menu; CI rozšířeno o novou podaplikaci.
- SAFE skutečný centrální desired-state fetch, automatický UFW Apply/rollback a převzetí new21 **nejsou** v této verzi implementovány. Původní ruční generátor zůstává funkční a deprecated.
- UPD SysApps verze 2.6.0.

## v2.5.0

- ADD SysApps Hub schema 005: centrálně USER-OWNED `host_groups(id, code, name, description)` a volitelný `hosts.group_id INT UNSIGNED NULL DEFAULT NULL` (FK ON DELETE SET NULL); každý host patří nejvýše do jedné skupiny.
- SAFE nový i existující host zůstává ve výchozím stavu bez skupiny a opakovaný Core/Plugin sync nikdy nemění `group_id` ani definici skupin.
- COMPAT klient SysApps 2.5.0 může synchronizovat proti sdílenému schématu 004; stav READY ukáže dostupnou volitelnou migraci 005. Chybějící povinné migrace nebo nesouhlas checksumu zůstávají blokující.
- DEPLOY migraci 005 spustit explicitně v menu **až po aktualizaci všech Hub klientů** na 2.5.0. Klient 2.4.0 s novým schématem 005 hlásí SCHEMA OUTDATED; nic se nemigruje při Update me. Menu vyžaduje navíc zvláštní potvrzení aktualizace flotily a zálohy DB.
- DOC analýza existujícího UFW/OpenVPN skriptu a návrh náhrady ve Firewall Manageru včetně samostatných pravidel pro VPN BAN a důvěryhodné zdroje; žádné změny firewallu.
- TEST migrace 004->005, nulová skupina, ochrana user-owned membership, FK ON DELETE SET NULL, schema READY na 004 a checksum/required-migration guard.
- UPD verze 2.5.0.

## v2.4.0

- ADD first drop-in Hub service collector `sys_hub_plg/bacula_fd.py`: reports Bacula File Daemon installation, systemd state and dpkg version without collecting credentials, raw config or assuming the configured FD port.
- ADD fixed `service` provider dataset for one uniquely named read-only service per collector, stored in existing `host_services` and reported via `sync_sources`; no new SQL migration.
- SAFE core host sync now replaces only the core-owned SSH/Webmin/ISPConfig service records; other service provider records remain intact across core inventory updates.
- TEST verifies Bacula read-only status, key collision refusal, core isolation, collector single-item validation and preservation across repeated syncs.
- COMPAT existing DB schema 004 remains unchanged; sys_apps/JBLibs/SFTP behavior remains unchanged outside Hub.
- UPD main SysApps version 2.4.0.

## v2.3.4

- ADD SysApps Hub schema 004: uživatelsky spravované `hosts.name` (volitelný UI název; NULL = FQDN/hostname) a `hosts.description` (Markdown TEXT). Obě pole mají SQL COMMENT zakazující změnu collectorem.
- ADD `hosts.auto_sync_enabled` podle skutečného `systemctl is-enabled jb-sysapps-hub.timer` (1 enabled, 0 disabled, NULL nezjištěno). Tento příznak neověřuje úspěch posledního běhu.
- SAFE core upsert neaktualizuje `name` ani `description`; neznámý výsledek systemctl nesmaže dříve známý stav. Změna režimu v menu provede best-effort aktualizaci pouze host inventáře.
- TEST SQL migrace 004, zachování uživatelských metadat při opakovaném sběru, přepínání timeru a unknown stav.
- DEPLOY migrace 004 není automatická. Starší klienti 2.3.3 předpokládají schéma 003 a po migraci hlásí SCHEMA OUTDATED; napřed sjednotit verze sběrných klientů.
- UPD verze 2.3.4.

## v2.3.3

- UX v hodinovém režimu SysApps Hub přidává do hlavičky pod stav timeru poslední spuštění systemd služby včetně výsledku (OK, probíhá, chyba, dosud neproběhl).
- INFO údaj se čte živě přes systemctl show při zobrazení menu, v režimech startup/off se neprovádí; poslední běh služby může být i ruční test a není důkazem automatického triggeru.
- SAFE výpadek systemd nezablokuje zobrazení Hub menu. Doplněny regresní testy.
- UPD verze 2.3.3.

## v2.3.2

- ADD podmíněná volba „Ověřit/otestovat systemd synchronizaci“ v nastavení SysApps Hub pro režim hodinového timeru.
- DIAG read-only kontrola skutečných systemd jednotek: managed unit files, enabled/active, poslední trigger timeru, dokončení oneshot, Result/exit status, odstup od hodinového plánu a příští spuštění.
- SAFE skutečný test spustí jednorázově jb-sysapps-hub.service až po explicitním potvrzení; nemění konfiguraci ani stav timeru. Výsledek služby ověří i po dokončení.
- TEST zdravý/neúplný/opožděný timer, uživatelské potvrzení a bezpečná ruční aktivace oneshot.
- UPD verze 2.3.2.

## v2.3.1

- FIX SysApps Hub: volba režimu synchronizace používá standardní JBLibs `select()` místo číselného `get_input()`; umožňuje výběr šipkami, zkratky S/T/O a ESC bez změny konfigurace nebo systemd.
- TEST regrese volby, ESC, validace vrácených dat a rollbacku při chybě systemd.
- UPD hlavní verze aplikace na 2.3.1.

## v2.3.0

- FIX SFTP Manager 1.3.4 zobrazuje v seznamu klíčů adresu uživatele (nebo admin fallback) a v akci Odeslat e-mailem oba skutečné příjemce; seznam se sestavuje stejným resolverem jako SMTP export a zachovává povinnou admin kopii.
- DIAG centrální SMTP transport zapisuje pokus o odeslání včetně To/Cc/Bcc, relay hostu a výsledku SMTP handoffu (accepted / failed / partial) s korelačním ID; nikdy nevypisuje obsah zpráv, klíče nebo credentials. JBLibs SMTP transport odhaluje částečně odmítnuté příjemce místo falešného úspěchu.
- ADD SysApps Hub podporuje neinteraktivní `sys_apps --hub-sync` a hodinový `systemd` oneshot/timer nezávislý na běžícím menu; lokální režim lze přepnout v nastavení Hubu (startup / hourly / off).
- SAFE sdílený neblokující host lock zabraňuje souběhu automatického, ručního a dílčího sběru; neúspěšná instalace timeru nesmí uložit nový režim.
- ADD kolektory oddělené od menu lze přidat do `libs/app/hub/sys_hub_plg/` jako samostatné soubory; existující Node-RED a Disk providery jsou načitatelné také bez UI.
- COMPAT `HUB_AUTO_SYNC` zůstává beze změn ve starých konfiguracích a SYSAPP1E; nový `HUB_SYNC_MODE` je pouze lokální nastavení a je přednostní.
- UPD hlavní verze aplikace na 2.3.0.

## v2.2.7

- FIX SSH Manager 1.0.2 + JBLibs 1.2.32 nevyhodí výjimku při zobrazení seznamu systémových SSH uživatelů, pokud `/home` obsahuje osiřelý adresář bez účtu v NSS/passwd (např. `samba_all`); adresáře ani Samba/SFTP konfigurace se nemění.
- FIX SFTP Manager 1.3.3 + JBLibs řeší race po `systemctl reload smbd`, kdy nový nebo změněný loopback CIFS share mohl při prvním mountu vrátit `mount error(2): No such file or directory` a projít až druhým Apply. Remount nyní krátce a omezeně opakuje pouze transientní ENOENT; permanentní chyby selžou okamžitě a nezměněné mountpointy zůstávají připojené.
- FIX Node-RED Manager 1.0.1 vytváří systémové uživatele explicitně s login shellem `/bin/bash`, takže interaktivní SSH terminál má standardní Bash historii a ovládání.
- UX SSH Manager 1.0.2 zobrazuje aktuální login shell uživatele; pokud nejde o Bash, nabídne explicitní potvrzenou akci pro přepnutí na `/bin/bash`, a pokud Bash aktivní je, ponechá na stejné pozici šedý informační řádek, aby byla funkce i její stav v menu vždy viditelné. Využívá společné login-shell helpery v JBLibs.
- FIX SFTP Manager 1.3.2 sjednocuje top-level počet mountpointů a CIFS preflight s local+template resolverem; template-only uživatelé se správně počítají a Apply je nepovažuje za prázdné.
- FIX SFTP Manager 1.3.1 normalizuje `Path` vracený centrálním `selectDir()` na string před zpracováním local/template mountpointů; opravuje falešné selhání při přidání a změně cesty.
- ADD SFTP Manager 1.3.0 přidává spravované mountpoint šablony se stabilními ID, per-user Enabled/Disabled a RO/RW override, vytvoření šablony z existujícího uživatele a společný přehled lokálních i template mountů.
- SAFE template mount je při novém přiřazení Disabled + RO; fyzická Samba/CIFS identita zůstává per-user `username + point`, takže stejný template/path může mít u různých uživatelů nezávislá práva.
- FIX centrálně managed Hub už neskrývá celé `SysApps Hub settings`; skryjí se pouze lokální konfigurační editory, zatímco Test connection, Initialize/upgrade schema a ruční synchronizace zůstávají dostupné.
- UPD hlavní verze aplikace na 2.2.7.

## v2.2.6

- ADD centrálně aplikované Hub/SMTP hodnoty se v běžném App settings považují za managed a jejich lokální editory se skryjí; sekce/pole zachované lokální importní politikou zůstávají viditelné.
- ADD `sys_apps --local-settings` jako process-only servisní escape hatch. Funguje nezávisle na úspěchu central download/decode a na jeden běh zpřístupní managed editory bez persistování flagu.
- SAFETY lokální změna managed hodnoty v override režimu zneplatní pouze `SETTINGS_LAST_APPLIED`, takže při příštím úspěšném startu centrála znovu aplikuje i stejnou revision; při výpadku centrály lokální servisní oprava zůstává použitelná.
- UPD hlavní verze aplikace na 2.2.6.

## v2.2.5

- ADD SysApps Hub ukládá lokální Service host/FQDN/IP jako samostatné `hosts.service_host`; systémové `hostname` a `fqdn` zůstávají nezávislou identitou stroje. Schéma rozšiřuje migrace `003_service_host_identity.sql`.
- UX hlavní HOME zobrazuje Service host odděleně od systémového FQDN, takže je přímo vidět adresa používaná pro služby/VPN.
- UPD hlavní verze aplikace na 2.2.5.

## v2.2.4

- PERF startup už neobsahuje historický pevný 2s splash delay; po základním bootstrapu pokračuje rovnou inicializací menu.
- UX automatická SysApps Hub synchronizace při startu zobrazuje dynamický postup `x/y` přes základní inventář, každý registrovaný provider a finalizaci; detailní DB/collector časování zůstává v logu.
- UX Swap Manager 2.5.2 rozšiřuje sloupec `Type` na 10 znaků, aby se hodnota `partition` zobrazila bez rozhození tabulky.
- UPD hlavní verze aplikace na 2.2.4.

## v2.2.3

- DIAG startup nyní časuje celý bootstrap: načtení cfg, logger/jazyk/terminal a `menuBoss` import, runtime preflight, explicitní 2s splash delay, discovery a import každého `app_*`, update-check, central settings, Hub a předání do hlavního menu; z jednoho logu je tak vidět přesná fáze případného čekání.
- UX hlavní menu při startu best-effort porovná lokální core HEAD s `origin/main` přes read-only `git ls-remote` a u `Update me` zobrazí `up to date`, `update available` nebo `check unavailable`; kontrola nespouští pull/fetch, submoduly, pluginy ani setup.
- SAFE kontrola používá stávající Git credentials, `GIT_TERMINAL_PROMPT=0`, 3s timeout a 5min cache v lokálním `.git`; síťová chyba nebo vadné credentials pouze nastaví stav `check unavailable` a neblokují spuštění aplikace. Změna lokálního HEAD cache automaticky zneplatní.
- UPD hlavní verze aplikace na 2.2.3.

## v2.2.2

- DIAG Startup diagnostics log timed INFO milestones for SysApps Hub DB/core/provider synchronization and centralized settings download/decode/policy/apply phases; mandatory JBLibs 1.2.29 additionally flushes each rendered `c_menu` ANSI frame before blocking for keyboard input, so rare startup stalls can be separated from stale terminal redraws without exposing credentials or package contents.
- UX SFTP Manager 1.2.14 + JBLibs 1.2.28 propagují konkrétní Samba/CIFS batch chybu do menu; neprázdný underlying managed target se zobrazí s přesnou cestou a doporučením bezpečného `u` -> `a` rebuildu místo obecného selhání Apply.
- SAFE SFTP Manager 1.2.13 + JBLibs 1.2.27 před destruktivním odstraněním SFTP uživatele po odpojení mountpointů archivují celý lokální home do `BACKUP_DIRECTORY/sftpusers/<user>/...`; prázdné odpojené target adresáře se před backupem odstraní a zachovají se pouze neprázdné targety s underlying daty. Hlavní menu zobrazuje počet a celkovou velikost záloh bez další správy/restore UI.
- FIX SFTP Manager 1.2.12 + JBLibs 1.2.25 fyzicky obnovují RO/RW změnu aktivního Samba-backed mountpointu cíleným uzavřením pouze dotčeného managed share po reloadu konfigurace; při selhání je fallback plný restart `smbd`. JBLibs 1.2.25 navíc ověřuje zbylé bind/CIFS mounty přes `/proc/self/mountinfo` před destruktivním cleanupem jailu.
- SAFE SFTP Manager 1.2.12 odmítne remount přes neprázdný underlying CIFS target a opravuje potvrzený uninstall-all cleanup neprázdného jailu po kontrole zbylých mountů.
- FIX SFTP Manager 1.2.11 integruje JBLibs 1.2.23 s opravenou Samba/CIFS batch transakcí; změny RO/RW a reálné cesty stejného mountpointu se dokončují v jednom Apply bez předčasného unmount/cleanup mezistavu.
- TEST JBLibs 1.2.23 ověřuje pořadí finalizace, zachování cíle odstraněného a znovu vytvořeného v jedné dávce a správnou identitu Samba share.
- FIX SFTP Manager 1.2.10 opravuje cancel ve výběru mountpointu, nepersistuje neúspěšný Apply před fyzickou synchronizací a zobrazuje konkrétní příčinu selhání reconcile.
- UPD SFTP Manager 1.2.10 vyžaduje JBLibs 1.2.22 s in-memory desired-state synchronizací.
- FIX SFTP Manager 1.2.9 po úspěšném Apply znovu načítá uloženou konfiguraci, aby opakované změny mountpointu nebo RO/RW ve stejném běhu nepoužívaly stale in-memory stav.
- FIX JBLibs 1.2.21 opravuje `c_menu` veto výstupu pro ESC a `endMenu`; odpověď N na zahození neuložených SFTP změn tak skutečně ponechá menu otevřené.
- FIX SFTP Manager 1.2.8 při změně cesty existujícího mountpointu otevírá adresářový výběr na aktuální reálné cestě; na `/` padá pouze tehdy, když uložená cesta už není platný adresář.
- SAFE SFTP Manager 1.2.8 při pokusu opustit hlavní menu s neuloženými změnami vyžaduje potvrzení jejich zahození; odmítnutí ponechá menu i změny otevřené.
- FIX SFTP Manager 1.2.7 při Apply synchronizuje také samotnou změnu RO/RW u Samba-backed mountpointu bez nutnosti měnit cestu nebo point ručně mazat; JBLibs aktualizováno na 1.2.20.
- FIX SFTP Manager 1.2.6 správně respektuje volbu pouze pro čtení při vytvoření mountpointu; výsledek `select()` se vyhodnocuje přes zvolená data místo porovnání wrapper objektu.
- UX SFTP Manager 1.2.6 umožňuje u existujícího mountpointu změnit reálnou cestu při zachování aliasu a RO/RW nastavení; následný Apply využije stávající detekci změny cesty a znovu synchronizuje Samba/CIFS/jail konfiguraci.
- UX všechny podnabídky `c_menu` v SysApps trvale zobrazují identitu aktuálního hostu/FQDN, takže je stroj viditelný i hluboko v Disk, Swap, SSH, SFTP a dalších manažerech.
- UPD JBLibs na 1.2.19 s obecným persistentním `c_menu.globalTitle`; jednotlivé menu mohou globální kontext vypnout přes `showGlobalTitle=False`.
- UX hlavní HOME globální řádek skrývá, protože FQDN už zobrazuje ve vlastním systémovém souhrnu.
- UPD hlavní verze aplikace na 2.2.2.

## v2.2.1

- FIX Disk Manager 3.6.8 opravuje Ubuntu Server/U-Boot one-shot PTUUID: PARTUUID v initramfs ověřuje přes `lsblk` a finalizační unit před armingem validuje přes `systemd-analyze verify`.
- ADD Disk Manager 3.6.7 podporuje dvojitě potvrzenou one-shot změnu PTUUID živého systémového GPT disku v initramfs, s GPT backupem a kontrolou PARTUUID po bootu.
- UX Disk Manager 3.6.6 zobrazuje PTUUID přímo v detailu disku pro rychlou identifikaci klonů.
- FIX Disk Manager 3.6.5 odděluje skutečná úložiště a loop image od zram, MTD a interních eMMC boot/RPMB zařízení.
- FIX Swap Manager 2.5.1 zobrazuje všechny aktivní swapy z `swapon --show`; pouze souborové swapy mají editační submenu, zram a swap partition jsou informativní.
- FIX Disk Manager 3.6.4 zahrnuje živý systémový disk do Hub inventáře a synchronizuje jej s `is_system_disk=1`; provozní blokace zapisujících operací zůstávají beze změny.
- SAFE Disk Manager 3.6.3 zpřístupňuje systémový disk pouze pro přehled a přejmenování; záloha, obnova a změna PTUUID živého systémového disku jsou blokované.
- FIX seznam disků a partition zobrazuje skutečné mountpointy a zachovává zarovnání i u barevných uživatelských názvů.
- UPD JBLibs na 1.2.18 s rekurzivní detekcí systémového disku.
- UX Disk Manager 3.6.2 přejmenovává zavádějící reset Machine ID na přípravu identity pro první boot a dokumentuje záměrné zachování first-boot stavu
- FIX Disk Hub synchronizuje také pojmenované PTUUID z lokálního katalogu Disk Manageru, i když fyzický disk právě není připojený
- FIX globální záznam disku je oddělený od aktuální host-device vazby; katalogový sync nevytváří falešný device a nepřepisuje známou velikost ani poslední fyzické nalezení
- UPD Disk Manager na 3.6.2 a hlavní aplikace na 2.2.1

## v2.2.0

- ADD lokální dynamická politika centrálního importu umožňuje pro každou registrovanou sekci nastavit `Skip`; nové budoucí sekce se v menu zobrazí automaticky
- ADD SMTP podporuje jemnou lokální výjimku `Skip SMTP From address`, která importuje transportní nastavení, ale zachová odesílatele konkrétního serveru
- SAFE `SETTINGS_IMPORT_POLICY` je pouze lokální bootstrap a nikdy není součástí `SYSAPP1E`; podpis aplikovaných sekcí zahrnuje přeskočené sekce i zachovaná pole, takže změna politiky znovu vyhodnotí stejnou revision
- UX potvrzení importu vypisuje konkrétní zbývající sekce a po potvrzení ihned zobrazí `Processing centralized settings import...`, aby pomalejší ARM server nepůsobil zamrzle
- UPD hlavní verze aplikace na 2.2.0

## v2.1.2

- FIX SysApps Hub se nesynchronizuje bez platného lokálního service host/FQDN; prázdná hodnota i historický placeholder `moje.domena.fake` vrátí stav NOT CONFIGURED a běžná lokální práce zůstane dostupná
- SAFE ruční import vyžaduje potvrzení před změnou již nastaveného SMTP hostu nebo From adresy; odmítnutí přeskočí celou SMTP sekci a ostatní sekce mohou pokračovat
- SAFE automatický startup import konfliktní SMTP sekci nepřepíše, ale přeskočí ji s varováním; po odstranění konfliktu lze stejnou revision korektně aplikovat znovu
- UPD kompatibilní klíč `SERVER_URL` je v UI a dokumentaci označen jako Service host / FQDN a generované URL používají pouze normalizovaný hostname/FQDN/IP

## v2.1.1

- ADD centrální settings URL podporuje volitelný HTTP Basic Auth přes samostatný lokální bootstrap user/password; přihlašovací údaje nejsou v URL ani v šifrovaném SYSAPP1E balíku
- SEC Authorization hlavička se při redirectu zachová pouze na stejném scheme/host/port; redirect na jiný origin je zablokovaný a HTTP 401 vrací bezpečnou diagnostiku bez hesel
- UPD menu, dokumentace a regresní testy pro ISPConfig/Apache endpoint s rewrite a souborem uloženým mimo webroot

## v2.1.0

- ADD dynamický šifrovaný globální settings package `SYSAPP1E:` se samostatně verzovanými sekcemi; první sekce společně přenášejí SysApps Hub a SMTP, původní `SYSHUB1E:` zůstává kompatibilní pro ruční import
- ADD centrální read-only distribuce nastavení z HTTPS URL, ruční import z URL, automatický startup import pouze vyšší revision, SHA-256 ochrana stejné revision a bezpečný fallback na poslední lokální konfiguraci
- ADD ruční `Synchronize SysApps Hub` přímo v hlavním menu; položka je viditelná při zapnutém Hubu a aktivní pouze ve stavu `READY`, nezávisle na `HUB_AUTO_SYNC`
- ADD obousměrný Disk Manager provider: globální identita podle PTUUID, vazba disk-host-device, synchronizace názvů podle času změny a odmítnutí duplicitního PTUUID na jednom hostu jako pravděpodobného chybného klonu
- ADD Hub migrace `002_disk_inventory.sql` vytváří tabulky `disks` a `host_disks`; Disk Manager aktualizován na 3.6.0
- UPD hlavní verze aplikace na 2.1.0 a dokumentace centrálních nastavení, bezpečnostních pravidel a rozšiřitelného budoucího `sftp_backup` profilu

## v2.0.0

- FIX setup instaluje systémovou runtime závislost `lsof`; JBLibs 1.2.17 již při jejím chybění neukončí celou aplikaci během importu a chybu vrátí pouze při skutečné práci s mountpointem
- ADD SysApps Hub jako centrální MySQL/MariaDB inventář hostů, síťových adres a administračních služeb s neblokujícím health-checkem v hlavní hlavičce
- ADD verzované SQL migrace s jediným validovaným `{{PREFIX}}`, pevnou allowlist mapou tabulek, SHA-256 kontrolou a explicitní inicializací/upgrade schématu
- ADD obecný provider kontrakt `_HUB_PROVIDER_KEY_` + `hub_collect(context)`; provideři vrací pouze typované snapshoty a synchronizují se v oddělených transakcích
- ADD první Node-RED provider ukládá instance, systémové uživatele, porty/URL, Node-RED a Node.js verze, projekty, sanitizované Git remote a editorové uživatele RW/R bez hesel a hashů
- ADD App settings obsahuje konfiguraci Hubu, ruční Sync all, automatický startup sync a heslem šifrovaný jednořádkový export/import databázového nastavení
- UPD hlavní verze aplikace na 2.0.0 a runtime závislost PyMySQL 1.2.0

## v1.9.7

- FIX JBLibs 1.2.16 ukončí `c_menu` po Ctrl+C během čekání na volbu čistě bez tracebacku; KeyboardInterrupt z aktivní akce se dál nepolyká, aby zůstalo zachováno její cleanup/finally chování
- UPD verze podaplikací v hlavním menu mají jednoznačný prefix `v.`, například `(v. 3.5.0)`
- ADD hlavní dynamické menu zobrazuje vpravo vlastní verzi každé app_* podaplikace; Node-RED a SSH mají první explicitní verzi 1.0.0 a SFTP Manager je aktualizován na 1.2.5
- UPD Node-RED, SSH a SFTP mailové akce zobrazují fázi generování obsahu a společný SMTP wrapper těsně před transportem vypíše `Odesílám e-mail...`

- FIX Node-RED uživatelé jsou správně rozlišeni: předávací protokol uvádí jen uživatele editoru z adminAuth; legacy httpNodeAuth již nevydává za Dashboard 2 uživatele a menu jej označuje jako HTTP Node Auth

- ADD Node-RED Manager umí odeslat bezpečný předávací protokol instance bez hesel: URL, služba, Node-RED/Node.js verze, uživatelé RW/R, projekt a sanitizovaný Git remote i identita zařízení podle Disk Manageru

- FIX společný SMTP transport nyní přidává povinnou RFC Date hlavičku ještě před odesláním; JBLibs submodul aktualizován na verzi 1.2.15

- FIX mailové balíčky nyní jasně rozlišují běžný SSH účet s terminálovým přístupem a možností SCP/SFTP od omezeného SFTP účtu určeného pouze pro přenos souborů bez shellu; SFTP Manager 1.2.4

- ADD SSH Manager ukládá per-user e-mail kontakt do `~/.config/jb_sys_apps/contact.jsonc` a umí odeslat vybraný pár klíčů přes společný SMTP/ZIP transport; public-only importy neposílají dummy soukromý klíč

- UPD SFTP Manager 1.2.3 doplňuje do ZIP README konkrétní nastavení Total Commander SFTP pluginu a WinSCP, výchozí port 22 a vysvětlení serverem řízených práv; konkrétní host zůstává odděleným kanálem

- ADD SFTP Manager 1.2.2 odesílá veřejný a dostupný soukromý klíč jako ZIP s praktickými názvy souborů a přiloženým návodem
- FIX soukromý SFTP klíč se již nevypisuje přímo do textového ani HTML těla e-mailu
- ADD centrální SMTP transport v JBLibs podporuje přílohy z cest, bytes a streamů i ZIP archiv vytvořený bez dočasných souborů
- UPD aplikační `mail_hlp` používá společný transport, zachovává stávající SMTP konfiguraci a přijímá `attachments=` pro SFTP, SSH a Node-RED menu
- UPD JBLibs submodul na verzi 1.2.14 s redakcí SMTP hesla, dokumentací a unit testy
- ADD bezpečný self-updater aktualizuje hlavní repo, povinný JBLibs gitlink, povolené pluginy a spouští `setup.sh --no-run`
- FIX nepovinný privátní plugin bez tokenu již nezablokuje aktualizaci core ani JBLibs; povinné kroky se po updatu ověřují
- ADD `pluginy.jsonc` je katalog pluginů a `/etc/jb_sys_apps/plugins.jsonc` ukládá lokální enable/disable stav s vyšší prioritou než token
- ADD Plugin settings zobrazuje tabulkový katalog, správu tokenů, enable/disable a lokální uninstall se zachováním tokenu
- UPD dynamický loader nenačítá lokálně vypnuté pluginy a technické rozhraní je popsáno v `docs/plugin-system.md`
- ADD `setup.sh --no-run` provede instalaci bez spuštění vnořené instance aplikace
- FIX SFTP Apply před reloadem Samby odmountuje všechny spravované loopback CIFS mounty, aby `systemd-fstab-generator` nečekal na stale CIFS reconnect
- UPD změny Samba mountpointů se dokončí v jedné transakci: reload Samba konfigurace, jeden `daemon-reload` a remount výsledného stavu z `/etc/fstab`
- UPD SFTP Manager menu na verzi 1.2.1 a JBLibs submodul na 1.2.12
- ADD setup nyní kontroluje a instaluje systémovou závislost `cifs-utils` pro Samba-backed SFTP mountpointy
- ADD SFTP menu zobrazuje červené upozornění, pokud není dostupný `mount.cifs`
- UPD všechny uživatelské texty SFTP menu byly přesunuty do relativních jazykových souborů `lng/default.py` a `lng/cs-CZ.py`
- UPD validační chyby, výsledky operací a exportní e-mail SFTP helperu používají samostatný katalog `helper_lng/lng`
- FIX odinstalování všech SFTP uživatelů již nepohltí výjimku ani neohlásí falešný úspěch
- FIX SFTP Apply zastaví systémové změny při chybějícím CIFS a ověřuje počet zpracovaných uživatelů i úklid nechtěných uživatelů
- UPD SFTP Manager menu na verzi 1.2.0 a JBLibs submodul na 1.2.11
- FIX SFTP Manager při prvním Apply vytvoří chybějící konfigurační soubor a chybu zápisu vrátí menu místo neošetřené výjimky
- ADD UART loopback diagnostika přímo v UART menu pro rychlosti 9600 až 2 000 000 Bd
- ADD testovací osmibajtové rámce s indexem pokusu a Modbus CRC16
- ADD statistiky TX/RX, timeoutů, CRC chyb, rozdílů dat a cizích bajtů pro každou rychlost
- ADD plný verbose log každého rámce do časově označeného souboru v globálním `LOG_DIR`
- UPD živý průběh testu se v terminálu přepisuje na jednom řádku, po rychlosti zůstane pouze souhrn
- FIX poslední odeslaný rámec dostane celý timeout na odpověď a nevzniká falešný timeout na konci časového okna
- UPD hlavní verze aplikace na 1.9.7

## v1.9.6

- ADD central SMTP mailing config in main app menu, persisted to `config.ini`
- ADD global mailing helper with SMTP login and application-wide fallback admin mail
- UPD SFTP manager mail send now uses the shared SMTP helper and global fallback admin mail
- UPD SMTP mode selection now offers a port swap confirmation and port hints in the mailing menu
- FIX SMTP mail errors now mention suspicious IMAP-like replies and mismatched transport ports
- UPD SFTP key export mails now include the username in the subject and a SysApp version footer
- UPD SFTP key export mails now send multipart text+HTML with key material wrapped in `<pre>`
- UPD mailing submenu now uses ESC for back navigation and adds `SERVER_URL` editing without port
- UPD main settings submenu split into `App settings` and `Mail settings` sections with title separators
- UPD app settings header now uses `c_menu_block_items.append(("label", "value"))` rows like `appHelper`
- UPD app version sync for `readme.md` and `libs/app/cfg.py`
- FIX app config persistence moved out of `libs/app/cfg.py` into shared helper, keeping cfg module schema-only
- ADD `cfg.save()` wrapper for the shared `/etc/jb_sys_apps/config.ini` runtime config, extending the formerly read-only app config

## v1.9.5

- ADD SFTP manager admin mail a per-user mail adresy uložené v JSON konfiguraci
- ADD u certifikátů možnost zobrazit veřejnou část a odeslat key pár mailem na admina a volitelně i na user mail
- UPD key actions ve SFTP manageru přesunuty do vlastního `c_menu` submenu, aby se po zobrazení klíče vracelo zpět jen na nabídku daného klíče

## v1.9.4

- FIX - opraveno SSH restart po updatu změn, pak i s novám userem něbo změnou certifikátu se nešlo přihlásit

## v1.9.3

- ADD - nové UART menu pro tester s uložením konfigurace, výběrem portu, režimu a parametrů komunikace
- ADD - testovací UART příkaz z menu ve tvaru `test{len}n{repeat}` včetně nastavení a uložení výchozích hodnot
- FIX - filtrování seznamu UART portů přes sysfs, aby se nabízely jen relevantní porty
- FIX - překlady UART menu a typů detekovaných UART portů
- UPD - `uart_tester` přesunut na knihovní variantu v `libs/JBLibs`
- UPD - doplněny závislosti v `requirements.txt`

## v1.9.2

- FIX sftpmanager - menu klíče, už se nezobrazuje DEL

## v1.9.1

- FIX synchronize userů sftpmanagera s uživateli v systému, při delete se nemazali staří uživatele, apply teď přidá nové, nebo je updatuje a smaže sftp uživatele kteří nejsou v konfigu (byli vymazáni)
- ADD přidáno generování párů klíče v sftpmanagerovi
- FIX bugů kolem přechodu na ETC konfig cesty

## v1.9.0

- ADD - přidán sftpmanager do menu
- ADD - node-red správa nodejs

## v1.8.7

- FIX menu získání verze node.js

## v1.8.6

- UPD update JBLibs
- FIX získání verze node-red, u verzí pod 4 neuměl parametr --version a spouštěl se, tím selhalo načtení menu s chybou
- ADD - přidána instalce node.js z menu, nebo update major veze - povýšení node.js na další major verzi, nebo update na poslední LTS verzi

## v1.8.5

- ADD - reset machine id pro RPi a OPi na připojené partition, pokud je platný a není již resetován

## v1.8.4

- UPD - převedené některých seznamů na tabulky
- FIX - Zobrazení portu
- FIX - vytvoření názvu backup dir
- FIX - setup, instalace jen free modulů
- ADD - ssh manager operace s heslem
- ADD - readme pro SFTP managera
- FIX - sftp manager run under python 3.10
- ADD - keygen script pro ssh managera
- FIX - zobrazené textů v disk manageru + text pro F5
- ADD - UART tester script pro testování komunikace přes UART převodníky (RS-485, RS-232) - viz uart_tester.md

## v1.8.3

- ADD - recovery sftpmanager

## v1.8.2

- FIX - opraveno lsblk pro starší verze

## v1.8.1

- ADD - disk name - uživatelský popis disků podle PTUUID
- UPD - barvy v menu
- FIX - řazení app menu + přejmenování pro správné řazení
- FIX zadávání do inputů - nefungovalo regex

## v1.8.0

- ADD - diska  swap manager
- FIX barvy
- ADD Disk a swap manager
- UPD Přechod na ETC pro config cesty

## v1.7.6

- FIX JBLibs init prop pro dědičnost

## v 1.7.5

- FIX - canInstall vyhodnocení

## v 1.7.4

- FIX - menu loading info
- FIX - keyboard timing
- UPD - přes setting json lze ovlivnit title instance i z node-red instance
- UPD - oddělení service manager instance

## v 1.7.3

- ADD - přidáno zobrazení logu journalctl pro instance

## v 1.7.2

- UPD - po updatu app se app ukončí a je potřeba ji znovu spustit

## v 1.7.1

- FIX - opraveno generování sudoers souboru, nejdřív se detekuje cesta k systemctl

## v 1.7.0

- ADD - možnost generovat/updatovat sudoer soubor pro restart node-red instance sama sebe
- ADD - nápověda k sudoer souboru
- ADD - update sebe sama

## v 1.6.7

- FIX - text menu pro safe mode
- UPD - opakování run instance jako app i v safe mode
- UPD - zkrácení zkratky pro safe mode

## v 1.6.6

- UPD - safe mód se po schybě nebo ukončení node-red (CRT+C) zeptá jestli znovu restartovat do safe módu

## v 1.6.5

- FIX - oprvaven spuštění safe mode node instance, protože pi verze špatně interpertuje safe, safe se spouští přímo přes red.js

## v 1.6.4

- ADD - instance run in safe mode - flow stooped

## v 1.6.3

- FIX - opraveno načítání libs pokud je v listu u rovnítka mezera

## v 1.6.2

- FIX - opraveno načítání libs c node-red

## v 1.6.1

- FIX - opraveno načítání konfigurace z config.json - cirkularní reference
- UPD - aktualizace JBLibs na verzi 1.2.8
- UPD - aktualizace možností načítání nastavení a knihoven node-red instancí
- UPD - přidána volba nápovědy pro cfg files v menu

## v 1.6.0

- UPD/ADD - přidán PHP script pro zobrazení instancí na

## v 1.5.2

- ADD - JBLibs version v main menu

## v 1.5.1

- FIX - getKey přidáno sleep kvůli zbytečnému přetěžování vlákna a vytížení cpu na 100% při čekání na stisk klávesy
- FIX - opreveno nastavení ESC_is_quit v init
- FIX - menuBoss exit - souvisí s ESC_is_quit opravou

## v 1.5.0

- ADD - managing menu (new section for instance and backup control)
- ADD - instance backups - check archive integrity using 7z
- ADD - instance backups - interactive restore with service stop/start
- ADD - restore requires triple confirmation including manual instance name
- ADD - update instance allows forced update over major version

## v 1.4.2

- ADD - one instance
- ADD - backups can be listed and deleted, fullBackup and instance backup
- FIX - readme
- FIX - přidáno cls mezi menu - vstup a exit - pro identifikaci stisku klávesy. Pokud se menu dlouho inicializovalo, vypadalo to jako že nebylo nic stisknuto - zamrznutí.
- ADD - new instance - check if port is free
- Add - do assets adresáře přidáno generování souboru `portsInUse.json`
- ADD - do konfigu přidána možnost kopie `portsInUse.json` do jiného adresáře

## v 1.4.1

- add - node red logs directrory fro instance

## v 1.4.0

- dokončování produkce, běh ve venv
- min verze pythonu 3.10

## v 1.3.4

- ADD - ssh key user management - add, remove dialout group

## v 1.3.3

- ADD - install script
- UPD - info v update script

## v 1.3.2

- ADD - update node-red instance

## v 1.3.1

- first rls
