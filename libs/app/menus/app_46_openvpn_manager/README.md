# OpenVPN Manager

Lokální správa úkolu [Redmine #3853](https://plan.zlkl.tech/issues/3853). Menu se načítá jako samostatná aplikace nad `c_menu`. Stav jednotek a šablon poskytuje JBLibs `c_service`.

- Přehled rozlišuje klientské, serverové a neověřené instance. Vazbu na konfiguraci určuje efektivní `ExecStart`, pracovní adresář a `--cd`.
- `i` ukazuje startovací strukturu. Zahrnuje existenci binárky, `/etc/openvpn`, adresáře `server` a `client`, legacy `/etc/init.d/openvpn`, soubory jednotek a nalezené konfigurační soubory.
- `d` ukazuje konkrétní problémy. Sleduje neověřené jednotky a cesty, chybějící či neúplné záznamy CCD/CA, duplicitní IP a dostupnost samostatného souboru stavu a logu.
- Detail serveru zobrazuje souhrny CCD a sousedního OpenSSL `index.txt`. Revokace a platnost vycházejí z indexu a času expirace. Stav relací je počet z čerstvého úplného status souboru v1, v2 nebo v3.
- `r` obnoví místní inventuru.

### Nový server a vlastní CA

V **OpenVPN Manager → n Vytvořit server a vlastní CA** upravte název instance,
soukromou IPv4 podsíť, adresu serveru pro klientské profily, místní naslouchací
adresu a UDP port. Zelená volba **a** zobrazí náhled před vytvořením.
Platnost CA lze vybrat **5, 10, 15 nebo 20 let**, výchozí je 10 let.
Náhled uvádí přesné datum expirace. Existující název ani CA nelze tímto
průvodcem přepsat. Kontrola ověří místní adresy, síťové rozhraní,
konflikt s dalšími servery a dostupnost portu.

Vznikne samostatný server `openvpn@<název>.service` nad distribuční
šablonou. Konfigurace je v `/etc/openvpn/<název>.conf`, vlastní CA,
serverový klíč, certifikát, CRL a index v `keys/<název>`,
stav a CCD v `servers/<název>` a výchozí klientský profil v
`clients/<název>`. Soukromé soubory mají režim 0600 a adresáře instance 0700.
Otisky CA a serverového certifikátu se uloží k autoritě a kontrolují při
dalším vydávání klientů. Změna CA vyžaduje nové klientské certifikáty a profily.
Nová CA má vlastní OpenSSL profil kompatibilní se stávající správou klientů.

Výchozí server používá UDP, topologii subnet, pevné IP v CCD, SHA256,
AES-GCM a TLS autentizační klíč. Komprese a export ZIP jsou vypnuté.
Adresní pool je vypnutý, klient musí mít vlastní certifikát a CCD.
Po vytvoření je server zastavený. V jeho detailu otevřete **s Správa služby**
a zvolte spuštění. Spouštění při bootu je samostatná volba.
Správa používá společné JBLibs ovládání služby, úplný status a živý žurnál.
Síťové směrování a pravidla Firewallu nastavujte podle účelu serveru.

- V detailu serverové instance otevře `l` přehled klientů. Tabulka podle CN propojí OpenSSL `index.txt`, pojmenované soubory CCD a čerstvý status OpenVPN. IP VPN pochází ze statusu, sloupec CCD ukazuje pevnou IP, pokud je v profilu zadaná. Detail zobrazuje sériová čísla a platnost všech nalezených certifikátů daného CN. Online relace se vztahuje k CN, nikoli ke konkrétnímu sériovému číslu. Stav `Neověřeno` přetrvá, pokud je status starý, chybí nebo server používá odlišnou identitu. Počet klientů na stránce vychází z výšky terminálu, nejvýše 50. CN má podle šířky až 48 znaků. F3 hledá i ve zkrácených buňkách. Dotaz `new ap` najde `new21_dalas_ap1`, `platny 10.8` vyžaduje obě části ve stejném řádku. Prázdný dotaz filtr zruší. PgUp/PgDn stránkují a F5 obnoví data se zachováním filtru.
- Zelená označuje platný certifikát nebo aktivní připojení, žlutá prošlý certifikát nebo neověřený údaj, červená odvolaný certifikát a šedá odpojeného klienta nebo nulový počet. Počty v indexu zahrnují i historické záznamy. V základní konfiguraci se výběr profilu OpenSSL pro vydávání ověřuje odděleně od kontroly platnosti certifikátu CA.
- V detailu serveru volba `a` ukazuje platnost veřejného certifikátu CA, příznak CA a počet záznamů v indexu. Webmin a OpenSSL nadále používají stejný index a původní konfiguraci. Přehled klientů nemá vlastní databázi.

### Automatická obnova CRL a serverového certifikátu

V detailu serveru otevřete **m Automatická obnova CRL a serverového certifikátu**.
Záhlaví ukazuje expiraci CA, CRL a serverového certifikátu a stav hodinového
časovače. **e** uloží schválenou politiku této instance, **r** po dalším
potvrzení provede obnovu ihned. Vypnutí automatiky se týká jen této instance.

Nový server má volbu automatiky v průvodci jako **o**. Výchozí zapnutá volba
a finální potvrzení výslovně uvádějí dopad restartu. Dříve vytvořený server
bez této politiky se sám nezapne. Otevřete jeho **m → e** a potvrďte dopad.
Automatika vyžaduje spravovanou vazbu serveru na vlastní CA, nešifrovaný
chráněný klíč autority a CA s uchováním historie stejných subjectů. U cizího
Webmin profilu bez této vazby zůstává čtení i dosavadní správa klientů dostupná.
Automatika autoritu nevyměňuje ani neobchází chybějící ověření.

- `jb-sysapps-openvpn-maintenance.timer` každou hodinu spouští
  `sys_apps --openvpn-maintain`. Pracuje lokálně bez Hubu. Běžící SysApps
  operaci nepřeruší, pokus zopakuje v dalším hodinovém termínu.
- CRL se obnoví 7 dní před expirací, i když původní CRL už propadla. Nový
  podpis se ověří proti stejné CA a musí obsahovat přesně všechna evidovaná
  odvolání. Čítač CRL postupuje vpřed. Server se kvůli CRL nerestartuje.
- Serverový certifikát se obnoví 30 dní před expirací na nejvýše 3 roky,
  vždy kratší dobu, než zbývá CA. Zůstává CA, CN i serverový klíč. Vlastní
  starý certifikát zůstane v historii CA a neobjeví se mezi klienty.
- **Načtení nového serverového certifikátu krátce restartuje pouze tuto
  instanci a její klienti se musí znovu připojit.** Stávající klientské
  certifikáty, profily, pevné IP a CCD se nemění. Zastavený server zůstává
  zastavený a nové soubory použije při příštím spuštění.
- Zápis používá stejný CA zámek a chráněný žurnál jako vydávání klientů.
  Neúspěšný zápis nebo restart obnoví předchozí certifikát, index a vazbu
  serveru a pokusí se vrátit běžící službu. Po pádu procesu příští běh
  obnoví pouze ověřený vlastní serverový žurnál a pokračuje. CRL nikdy
  nevrací stará oprávnění. Přerušená klientská operace má vlastní obnovu.
- Politika je v `keys/<instance>/.sysapps-maintenance.json`, poslední úspěch
  v `.sysapps-maintenance-result.json`. Chyby a odklady jsou v žurnálu
  společné oneshot služby. CA u konce platnosti vyžaduje samostatný plán
  výměny důvěry. Automatický běh ji nikdy neprodlouží ani nenahradí.

### Katalog pojmenovaných CCD tras

V detailu serveru otevřete **t Katalog pojmenovaných CCD tras**. Tabulka
používá společný renderer JBLibs. **n** přidá název, síť IPv4/CIDR a režim.
Číslo řádku otevře editaci či odebrání nepoužívané definice. Uložení katalogu
nemění CCD, serverovou konfiguraci, kernelové trasy ani Firewall.

| Režim | Zápis do vybraného CCD | Předpoklad |
|---|---|---|
| Trasa pro klienta | `push "route 192.168.77.0 255.255.255.0"` | Klient má dostat trasu do této sítě |
| LAN za klientem | `iroute 192.168.79.0 255.255.255.0` | Stejná `route` je už v konfiguraci serveru a LAN nepatří jinému klientovi |

Po výběru platnosti při přidání klienta se nabídne společný zaškrtávací výběr
tras, pokud katalog není prázdný. Náhled před vystavením ukazuje zvolené názvy,
sítě a režimy. U existujícího klienta je výběr v **t Vybrat CCD trasy klienta**.
Potvrzené uložení nahradí jen blok `BEGIN/END SysApps CCD routes`. Pevná IP,
komentáře, ruční trasy a ostatní volby zůstanou. Změna se projeví při novém
připojení klienta. Certifikační Renew celý CCD zachovává.

Katalog je v `servers/<instance>/.sysapps-ccd-routes.json`. Používanou definici
nelze změnit ani odstranit, dokud ji neodpojíte od příslušných CCD. Kontrola
odmítá výchozí trasu, duplicitní názvy/sítě, překryv s VPN sítí, více vlastníků
LAN a neověřené CCD. Esc výběr zruší bez zápisu.

### Logrotate bez restartu VPN

V detailu serveru otevřete **g Rotace logu (logrotate)**. Přehled ověří skutečnou
cestu `log`/`log-append`, volné místo a jiná pravidla v systémové konfiguraci.
Stavový soubor, CA, index, konfigurace, certifikáty a klíče jsou vyloučené.
**p** zobrazí návrh a skutečný `logrotate --debug`, **a** po dalším dry-runu
a potvrzení nainstaluje pravidlo `/etc/logrotate.d/sysapps-<jednotka>`.

Výchozí politika je denní rotace, nejvýše 10 MiB při spuštění systémového
logrotate, 14 kopií a odložená komprese. `copytruncate` ponechá stejný otevřený
log a nepotřebuje restart VPN. V krátkém intervalu mezi kopírováním a zkrácením
se mohou ztratit poslední připsané řádky. Konfliktní cizí pravidlo se
nepřepisuje. Obecný audit, dry-run, atomický zápis a rollback vlastní
[JBLibs logrotate](../../../JBLibs/logrotate.md). `setup.sh` zajišťuje utilitu.

### Přidání klienta a základní konfigurace

V detailu serveru otevře `c` **Základní konfiguraci**. Zobrazí efektivní port,
protokol, síť, CCD, status, ověřený profil CA a výchozí adresu klientského
profilu. `n` **Přidat klienta** je dostupné v detailu serveru a pod tabulkou
klientů.

Průvodce převezme název jako výchozí CN a dovolí jej upravit. Pobočka a popis
jsou volitelné a jsou viditelné v detailu klienta. Pevnou IPv4 lze vybrat
nebo zadat ručně. Přehled ověřuje subnet, serverovou adresu, CCD, živý
status a známé rezervace OpenVPN. Explicitní dynamický pool se vyhradí.
Implicitní pool lze využít pro pevné adresy až při ověřeném režimu
`ccd-exclusive`, v němž každý stávající CCD má pevnou IP. Neověřený zdroj
rezervací nebo zastaralý provozní status zastaví zápis.

Po potvrzení se použije ověřený stávající soubor Webmin CA, index a vlastní
serial. Podpis a ověření certifikátu proběhnou v chráněném stagingu.
Vydání zachová původní Webmin soubory a přidá klientský certifikát, klíč,
profil a pevnou CCD adresu. K dispozici je profil s oddělenými PEM soubory
a jednosouborový profil. ZIP je vypnutý. Žádná akce certifikační autority sama neodesílá e-mail.
Potvrzená adresa serveru se uloží jako výchozí pro tuto instanci.

SysApps zajišťuje zámek pro vlastní zápisy a kontrolu změn CA během
přípravy. Současný zápis z Webminu a SysApps do stejné CA není podporovaný.
Nedokončený zápis má chráněný záznam pro vrácení. Ruční obnova vyžaduje
opsání přesného CN. Přidání je ověřitelné novým připojením k běžící
instanci. Zelená zvýrazňuje první volnou IP a výchozí platnost jeden rok.
Před vystavením zkontrolujte také pobočku, popis a cílovou adresu serveru.

### Obnova certifikátu se stejnou adresou

V **OpenVPN Manager → server → l Klienti → číslo klienta → u Obnovit certifikát (Renew)**
ověřte adresu VPN serveru, předchozí sériové číslo a pevnou IP. Potvrďte
adresu Enterem nebo ji změňte jen pro tento profil. Vyberte 1, 2 nebo 10 let
podle zbývající platnosti CA. Předchozí délka se nabídne první, pokud je
stále možná. U původních klientů Webminu bez uložené volby je výchozí rok.
Opsáním celého CN včetně velikosti písmen schválíte výměnu.

- Renew vyžaduje aktivní CCD s jednoznačnou pevnou IPv4 a jediný neodvolaný
  certifikát. Může být i prošlý. Po odebrání nebo odvolání přístup sám nevrátí.
  Platí stejné požadavky na CA, lokální management a CRL jako při odvolání.
- Zůstane CN, název, pobočka, popis, IP a celý soubor CCD včetně komentářů,
  tras a voleb push. Obnova neuvolňuje adresu a nepřepisuje výchozí adresu serveru.
- Vznikne nový klíč a certifikát s novým sériovým číslem. Historii ukazuje
  detail. V přehledu zůstane vidět současný certifikát. Po ověření zápisu
  se zveřejní CRL a odpojí se jen obnovený klient. Služba se nerestartuje.
  **Původní profil už nepřipojíte.** Do klienta importujte nový soubor
  `/etc/openvpn/clients/<instance>/<CN>/<CN>-inline.ovpn`.
- Při selhání před zveřejněním CRL vrátí SysApps vlastní změny. Jestliže
  zůstane nedokončená operace, otevřete u stejného serveru **n Přidat klienta**
  a ověřte CN. Před zveřejněním CRL se obnoví původní soubory. Po zveřejnění
  se ověří nový stav a dokončí odpojení. Staré odvolání zůstává v platnosti.
  Při vnější změně souborů správce automatické přepsání odmítne.

### Odeslání jednoho profilu

V detailu klienta zvolte **m Odeslat profil klienta e-mailem (.ovpn)**.
Po nastavení SMTP v SysApps vyberte **a** pro hlavní adresu správce
(`MAIL_FALLBACK_ADMIN`), pokud je nastavená, nebo **m** pro jednu adresu
jen pro tuto zprávu. Ruční zadání nemění nastavení. Zkontrolujte CN,
sériové číslo, adresu serveru, název souboru a příjemce. Až po potvrzení
se odešle jediná příloha bez ZIPu a bez kopií dalším adresátům.

**Soubor obsahuje nešifrovaný soukromý klíč klienta.** Odesílejte jej jen
ověřenému příjemci. SysApps před odesláním znovu kontroluje certifikát, CA,
CRL, shodu klientského klíče a přesný obsah profilu. Změněný profil,
neplatný certifikát nebo nedokončený zápis odeslání zastaví. Hláška o přijetí
zprávy potvrzuje převzetí serverem SMTP. Doručení do schránky ověřte zvlášť.

### Odvolání certifikátů a odebrání klienta

Otevřete **OpenVPN Manager → server → l Klienti → číslo klienta**.
Před potvrzením zkontrolujte službu, CN, pevnou adresu a sériová čísla.

| Volba | Co se stane | Co zůstane |
| --- | --- | --- |
| `r` Odvolat certifikáty | Zneplatní certifikáty daného CN a odpojí jeho relace | Profil, klíče, CCD a pevná IP |
| `d` Odebrat klienta | Provede stejné odvolání a po ověření odpojení odstraní známé klientské soubory | Historie CA a rezervace IP. V tabulce ji označuje `~` |

Obě akce vyžadují přesně opsané CN včetně velikosti písmen. Zadáním `q`
akci zrušíte. Odvolání je trvalé. Odebraný CCD se přesune pod
`ccd/.sysapps-removed/<CN>` mimo aktivní profily a zůstane rezervovaný.
Neznámé soubory, odkazy a nejasná identita zastaví odebrání.

Podporovaný server používá IPv4 tun/subnet, ověřenou Webmin CA, CCD,
identifikaci podle certifikátového CN a soubor `crl-verify`. Místní
management musí patřit PID vybrané služby. Lze použít unixový socket nebo
loopback TCP. Heslo se případně načítá z chráněného souboru. Když ověření
selže, správce neprovede plošný restart ani změnu CA.

SysApps zkontroluje podpis, platnost nové CRL a všechna předchozí
odvolání, zveřejní CRL a aktualizuje index. Přes [management OpenVPN](https://openvpn.net/community-docs/management-interface.html)
ověří relace před a po odpojení. Ostatní klienti musí zůstat připojení.
Stav v tabulce vychází ze souboru statusu. Po jeho příštím zápisu ho
obnovíte pomocí F5. [Odvolání certifikátů v OpenVPN](https://openvpn.net/community-docs/revoking-certificates/)
popisuje roli CRL při dalším připojení.

Pokud po zveřejnění CRL selže aktualizace indexu, odpojení nebo úklid,
ověřte dostupnost managementu a stav CA. Otevřete aktuální detail a
zopakujte stejnou akci. Původní CRL se automaticky nevrací.
Nepoužívejte současně zápis do téže CA z Webminu.

### Zálohy a obnova serveru

V **OpenVPN Manageru** vyberte serverovou instanci a stiskněte **b**.
Volba vyžaduje rozpoznaný server Webmin se sítí typu `subnet`, čitelnou CA,
podepsaným platným CRL a ověřitelným adresářem CCD. Na klientských jednotkách se nezobrazuje.

| Volba | Výsledek |
|---|---|
| `n` | Zadejte dvakrát heslo archivu, alespoň 12 znaků. Uložte ho odděleně. Záloha obsahuje i soukromé klíče. |
| Číslo archivu → `p` | Po zadání hesla se ověří místní SHA-256, obsah, server, CA a živý stav. Náhled označuje `+` chybějící a `*` změněné soubory. |
| `r` v náhledu | Zkontrolujte počet změn, opište celý název jednotky a potvrďte. Během obnovy se vytvoří ověřená kopie `before_restore` se stejným heslem. |
| Číslo archivu → `d` | Opis celého názvu archivu potvrdí smazání zálohy i jejího souboru `.sha256`. |
| Esc nebo `q` ve vstupu | Návrat před potvrzením bez obnovy. Pro hledání v delších seznamech používejte F3. |

Společný [JBLibs archive_backup](../../../JBLibs/docs/storage.md) vytváří 7z
se šifrovanými názvy a obsahem. Heslo jde do 7z standardním vstupem.
Přehled čte `BACKUP_DIRECTORY/openvpn/<jednotka>/`, obvykle pod
`/var/backups`. Adresáře záloh mají režim 0700, archiv a místní kontrolní
soubor 0600. Ponechte je spolu v důvěryhodném úložišti správce.
SHA-256 odhalí poškození souboru. Kdo může přepsat oba soubory, může změnit i součet.

Zašifrovaný manifest obsahuje konfiguraci serveru, identitu CA a serveru,
profil OpenSSL, index, vydané certifikáty, CRL, čítače, dostupné soubory
TLS a DH, rezervace, CCD včetně vyřazených a známé soubory klientů.
Logy, živá spojení, sockety a obsah jiných instancí se nezahrnují.
Katalog CCD tras se zahrnuje mezi obnovitelná data. Vazba serveru na CA
a souhlas s automatickou obnovou jsou chráněný stav a starší archiv je nepřepisuje.
Limit je 16 384 položek, 2 MiB na soubor a 64 MiB pro manifest. Dočasný
manifest vzniká v chráněném adresáři v `/dev/shm`. Připravte tam místo i pro
bezpečnostní kopii. Po dokončení se dočasný adresář odstraní.

**Obnova vyžaduje původní ověřitelnou CA a funkční rozložení serveru.**
Opraví změněnou konfiguraci stejné instance včetně portu, soubory aktivních
klientů, jejich profily a CCD. Další místní soubory ponechá. Identitu serveru
a CA, historii odvolání, čítače, vyřazené CCD a evidenci rezervací chrání
před přepsáním. Chybějící CA vyžaduje samostatnou obnovu s ověřením poslední
historie odvolání. Po Renew, Revoke nebo odebrání vytvořte čerstvou zálohu.
Starší archiv s odlišným stavem CA se odmítne celý, i při shodě CN.

Při potvrzení SysApps pod zámkem znovu ověří plán. Pokud se stav změnil,
volbu zopakujte od náhledu. Během operace neměňte soubory z Webminu.
Při chybě zápisu vrací SysApps již změněné soubory v opačném pořadí.
Při hlášce o neúplném návratu zkontrolujte kopii `before_restore`.
Služba se automaticky nerestartuje. Obnovenou konfiguraci nejprve zkontrolujte
a případné načtení nových nastavení naplánujte podle provozu.

### Inventura v Hubu

V **SysApps Hub → vpn – Servery a klienti OpenVPN** vyberte server a potom
klienta s konkrétním sériovým číslem. F3 filtruje tabulku, PgUp/PgDn mění
stránku. F5 nad seznamem serverů načte poslední uložené snímky. Nové měření
vznikne až při synchronizaci příslušného hostu. Pro ruční měření použijte
na hostu obvyklé **Hub → s** nebo `sys_apps --hub-sync`.

- Server ukazuje hostitele, službu, IPv4/IPv6 síť, protokol, port, topologii,
  čas měření a čas stavového souboru, stav a expiraci CA a podepsaného CRL.
  Po neúspěšné synchronizaci je vidět varování u posledního úspěšného snímku.
- **VPN IP** pochází ze spojení v době měření. **Pevná IP** pochází z CCD.
  Rezervace po odebrání klienta zůstává viditelná. Offline vyžaduje čerstvý,
  úplný status a spolehlivou vazbu na CN. U starého nebo nečitelného statusu
  či při jiné identitě je stav neověřený. Online patří ke CN, neprokazuje
  přihlášení konkrétním sériovým číslem.
- Jeden řádek odpovídá jednomu certifikátu. Po Renew může být u téhož CN
  současně platný i odvolaný certifikát. Detail odděluje stav a datum odvolání
  z indexu CA od výskytu sériového čísla v ověřeném CRL. Zobrazí se také
  klient s CCD bez certifikátu. Časy jsou místní pro prohlížející terminál.
- Přenos je jednosměrný. Na serveru zůstávají klíče, hesla, profily, obsah
  CCD, veřejná IP protistrany, údaje konzole, popisy a cesty k souborům.
  Samostatná klientská instance nepublikuje vzdálený server.

Vyžaduje [volitelné schéma 018](../../../../docs/sysapps-hub.md#openvpn-inventory-schema-018).
Na 017 je volba označená a nedostupná. Lokální správa VPN zůstává funkční.
Aktualizace SysApps ani synchronizace neprovádí migraci databáze.

Testy používají syntetické rozložení legacy `keys/<instance>`, `servers/<instance>/{ccd,logs}`, `clients/<instance>` a oddělené moderní adresáře. Ověřují novou CA, vazbu na server, vydání klienta a CCD, rezervace IP i návrat po chybě zápisu. Vzdálené operace a interpretace vlastních CA skriptů jsou samostatné části vývoje.

Inventura čte pouze svázané soubory v adresářích OpenVPN. Zobrazuje bezpečná metadata a důvod, pokud něco nelze ověřit. Soubory statusu a logu se odvozují zvlášť. Provozní kontrola se opírá o [OpenVPN 2.4 manual](https://openvpn.net/community-docs/community-articles/openvpn-2-4-manual/) a [OpenSSL CA](https://docs.openssl.org/1.1.1/man1/ca/).
