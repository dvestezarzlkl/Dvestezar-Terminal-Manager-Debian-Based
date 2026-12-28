# OpenVPN Manager

Lokální správa úkolu [Redmine #3853](https://plan.zlkl.tech/issues/3853). Menu se načítá jako samostatná aplikace nad `c_menu`. Stav jednotek a šablon poskytuje JBLibs `c_service`.

- Přehled rozlišuje klientské, serverové a neověřené instance. Vazbu na konfiguraci určuje efektivní `ExecStart`, pracovní adresář a `--cd`.
- `i` ukazuje startovací strukturu. Zahrnuje existenci binárky, `/etc/openvpn`, adresáře `server` a `client`, legacy `/etc/init.d/openvpn`, soubory jednotek a nalezené konfigurační soubory.
- `d` ukazuje konkrétní problémy. Sleduje neověřené jednotky a cesty, chybějící či neúplné záznamy CCD/CA, duplicitní IP a dostupnost samostatného souboru stavu a logu.
- Detail serveru zobrazuje souhrny CCD a sousedního OpenSSL `index.txt`. Revokace a platnost vycházejí z indexu a času expirace. Stav relací je počet z čerstvého úplného status souboru v1, v2 nebo v3.
- `r` obnoví místní inventuru.

- V detailu serverové instance otevře `l` přehled klientů. Tabulka podle CN propojí OpenSSL `index.txt`, pojmenované soubory CCD a čerstvý status OpenVPN. IP VPN pochází ze statusu, sloupec CCD ukazuje pevnou IP, pokud je v profilu zadaná. Detail zobrazuje sériová čísla a platnost všech nalezených certifikátů daného CN. Online relace se vztahuje k CN, nikoli ke konkrétnímu sériovému číslu. Stav `Neověřeno` přetrvá, pokud je status starý, chybí nebo server používá odlišnou identitu. F3 filtruje, PgUp/PgDn stránkují a F5 znovu načte zdroje.
- V detailu serveru volba `a` ukazuje platnost veřejného certifikátu CA, příznak CA a počet záznamů v indexu. Webmin a OpenSSL nadále používají stejný index a původní konfiguraci. Přehled klientů nemá vlastní databázi.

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
a jednosouborový profil. ZIP je vypnutý a klíče a profily jsou lokální.
Potvrzená adresa serveru se uloží jako výchozí pro tuto instanci.

SysApps zajišťuje zámek pro vlastní zápisy a kontrolu změn CA během
přípravy. Současný zápis z Webminu a SysApps do stejné CA není podporovaný.
Nedokončený zápis má chráněný záznam pro vrácení. Ruční obnova vyžaduje
opsání přesného CN. Přidání je ověřitelné novým připojením k běžící
instanci. Navazující odvolání nebo odebrání musí vyžadovat přesné CN,
aktualizovat CRL, odpojit zvoleného klienta a ověřit, že se nepřipojí znovu.

Testy používají syntetické rozložení legacy `keys/<instance>`, `servers/<instance>/{ccd,logs}`, `clients/<instance>` a oddělené moderní adresáře. OpenSSL CA profily se v přehledu evidují jako soubory. Přesná interpretace libovolných CA skriptů, vzdálené operace a správa volných IP jsou samostatné části navazujícího vývoje.

Inventura čte pouze svázané soubory v adresářích OpenVPN. Zobrazuje bezpečná metadata a důvod, pokud něco nelze ověřit. Soubory statusu a logu se odvozují zvlášť. Provozní kontrola se opírá o [OpenVPN 2.4 manual](https://openvpn.net/community-docs/community-articles/openvpn-2-4-manual/) a [OpenSSL CA](https://docs.openssl.org/1.1.1/man1/ca/).