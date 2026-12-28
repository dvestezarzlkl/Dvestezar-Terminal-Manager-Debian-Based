# OpenVPN Manager

První čtecí etapa úkolu [Redmine #3853](https://plan.zlkl.tech/issues/3853). Menu se načítá jako samostatná aplikace nad `c_menu`. Stav jednotek a šablon poskytuje JBLibs `c_service`.

- Přehled rozlišuje klientské, serverové a neověřené instance. Vazbu na konfiguraci určuje efektivní `ExecStart`, pracovní adresář a `--cd`.
- `i` ukazuje startovací strukturu. Zahrnuje existenci binárky, `/etc/openvpn`, adresáře `server` a `client`, legacy `/etc/init.d/openvpn`, soubory jednotek a nalezené konfigurační soubory.
- `d` ukazuje konkrétní problémy. Sleduje neověřené jednotky a cesty, chybějící či neúplné záznamy CCD/CA, duplicitní IP a dostupnost samostatného souboru stavu a logu.
- Detail serveru zobrazuje souhrny CCD a sousedního OpenSSL `index.txt`. Revokace a platnost vycházejí z indexu a času expirace. Stav relací je počet z čerstvého úplného status souboru v1, v2 nebo v3.
- `r` obnoví místní inventuru.

- V detailu serverové instance otevře `l` přehled klientů. Tabulka podle CN propojí OpenSSL `index.txt`, pojmenované soubory CCD a čerstvý status OpenVPN. IP VPN pochází ze statusu, sloupec CCD ukazuje pevnou IP, pokud je v profilu zadaná. Detail zobrazuje sériová čísla a platnost všech nalezených certifikátů daného CN. Online relace se vztahuje k CN, nikoli ke konkrétnímu sériovému číslu. Stav `Neověřeno` přetrvá, pokud je status starý, chybí nebo server používá odlišnou identitu. F3 filtruje, PgUp/PgDn stránkují a F5 znovu načte zdroje.
- V detailu serveru volba `a` ukazuje platnost veřejného certifikátu CA, příznak CA a počet záznamů v indexu. Webmin a OpenSSL nadále používají stejný index a původní konfiguraci. Přehled klientů nemá vlastní databázi.

Testy používají syntetické rozložení legacy `keys/<instance>`, `servers/<instance>/{ccd,logs}`, `clients/<instance>` a oddělené moderní adresáře. OpenSSL CA profily se v přehledu evidují jako soubory. Přesná interpretace libovolných CA skriptů, vzdálené operace a správa volných IP jsou samostatné části navazujícího vývoje.

Menu může číst pouze svázané soubory v adresářích OpenVPN. Zobrazuje bezpečná metadata a důvod, pokud něco nelze ověřit. Soubory statusu a logu se odvozují zvlášť. Provozní kontrola se opírá o [OpenVPN 2.4 manual](https://openvpn.net/community-docs/community-articles/openvpn-2-4-manual/) a [OpenSSL CA](https://docs.openssl.org/1.1.1/man1/ca/).