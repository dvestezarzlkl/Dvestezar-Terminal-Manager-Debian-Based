# PHP Manager – přejímka před main

Tento přehled vychází z živého [Redmine #3550](https://plan.zlkl.tech/issues/3550)
a všech osmi podúkolů. Navazuje na [revizi 12449](https://plan.zlkl.tech/issues/3550#note-12449)
a pozdější přejímky RC.17–RC.25. Aktuální workflow řídí Redmine.
Vývojové RC samo neznamená schválení stabilního vydání.

## Doložený rozsah a otevřené body

| Úkol | Doložený výsledek | Co ještě uzavřít před main |
| --- | --- | --- |
| [3551 – architektura](https://plan.zlkl.tech/issues/3551) | Jedno c_menu, sdílené select_check, barvy, service helpery, typy a mapa JBLibs. | Uživatelská přejímka konečného rozsahu. Nevytvářet další framework. |
| [3552 – inventura](https://plan.zlkl.tech/issues/3552) | Přesné buildy, SAPI, registrace a přiřazené weby. CLI úlohy a nejednoznačné Apache vazby zůstávají neověřené. | Znovu ověřit finální sestavení, včetně odlišení zachovaných APT balíků od aktivního migrovaného FPM. |
| [3553 – YAML a CLI](https://plan.zlkl.tech/issues/3553) | Sdílený read-only backend, JSON, YAML šablona, dependency plan a ISPConfig export. | Úplný round-trip modulových/build profilů a provozní CLI verify/update/rollback nad stejným backendem. |
| [3554 – rozšíření](https://plan.zlkl.tech/issues/3554) | APT výběr a Apply backend, zachování 65 CLI/FPM modulů při migraci a doplnění APCu. Verifikace místních verzovaných PECL pro stejné ABI. | Skutečná běžná APT změna, plošné per-SAPI/Imagick/ImageMagick ověření, ABI a reprodukovatelný export na schválených OS. |
| [3555 – ISPConfig](https://plan.zlkl.tech/issues/3555) | Export, přesné cesty a ověření registrace i webu #13. | Výslovně uzavřít rozsah API diff/sync. Zápis jen pro doložené metody a ověřené vlastnictví; bez přímého SQL. |
| [3556 – lifecycle](https://plan.zlkl.tech/issues/3556) | Instalace prvního managed 8.2, update dvou buildů i 8.2.36/37, automatický a ruční návrat. APT migrace, samostatné odebrání balíků a offline obnova v izolaci. | Další managed update již převedeného APT runtime, před i po odebrání balíků. RC.26 opravuje nezávislost původního rollbacku na pinech budoucího vydání. |
| [3557 – UI a Hub](https://plan.zlkl.tech/issues/3557) | Atomická menu, R/W přehledy, sdílené tabulky, Hub 017 a verzované šablony s náhledem před převzetím. | Konečná UI přejímka, uzavření desired/observed rozsahu a čerstvý report finálního kandidáta po schválení. |
| [3558 – integrace](https://plan.zlkl.tech/issues/3558) | Dev-vm 24.04, skutečný web/FPM/APCu, rollbacky a čisté izolované instalace; samostatné buildy 20.04 a 24.04. | Celá runtime matice 20.04/22.04/24.04, další větve a scénáře CGI/Jailkit/Imagick, knihovny, chybějící modul a drift. CI build se nerovná úplné runtime přejímce. |

### Přesný stav po APT migraci

Na dev-vm byl podle [přejímky 12533](https://plan.zlkl.tech/issues/3556#note-12533)
ponechán aktivní vlastní 8.2.37 v původní službě php8.2-fpm.
Původních 29 balíků a repo zůstávají. V menu je dostupný návrat a samostatná
správa odebrání/obnovy. Samostatná instalace m8.2 má vlastní lifecycle.

Položky pro další update samostatného m8.2 nejsou důkazem, že je hotový
následný managed update již migrovaného /opt/phpsys/apt82/current.
Tento krok je stále otevřený v 3556, včetně provozu po předání
phpsys-apt82-fpm.service a návratu přes přesné archivy balíků.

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

1. Dovést následný update APT-migrované instalace přes stejný potvrzovaný
   backend, zachovat moduly a weby a ověřit oba rollbacky, včetně stavu po
   odebrání balíků. Nepovažovat za hotové jen úvodní přesměrování.
2. Dotáhnout YAML a provozní CLI nad stejnými typovanými modely.
3. Doložit zbytek per-SAPI, modulové a OS matice v 3554/3558.
4. Uzavřít podporovaný ISPConfig API a Hub desired/observed rozsah,
   poslední UI přejímku a čerstvý report schváleného finálního kandidáta.
5. Teprve po Janově schválení sloučit ověřenou prerelease do main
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

