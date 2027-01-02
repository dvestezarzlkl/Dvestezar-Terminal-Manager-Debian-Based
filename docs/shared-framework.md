# Sdílený framework SysApps a JBLibs

[Kompletní mapa JBLibs](../libs/JBLibs/MODULES.md) popisuje vlastníky API
napříč knihovnou včetně UART, souborů, disků, záloh, SSH, SFTP a Desired-State.
Tato stránka doplňuje mapu o vazby mezi frameworkem a SysApps.

Před změnou podaplikace zjisti, který společný modul už danou funkci vlastní.
Vyhledej definici i alespoň jedno existující použití. Pokud společná funkce
chybí, doplň ji v její vlastní vrstvě a převeď dotčené spotřebitele.

| Potřeba | Společný vstup | Příklad |
|---|---|---|
| Zálohy jednoho adresáře a 7z | [JBLibs.archive_backup](../libs/JBLibs/docs/storage.md) pro vytvoření, výpis, ověření a načtení jednoho šifrovaného souboru. | Jednotlivé instance Node-RED a [OpenVPN](../libs/app/menus/app_46_openvpn_manager/README.md#zálohy-a-obnova-serveru). Kontroly CA, náhled a potvrzení vlastní OpenVPN. |
| Audit a rotace aplikačního logu | [JBLibs.logrotate](../libs/JBLibs/logrotate.md) pro typovaný plán, kontrolu kapacity a konfliktů, dry-run a atomický zápis. `managed_fs.inspect_managed_path` čte pouze metadata. | OpenVPN dodává ověřený log a zakazuje status, CA, certifikáty a klíče. Potvrzuje dopad `copytruncate`, nerestartuje službu a nekopíruje vlastní renderer ani souborový backend. |
| Podaplikace v HOME | `libs/app/menus/menuBoss.py` automaticky načítá `app_*/menu.py` | PHP Manager |
| Odpojení a návrat do menu | `libs/app/menu_screen.py`, [návod](../readme.md#návrat-po-výpadku-terminálu) | Spouštěč obalí jen běžné interaktivní menu. Návrat přes `runtime_lock` a JBLibs `select()` znovu ověřuje proces a socket. Podaplikace vlastní Screen nespouštějí. JBLibs `idleExitCheck` a `idleExitSafe` chrání celý řetězec menu, SysApps určuje čas a ověřuje odpojení i stav operace. [Mapa menu a jejich čistého stavu](menu-idle.md) popisuje všechny vestavěné konzumenty. Čistý odchod prochází exit hooky s možností veta bez opakovaného vstupu. Neznámé editory se automaticky neopouštějí. |
| Menu, položky a návrat | `JBLibs.c_menu`, `c_menu_item`, `c_menu_block_items`, `onSelReturn` | Podmenu CLI/FPM při výběru řady PHP |
| Terminálová tabulka | [Příručka JBLibs table](../libs/JBLibs/table.md) vede k `render_table_rows()` pro menu, `render_table()` pro výpis a `TableField` pro definici sloupců. | PHP Manager, Disk, Swap, Node-RED, účty, klíče a audit SSH, účty, mountpointy, klíče a šablony SFTP i standardní pravidla a skupiny portů Firewallu předávají řádky do `c_menu_item`. Stejný renderer používá výpis swap procesů. |
| F3 a fulltext | `JBLibs.c_menu.MenuFilter` hledá všechna slova v libovolném pořadí bez ohledu na diakritiku. `select(itemsOnPage=...)` ho zapojí automaticky. V potomcích použij `self.bind_filter()` a `self.filter_matches(item)`. | Řádky z `render_table_rows()` předej beze změny do výběru. Filtr zahrne celé formátované buňky. `.data` zůstává mimo index. Vlastní zdroj vybere `filterMatch` nebo `self.pattern.search(text)`. Viz OpenVPN a audit SSH. |
| Rozsah F3 | [`filterScope`](../libs/JBLibs/c_menu.md#rozsah-f3) na instanci `c_menu` i jako argument `select`. Výchozí `FilterScope.FULL` zahrne i `atRight`, `FilterScope.BODY` jen popisek nebo určené buňky. | U tabulky vyber veřejná pole přes [`search_columns`](../libs/JBLibs/table.md#sloupce-pro-f3), třeba `["cn", "ip"]`. OpenVPN ponechává všech pět veřejných sloupců včetně stavu certifikátu, CCD a připojení. |
| Stránkovaná tabulka | [Vzor v JBLibs](../libs/JBLibs/table.md#stránkovaná-tabulka) používá `select(itemsOnPage=...)` a `still=True`. | Hlavička aplikace obsahuje kontext. Do menu dej nevolitelné záhlaví sloupců, řádky s původním objektem v `data`, stručnou legendu a pak akce. Jen datové řádky se posouvají. |
| Legenda tabulky | Krátké vysvětlivky patří do informačních řádků `c_menu_item`. Podrobná legenda má samostatnou volbu a tabulku kódů a významů. | SSH Manager má dvě krátké vysvětlivky v seznamu uživatelů a samostatnou volbu Legenda auditu. |
| Jedna volba, potvrzení, vstup | `JBLibs.input.select`, `confirm`, `get_input` | Výběr rozhraní ve Firewall Manageru |
| Více voleb se zaškrtnutím | `JBLibs.input.select_check` nad `select` a `select_item` | Rozšíření PHP, skupiny portů a zdrojové/cílové síťové seznamy |
| Stav a ovládání systemd | `JBLibs.systemdService.c_service`, `available_service_actions`, `run_service_action` | Node-RED a vlastní PHP-FPM |
| Čtecí monitoring a Zabbix | [`libs/app/monitoring`](zabbix-monitoring.md), `node_red_inventory`, `host_identity` | CLI a root-owned veřejná cache. CIFS používá úplný JBLibs invariant; Node-RED používá stejný `cfg_data` a `c_service_node` jako menu. Žádné Apply/opravy ani menu lock; agent pouze čte JSON. |
| Deklarativní stav systemd a rollback | `libs/app/systemd_desired_state_handler.py`, `read_reversible_unit_state`, `mutate_reversible_unit_state` | Desired-State handlery |
| Sestavení běžných řádků správy služby | `libs/app/menu_service_controls.py` | Node-RED dodává vlastní překlady, PHP dodává vlastní potvrzení |
| Názvy a data síťových seznamů | `libs/app/network_lists.py` a `menu_network_lists.py` | HOME, SSH, Firewall a Hub |
| Inventura hostů, serverů a klientů | [Hub](sysapps-hub.md#openvpn-inventory-schema-018), `app_*/hub_provider.py`, typovaný `HubProviderSnapshot` a centrální zápis podle verze schématu | OpenVPN, SSH audit a PHP. Bez SQL v poskytovateli. |
| Hláška zpracování volby | `processingText` na `c_menu_item`, `input.select` a `input.confirm` | Obnova inventury; vypnout jen u okamžitého překreslení |
| Barvy, obrazovka, speciální klávesy | `JBLibs.term`: `text_color`, `en_color`, `cls`, `TerminalKey`; registrace přes `c_menu.keyBind` | Stavové řádky a stránkování SSH/Hub |
| Potvrzení změny SSH z nové relace | `JBLibs.session_ack.build_ssh_ack_commands()` a společná obrazovka `wait_ssh_ack()` v SSH Manageru | Apply politiky, wizard, root a TOTP vypíšou samostatný příkaz pro cílový účet. Před Apply uživatelské politiky může operátor pro PowerShell vybrat soubor s klíčem. |
| Dynamické překlady | `lng/default.py`, překlad `lng/<locale>.py`, načtení přes `JBLibs.helper.loadLng()` | PHP Manager, Firewall a Node-RED |
| Evidence delší operace | `libs/app/runtime_lock.py`: `runtime_operation`, `tracked_operation` | APT plán po potvrzení, řízení FPM |

`select_check()` vrací dočasný výběr, který se přijme až volbou Uložit.
Esc vrací `None` a původní hodnoty zůstávají beze změny. Aplikace rozhoduje,
co s přijatým výběrem udělá. Editor rozšíření z něj například sestaví plán APT,
zatímco editor Firewallu jím upraví draft pravidla.

Sdílený kód pro terminál, systemd a další obecné systémové operace patří do
JBLibs. SysApps vlastní registraci podaplikací, potvrzení s dopadem na konkrétní
host a skládání více kroků. Podaplikace dodává vlastní data, texty a pravidla.
Pro více instancí nebo verzí používej stejnou třídu podmenu a předávej jí data
vybrané položky přes `c_menu_item.data`.

Změnu generic funkce ověř v JBLibs i u dotčených spotřebitelů v SysApps.
Dokumentaci terminálu a služeb vede [JBLibs c_menu](../libs/JBLibs/c_menu.md)
a [JBLibs systemdService](../libs/JBLibs/systemdService.md).
