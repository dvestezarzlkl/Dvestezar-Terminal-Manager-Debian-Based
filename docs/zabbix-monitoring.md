# SysApps status a Zabbix

První etapa [#3893](https://plan.zlkl.tech/issues/3893) sleduje SambaVault/SMB,
všechny spravované loopback CIFS mounty a instance Node-RED. Používá stejné
čtecí vstupy jako menu a Hub. Neprovádí Apply, opravu mountů ani změnu služeb.
Funguje i na stroji bez ISPConfigu, Samby či Node-RED.

## Živý stav a agent

```sh
sudo sys_apps status --json
sudo sys_apps status --help
sudo sys_apps status --enable
```

`--json` vypíše právě jeden JSON dokument. Vyžaduje root, protože čte konfigurace
instancí v uživatelských adresářích. Neotevírá menu, nebere jeho zámek,
nesynchronizuje Hub a nenačítá vzdálené nastavení. Každý sběrač má pevný limit
10 sekund; chyba jednoho nezastaví ostatní. Procesní skupina neodpovídajícího
sběrače se ukončí a jeho část dostane stav `unknown`.

`--enable` je výslovná místní aktivace: uloží veřejný stav, ověří systemd jednotky
a zapne `jb-sysapps-status.timer`. Ten každou minutu spouští pouze
`status --write-cache`. Běžný setup aktualizuje již přítomné definice,
nezapíná monitoring na novém stroji a zachová i místně vypnutý časovač.

```sh
sudo sys_apps status --write-cache
sudo sys_apps status --disable
```

`--write-cache` obnoví pouze pevný stavový soubor. `--disable` zastaví a zakáže
jen tento časovač; případný probíhající čtecí sběr může doběhnout. Poslední
soubor zůstane pro diagnostiku. Pokud zůstane host sledovaný v Zabbixu,
později správně vznikne upozornění na neaktuální data.

Cache `/var/lib/sysapps-monitoring/status.json` je atomicky nahrazovaný běžný
soubor `root:root`, režim `0644`, ve spravovaném adresáři `0755`. Jde o výslovně
veřejná místní stavová metadata (například názvy instancí, služby, porty a cesty
mountů). Neobsahuje konfigurace, volby fstab, mount credentials, hesla, hashe,
klíče, Node-RED flows ani texty výjimek. Symlink nebo nebezpečný vlastník
adresáře se odmítne. Pro zápis se používá JBLibs `managed_fs`.

Zabbix agent tento soubor pouze čte přes vlastní `vfs.file.contents`.
Nepotřebuje sudo, `UserParameter`, `system.run`, přístup do `/etc/jb_sys_apps`
ani do uživatelských konfigurací. SysApps neinstaluje ani nekonfiguruje agenta
a neotvírá jeho port. Existující agent musí mít podle své přístupové politiky
povolené čtení tohoto konkrétního souboru.

## Význam dat

Kanonické typy a jednotky popisuje [model verze 1](../libs/app/monitoring/models.py).
`schema_version=1`, `generated_at` je čas dokončení sběru v Unix sekundách.
`host_id` používá stejný OS machine-id jako Hub přes společný `host_identity`.
`collection_ok` znamená ověřený sběr, nikoli zdravý stav všech služeb.

- `collection_state=ok` může obsahovat známý výpadek. Zastavená služba není chyba sběrače.
- `partial` znamená, že některá instance nebyla ověřena; ostatní zůstávají v přehledu.
- `unknown` není prázdný seznam ani nula. Neznámé číselné hodnoty jsou `null`.
- Úspěšný prázdný seznam znamená, že příslušná schopnost/instance není nakonfigurovaná.
- Návrat CLI je `0` pro ověřená data včetně známého výpadku, `1` pro neúplný sběr
  či technickou chybu, `2` pro chybné argumenty a `77` pro chybějící oprávnění.

SMB uvádí přítomnost, skutečný běh a boot nastavení `smbd.service` přes JBLibs
`c_service`, dále dostupnost TCP/445 na místních rozhraních. CIFS používá
`smbHelp.getManagedCIFSInvariant`: porovnává přesné dvojice zdroj/cíl celého
spravovaného fstab a živé mount tabulky, nejen poslední změněný mount.
Chybějící i neočekávané mounty jsou samostatně viditelné. Neprovádí čtení dat
ze vzdáleného disku; připojený mount s nedostupným vzdáleným I/O tedy tento
invariant sám neodhalí.

Node-RED sdílí `node_red_inventory.getSysUsers`, `cfg_data` a `c_service_node`.
Zveřejní jen vlastníka, titulek, port, boot/běh služby a místní TCP dostupnost.
TCP test nespouští flows a nedokládá jejich aplikační funkčnost. Služba navázaná
jen na místní LAN/VPN adresu se testuje i na tomto rozhraní.

## Šablona Zabbix 7.0

[Importovatelná šablona](../assets/zabbix/template_sysapps_7.0.yaml) se jmenuje
`SysApps by Zabbix agent`. Produkční server i klasický agent byly před vývojem
ověřeny read-only jako **7.0.33**. Samotné testování importu probíhá v samostatném
Zabbixu na dev-vm; produkční konfigurace zůstává beze změny.

1. Na sledovaném stroji výslovně zapněte sběr výše uvedeným příkazem.
2. V Zabbixu importujte YAML a připojte šablonu k existujícímu hostu s agentem.
3. Ověřte master položku a obě pravidla discovery (managed CIFS, Node-RED).

Jediná agent položka získá celý JSON. Odvozené položky a obě LLD pravidla
používají tento společný vzorek. LLD vytváří položky a triggery pro každý mount
a každou instanci. Ztracené objekty se hned zakážou a po sedmi dnech odstraní.
Při `unknown` se nový výsledek discovery zahodí, takže chyba sběru nezruší
dosavadní inventuru. `null` nikdy nevytvoří falešnou nulu.

| Makro | Výchozí hodnota | Význam |
|---|---|---|
| `{$SYSAPPS.STATUS.FILE}` | `/var/lib/sysapps-monitoring/status.json` | Veřejná cache |
| `{$SYSAPPS.INTERVAL}` | `1m` | Čtení agentem |
| `{$SYSAPPS.MAX.AGE}` | `5m` | Maximální stáří/odchylka času vzorku |
| `{$SYSAPPS.FAIL.WINDOW}` | `2m` | Okno pro trvající poruchu |

Triggery hlídají chybějící či starý vzorek, neúplný sběr, nedostupný SMB,
chybějící očekávaný CIFS mount, neočekávané mounty a nedostupnou Node-RED
instanci se zapnutým startem po bootu. Vypnutá Node-RED instance se nepovažuje
za provozní výpadek. Šablona standardně neukládá surový JSON do historie.

Zdroj šablony je [generátor](../.github/scripts/build_monitoring_template.py).
Po změně spusťte `python .github/scripts/build_monitoring_template.py`;
regresní test kontroluje shodu vygenerovaného artefaktu, jedinečné stabilní
identifikátory a kontrakt zachování neověřených dat.

Použité kontrakty Zabbixu: [dependent items](https://www.zabbix.com/documentation/7.0/en/manual/config/items/itemtypes/dependent_items),
[vfs.file.contents](https://www.zabbix.com/documentation/7.0/en/manual/config/items/itemtypes/zabbix_agent#vfs.file.contents),
[import šablon](https://www.zabbix.com/documentation/7.0/en/manual/xml_export_import/templates).

## Následující kolektory

V #3893 je evidované pokračování pro OpenVPN: server, jednotliví klienti,
online stav, expirace a kumulativní RX/TX bajty pro grafy přenosové rychlosti.
Výpočet rychlosti musí zohlednit nový klientský session/reset počítadel.
Tato první šablona zatím OpenVPN, PHP ani updater metriky neposkytuje.
