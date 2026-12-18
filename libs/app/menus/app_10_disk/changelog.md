# Disk Manager changelog

## v3.6.8

- FIX SysApps Hub filters eMMC boot0/boot1/RPMB pseudo-disks and loop devices
  before PTUUID deduplication, while preserving duplicate warnings for two
  independent manageable disks with the same PTUUID.
- FIX initramfs ověřuje PARTUUID partition přes `lsblk`, protože na testovaném Ubuntu Serveru pro eMMC vracel `blkid -p -s PARTUUID` prázdnou hodnotu a bezpečnostní kontrola proto změnu vždy přeskočila.
- FIX generovaná finalizační systemd jednotka používá nequoted absolutní `WorkingDirectory=`, kompatibilní i se starším systemd; příprava navíc před armingem spouští `systemd-analyze verify` a vadnou jednotku odmítne ještě před restartem.
- SAFE první fyzický test potvrdil fail-open chování: při neúspěšné validaci se GPT nezměnila a systém normálně nabootoval.

## v3.6.7

- ADD živý systémový GPT disk lze bezpečně připravit na jednorázovou změnu PTUUID při příštím bootu v initramfs před připojením root filesystemu.
- SAFE příprava vyžaduje dvě potvrzení, z toho druhé opsáním celého nového PTUUID; výrazné červené varování upozorňuje na možnost nebootujícího vzdáleného zařízení a nutnost snapshotu nebo zálohy.
- SAFE před restartem se ověří GPT, původní PTUUID, velikost a PARTUUID partition a uloží se GPT backup; initramfs mění pouze disk GUID přes `sgdisk --disk-guid`, nikdy partition GUID.
- ADD po bootu systemd finalizer ověří nové PTUUID, nezměněná PARTUUID a konzistenci GPT, převede lokální název disku a provede best-effort Hub sync; připravenou změnu lze před restartem zrušit.

## v3.6.6

- UX detail disku zobrazuje PTUUID hned pod názvem zařízení, aby šly snadno rozlišit klonované disky a ověřit jejich identitu před změnou ID.
- SAFE chybějící PTUUID se zobrazí jako `-`; pravidla pro změnu PTUUID zůstávají beze změny a živý systémový disk je nadále chráněný.

## v3.6.5

- FIX hlavní seznam zobrazuje pouze spravovatelná úložiště a loop image; zram, MTD bloky a interní eMMC boot/RPMB oblasti jsou vyřazené.
- SAFE hlavní systémové zařízení, například `mmcblk0`, zůstává viditelné read-only a Hub inventář nadále zahrnuje systémové disky.

## v3.6.4

- FIX SysApps Hub inventář znovu zahrnuje také živý systémový disk; provider používá úplný read-only `lsblk` strom a ukládá `is_system_disk=1`.
- TEST hlídá, že Hub collector volá `lsblk_list_disks(False)`, aby bezpečnostní filtr určený pro zapisující operace systémový disk nevyřadil z inventáře.

## v3.6.3

- SAFE živý systémový disk dovoluje pouze read-only přehled partition a změnu uživatelského názvu; celodisková záloha, obnova a změna PTUUID jsou zakázané v menu i uvnitř callbacků.
- FIX hlavní seznam načítá kompletní systémový disk včetně root partition, zobrazuje skutečné mountpointy místo jejich počtu a ANSI barevné názvy již nerozbíjejí zarovnání sloupců.
- FIX tabulka partition zobrazuje konkrétní mountpoint, například `/`, nikoli hodnotu `1`.
- UPD JBLibs 1.2.18 rekurzivně rozpoznává systémový rodičovský disk podle jeho partition children.

## v3.6.2

- UX akce `Resetovat MachineID` je přejmenovaná na přípravu nového Machine ID při prvním bootu, protože nové ID se záměrně negeneruje okamžitě.
- DOC helper, potvrzení a výsledná hláška výslovně popisují zachování first-boot stavu pro další `ConditionFirstBoot=yes` služby.
- SAFE vlastní first-boot mechanismus zůstává funkčně beze změny; upravuje se jen názvosloví, dokumentovaný kontrakt a název pomocné jednotky.
- TEST ověřuje prázdný `/etc/machine-id`, odstraněnou D-Bus kopii, vytvořenou first-boot službu a relativní symlink.

## v3.6.1

- FIX SysApps Hub posílá do globálního katalogu také lokálně známé pojmenované PTUUID odpojených disků, aby byly názvy dostupné na dalších serverech při práci s image
- FIX katalogový záznam bez připojeného zařízení nevytváří host-device vazbu a nemění dříve zjištěnou velikost ani čas posledního fyzického nalezení

## v3.6.0

- ADD SysApps Hub provider synchronizuje fyzické disky podle normalizovaného PTUUID, jejich aktuální vazbu na host a bezpečná provozní metadata.
- ADD názvy disků se synchronizují oběma směry podle UTC času změny; prázdný název je timestampovaný tombstone a přenese úmyslné odstranění názvu.
- ADD starý formát `diskNames` zůstává kompatibilní a při prvním načtení se doplní čas změny podle mtime konfiguračního souboru.
- FIX dva fyzické disky se stejným PTUUID na jednom hostu synchronizaci odmítnou jako pravděpodobně nedokončený klon místo tichého sloučení.
- UPD přejmenování disku a vygenerování nového disk ID spouští best-effort synchronizaci, která nikdy nezmění úspěšnou lokální operaci na chybu.
