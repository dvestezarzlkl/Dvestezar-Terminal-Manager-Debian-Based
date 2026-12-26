# Nečinnost odpojeného menu

Výchozí limit je 900 sekund a nastavuje se místně přes `MENU_DETACHED_IDLE_SECONDS`.
Relaci ověřuje `libs/app/menu_screen.py`, práci se stackem a ukončováním vlastní
[JBLibs c_menu](../libs/JBLibs/c_menu.md#ukončení-nečinného-menu).
Podaplikace nepřidávají vlastní časovač nebo obsluhu klávesnice.

Každé otevřené menu musí výslovně potvrdit `idleExitSafe=True`. U editoru je
toto property nad skutečným návrhem. Stačí změněný rodič a chráněný je celý
strom. Odpojení během callbacku, terminálového editoru, potvrzení nebo výběru
nic nepřerušuje. Po návratu z operace začíná nové čekání.

Při odchodu proběhnou existující exit hooky od dítěte ke kořeni. Veto,
chybový návrat nebo výjimka zachová aktuální menu se stejnými daty a bez
opakovaného `onEnterMenu`. U čistého stavu nesmí exit hook vyžadovat otázku
ani provádět uložení rozpracovaného návrhu.

- SSH ukládá požadovanou politiku před návratem z editace. Stav čekající na
  runtime Apply je uložený a zůstane dostupný po novém spuštění.
- SFTP porovnává kompletní načtenou konfiguraci i příznak `changed`.
  Neaplikovaná změna uživatele, klíče, mountpointu nebo šablony chrání rodiče
  a všechna jeho podmenu.
- Firewall drží návrh pravidla a samostatného editoru portů do explicitního
  Save nebo Cancel. Uložená požadovaná pravidla se při idle odchodu neaplikují.
- Node-RED čte existující `cfg.changed` u instance i předaného uživatele.
- UART porovnává nastavení s posledním úspěšným načtením nebo uložením.
- Globální nastavení porovnává tentýž serializovaný stav, který zapisuje
  JBLibs `save_config`. Neúspěšný zápis neposune srovnávací snímek.
  Snímek může obsahovat credentials a zůstává pouze v paměti.
- Rozpracované rozšíření nebo návrh vlastního PHP zůstává chráněný.

Následující přehled odpovídá zdrojům RC.25. Obsahuje všech 77 tříd
vestavěných menu včetně pěti společných základů. Obecné vstupní dialogy
JBLibs a externí neprověřená menu mají nadále výchozí ochranu.
Nový editor používá stejnou property nad svým modelem a zachová ruční exit
kontrakt. Samotné pojmenování třídy se k určení bezpečnosti nepoužívá.

**SysApps**

| Třída | Ochrana |
| --- | --- |
| [menu](../libs/app/appHelper.py) | Základ, výchozí ochrana |
| [menu_network_lists](../libs/app/menu_network_lists.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [PluginSettingsMenu](../libs/app/plugin_settings.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [TokenSettingsMenu](../libs/app/plugin_settings.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [PluginDetailMenu](../libs/app/plugin_settings.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [SchedulerMenu](../libs/app/scheduler_menu.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [SettingsPackageMenu](../libs/app/settings_menu.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [menuBoss](../libs/app/menus/menuBoss.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [m_mail_settings](../libs/app/menus/menuBoss.py) | Změny se průběžně ukládají, nebo jde o přehled |

**Hub**

| Třída | Ochrana |
| --- | --- |
| [HubSettingsMenu](../libs/app/hub/menu.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [HubManagedUserProfilesMenu](../libs/app/hub/menu_managed_user_profiles.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [HubSshSecurityInventoryMenu](../libs/app/hub/menu_ssh_security.py) | Změny se průběžně ukládají, nebo jde o přehled |

**disk**

| Třída | Ochrana |
| --- | --- |
| [menu](../libs/app/menus/app_10_disk/menu.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [m_disk_oper](../libs/app/menus/app_10_disk/menu.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [m_image_oper](../libs/app/menus/app_10_disk/menu.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [m_disk_part](../libs/app/menus/app_10_disk/menu.py) | Změny se průběžně ukládají, nebo jde o přehled |

**swap**

| Třída | Ochrana |
| --- | --- |
| [menu](../libs/app/menus/app_12_swap/menu.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [m_swap_img_mngr](../libs/app/menus/app_12_swap/menu.py) | Změny se průběžně ukládají, nebo jde o přehled |

**node_red**

| Třída | Ochrana |
| --- | --- |
| [menu](../libs/app/menus/app_20_node_red/menu.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [menuEdit_edit_nodeInstance](../libs/app/menus/app_20_node_red/menu_edit_node_instance.py) | Podle skutečného návrhu |
| [menuEdit_edit_nodeInstance_service](../libs/app/menus/app_20_node_red/menu_edit_node_instance_service.py) | Podle skutečného návrhu |
| [menuEdit_edit_nodeInstance_user](../libs/app/menus/app_20_node_red/menu_edit_node_instance_user.py) | Podle skutečného návrhu |
| [menuEdit_nodeUser](../libs/app/menus/app_20_node_red/menu_NodeUser.py) | Podle skutečného návrhu |
| [menuEdit_select_nodeInstance](../libs/app/menus/app_20_node_red/menu_sel_node_instance.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [nd_menu](../libs/app/menus/app_20_node_red/nd_menu.py) | Základ, výchozí ochrana |

**ssh**

| Třída | Ochrana |
| --- | --- |
| [menu](../libs/app/menus/app_30_ssh/menu.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [_AdminAuditLegend](../libs/app/menus/app_30_ssh/menu_admin_security.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [menu_admin_security](../libs/app/menus/app_30_ssh/menu_admin_security.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [menu_root_security](../libs/app/menus/app_30_ssh/menu_root_security.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [menu_user_access_policy](../libs/app/menus/app_30_ssh/menu_user_access_policy.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [menu_user_authorized_keys](../libs/app/menus/app_30_ssh/menu_user_authorized_keys.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [menu_user_base](../libs/app/menus/app_30_ssh/menu_user_base.py) | Základ, výchozí ochrana |
| [_UserSection](../libs/app/menus/app_30_ssh/menu_user_edit.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [menu_user_edit](../libs/app/menus/app_30_ssh/menu_user_edit.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [menu_user_groups](../libs/app/menus/app_30_ssh/menu_user_groups.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [menu_user_key_edit](../libs/app/menus/app_30_ssh/menu_user_key_edit.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [menu_user_login_history](../libs/app/menus/app_30_ssh/menu_user_login_history.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [menu_user_samba](../libs/app/menus/app_30_ssh/menu_user_samba.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [menu_user_smb_only](../libs/app/menus/app_30_ssh/menu_user_smb_only.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [menu_user_template_preview](../libs/app/menus/app_30_ssh/menu_user_template_preview.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [menu_user_totp](../libs/app/menus/app_30_ssh/menu_user_totp.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [ssh_menu](../libs/app/menus/app_30_ssh/ssh_menu.py) | Základ, výchozí ochrana |

**sftpmanagr**

| Třída | Ochrana |
| --- | --- |
| [menu](../libs/app/menus/app_33_sftpmanagr/menu.py) | Podle skutečného návrhu |
| [m_user](../libs/app/menus/app_33_sftpmanagr/menu.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [m_user_mountpoints](../libs/app/menus/app_33_sftpmanagr/menu.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [m_key_actions](../libs/app/menus/app_33_sftpmanagr/menu.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [m_user_keys](../libs/app/menus/app_33_sftpmanagr/menu.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [m_services](../libs/app/menus/app_33_sftpmanagr/menu_services.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [m_mountpoint_templates](../libs/app/menus/app_33_sftpmanagr/menu_templates.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [m_mountpoint_template](../libs/app/menus/app_33_sftpmanagr/menu_templates.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [m_template_users](../libs/app/menus/app_33_sftpmanagr/menu_templates.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [m_user_templates](../libs/app/menus/app_33_sftpmanagr/menu_templates.py) | Změny se průběžně ukládají, nebo jde o přehled |

**uart**

| Třída | Ochrana |
| --- | --- |
| [menu](../libs/app/menus/app_35_uart/menu.py) | Podle skutečného návrhu |

**firewall**

| Třída | Ochrana |
| --- | --- |
| [menu](../libs/app/menus/app_40_firewall/menu.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [NodeRedFirewallListMenu](../libs/app/menus/app_40_firewall/menu_node_red.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [NodeRedFirewallInstanceMenu](../libs/app/menus/app_40_firewall/menu_node_red.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [PortListCatalogMenu](../libs/app/menus/app_40_firewall/menu_ports.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [FirewallPortEditorMenu](../libs/app/menus/app_40_firewall/menu_ports.py) | Podle skutečného návrhu |
| [FirewallRuleEditorMenu](../libs/app/menus/app_40_firewall/menu_rules.py) | Podle skutečného návrhu |
| [FirewallRulesMenu](../libs/app/menus/app_40_firewall/menu_rules.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [VpnServersMenu](../libs/app/menus/app_40_firewall/menu_vpn.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [VpnServerRulesMenu](../libs/app/menus/app_40_firewall/menu_vpn.py) | Změny se průběžně ukládají, nebo jde o přehled |

**php_manager**

| Třída | Ochrana |
| --- | --- |
| [FpmServiceMenu](../libs/app/menus/app_45_php_manager/fpm_menu.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [_ExtensionDraftMenu](../libs/app/menus/app_45_php_manager/menu.py) | Základ, výchozí ochrana |
| [_PackagesMenu](../libs/app/menus/app_45_php_manager/menu.py) | Podle skutečného návrhu |
| [_SourceBuildMenu](../libs/app/menus/app_45_php_manager/menu.py) | Podle skutečného návrhu |
| [_SapiMenu](../libs/app/menus/app_45_php_manager/menu.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [_CliMenu](../libs/app/menus/app_45_php_manager/menu.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [_CgiMenu](../libs/app/menus/app_45_php_manager/menu.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [_FpmMenu](../libs/app/menus/app_45_php_manager/menu.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [_UpdatesMenu](../libs/app/menus/app_45_php_manager/menu.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [_SeriesMenu](../libs/app/menus/app_45_php_manager/menu.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [_ISPConfigMenu](../libs/app/menus/app_45_php_manager/menu.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [menu](../libs/app/menus/app_45_php_manager/menu.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [_DiagnosticsMenu](../libs/app/menus/app_45_php_manager/menu.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [RetirementMenu](../libs/app/menus/app_45_php_manager/retirement_menu.py) | Změny se průběžně ukládají, nebo jde o přehled |
| [TemplatesMenu](../libs/app/menus/app_45_php_manager/template_menu.py) | Změny se průběžně ukládají, nebo jde o přehled |
