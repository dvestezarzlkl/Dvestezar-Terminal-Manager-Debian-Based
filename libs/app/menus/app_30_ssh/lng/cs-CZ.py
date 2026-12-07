TXT_MENU2_TITLE_40 = "E-mail příjemce"
TXT_MENU2_TITLE_41 = "nenastaven"
TXT_MENU2_TITLE_42 = "Nastavit nebo zrušit e-mail příjemce"
TXT_MENU2_TITLE_43 = "Zadejte e-mail příjemce"
TXT_MENU2_TITLE_44 = "Aktuální adresa: {mail}\nPrázdným vstupem adresu zrušíte."
TXT_MENU2_TITLE_45 = "E-mailová adresa není platná."
TXT_MENU2_TITLE_46 = "E-mail příjemce byl uložen."
TXT_MENU2_TITLE_47 = "E-mail příjemce byl zrušen."
TXT_MENU2_TITLE_48 = "Login shell"
TXT_MENU2_TITLE_49 = "neznámý"
TXT_MENU2_TITLE_50 = "Přepnout login shell na Bash"
TXT_MENU2_TITLE_51 = "Změnit login shell uživatele {user} z {shell} na /bin/bash?"
TXT_MENU2_TITLE_52 = "Měním login shell uživatele {user}..."
TXT_MENU2_TITLE_53 = "Login shell uživatele {user} byl změněn na /bin/bash."
TXT_MENU2_TITLE_54 = "Změna login shellu selhala: {error}"
TXT_MENU2_TITLE_55 = "Bash login shell je aktivní"
TXT_MENU3_TITLE_03 = "Odeslat klíč mailem"
TXT_MENU3_TITLE_04 = "Uživatel nemá nastaveného e-mail příjemce."
TXT_MENU3_TITLE_05 = "Generuji balíček SSH klíče..."
TXT_MENU3_TITLE_06 = "SSH klíč byl úspěšně odeslán."

TXT_SSH_MAIL_INVALID_RECIPIENT = "E-mail příjemce není platný."
TXT_SSH_MAIL_KEY_READ_FAILED = "Klíč se nepodařilo načíst: {error}"
TXT_SSH_MAIL_ZIP_FAILED = "ZIP přílohu s klíčem se nepodařilo vytvořit: {error}"
TXT_SSH_MAIL_SUBJECT = "SSH přístup k terminálu uživatele {username}: {key_name}"
TXT_SSH_MAIL_SUBJECT_PUBLIC_PRIVATE = " (veřejný + soukromý)"
TXT_SSH_MAIL_SUBJECT_PUBLIC = " (pouze veřejný)"
TXT_SSH_MAIL_EXPORT_FOR = "SSH přístup k terminálu a přenosu souborů - klíč '{key_name}', uživatel: {username}"
TXT_SSH_MAIL_ACCESS_PURPOSE = "Tento běžný systémový účet umožňuje interaktivní přihlášení do terminálu přes SSH a může sloužit také pro SCP/SFTP přenos souborů. Nejde o omezený SFTP účet."
TXT_SSH_MAIL_RECIPIENT = "Příjemce: {recipient}"
TXT_SSH_MAIL_ARCHIVE_ATTACHED = "Klíče a návod jsou přiloženy v archivu: {filename}"
TXT_SSH_MAIL_PRIVATE_WARNING = "Přiložený archiv obsahuje soukromý klíč. Chraňte jej a neposílejte jej dál nechráněným kanálem."
TXT_SSH_MAIL_NO_PRIVATE_KEY = "U této položky není uložen soukromý klíč; archiv obsahuje pouze veřejný klíč."
TXT_SSH_MAIL_README_PRIVATE_LINE = "- {private_filename}: soukromý klíč; chraňte jej a nikdy jej nezveřejňujte."
TXT_SSH_MAIL_README_NO_PRIVATE_LINE = "- U této položky není uložen soukromý klíč."
TXT_SSH_MAIL_PRIVATE_PROTECTION = "4. V Linuxu soukromý klíč chraňte příkazem: chmod 600 <soubor-soukromého-klíče>"
TXT_SSH_MAIL_CLIENT_INSTRUCTIONS = """Terminál / správa zařízení:
1. Klíč použijte pro běžné SSH přihlášení, například: ssh -i {private_usage} <uživatel>@<server>.
2. Stejný systémový účet lze použít také pro SCP/SFTP přenos souborů.

Total Commander - plugin Secure FTP/SFTP:
1. V nastavení připojení nastavte Private key file na {private_usage}.
2. Public key file nastavte na odpovídající veřejný klíč {public_filename}. Plugin vyžaduje oba soubory.
3. Pole Password ponechte prázdné.

WinSCP:
1. Otevřete Upřesnit -> SSH -> Autorizace.
2. Do pole Soubor se soukromým klíčem vyberte {private_usage}, tedy soubor bez přípony .pub.
3. Pokud WinSCP nabídne převod do vlastního formátu PuTTY/PPK, převod potvrďte a použijte vytvořený klíč.
4. Pole hesla ponechte prázdné.
"""
TXT_SSH_MAIL_CLIENT_INSTRUCTIONS_PUBLIC_ONLY = """Tento archiv neobsahuje soukromý klíč a nelze jej samostatně použít k přihlášení. Veřejný klíč je určen k vložení do authorized_keys běžného SSH účtu s terminálovým přístupem nebo ke kontrole konfigurace.
"""
TXT_SSH_MAIL_README = """Balíček SSH přístupu k terminálu

Systémový uživatel: {username}
Klíč v SSH Manageru: {key_name}

Účel přístupu:
{access_purpose}

Soubory:
- {public_filename}: veřejný klíč; tento soubor lze předat správci serveru.
{private_line}

Obecné pokyny:
1. Rozbalte tento ZIP archiv.
2. Adresa serveru a případný nestandardní port se předávají samostatně. Výchozí port SSH je 22.
3. Heslo ponechte prázdné, pokud nebylo předáno samostatně.
{private_protection}

{client_instructions}
{generated_by}
"""
TXT_SSH_MAIL_GENERATED_BY = "Vygenerováno pomocí SSH Manager - SysApp v{version}."


TXT_ADMIN_MENU = "Administrátorské účty / SSH zabezpečení"
TXT_ADMIN_TITLE = "Zabezpečení administrátorského SSH"
TXT_ADMIN_COUNT = "Administrátorské účty"
TXT_ADMIN_NOTE = "Režim"
TXT_ADMIN_READ_ONLY = "read-only audit efektivního stavu"
TXT_ADMIN_ACCOUNTS = "Administrátorské účty"
TXT_ADMIN_EFFECTIVE_TITLE = "Efektivní sshd autentizace (zdroj localhost)"
TXT_ADMIN_YES = "ano"
TXT_ADMIN_NO = "ne"
TXT_ADMIN_UNKNOWN = "neznámý"
TXT_ADMIN_UID0 = "UID 0"
TXT_ADMIN_SUDO = "sudo"
TXT_ADMIN_ADMIN = "admin"
TXT_ADMIN_PASSWORD_SET = "nastaveno"
TXT_ADMIN_PASSWORD_LOCKED = "zamčeno"
TXT_ADMIN_PASSWORD_EMPTY = "prázdné"
TXT_ADMIN_TOTP_NOT_INSTALLED = "nenainstalováno"
TXT_ADMIN_TOTP_NO_SECRET = "bez user secretu"
TXT_ADMIN_TOTP_UNSAFE_SECRET = "nebezpečná práva secretu"
TXT_ADMIN_TOTP_NOT_ENABLED = "nakonfigurováno, PAM SSH neaktivní"
TXT_ADMIN_TOTP_READY = "nakonfigurováno"
TXT_ADMIN_SUMMARY = "{role}, klíče={keys}, heslo={password}, TOTP={totp}"
TXT_ROOT_PROTECTED = "Root safety: destruktivní user/sudo/dialout operace jsou zde vypnuté"
TXT_ROOT_SSH_POLICY = "SSH politika roota se spravuje v Administrátorském SSH zabezpečení"


TXT_NETLIST_MENU = "Sdílené seznamy IP/CIDR"
TXT_NETLIST_TITLE = "Sdílené síťové seznamy"
TXT_NETLIST_COUNT = "Seznamy"
TXT_NETLIST_STATUS = "Stav"
TXT_NETLIST_OK = "OK"
TXT_NETLIST_LISTS = "Pojmenované seznamy"
TXT_NETLIST_ADD = "Přidat síťový seznam"
TXT_NETLIST_ID = "ID seznamu (např. work, home, vpn)"
TXT_NETLIST_VALUES = "IPv4/IPv6 adresy nebo CIDR oddělené čárkou"
TXT_NETLIST_VALUES_NOTE = "Samostatná adresa se normalizuje na /32 nebo /128."
TXT_NETLIST_EMPTY = "Síťový seznam musí obsahovat alespoň jednu adresu/CIDR."
TXT_NETLIST_EXISTS = "Síťový seznam již existuje: {name}"
TXT_NETLIST_MISSING = "Síťový seznam už neexistuje: {name}"
TXT_NETLIST_SAVED = "Síťový seznam uložen: {name}"
TXT_NETLIST_DELETED = "Síťový seznam smazán: {name}"
TXT_NETLIST_CURRENT = "{name}: {values}"
TXT_NETLIST_EDIT_NOTE = "Zadejte kompletní nový seznam. Prázdný vstup tento pojmenovaný seznam smaže."
TXT_NETLIST_DELETE_CONFIRM = "Smazat sdílený síťový seznam {name}?"

TXT_ROOT_MENU = "Root SSH zdrojová politika (chráněná)"
TXT_ROOT_TITLE = "Omezení zdrojů root SSH"
TXT_ROOT_DESIRED = "Požadovaná politika zapnuta"
TXT_ROOT_LIST_REFS = "Pojmenované zdrojové seznamy"
TXT_ROOT_DIRECT = "Přímé zdroje"
TXT_ROOT_RESOLVED = "Výsledný allowlist"
TXT_ROOT_LIVE = "Efektivní živý stav"
TXT_ROOT_STATUS = "Konfigurace"
TXT_ROOT_LIVE_NOT_MANAGED = "zatím nespravováno"
TXT_ROOT_LIVE_CONFIG_MISMATCH = "managed soubor existuje, ale desired politika je vypnuta"
TXT_ROOT_LIVE_OK = "efektivní a ověřeno"
TXT_ROOT_LIVE_ERROR = "není efektivní: {error}"
TXT_ROOT_CONFIG_SECTION = "Požadovaná konfigurace"
TXT_ROOT_RUNTIME_SECTION = "Chráněný runtime"
TXT_ROOT_EDIT_LIST_REFS = "Vybrat pojmenované IP/CIDR seznamy"
TXT_ROOT_EDIT_DIRECT = "Nastavit další přímé IP/CIDR zdroje"
TXT_ROOT_ENABLE_DESIRED = "Zapnout požadované omezení roota"
TXT_ROOT_ENABLE_CONFIRM = "Zapnout požadované omezení zdrojů root SSH? Živý sshd se změní až chráněným Apply."
TXT_ROOT_AVAILABLE_LISTS = "Dostupné pojmenované seznamy: {lists}"
TXT_ROOT_LIST_REFS_INPUT = "ID seznamů oddělená čárkou"
TXT_ROOT_LIST_REFS_NOTE = "Aktuální reference: {current}"
TXT_ROOT_DIRECT_INPUT = "Přímé IP/CIDR zdroje oddělené čárkou"
TXT_ROOT_DIRECT_NOTE = "Aktuální přímé zdroje: {current}"
TXT_ROOT_POLICY_SAVED = "Požadovaná root SSH politika uložena. Živý sshd se změní až přes Apply."
TXT_ROOT_PREVIEW = "Náhled spravované sshd konfigurace"
TXT_ROOT_FALLBACK = "Záložní SSH sudo administrátoři: {users}"
TXT_ROOT_CURRENT_VALID = "Aktuální živý sshd už odpovídá požadované politice."
TXT_ROOT_PREVIEW_ERROR = "Kontrola aktuálního/živého stavu: {error}"
TXT_ROOT_APPLY = "Aplikovat root SSH politiku (chráněně)"
TXT_ROOT_NOT_ENABLED = "Nejprve zapněte a nakonfigurujte požadovanou root politiku."
TXT_ROOT_APPLY_SUMMARY = "Root bude key-only z: {sources}\nZáložní sudo administrátoři: {fallback}"
TXT_ROOT_APPLY_CONFIRM = "Aplikovat toto omezení root SSH? Před změnou sshd se aktivuje časovaný rollback."
TXT_ROOT_ACK = "sshd reloadnut. Otevřete NOVÉ PŘÍMÉ SSH připojení jako root z povoleného zdroje a spusťte:\n\n    sys_apps ssh-ack {token}\n\nRollback zůstává aktivní {seconds} s."
TXT_ROOT_ACK_WAIT = "Čekám na potvrzení přímého roota z nového SSH transportu: {seconds} s"
TXT_ROOT_ACK_RECEIVED = "Nová přímá root SSH session potvrzena."
TXT_ROOT_ACK_TIMEOUT = "Čas pro potvrzení vypršel; obnovuji předchozí stav sshd."
TXT_ROOT_APPLIED = "Omezení root SSH aplikováno a ověřeno."
TXT_ROOT_NO_CHANGE = "Omezení root SSH už je efektivní; reload nebyl potřeba."
TXT_ROOT_ROLLED_BACK = "Změna root SSH byla vrácena. Záloha: {backup}"


TXT_TOTP_MENU = "Google Authenticator / TOTP"
TXT_TOTP_TITLE = "Dvoufaktorové ověření SSH"
TXT_TOTP_USER = "Uživatel"
TXT_TOTP_PACKAGE = "libpam-google-authenticator"
TXT_TOTP_PAM_MODULE = "PAM modul"
TXT_TOTP_PAM_SSH = "PAM integrace SSH"
TXT_TOTP_SECRET = "TOTP secret uživatele"
TXT_TOTP_SECRET_SAFE = "Vlastník/práva secretu"
TXT_TOTP_ACTIVE = "TOTP vyžadováno pro SSH"
TXT_TOTP_ACTIONS = "TOTP akce"
TXT_TOTP_INSTALL = "Nainstalovat podporu Google Authenticator PAM"
TXT_TOTP_INSTALL_CONFIRM = "Nainstalovat libpam-google-authenticator? Samotná instalace nezmění SSH autentizaci žádného uživatele."
TXT_TOTP_INSTALLING = "Instaluji libpam-google-authenticator..."
TXT_TOTP_INSTALLED = "Podpora Google Authenticator PAM nainstalována."
TXT_TOTP_INITIALIZE = "Inicializovat/regenerovat TOTP secret tohoto uživatele"
TXT_TOTP_INIT_CONFIRM = "Spustit interaktivní Google Authenticator setup pro {user}? Existující secret může být nahrazen."
TXT_TOTP_INIT_HINT = "Dokončete dotazy google-authenticator. SysApps secret neloguje ani nevypisuje."
TXT_TOTP_INIT_DONE = "Nastavení TOTP secretu dokončeno."
TXT_TOTP_ENABLE = "Zapnout SSH klíč + TOTP (chráněně)"
TXT_TOTP_ENABLE_ADMIN_ONLY = "Chráněná aktivace TOTP je zatím dostupná jen pro sudo administrátory"
TXT_TOTP_ENABLE_CONFIRM = "Vyžadovat SSH klíč + TOTP pro {user}? Před změnou PAM/sshd se aktivuje časovaný rollback."
TXT_TOTP_DISABLE = "Vypnout požadavek TOTP pro tohoto uživatele"
TXT_TOTP_DISABLE_CONFIRM = "Vypnout TOTP požadavek pro SSH uživatele {user}? Sdílená TOTP infrastruktura zůstane nainstalovaná."
TXT_TOTP_ENABLED = "Požadavek SSH klíč + TOTP zapnut a ověřen."
TXT_TOTP_ALREADY_ENABLED = "Požadavek SSH klíč + TOTP už je efektivní."
TXT_TOTP_DISABLED = "TOTP požadavek pro tohoto uživatele vypnut."
TXT_TOTP_ALREADY_DISABLED = "TOTP požadavek už byl vypnutý."
TXT_TOTP_ROLLED_BACK = "Aktivace TOTP byla vrácena. Záloha: {backup}"
TXT_TOTP_ROOT_NOTE = "Aktivace TOTP pro root je záměrně nedostupná, dokud nebude integrována přímo do chráněné root source-policy."
TXT_TOTP_ACK = "SSH/PAM změněno. Otevřete NOVÉ SSH připojení jako {user}, projděte klíč + TOTP loginem a pak spusťte přes sudo:\n\n    sudo sys_apps ssh-ack {token}\n\nRollback zůstává aktivní {seconds} s."
TXT_TOTP_ACK_WAIT = "Čekám na potvrzení loginu klíč + TOTP: {seconds} s"
TXT_TOTP_ACK_RECEIVED = "Nová SSH session s klíčem + TOTP potvrzena."
TXT_TOTP_ACK_TIMEOUT = "Čas pro potvrzení vypršel; obnovuji předchozí stav PAM/sshd."

TXT_ADMIN_FILTER = "Filtr"
TXT_ADMIN_FILTER_NONE = "žádný"
TXT_ADMIN_NO_ROWS = "Aktuálnímu filtru neodpovídá žádný administrátorský účet."
TXT_ADMIN_SET_FILTER = "Nastavit filtr auditu"
TXT_ADMIN_FILTER_PROMPT = "Filtrovat administrátorský audit (část textu; prázdné = vše)"
TXT_ADMIN_FILTER_NOTE = "Hledá v user, role, Pwd/TOTP stavu, efektivním AUTH, Risk a důvodu rizika."
TXT_ADMIN_PAGE = "Stránka"
TXT_ADMIN_NAV = "Navigace"
TXT_ADMIN_LEGEND_PWD = "PWD"
TXT_ADMIN_LEGEND_PWD_VALUE = "LOCK=Unix heslo zamčené (SSH klíč může dál fungovat), SET=heslo nastavené, NONE=bez hesla, N/A=neznámé"
TXT_ADMIN_LEGEND_TOTP = "TOTP"
TXT_ADMIN_LEGEND_TOTP_VALUE = "OFF=modul není, NONE=bez secretu, PAMOFF=SSH PAM není aktivní, READY=připraveno ale nevyžadováno, ON=pro účet vyžadováno"
TXT_ADMIN_LEGEND_AUTH = "AUTH"
TXT_ADMIN_LEGEND_AUTH_VALUE = "K=PubKey, P=Password, I=KeyboardInteractive, M=AuthenticationMethods, R=PermitRootLogin"
TXT_ADMIN_LEGEND_RISK = "Risk"
TXT_ADMIN_LEGEND_RISK_VALUE = "CRIT=přímá díra/riziko odříznutí, WARN=slabší admin cesta, OK=v tomto probe bez zjevného problému, UNK=neověřeno"
TXT_ADMIN_PROBE = "Efektivní sshd probe"

TXT_USER_PWD_STATE = "Unix heslo"
TXT_USER_PWD_LOCK = "LOCK"
TXT_USER_PWD_SET = "SET"
TXT_USER_PWD_NONE = "NONE"
TXT_USER_PWD_NA = "N/A"
TXT_USER_PWD_LOCK_ACTION = "Zamknout Unix heslo (SSH klíče zůstanou funkční)"
TXT_USER_PWD_UNLOCK = "Odemknout Unix heslo"
TXT_USER_PWD_LOCK_NO_KEY = "Zamknout Unix heslo (nedostupné: uživatel nemá aktivní SSH klíč)"
TXT_USER_PWD_NO_HASH = "Unix heslo: NONE; nové vytvoří volba Změnit heslo"
TXT_USER_PWD_LOCK_CONFIRM = "Zamknout Unix heslo uživatele {user}? SSH klíče zůstanou funkční; přihlášení Unix/PAM heslem přestane fungovat."
TXT_USER_PWD_UNLOCK_CONFIRM = "Odemknout Unix heslo uživatele {user}? Heslo se tím může znovu použít všude, kde jej dovoluje PAM/sshd politika."
TXT_USER_PWD_LOCKED = "Unix heslo uživatele {user} zamčeno."
TXT_USER_PWD_UNLOCKED = "Unix heslo uživatele {user} odemčeno."

TXT_USER_PWD_ROOT_FALLBACK = "Root heslo nelze zamknout, dokud neexistuje non-root sudo administrátor s aktivním SSH klíčem."\n