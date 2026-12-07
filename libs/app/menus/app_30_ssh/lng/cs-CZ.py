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
