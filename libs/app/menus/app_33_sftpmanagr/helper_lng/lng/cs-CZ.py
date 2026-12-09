TXT_SFTP_HLP_LOAD_CONFIG_FAILED = "Nepodařilo se načíst konfiguraci: {error}"
TXT_SFTP_HLP_INVALID_ADMIN_MAIL = "Neplatná e-mailová adresa administrátora."
TXT_SFTP_HLP_USER_NOT_FOUND = "Uživatel nebyl nalezen."
TXT_SFTP_HLP_INVALID_USER_MAIL = "Neplatná e-mailová adresa uživatele."
TXT_SFTP_HLP_ADMIN_MAIL_NOT_CONFIGURED = "E-mail administrátora není nastaven."
TXT_SFTP_HLP_USER_MAIL_INVALID = "E-mail nastavený uživateli '{username}' je neplatný."
TXT_SFTP_HLP_KEY_PARSE_FAILED = "Klíč se nepodařilo zpracovat: {error}"
TXT_SFTP_HLP_MAIL_GENERATING = "Generuji balíček omezeného SFTP klíče..."
TXT_SFTP_HLP_MAIL_SUBJECT = "Omezený SFTP přístup pro přenos souborů - uživatel: {username}"
TXT_SFTP_HLP_MAIL_SUBJECT_PUBLIC_PRIVATE = " (veřejný + soukromý)"
TXT_SFTP_HLP_MAIL_SUBJECT_PUBLIC = " (veřejný)"
TXT_SFTP_HLP_MAIL_EXPORT_FOR = "Omezený SFTP přístup pouze pro přenos souborů - uživatel: {username}"
TXT_SFTP_HLP_MAIL_ACCESS_PURPOSE = "Tento účet je určen výhradně pro přenos souborů přes SFTP. Je oddělený od běžného SSH účtu a neumožňuje interaktivní shell ani přihlášení do terminálu."
TXT_SFTP_HLP_MAIL_RECIPIENTS = "Příjemci: {recipients}"
TXT_SFTP_HLP_MAIL_CONNECTION_TITLE = "Připojení:"
TXT_SFTP_HLP_MAIL_CONNECTION_HOSTNAME = "Hostname: {value}"
TXT_SFTP_HLP_MAIL_CONNECTION_PUBLIC_IP = "Veřejná IPv4: {value}"
TXT_SFTP_HLP_MAIL_CONNECTION_TUN_IP = "VPN/TUN IPv4: {value}"
TXT_SFTP_HLP_MAIL_CONNECTION_PORT = "Port: {value}"
TXT_SFTP_HLP_MAIL_CONNECTION_NOT_AVAILABLE = "není dostupná"
TXT_SFTP_HLP_MAIL_CONNECTION_PORT_UNKNOWN = "nezjištěn (výchozí OpenSSH je 22)"
TXT_SFTP_HLP_MAIL_PUBLIC_KEY = "Veřejný klíč:"
TXT_SFTP_HLP_MAIL_PRIVATE_KEY = "Soukromý klíč:"
TXT_SFTP_HLP_MAIL_PRIVATE_WARNING = "Přiložený archiv obsahuje soukromý klíč. Přenášejte a ukládejte jej bezpečně."
TXT_SFTP_HLP_MAIL_NO_PRIVATE_KEY = "U této položky není uložen soukromý klíč; archiv obsahuje pouze veřejný klíč."
TXT_SFTP_HLP_MAIL_ARCHIVE_ATTACHED = "Soubory klíče a návod jsou přiloženy v archivu: {filename}"
TXT_SFTP_HLP_MAIL_README_PRIVATE_LINE = "- {private_filename}: soukromý klíč; chraňte jej a nikdy jej nezveřejňujte."
TXT_SFTP_HLP_MAIL_README_NO_PRIVATE_LINE = "- U této položky není uložen soukromý klíč."
TXT_SFTP_HLP_MAIL_README_PRIVATE_NOT_AVAILABLE = "není součástí tohoto archivu"
TXT_SFTP_HLP_MAIL_README = """Balíček klíče pro omezený SFTP přístup uživatele: {username}

Účel přístupu:
{access_purpose}

{connection_info}

Soubory:
- {public_filename}: veřejný klíč; tento soubor lze předat správci serveru.
{private_line}

Obecné pokyny:
1. Rozbalte tento ZIP archiv.
2. Pro připojení použijte primárně Hostname uvedený výše; veřejná IPv4 je záložní/diagnostický údaj a VPN/TUN IPv4 je určena pro připojení přes odpovídající VPN.
3. Heslo ponechte prázdné, pokud nebylo předáno samostatně.
4. V Linuxu soukromý klíč chraňte příkazem: chmod 600 <soubor-soukromého-klíče>

Total Commander - plugin Secure FTP/SFTP:
1. V nastavení připojení nastavte Private key file na {private_usage}.
2. Public key file nastavte na odpovídající veřejný klíč {public_filename}. Plugin vyžaduje oba soubory.
3. Pole Password ponechte prázdné.

WinSCP:
1. Otevřete Upřesnit -> SSH -> Autorizace.
2. Do pole Soubor se soukromým klíčem vyberte {private_usage}, tedy soubor bez přípony .pub.
3. Pokud WinSCP nabídne převod do vlastního formátu PuTTY/PPK, převod potvrďte a použijte vytvořený klíč.
4. Pole hesla ponechte prázdné.
5. Tento účet používá serverový Samba/SFTP sandbox. Oprávnění souborů řídí server a změna práv z klienta nemá účinek. Případné upozornění WinSCP, že nelze nastavit práva, je očekávané a lze je v klientovi vypnout.

{generated_by}
"""
TXT_SFTP_HLP_MAIL_ZIP_FAILED = "ZIP přílohu s klíčem se nepodařilo vytvořit: {error}"
TXT_SFTP_HLP_MAIL_GENERATED_BY = "Vygenerováno pomocí SFTP Manager - SysApp v{version}."
TXT_SFTP_HLP_WITH_PRIVATE_KEY = "(se soukromým klíčem)"
TXT_SFTP_HLP_BASE64_DECODE_FAILED = "Klíč ve formátu base64 se nepodařilo dekódovat"
TXT_SFTP_HLP_INVALID_PUBLIC_FORMAT = "Neplatný formát veřejného klíče: očekáváno '<typ> <base64> [komentář]'"
TXT_SFTP_HLP_INVALID_PUBLIC_BASE64 = "Neplatný veřejný klíč: poškozená data base64"
TXT_SFTP_HLP_KEY_TYPE_MISMATCH = "Typ klíče nesouhlasí: deklarováno '{declared}', načteno '{parsed}'"
TXT_SFTP_HLP_PUBLIC_ROUNDTRIP_FAILED = "Neplatný veřejný SSH klíč: data po zpracování nesouhlasí se vstupem"
TXT_SFTP_HLP_UNSUPPORTED_KEY_TYPE = "Nepodporovaný typ veřejného SSH klíče: {key_type}"
TXT_SFTP_HLP_INVALID_PUBLIC_KEY = "Neplatný veřejný SSH klíč: {error}"
TXT_SFTP_HLP_PARAMIKO_MISSING = "Není nainstalována knihovna Paramiko: {error}"
TXT_SFTP_HLP_PRIVATE_DECODE_FAILED = "Soukromou část klíče se nepodařilo dekódovat"
TXT_SFTP_HLP_PRIVATE_ENCRYPTED = "Soukromý klíč je šifrovaný a vyžaduje heslo"
TXT_SFTP_HLP_PRIVATE_TYPE_MISMATCH = "Typ soukromého klíče nesouhlasí s veřejným klíčem"
TXT_SFTP_HLP_PRIVATE_KEY_MISMATCH = "Soukromý klíč neodpovídá zadanému veřejnému klíči"
TXT_SFTP_HLP_EXTRACT_PUBLIC_FAILED = "Ze soukromého klíče se nepodařilo získat veřejný klíč"
TXT_SFTP_HLP_INVALID_PRIVATE_KEY = "Neplatný soukromý klíč: {error}"
TXT_SFTP_HLP_KEY_ALREADY_EXISTS = "Uživatel již tento klíč má"
TXT_SFTP_HLP_KEY_GENERATE_FAILED = "Nepodařilo se vygenerovat pár SSH klíčů: {error}"
TXT_SFTP_HLP_KEY_GENERATE_EXCEPTION = "Při generování SSH klíčů nastala chyba: {error}"
TXT_SFTP_HLP_KEY_PAIR_GENERATION_FAILED = "Generování páru klíčů selhalo: {error}"
TXT_SFTP_HLP_ADD_GENERATED_KEY_FAILED = "Vygenerovaný veřejný klíč se nepodařilo přidat uživateli: {error}"
TXT_SFTP_HLP_KEY_VALIDATION_FAILED = "Validace klíče selhala: {error}"
TXT_SFTP_HLP_KEY_PROCESSING_EXCEPTION = "Při zpracování klíče nastala chyba: {error}"
TXT_SFTP_HLP_NO_CONFIG = "Nebyla předána konfigurace k aplikování."
TXT_SFTP_HLP_CONFIG_VALIDATION_FAILED = "Validace konfigurace selhala: {error}"
TXT_SFTP_HLP_SAVE_CONFIG_FAILED = "Konfiguraci se nepodařilo uložit: {error}"
TXT_SFTP_HLP_CONFIG_PATH_FAILED = "Nelze určit cestu ke vstupnímu JSON souboru: {path}"
TXT_SFTP_HLP_CIFS_MISSING = "CIFS nástroje nejsou nainstalovány. Před aplikováním SFTP mountpointů přes Sambu nainstalujte balík 'cifs-utils'."
TXT_SFTP_HLP_NO_USERS_PROCESSED = "Nebyl vytvořen ani aktualizován žádný SFTP uživatel. Příčinu najdete v logu SFTP Manageru."
TXT_SFTP_HLP_NO_USERS_PROCESSED_DETAIL = "Nebyl vytvořen ani aktualizován žádný SFTP uživatel. Poslední chyba: {error}"
TXT_SFTP_HLP_USERS_PARTIAL_DETAIL = "Bylo zpracováno pouze {created} z {expected} SFTP uživatelů. Poslední chyba: {error}"
TXT_SFTP_HLP_USERS_PARTIAL = "Bylo vytvořeno nebo aktualizováno pouze {created} z {expected} SFTP uživatelů."
TXT_SFTP_HLP_UNINSTALL_UNWANTED_FAILED = "Nepodařilo se odinstalovat jednoho nebo více SFTP uživatelů, kteří již nejsou v konfiguraci."
TXT_SFTP_HLP_SAMBA_TRANSACTION_FAILED = "Nepodařilo se dokončit změny Samba/CIFS mountpointů."
TXT_SFTP_HLP_SAMBA_TRANSACTION_FAILED_DETAIL = "Nepodařilo se dokončit změny Samba/CIFS mountpointů. Důvod: {error}"
TXT_SFTP_HLP_SAMBA_TRANSACTION_RECOVERY_FAILED_DETAIL = "Nepodařilo se dokončit změny Samba/CIFS mountpointů. Důvod: {error}. Následná obnova dostupnosti také selhala: {recovery_error}"
TXT_SFTP_HLP_CIFS_FINAL_INVARIANT_FAILED = "SFTP Apply nelze bezpečně dokončit, protože závěrečná kontrola dostupnosti všech spravovaných CIFS selhala: {error}"
TXT_SFTP_HLP_SAMBA_TARGET_NOT_EMPTY = "Spravovaný SFTP mountpoint '{path}' obsahuje při odpojeném mountu lokální data. Apply byl zastaven, aby tato data nebyla znovu skryta pod mountem. Runtime struktura SFTP uživatele je nekonzistentní; doporučená oprava je odinstalovat aktivní SFTP uživatele ('u') a znovu je nainstalovat podle uložené konfigurace ('a'). Automatická záloha před odstraněním zachová neočekávaná lokální data."
TXT_SFTP_HLP_SSHD_RESTART_FAILED = "Po aplikování SFTP konfigurace se nepodařilo restartovat sshd."
TXT_SFTP_HLP_APPLY_FAILED = "Konfiguraci se nepodařilo aplikovat pomocí sftpmanager.py: {error}"
TXT_SFTP_HLP_UNINSTALL_USERS_FAILED = "Uživatele se nepodařilo odinstalovat pomocí sftpmanager.py"
TXT_SFTP_HLP_UNINSTALL_USERS_EXCEPTION = "Při odinstalování SFTP uživatelů nastala chyba: {error}"
