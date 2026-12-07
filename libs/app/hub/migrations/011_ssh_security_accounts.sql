-- SysApps Hub migration 011: effective SSH administrator security inventory.
-- Contains audit metadata only; never key material, password hashes, TOTP secrets or allowlist addresses.
-- statement
CREATE TABLE IF NOT EXISTS `{{PREFIX}}ssh_security_accounts` (
    `host_id` BIGINT UNSIGNED NOT NULL,
    `username` VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    `role` VARCHAR(8) NOT NULL,
    `authorized_keys` SMALLINT UNSIGNED NOT NULL DEFAULT 0,
    `password_state` VARCHAR(8) NOT NULL DEFAULT 'N/A',
    `totp_state` VARCHAR(8) NOT NULL DEFAULT 'OFF',
    `pubkey_auth` VARCHAR(8) NOT NULL DEFAULT 'unknown',
    `password_auth` VARCHAR(8) NOT NULL DEFAULT 'unknown',
    `kbd_interactive_auth` VARCHAR(8) NOT NULL DEFAULT 'unknown',
    `authentication_methods` VARCHAR(128) NOT NULL DEFAULT '',
    `permit_root_login` VARCHAR(32) NOT NULL DEFAULT '',
    `sudo_nopasswd` TINYINT(1) NOT NULL DEFAULT 0,
    `risk` VARCHAR(8) NOT NULL DEFAULT 'UNK',
    `risk_reason` VARCHAR(255) NOT NULL DEFAULT '',
    `last_seen_at` DATETIME(6) NOT NULL,
    PRIMARY KEY (`host_id`, `username`),
    KEY `idx_ssh_security_risk` (`risk`),
    CONSTRAINT `fk_ssh_security_account_host`
        FOREIGN KEY (`host_id`) REFERENCES `{{PREFIX}}hosts` (`id`)
        ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
