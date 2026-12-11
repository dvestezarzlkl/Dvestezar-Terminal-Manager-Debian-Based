-- SysApps Hub migration 014: revisioned managed user profiles and per-host ownership state.
-- Profile documents are portable identity.user Desired-State templates. They may contain
-- public SSH keys but never password hashes, private keys or TOTP secrets.
-- No table in this migration authorizes remote identity Apply.
-- statement
CREATE TABLE IF NOT EXISTS `{{PREFIX}}managed_user_profiles` (
    `profile_key` VARCHAR(63) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    `username` VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    `current_revision` BIGINT UNSIGNED NOT NULL DEFAULT 0,
    `created_at` DATETIME(6) NOT NULL,
    `created_by` VARCHAR(128) NOT NULL DEFAULT '',
    `updated_at` DATETIME(6) NOT NULL,
    `updated_by` VARCHAR(128) NOT NULL DEFAULT '',
    PRIMARY KEY (`profile_key`),
    KEY `idx_managed_user_profiles_username` (`username`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
-- statement
CREATE TABLE IF NOT EXISTS `{{PREFIX}}managed_user_profile_revisions` (
    `profile_key` VARCHAR(63) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    `revision` BIGINT UNSIGNED NOT NULL,
    `document_sha256` CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    `state_sha256` CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    `document_json` MEDIUMTEXT NOT NULL,
    `created_at` DATETIME(6) NOT NULL,
    `created_by` VARCHAR(128) NOT NULL DEFAULT '',
    PRIMARY KEY (`profile_key`, `revision`),
    UNIQUE KEY `uq_managed_user_profile_sha` (`profile_key`, `document_sha256`),
    KEY `idx_managed_user_profile_state_sha` (`profile_key`, `state_sha256`),
    CONSTRAINT `fk_managed_user_profile_revision_profile`
        FOREIGN KEY (`profile_key`) REFERENCES `{{PREFIX}}managed_user_profiles` (`profile_key`)
        ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
-- statement
CREATE TABLE IF NOT EXISTS `{{PREFIX}}managed_user_profile_hosts` (
    `host_id` BIGINT UNSIGNED NOT NULL,
    `username` VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    `ownership_mode` VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT 'LOCAL',
    `profile_key` VARCHAR(63) CHARACTER SET ascii COLLATE ascii_bin NULL,
    `desired_revision` BIGINT UNSIGNED NOT NULL DEFAULT 0,
    `observed_sha256` CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
    `cached_profile_key` VARCHAR(63) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
    `cached_revision` BIGINT UNSIGNED NOT NULL DEFAULT 0,
    `cached_sha256` CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
    `audit_error` VARCHAR(255) NOT NULL DEFAULT '',
    `last_applied_revision` BIGINT UNSIGNED NOT NULL DEFAULT 0,
    `sync_enabled` TINYINT(1) NOT NULL DEFAULT 0,
    `reported_at` DATETIME(6) NULL,
    `detached_at` DATETIME(6) NULL,
    PRIMARY KEY (`host_id`, `username`),
    KEY `idx_managed_user_profile_hosts_profile` (`profile_key`, `ownership_mode`),
    KEY `idx_managed_user_profile_hosts_mode` (`ownership_mode`, `sync_enabled`),
    CONSTRAINT `fk_managed_user_profile_host`
        FOREIGN KEY (`host_id`) REFERENCES `{{PREFIX}}hosts` (`id`)
        ON DELETE CASCADE,
    CONSTRAINT `fk_managed_user_profile_host_profile`
        FOREIGN KEY (`profile_key`) REFERENCES `{{PREFIX}}managed_user_profiles` (`profile_key`)
        ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
