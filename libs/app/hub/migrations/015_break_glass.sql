-- SysApps Hub migration 015: immutable break-glass grants and materialized host targets.
-- The central grant stores only a PUBLIC SSH key; private key material is never accepted/stored.
-- Group/all scope is resolved to break_glass_grant_targets once at issuance time.
-- statement
CREATE TABLE IF NOT EXISTS `{{PREFIX}}break_glass_grants` (
    `grant_id` CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    `username` VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    `scope_kind` VARCHAR(8) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    `scope_ref` VARCHAR(128) NOT NULL DEFAULT '',
    `public_key` TEXT NOT NULL,
    `key_fingerprint` VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    `source_cidrs_json` TEXT NOT NULL,
    `requested_by` VARCHAR(128) NOT NULL,
    `reason` VARCHAR(1024) NOT NULL,
    `created_at` DATETIME(6) NOT NULL,
    `expires_at` DATETIME(6) NOT NULL,
    `target_snapshot_sha256` CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    `target_count` INT UNSIGNED NOT NULL,
    `revoked_at` DATETIME(6) NULL,
    `revoked_by` VARCHAR(128) NOT NULL DEFAULT '',
    PRIMARY KEY (`grant_id`),
    UNIQUE KEY `uq_break_glass_grant_username` (`username`),
    KEY `idx_break_glass_grant_expiry` (`expires_at`, `revoked_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
-- statement
CREATE TABLE IF NOT EXISTS `{{PREFIX}}break_glass_grant_targets` (
    `grant_id` CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    `host_id` BIGINT UNSIGNED NULL,
    `machine_id` VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    `delivered_at` DATETIME(6) NULL,
    `reported_status` VARCHAR(24) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
    `applied_at` DATETIME(6) NULL,
    `completed_at` DATETIME(6) NULL,
    `last_error` VARCHAR(128) NOT NULL DEFAULT '',
    `reported_at` DATETIME(6) NULL,
    PRIMARY KEY (`grant_id`, `machine_id`),
    KEY `idx_break_glass_target_machine` (`machine_id`, `reported_status`),
    KEY `idx_break_glass_target_host` (`host_id`),
    CONSTRAINT `fk_break_glass_target_grant`
        FOREIGN KEY (`grant_id`) REFERENCES `{{PREFIX}}break_glass_grants` (`grant_id`)
        ON DELETE CASCADE,
    CONSTRAINT `fk_break_glass_target_host`
        FOREIGN KEY (`host_id`) REFERENCES `{{PREFIX}}hosts` (`id`)
        ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
