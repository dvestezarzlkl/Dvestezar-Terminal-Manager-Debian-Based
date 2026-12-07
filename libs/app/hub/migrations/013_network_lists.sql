-- SysApps Hub migration 013: centrally shared named IPv4/IPv6 CIDR lists.
-- Runtime consumers keep using the local /etc/jb_sys_apps/network_lists.json cache.
-- Hub synchronization changes desired/cache data only; SSH/UFW Apply stays explicit.
-- statement
CREATE TABLE IF NOT EXISTS `{{PREFIX}}network_lists_meta` (
    `id` TINYINT UNSIGNED NOT NULL,
    `revision` BIGINT UNSIGNED NOT NULL DEFAULT 0,
    `updated_at` DATETIME(6) NOT NULL,
    `updated_by` VARCHAR(128) NOT NULL DEFAULT '',
    PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
-- statement
INSERT IGNORE INTO `{{PREFIX}}network_lists_meta`
    (`id`, `revision`, `updated_at`, `updated_by`)
VALUES
    (1, 0, UTC_TIMESTAMP(6), 'schema-bootstrap')
-- statement
CREATE TABLE IF NOT EXISTS `{{PREFIX}}network_lists` (
    `list_name` VARCHAR(63) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    `position` SMALLINT UNSIGNED NOT NULL,
    `network` VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    `updated_at` DATETIME(6) NOT NULL,
    PRIMARY KEY (`list_name`, `position`),
    UNIQUE KEY `uq_network_lists_value` (`list_name`, `network`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
