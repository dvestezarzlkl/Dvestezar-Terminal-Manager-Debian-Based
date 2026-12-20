CREATE TABLE IF NOT EXISTS `{{PREFIX}}host_php_inventory` (
    `host_id` BIGINT UNSIGNED NOT NULL,
    `inventory` MEDIUMTEXT NOT NULL,
    `observed_at` DATETIME(6) NOT NULL,
    PRIMARY KEY (`host_id`),
    FOREIGN KEY (`host_id`) REFERENCES `{{PREFIX}}hosts` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
-- statement
CREATE TABLE IF NOT EXISTS `{{PREFIX}}php_extension_catalog` (
    `id` TINYINT UNSIGNED NOT NULL,
    `revision` BIGINT UNSIGNED NOT NULL,
    `catalog` MEDIUMTEXT NOT NULL,
    `updated_at` DATETIME(6) NOT NULL,
    `updated_by` VARCHAR(128) NOT NULL,
    PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
-- statement
INSERT IGNORE INTO `{{PREFIX}}php_extension_catalog` (id,revision,catalog,updated_at,updated_by)
VALUES (1,0,'{"format":1,"revision":0,"templates":[]}',UTC_TIMESTAMP(6),'schema-bootstrap')
