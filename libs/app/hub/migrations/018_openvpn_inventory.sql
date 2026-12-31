CREATE TABLE IF NOT EXISTS `{{PREFIX}}openvpn_servers` (
    `host_id` BIGINT UNSIGNED NOT NULL,
    `unit_name` VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    `running` TINYINT(1) NOT NULL,
    `network` VARCHAR(18) NULL,
    `network_v6` VARCHAR(43) NULL,
    `protocol` VARCHAR(16) NOT NULL,
    `port` SMALLINT UNSIGNED NOT NULL,
    `topology` VARCHAR(16) NULL,
    `status_state` VARCHAR(16) NOT NULL,
    `status_at` DATETIME(6) NULL,
    `ca_state` VARCHAR(24) NOT NULL,
    `ca_expires_at` DATETIME(6) NULL,
    `crl_state` VARCHAR(16) NOT NULL,
    `crl_expires_at` DATETIME(6) NULL,
    `observed_at` DATETIME(6) NOT NULL,
    PRIMARY KEY (`host_id`, `unit_name`),
    FOREIGN KEY (`host_id`) REFERENCES `{{PREFIX}}hosts` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin
-- statement
CREATE TABLE IF NOT EXISTS `{{PREFIX}}openvpn_clients` (
    `host_id` BIGINT UNSIGNED NOT NULL,
    `unit_name` VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    `common_name` VARCHAR(256) NOT NULL,
    `ccd_state` VARCHAR(16) NOT NULL,
    `fixed_ip` VARCHAR(15) NULL,
    `online` TINYINT(1) NULL,
    `vpn_ips` TEXT NOT NULL,
    PRIMARY KEY (`host_id`, `unit_name`, `common_name`),
    FOREIGN KEY (`host_id`, `unit_name`) REFERENCES `{{PREFIX}}openvpn_servers` (`host_id`, `unit_name`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin
-- statement
CREATE TABLE IF NOT EXISTS `{{PREFIX}}openvpn_certificates` (
    `host_id` BIGINT UNSIGNED NOT NULL,
    `unit_name` VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    `common_name` VARCHAR(256) NOT NULL,
    `serial` VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    `state` VARCHAR(12) NOT NULL,
    `expires_at` DATETIME(6) NOT NULL,
    `revoked_at` DATETIME(6) NULL,
    `in_crl` TINYINT(1) NULL,
    PRIMARY KEY (`host_id`, `unit_name`, `serial`),
    FOREIGN KEY (`host_id`, `unit_name`, `common_name`) REFERENCES `{{PREFIX}}openvpn_clients` (`host_id`, `unit_name`, `common_name`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin
