-- SysApps Hub migration 012: generic per-host local decision about a desired policy.
-- A remote desired-state never activates itself. This table records only the
-- target host operator's latest decision for a specific policy key.
-- statement
CREATE TABLE IF NOT EXISTS `{{PREFIX}}policy_host_decisions` (
    `policy_key` VARCHAR(64) NOT NULL,
    `host_id` BIGINT UNSIGNED NOT NULL,
    `policy_hash` CHAR(64) NOT NULL,
    `policy_revision` BIGINT UNSIGNED NOT NULL DEFAULT 0,
    `status` VARCHAR(16) NOT NULL,
    `reason` VARCHAR(512) NOT NULL DEFAULT '',
    `decided_at` DATETIME(6) NOT NULL,
    `reported_at` DATETIME(6) NOT NULL,
    PRIMARY KEY (`policy_key`, `host_id`),
    KEY `idx_policy_decisions_state` (`policy_key`, `status`, `policy_revision`),
    CONSTRAINT `fk_policy_decisions_host`
        FOREIGN KEY (`host_id`) REFERENCES `{{PREFIX}}hosts` (`id`)
        ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
