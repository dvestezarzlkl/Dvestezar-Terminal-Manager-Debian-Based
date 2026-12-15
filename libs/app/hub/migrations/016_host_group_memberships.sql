-- SysApps Hub migration 016: canonical USER-OWNED N:M host group memberships.
-- Backfill the legacy primary group without discarding existing memberships.
-- Host inventory collectors never write memberships. Roll out only after fleet update and backup.
-- statement
CREATE TABLE IF NOT EXISTS `{{PREFIX}}host_group_memberships` (
    `host_id` BIGINT UNSIGNED NOT NULL,
    `group_id` INT UNSIGNED NOT NULL,
    PRIMARY KEY (`host_id`, `group_id`),
    KEY `idx_host_group_membership_group` (`group_id`, `host_id`),
    FOREIGN KEY (`host_id`) REFERENCES `{{PREFIX}}hosts` (`id`) ON DELETE CASCADE,
    FOREIGN KEY (`group_id`) REFERENCES `{{PREFIX}}host_groups` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
-- statement
INSERT IGNORE INTO `{{PREFIX}}host_group_memberships` (host_id,group_id)
SELECT id,group_id FROM `{{PREFIX}}hosts` WHERE group_id IS NOT NULL
