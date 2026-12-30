<?php
/** ISPConfig Remote API module. No generic record writer or client-defined paths. */
if (!class_exists('remoting', false)) {
    exit;
}

final class remoting_sysapps_php extends remoting
{
    private const INTENT = '/etc/jb_sys_apps/ispconfig-php/request.json';

    private function authorize($session_id): int
    {
        global $conf;
        if (!in_array($_SERVER['REMOTE_ADDR'] ?? '', ['127.0.0.1', '::1'], true)
            || !$this->checkPerm($session_id, 'sysapps_php')) {
            throw new SoapFault('permission_denied', 'api_permission_denied');
        }
        $this->checkSecurityPermission('admin_allow_server_php');
        $server = (int)($conf['server_id'] ?? 0);
        if ($server < 1) {
            throw new SoapFault('invalid_target', 'api_target_unverified');
        }
        return $server;
    }

    private function records(int $server, bool $lock): array
    {
        global $app;
        $rows = $app->db->queryAllRecords('SELECT * FROM server_php WHERE server_id = ? ORDER BY server_php_id'
            . ($lock ? ' FOR UPDATE' : ''), $server);
        if (!is_array($rows) || !empty($app->db->errorMessage)) {
            throw new SoapFault('read_error', 'api_read_failed');
        }
        foreach ($rows as &$row) {
            ksort($row);
            $row['revision'] = hash('sha256', json_encode($row, JSON_THROW_ON_ERROR));
            foreach (array_keys($row) as $key) {
                if (strpos($key, 'sys_') === 0) {
                    unset($row[$key]);
                }
            }
        }
        return $rows;
    }

    public function sysapps_php_list($session_id): array
    {
        return $this->records($this->authorize($session_id), false);
    }

    private function approved(int $server, $nonce): array
    {
        $stat = @lstat(self::INTENT);
        if (!is_string($nonce) || !$stat || $stat['uid'] !== 0 || ($stat['mode'] & 0177777) !== 0100640
            || $stat['nlink'] !== 1 || $stat['size'] > 8192) {
            throw new SoapFault('request', 'api_approval_missing');
        }
        $job = json_decode((string)@file_get_contents(self::INTENT), true);
        if (!is_array($job) || !hash_equals($job['nonce'] ?? '', $nonce)
            || ($job['expires'] ?? 0) < time() || $job['expires'] > time() + 60
            || $job['server'] !== $server || $job['host'] !== gethostname()
            || !preg_match('/^[0-9a-f-]{36}$/D', $job['instance'])
            || !in_array($job['action'], ['add', 'update', 'delete', 'site'], true)
            || !preg_match('/^[1-9][0-9]?\.[0-9]{1,2}$/D', $job['series'])) {
            throw new SoapFault('request', 'api_approval_missing');
        }
        return $job;
    }

    private function values(array $job): array
    {
        $data = $job['fields'];
        $series = $job['series'];
        $id = str_replace('.', '', $series);
        $cli = $data['php_cli_binary'];
        if (!preg_match('~^/opt/phpsys/php-' . preg_quote($series, '~') . '(?:\.[0-9]{1,3})?/bin/php$~D', $cli)
            || !is_executable($cli) || !is_int($data['sortprio']) || $data['sortprio'] < 0
            || $data['sortprio'] > 2147483647 || !is_int($data['client_id']) || $data['client_id'] < 0
            || !in_array($data['active'], ['y', 'n'], true)
            || !preg_match('/^[a-zA-Z0-9 ._()+-]{1,100}$/D', $data['name']) || trim($data['name']) === '') {
            throw new SoapFault('target', 'api_target_unverified');
        }
        $etc = dirname($cli, 2) . '/etc';
        $expected = [
            'server_id' => $job['server'], 'php_jk_section' => 'phpsys_php' . $id,
            'php_cli_binary' => $cli, 'php_fastcgi_binary' => '', 'php_fastcgi_ini_dir' => '',
            'php_fpm_init_script' => 'phpsys-php' . $id . '-fpm',
            'php_fpm_ini_dir' => $etc, 'php_fpm_pool_dir' => $etc . '/php-fpm.d',
            'php_fpm_socket_dir' => '/run/phpsys-php' . $id,
        ];
        foreach ($expected as $key => $value) {
            if (($data[$key] ?? null) !== $value) {
                throw new SoapFault('target', 'api_target_unverified');
            }
        }
        return $expected + array_intersect_key($data, array_flip(['name', 'client_id', 'sortprio', 'active']));
    }

    /** ISPConfig queryOneRecord appends LIMIT after FOR UPDATE, which is invalid SQL. */
    private function uniqueRow(string $sql, ...$args): ?array
    {
        global $app;
        $matches = $app->db->queryAllRecords($sql, ...$args);
        if (!is_array($matches) || !empty($app->db->errorMessage) || count($matches) > 1) {
            throw new SoapFault('read', 'api_read_failed');
        }
        return $matches[0] ?? null;
    }

    private function change(array $job, array $fields): array
    {
        global $app;
        $server = $job['server'];
        $id = $job['record_id'];
        $create = $job['action'] === 'add';
        if (!is_int($id) || ($create ? $id !== 0 : $id < 1)) {
            throw new SoapFault('target', 'api_conflict');
        }
        $current = null;
        foreach ($this->records($server, true) as $row) {
            if ((int)$row['server_php_id'] === $id) {
                $current = $row;
                continue;
            }
            foreach (['name', 'php_cli_binary', 'php_fpm_init_script', 'php_jk_section',
                      'php_fpm_pool_dir', 'php_fpm_socket_dir'] as $key) {
                $value = rtrim((string)$row[$key], '/');
                if ($key === 'php_fpm_init_script') {
                    $value = preg_replace('/\.service$/D', '', basename($value));
                }
                if (strcasecmp($value, $fields[$key]) === 0) {
                    throw new SoapFault('collision', 'api_conflict');
                }
            }
        }
        if (!$create) {
            if (!$current || !hash_equals($current['revision'], $job['revision'])
                || $current['php_cli_binary'] !== $fields['php_cli_binary']
                || $current['php_fpm_init_script'] !== $fields['php_fpm_init_script']) {
                throw new SoapFault('changed', 'api_conflict');
            }
            $sites = $app->db->queryAllRecords('SELECT domain_id FROM web_domain WHERE server_id = ? AND server_php_id = ? FOR UPDATE', $server, $id);
            if (!is_array($sites) || $sites || !empty($app->db->errorMessage)) {
                throw new SoapFault('used', 'api_in_use');
            }
        }
        if ($fields['client_id'] && !$this->uniqueRow('SELECT client_id FROM client WHERE client_id = ? FOR UPDATE', $fields['client_id'])) {
            throw new SoapFault('client', 'api_target_unverified');
        }
        if ($job['expires'] < time()) {
            throw new SoapFault('request', 'api_approval_missing');
        }

        // Standard ISPConfig datalog is responsible for replication and history.
        if ($create) {
            $id = (int)$app->db->datalogInsert('server_php', $fields + [
                'sys_userid' => 1, 'sys_groupid' => 1, 'sys_perm_user' => 'riud',
                'sys_perm_group' => 'riud', 'sys_perm_other' => '',
            ], 'server_php_id');
        } elseif ($job['action'] === 'delete') {
            $app->db->datalogDelete('server_php', 'server_php_id', $id);
        } else {
            $app->db->datalogUpdate('server_php', $fields, 'server_php_id', $id);
        }
        if ($id < 1 || !empty($app->db->errorMessage)) {
            throw new SoapFault('write', 'api_write_failed');
        }
        $result = null;
        foreach ($this->records($server, true) as $row) {
            if ((int)$row['server_php_id'] === $id) {
                $result = $row;
            }
        }
        if (($result === null) !== ($job['action'] === 'delete')) {
            throw new SoapFault('readback', 'api_write_failed');
        }
        if ($result !== null) {
            foreach ($fields as $key => $value) {
                if ((string)$result[$key] !== (string)$value) {
                    throw new SoapFault('readback', 'api_write_failed');
                }
            }
        }
        return ['id' => $id, 'revision' => $result['revision'] ?? null, 'instance' => $job['instance']];
    }

    /** Bind a change to the whole vhost, excluding only the PHP selection itself. */
    private function site(int $server, int $id, bool $lock): array
    {
        global $app;
        $suffix = $lock ? ' FOR UPDATE' : '';
        $row = $this->uniqueRow('SELECT * FROM web_domain WHERE server_id = ? AND domain_id = ?' . $suffix, $server, $id);
        if (!$row || !empty($app->db->errorMessage) || $id < 1 || $row['active'] !== 'y'
            || $row['type'] !== 'vhost' || $row['php'] !== 'php-fpm' || $row['php_fpm_use_socket'] !== 'y'
            || !empty($row['web_folder']) || !preg_match('/^web[1-9][0-9]*$/D', $row['system_user'])
            || !preg_match('/^client[0-9]+$/D', $row['system_group'])
            || $row['document_root'] !== '/var/www/clients/' . $row['system_group'] . '/' . $row['system_user']) {
            throw new SoapFault('target', 'api_site_unsupported');
        }
        // Never silently retarget dependent shell accounts or placeholder cron jobs.
        foreach (['shell_user', 'cron'] as $table) {
            $dependent = $app->db->queryAllRecords("SELECT parent_domain_id FROM $table WHERE parent_domain_id = ? AND active = 'y' LIMIT 1" . $suffix, $id);
            if (!is_array($dependent) || $dependent || !empty($app->db->errorMessage)) {
                throw new SoapFault('target', 'api_site_dependents');
            }
        }
        $log = $app->db->queryOneRecord("SELECT datalog_id, session_id, error FROM sys_datalog WHERE dbtable = 'web_domain' AND dbidx = ? AND server_id = ? ORDER BY datalog_id DESC LIMIT 1", 'domain_id:' . $id, $server);
        if (!empty($app->db->errorMessage)) {
            throw new SoapFault('read', 'api_read_failed');
        }
        $cursor = $app->db->queryOneRecord('SELECT updated FROM server WHERE server_id = ? AND active = 1', $server);
        if (!isset($cursor['updated']) || !empty($app->db->errorMessage)) {
            throw new SoapFault('read', 'api_read_failed');
        }
        $assignment = (int)$row['server_php_id'];
        unset($row['server_php_id']);
        ksort($row);
        $event = (int)($log['datalog_id'] ?? 0);
        $marker = (string)($log['session_id'] ?? '');
        return [
            'id' => $id, 'domain' => $row['domain'], 'server' => $server, 'record_id' => $assignment,
            'user' => $row['system_user'], 'group' => $row['system_group'], 'group_id' => (int)$row['sys_groupid'],
            'revision' => hash('sha256', json_encode($row, JSON_THROW_ON_ERROR)), 'event' => $event,
            'marker' => preg_match('/^sysapps-[0-9a-f]{32}$/D', $marker) ? $marker : '',
            'done' => (int)$cursor['updated'] >= $event, 'failed' => !empty($log['error']),
        ];
    }

    public function sysapps_php_site($session_id, $domain_id): array
    {
        return $this->site($this->authorize($session_id), (int)$domain_id, false);
    }

    /** Accept an explicit APT endpoint only in a mixed, locally approved transaction. */
    private function siteEndpoint(array $row, int $id, ?array $package): bool
    {
        $service = $row['php_fpm_init_script'];
        if ($package === null || ($package['id'] ?? null) !== $id) {
            return preg_match('/^phpsys-php[0-9]{2,4}-fpm$/D', $service) === 1;
        }
        $series = $package['series'] ?? '';
        if (!preg_match('/^[1-9][0-9]?\.[0-9]{1,2}$/D', $series)
            || !preg_match('/^(?:[0-9]+:)?' . preg_quote($series, '/') . '\.[0-9]+(?:[-+~]|$)/D', $package['version'] ?? '')) {
            return false;
        }
        $unit = 'php' . $series . '-fpm';
        $ini = '/etc/php/' . $series . '/fpm';
        return in_array($service, [$unit, $unit . '.service', '/etc/init.d/' . $unit], true)
            && $row['php_fpm_ini_dir'] === $ini && $row['php_fpm_pool_dir'] === $ini . '/pool.d'
            && $row['php_fpm_socket_dir'] === '/run/php'
            && $row['php_cli_binary'] === '/usr/bin/php' . $series;
    }

    private function switchSite(array $job): array
    {
        global $app;
        $server = $job['server'];
        $id = $job['site_id'];
        $from = $job['source'];
        $to = $job['record_id'];
        $package = $job['package'] ?? null;
        if ($package !== null && (!is_array($package) || !in_array($package['id'] ?? null, [$from, $to], true))) {
            throw new SoapFault('target', 'api_target_unverified');
        }
        if (!is_int($id) || !is_int($from) || !is_int($to) || min($id, $from, $to) < 1 || $from === $to
            || !preg_match('/^sysapps-[0-9a-f]{32}$/D', $job['marker'])) {
            throw new SoapFault('target', 'api_target_unverified');
        }
        $tables = $app->db->queryOneRecord("SELECT COUNT(*) AS n FROM information_schema.tables WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME IN ('sys_datalog','web_domain','server_php') AND ENGINE = 'InnoDB'");
        if ((int)($tables['n'] ?? 0) !== 3 || !empty($app->db->errorMessage)) {
            throw new SoapFault('target', 'api_site_unsupported');
        }
        $rows = array_column($this->records($server, true), null, 'server_php_id');
        $site = $this->site($server, $id, true);
        if ($site['domain'] !== $job['domain'] || $site['record_id'] !== $from
            || $site['revision'] !== $job['site_revision'] || $site['event'] !== $job['event']
            || $site['marker'] !== $job['previous_marker']
            || ((!$site['done'] || $site['failed']) && !($job['rollback'] === true && $site['marker'] !== ''))) {
            throw new SoapFault('changed', 'api_conflict');
        }
        foreach ([$from => $job['source_revision'], $to => $job['revision']] as $key => $revision) {
            $row = $rows[$key] ?? null;
            if (!$row || $row['active'] !== 'y' || !hash_equals($row['revision'], $revision)
                || !$this->siteEndpoint($row, $key, $package)) {
                throw new SoapFault('changed', 'api_conflict');
            }
            if ((int)$row['client_id'] !== 0 && (!$this->uniqueRow(
                'SELECT groupid FROM sys_group WHERE groupid = ? AND client_id = ? FOR UPDATE',
                $site['group_id'], (int)$row['client_id']) || !empty($app->db->errorMessage))) {
                throw new SoapFault('client', 'api_target_unverified');
            }
        }
        if ($job['expires'] < time()) {
            throw new SoapFault('request', 'api_approval_missing');
        }
        // ISPConfig stores log_id in sys_datalog.session_id. Use a public correlation ID, never a secret.
        $old = $_SESSION['s']['log_id'] ?? null;
        try {
            $_SESSION['s']['log_id'] = $job['marker'];
            $ok = $app->db->datalogUpdate('web_domain', ['server_php_id' => $to], 'domain_id', $id);
        } finally {
            if ($old === null) {
                unset($_SESSION['s']['log_id']);
            } else {
                $_SESSION['s']['log_id'] = $old;
            }
        }
        if (!$ok || !empty($app->db->errorMessage)) {
            throw new SoapFault('write', 'api_write_failed');
        }
        $result = $this->site($server, $id, true);
        if ($result['marker'] !== $job['marker'] || $result['event'] <= $site['event']
            || $result['record_id'] !== $to || $result['revision'] !== $site['revision']) {
            throw new SoapFault('readback', 'api_write_failed');
        }
        return $result + ['instance' => $job['instance']];
    }

    public function sysapps_php_apply($session_id, $nonce): array
    {
        global $app;
        $server = $this->authorize($session_id);
        $job = $this->approved($server, $nonce);
        $fields = $job['action'] === 'site' ? null : $this->values($job);
        if (!$app->db->query('START TRANSACTION')) {
            throw new SoapFault('write', 'api_write_failed');
        }
        try {
            $result = $fields === null ? $this->switchSite($job) : $this->change($job, $fields);
            if (!$app->db->query('COMMIT')) {
                throw new SoapFault('write', 'api_write_failed');
            }
            return $result;
        } catch (Throwable $e) {
            $app->db->query('ROLLBACK');
            if ($e instanceof SoapFault) {
                throw $e;
            }
            throw new SoapFault('write', 'api_write_failed');
        }
    }
}
