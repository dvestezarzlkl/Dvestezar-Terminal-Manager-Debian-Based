<?php
/** Standalone CLI regression for the module. No panel, DB or network required. */
if (PHP_SAPI !== 'cli') { exit; }
if (!class_exists('SoapFault')) {
    class SoapFault extends Exception {
        public function __construct($code, $message) { parent::__construct($message); }
    }
}
class remoting {
    protected function checkPerm($session, $permission) {
        return $session === 'ok' && $permission === 'sysapps_php';
    }
    protected function checkSecurityPermission($permission) {
        if ($permission !== 'admin_allow_server_php') { throw new Exception('permission'); }
    }
}
class PanelDB {
    public $rows = [];
    public $sites = [];
    public $errorMessage = '';
    public function queryAllRecords($sql, ...$args) {
        return strpos($sql, 'web_domain') !== false ? $this->sites : $this->rows;
    }
    public function datalogInsert($table, $values, $key) {
        $this->rows[] = $values + [$key => 19];
        return 19;
    }
    public function datalogUpdate($table, $values, $key, $id) {
        $this->rows[0] = $values + [$key => $id];
    }
    public function datalogDelete($table, $key, $id) {
        $this->rows = [];
    }
}
function refused(callable $fn, string $reason) {
    try { $fn(); } catch (SoapFault $e) {
        if ($e->getMessage() === $reason) { return; }
        throw $e;
    }
    throw new Exception('Expected rejection ' . $reason);
}
require __DIR__ . '/../libs/app/php_manager/ispconfig/sysapps_php.inc.php';
$conf = ['server_id' => 1];
$app = (object)['db' => new PanelDB()];
$api = new remoting_sysapps_php();
$_SERVER['REMOTE_ADDR'] = '192.0.2.1';
refused(fn() => $api->sysapps_php_list('ok'), 'api_permission_denied');
$_SERVER['REMOTE_ADDR'] = '127.0.0.1';
refused(fn() => $api->sysapps_php_list('bad'), 'api_permission_denied');
refused(fn() => $api->sysapps_php_apply('ok', null), 'api_approval_missing');
$method = new ReflectionMethod($api, 'change');
$method->setAccessible(true);
$run = fn($job, $values) => $method->invoke($api, $job, $values);
$job = ['server' => 1, 'record_id' => 0, 'action' => 'add', 'instance' => 'qa', 'expires' => time()+30];
$data = ['server_id' => 1, 'client_id' => 0, 'sortprio' => 100, 'name' => 'PHP managed',
    'php_cli_binary' => '/opt/phpsys/php-8.4/bin/php', 'php_fpm_init_script' => 'phpsys-php84-fpm',
    'php_jk_section' => 'phpsys_php84', 'php_fpm_pool_dir' => '/opt/phpsys/php-8.4/etc/php-fpm.d',
    'php_fpm_socket_dir' => '/run/phpsys-php84'];
$created = $run($job, $data);
refused(fn() => $run($job, $data), 'api_conflict');
$job['record_id'] = $created['id'];
$job['revision'] = $created['revision'];
$job['action'] = 'update';
$data['sortprio'] = 123;
$updated = $run($job, $data);
refused(fn() => $run($job, $data), 'api_conflict');
$job['revision'] = $updated['revision'];
$job['action'] = 'delete';
$app->db->sites = [['domain_id' => 8]];
refused(fn() => $run($job, $data), 'api_in_use');
$app->db->sites = [];
$run($job, $data);
if ($api->sysapps_php_list('ok') !== []) { throw new Exception('delete'); }
echo "ISPConfig PHP module guards, add, update, conflict and delete OK\n";
