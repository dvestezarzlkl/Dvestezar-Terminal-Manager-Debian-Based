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
    public $web;
    public $event = 5;
    public $marker = '';
    public $cursor = 5;
    public $dependent = false;
    public $writes = 0;
    public function queryOneRecord($sql, ...$args) {
        if (preg_match('/FOR UPDATE$/i', $sql)) {
            throw new Exception('ISPConfig would append LIMIT 0,1 after FOR UPDATE');
        }
        if (strpos($sql, 'FROM information_schema.tables') !== false) { return ['n' => 3]; }
        if (strpos($sql, 'FROM sys_datalog') !== false) {
            if ($args !== ['domain_id:3', 1]) { throw new Exception('event scope'); }
            return ['datalog_id' => $this->event, 'session_id' => $this->marker, 'error' => null];
        }
        if (strpos($sql, 'FROM server WHERE') !== false) { return ['updated' => $this->cursor]; }
        throw new Exception('unexpected query');
    }
    public $rows = [];
    public $sites = [];
    public $errorMessage = '';
    public function queryAllRecords($sql, ...$args) {
        if (strpos($sql, 'SELECT * FROM web_domain') !== false) {
            return $args === [1, 3] ? [$this->web] : [];
        }
        if (strpos($sql, 'FROM sys_group') !== false) { return []; }
        if (strpos($sql, 'FROM client') !== false) {
            return $args === [1] ? [['client_id' => 1]] : [];
        }
        if (strpos($sql, 'parent_domain_id') !== false) {
            return $this->dependent ? [['parent_domain_id' => 3]] : [];
        }
        return strpos($sql, 'web_domain') !== false ? $this->sites : $this->rows;
    }
    public function datalogInsert($table, $values, $key) {
        $this->rows[] = $values + [$key => 19];
        return 19;
    }
    public function datalogUpdate($table, $values, $key, $id) {
        if ($table === 'web_domain') {
            if ($id !== 3 || $key !== 'domain_id' || array_keys($values) !== ['server_php_id']) {
                throw new Exception('site scope');
            }
            $this->web = $values + $this->web;
            $this->event++;
            $this->writes++;
            $this->marker = $_SESSION['s']['log_id'];
            return true;
        }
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
refused(fn() => $run($job, ['client_id' => 2] + $data), 'api_target_unverified');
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

$db = $app->db;
$db->rows = [
    ['server_php_id' => 13, 'active' => 'y', 'client_id' => 0, 'php_fpm_init_script' => 'phpsys-php82-fpm'],
    ['server_php_id' => 14, 'active' => 'y', 'client_id' => 0, 'php_fpm_init_script' => 'phpsys-php86-fpm'],
];
$db->web = ['domain_id' => 3, 'domain' => 'example.test', 'active' => 'y', 'type' => 'vhost',
    'server_php_id' => 13, 'php' => 'php-fpm', 'php_fpm_use_socket' => 'y', 'sys_groupid' => 0,
    'system_group' => 'client0', 'system_user' => 'web3', 'document_root' => '/var/www/clients/client0/web3',
    'web_folder' => '', 'untouched' => 'before'];
refused(fn() => $api->sysapps_php_site('bad', 3), 'api_permission_denied');
refused(fn() => $api->sysapps_php_site('ok', 4), 'api_site_unsupported');
$db->dependent = true;
refused(fn() => $api->sysapps_php_site('ok', 3), 'api_site_dependents');
$db->dependent = false;
$state = $api->sysapps_php_site('ok', 3);
$targets = $api->sysapps_php_list('ok');
$method = new ReflectionMethod($api, 'switchSite');
$method->setAccessible(true);
$submit = fn($job) => $method->invoke($api, $job);
$job = ['action'=>'site', 'server'=>1, 'instance'=>'qa', 'site_id'=>3, 'domain'=>'example.test',
    'source'=>13, 'record_id'=>14, 'revision'=>$targets[1]['revision'], 'source_revision'=>$targets[0]['revision'],
    'site_revision'=>$state['revision'], 'event'=>5, 'previous_marker'=>'', 'expires'=>time()+30,
    'marker'=>'sysapps-'.str_repeat('a',32), 'rollback'=>false];
foreach (['source'=>14, 'record_id'=>13, 'expires'=>1, 'site_id'=>4, 'event'=>2, 'revision'=>'wrong',
          'domain'=>'other.test', 'source_revision'=>'bad', 'site_revision'=>'stale'] as $k => $v) {
    try { $submit([$k=>$v] + $job); } catch (SoapFault $e) { continue; }
    throw new Exception('unguarded ' . $k);
}
$db->rows[1]['client_id'] = 7;
refused(fn() => $submit(['revision'=>$api->sysapps_php_list('ok')[1]['revision']] + $job), 'api_target_unverified');
$db->rows[1]['client_id'] = 0;
$db->cursor = 4;
refused(fn() => $submit($job), 'api_conflict');
$db->cursor = 5;
$_SESSION['s']['log_id'] = 'existing';
$result = $submit($job);
refused(fn() => $submit($job), 'api_conflict');
if ($db->writes !== 1 || $db->web['untouched'] !== 'before' || $db->web['server_php_id'] !== 14
    || $result['event'] !== 6 || $result['done'] || $_SESSION['s']['log_id'] !== 'existing'
    || $api->sysapps_php_list('ok') !== $targets) { throw new Exception('site readback'); }
$back = ['source'=>14, 'record_id'=>13, 'revision'=>$job['source_revision'], 'source_revision'=>$job['revision'],
    'event'=>6, 'previous_marker'=>$result['marker'], 'marker'=>'sysapps-'.str_repeat('b',32), 'rollback'=>true] + $job;
$db->web['untouched'] = 'concurrent';
refused(fn() => $submit($back), 'api_conflict');
$db->web['untouched'] = 'before';
if ($submit($back)['record_id'] !== 13 || $db->writes !== 2) { throw new Exception('rollback'); }
echo "ISPConfig single-site change, scope, revision, datalog and undo OK\n";

$db->cursor = 7;
$apt = ['server_php_id'=>10, 'active'=>'y', 'client_id'=>0, 'php_fpm_init_script'=>'/etc/init.d/php8.3-fpm',
    'php_fpm_ini_dir'=>'/etc/php/8.3/fpm', 'php_fpm_pool_dir'=>'/etc/php/8.3/fpm/pool.d',
    'php_fpm_socket_dir'=>'/run/php', 'php_cli_binary'=>'/usr/bin/php8.3'];
$db->rows[] = $apt;
$records = $api->sysapps_php_list('ok');
$down = ['record_id'=>10, 'revision'=>$records[2]['revision'], 'event'=>7, 'previous_marker'=>$back['marker'],
    'marker'=>'sysapps-'.str_repeat('c',32)] + $job;
$package = ['id'=>10, 'series'=>'8.3', 'version'=>'8.3.30-3+ubuntu24.04.1+deb.sury.org+1'];
refused(fn() => $submit($down), 'api_conflict');
refused(fn() => $submit(['package'=>['id'=>9]+$package]+$down), 'api_target_unverified');
foreach (['series'=>'8.2', 'version'=>'8.2.37-1', 'id'=>13] as $k => $v) {
    refused(fn() => $submit(['package'=>[$k=>$v]+$package]+$down), 'api_conflict');
}
$down['package'] = $package;
foreach (['php_fpm_pool_dir', 'php_cli_binary', 'php_fpm_socket_dir', 'php_fpm_init_script'] as $k) {
    $db->rows[2][$k] = '/other';
    refused(fn() => $submit(['revision'=>$api->sysapps_php_list('ok')[2]['revision']]+$down), 'api_conflict');
    $db->rows[2] = $apt;
}
if ($submit($down)['record_id'] !== 10 || $db->writes !== 3) { throw new Exception('managed to package'); }
$db->cursor = 8;
$up = ['source'=>10, 'record_id'=>13, 'revision'=>$job['source_revision'], 'source_revision'=>$down['revision'],
    'event'=>8, 'previous_marker'=>$down['marker'], 'marker'=>'sysapps-'.str_repeat('d',32), 'rollback'=>true]+$down;
$db->rows[] = ['server_php_id'=>9]+$apt;
refused(fn() => $submit(['record_id'=>9, 'revision'=>$api->sysapps_php_list('ok')[3]['revision']]+$up), 'api_conflict');
array_pop($db->rows);
if ($submit($up)['record_id'] !== 13 || $db->writes !== 4 || $db->web['untouched'] !== 'before'
    || $api->sysapps_php_list('ok') !== $records) { throw new Exception('package to managed'); }
echo "ISPConfig managed / APT guards, isolated website switch and undo OK\n";
