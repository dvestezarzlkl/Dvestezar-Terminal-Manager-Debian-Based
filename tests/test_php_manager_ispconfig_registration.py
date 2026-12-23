import subprocess
import unittest
from unittest.mock import patch

from libs.app.php_manager import ispconfig_registration as registration
from libs.app.php_manager.discovery import _fastcgi_ini


class ISPConfigRegistrationTests(unittest.TestCase):
    def test_reads_only_ini_fields_from_server_sapi_info(self):
        fpm = ("Server API => FPM/FastCGI\n"
               "Loaded Configuration File => /etc/php/8.2/fpm/php.ini\n"
               "secret => /private\n")
        self.assertEqual(_fastcgi_ini(fpm, "fpm"), {
            "Loaded Configuration File": "/etc/php/8.2/fpm/php.ini",
        })
        self.assertEqual(_fastcgi_ini(fpm.replace("FPM/FastCGI", "Command Line Interface"), "fpm"), {})
        cgi = '<tr><td class="e">Loaded Configuration File </td><td class="v">/etc/php/8.2/cgi/php.ini </td></tr>'
        self.assertEqual(_fastcgi_ini(cgi, "cgi"), {
            "Loaded Configuration File": "/etc/php/8.2/cgi/php.ini",
        })

    def test_builds_form_values_from_observed_fpm_and_default_pool(self):
        binaries = [
            {"sapi": "cli", "status": "observed", "binary": "/usr/bin/php8.2"},
            {"sapi": "fpm", "status": "observed",
             "ini": {"Loaded Configuration File": "/etc/php/8.2/fpm/php.ini"}},
        ]
        service = {"unit": "php8.2-fpm.service"}
        pool = {"name": "www", "config": "/etc/php/8.2/fpm/pool.d/www.conf",
                "listen": {"kind": "unix_socket", "path": "/run/php/php8.2-fpm.sock"}}
        fields = registration.field_values(binaries, [service], [pool])
        self.assertEqual(fields, {
            "php_cli_binary": registration._path("/usr/bin/php8.2"),
            "php_fpm_init_script": "php8.2-fpm",
            "php_fpm_ini_dir": registration._parent("/etc/php/8.2/fpm/php.ini"),
            "php_fpm_pool_dir": registration._parent("/etc/php/8.2/fpm/pool.d/www.conf"),
            "php_fpm_socket_dir": registration._parent("/run/php/php8.2-fpm.sock"),
        })
        fields = registration.field_values(binaries, [service, {"unit": "phpsys-8.2-fpm.service"}], [pool])
        self.assertNotIn("php_fpm_init_script", fields)

    def test_select_is_read_only_scoped_and_uses_no_config_credentials(self):
        config = "$conf['server_id'] = '7';\n$conf['db_password'] = 'unused';\n"
        row = "12\ty\t/usr/bin/php8.2\t\t\t/etc/init.d/php8.2-fpm\t/etc/php/8.2/fpm\t/etc/php/8.2/fpm/pool.d\t/run/php\t3\t1\t2\n"
        with patch.object(registration.Path, "open", unittest.mock.mock_open(read_data=config)), \
                patch.object(registration.Path, "is_file", return_value=True), \
                patch.object(registration.subprocess, "run",
                             return_value=subprocess.CompletedProcess([], 0, row, "")) as run:
            records = registration.read_registrations()
        self.assertEqual(records[0].record_id, 12)
        self.assertEqual(records[0].web_count, 3)
        self.assertEqual(records[0].fpm_web_count, 1)
        self.assertEqual(records[0].cgi_web_count, 2)
        query = run.call_args.args[0][-1]
        self.assertIn("START TRANSACTION READ ONLY", query)
        self.assertIn("WHERE server_id = 7", query)
        self.assertIn("AND web_domain.php = 'php-fpm'", query)
        self.assertIn("AND web_domain.php = 'fast-cgi'", query)
        self.assertNotIn("unused", str(run.call_args))

    def test_older_schema_keeps_total_web_count_but_fpm_usage_is_unknown(self):
        config = "$conf['server_id'] = '7';\n"
        row = "12\ty\t/usr/bin/php8.2\t\t\t/etc/init.d/php8.2-fpm\t/etc/php/8.2/fpm\t/etc/php/8.2/fpm/pool.d\t/run/php\t3\n"
        with patch.object(registration.Path, "open", unittest.mock.mock_open(read_data=config)), \
                patch.object(registration.Path, "is_file", return_value=True), \
                patch.object(registration.subprocess, "run", side_effect=[
                    subprocess.CalledProcessError(1, ["mariadb"]),
                    subprocess.CompletedProcess([], 0, row, ""),
                ]):
            records = registration.read_registrations()
        self.assertEqual(records[0].web_count, 3)
        self.assertIsNone(records[0].fpm_web_count)
        self.assertIsNone(records[0].cgi_web_count)

    def test_site_listing_matches_local_registration_and_explicit_website_mode(self):
        record = registration.Registration(12, True, {}, server_id=7)
        with patch.object(registration, "_ispconfig_client", return_value="/usr/bin/mariadb"), \
                patch.object(registration.subprocess, "run", side_effect=[
                    subprocess.CompletedProcess([], 0, "cgi.example.test\ty\nold.example.test\tn\n", ""),
                    subprocess.CompletedProcess([], 0, "fpm.example.test\ty\n", ""),
                ]) as run:
            cgi = registration.read_assigned_websites(record, "cgi")
            fpm = registration.read_assigned_websites(record, "fpm")
            self.assertIsNone(registration.read_assigned_websites(record, "cli"))
        self.assertEqual(cgi, (
            registration.AssignedWebsite("cgi.example.test", True),
            registration.AssignedWebsite("old.example.test", False),
        ))
        self.assertEqual(fpm, (registration.AssignedWebsite("fpm.example.test", True),))
        for call, mode in zip(run.call_args_list, ("fast-cgi", "php-fpm"), strict=True):
            query = call.args[0][-1]
            self.assertIn("START TRANSACTION READ ONLY", query)
            self.assertIn("web_domain.server_id = 7 AND web_domain.server_php_id = 12", query)
            self.assertIn(f"web_domain.php = '{mode}'", query)

    def test_fpm_match_requires_all_fields_and_distinguishes_drift(self):
        fields = {
            "php_cli_binary": registration._path("/usr/bin/php8.2"),
            "php_fpm_init_script": "php8.2-fpm",
            "php_fpm_ini_dir": registration._path("/etc/php/8.2/fpm"),
            "php_fpm_pool_dir": registration._path("/etc/php/8.2/fpm/pool.d"),
            "php_fpm_socket_dir": registration._path("/run/php"),
        }
        row = registration.Registration(9, True, {
            **fields, "php_cli_binary": "/usr/bin/php8.2", "php_fpm_ini_dir": "/etc/php/8.2/fpm",
            "php_fpm_pool_dir": "/etc/php/8.2/fpm/pool.d", "php_fpm_socket_dir": "/run/php",
            "php_fpm_init_script": "/etc/init.d/php8.2-fpm", "php_fastcgi_binary": "",
        })
        self.assertEqual(registration.registration_status(fields, (row,)), "Registered #9")
        self.assertEqual(registration.registration_status(fields, (row, row)), "Multiple registrations")
        self.assertEqual(registration.registration_status(fields, None), "Registration not verified")
        different = {**fields, "php_fpm_pool_dir": "/opt/phpsys/pools"}
        self.assertEqual(registration.registration_status(different, (row,)), "Record #9, values differ")
        fields.pop("php_fpm_socket_dir")
        self.assertEqual(registration.registration_status(fields, (row,)), "Record #9, fields not verified")
