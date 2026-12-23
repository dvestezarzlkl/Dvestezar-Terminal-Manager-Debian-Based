"""Read-only Apache exposure and installation-specific usage."""

import os
import unittest
from unittest.mock import patch

from libs.app.php_manager.apache_handlers import parse_apache_handlers
from libs.app.php_manager.installation_usage import InstallationUsage, InstallationView, read_installation_usage
from libs.app.php_manager.ispconfig_registration import Registration, RegistrationMatch


class PHPInstallationUsageTests(unittest.TestCase):
    def test_counts_ispconfig_registrations_per_sapi_even_when_multiple(self):
        inventory = {
            "ispconfig": {"state": "confirmed-present"},
            "installations": [
                {"version": "8.2.30", "sapi": "cli", "status": "observed", "binary": "/usr/bin/php8.2"},
                {"version": "8.2.30", "sapi": "cgi", "status": "not_probed", "binary": "/usr/bin/php-cgi8.2"},
            ],
            "services": [{"php_version": "8.2", "unit": "php8.2-fpm.service"}],
        }
        records = (
            Registration(1, True, {"php_cli_binary": "/usr/bin/php8.2",
                                   "php_fpm_init_script": "/etc/init.d/php8.2-fpm"}, web_count=50),
            Registration(2, False, {"php_fpm_init_script": "php8.2-fpm.service"}),
            Registration(3, True, {"php_cli_binary": "/opt/phpsys/php-8.2.37/bin/php"}),
        )
        prefix = "libs.app.php_manager.installation_usage"
        with patch(f"{prefix}.read_managed_builds", return_value=()), \
                patch(f"{prefix}.read_apache_handlers", return_value=None), \
                patch(f"{prefix}.read_registrations", side_effect=(records, None)):
            matched, = read_installation_usage(inventory)
            unknown, = read_installation_usage(inventory)
        self.assertEqual(matched.registration_counts, {"fpm": 2, "cli": 1, "cgi": None})
        self.assertIsNone(matched.ispconfig_webs)
        self.assertEqual(unknown.registration_counts, {"fpm": None, "cli": None, "cgi": None})

    def test_apache_counts_vhost_once_and_matches_specific_socket(self):
        path = "/etc/apache2/sites-enabled/php.conf"
        config = """<VirtualHost *:80>
    <FilesMatch "\\.php$">
        SetHandler "proxy:unix:/run/php/php8.2-fpm.sock|fcgi://localhost"
    </FilesMatch>
    <IfModule mod_php.c>
        SetHandler "proxy:unix:/run/phpsys/ignored.sock|fcgi://localhost"
    </IfModule>
</VirtualHost>
<VirtualHost *:81>
    ProxyPassMatch "^/(.+\\.php)$" "unix:///run/phpsys/php82.sock|fcgi://localhost/"
</VirtualHost>
"""
        dump = f"""Included configuration files:
  (*) {path}
Loaded Modules:
 proxy_fcgi_module (shared)
VirtualHost configuration:
  default server site.test ({path}:1)
  port 80 namevhost site.test ({path}:1)
  port 81 namevhost site.test ({path}:9)
"""
        result = parse_apache_handlers(dump, lambda name: config)
        self.assertIsNotNone(result)
        self.assertEqual(result.count({os.path.realpath("/run/php/php8.2-fpm.sock")}), 1)
        self.assertEqual(result.count({os.path.realpath("/run/phpsys/php82.sock")}), 1)
        self.assertEqual(result.count({os.path.realpath("/run/phpsys/not-used.sock")}), 0)
        self.assertIsNone(result.count(set()))
        conflict = config.replace('    <IfModule mod_php.c>', '    <IfModule mod_proxy_fcgi.c>')
        unknown = parse_apache_handlers(dump, lambda name: conflict)
        self.assertIsNone(unknown.count({os.path.realpath("/run/php/php8.2-fpm.sock")}))

    def test_verified_zero_and_missing_evidence_are_distinct(self):
        registration = Registration(13, True, {}, server_id=1, web_count=0)
        installation = InstallationView("8.2", ("8.2.37",), [], [], [], managed=True)
        match = RegistrationMatch("registered", registration)
        report = InstallationUsage(installation, "confirmed-present", match, None).summary()
        self.assertEqual(report["ispconfig"]["web_count"], 0)
        self.assertEqual(report["ispconfig"]["server_php_id"], 13)
        self.assertIsNone(report["apache"]["vhost_count"])
        unverified = InstallationUsage(installation, "unknown", RegistrationMatch("unverified"), 0).summary()
        self.assertIsNone(unverified["ispconfig"]["web_count"])
        self.assertEqual(unverified["apache"]["vhost_count"], 0)
