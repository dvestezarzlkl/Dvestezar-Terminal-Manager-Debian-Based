import unittest
from unittest.mock import patch

from libs.app.php_manager.apt_review import AptSeries, package_plan, update_summary


class AptReviewTests(unittest.TestCase):
    def test_module_choices_generate_one_install_remove_simulation(self):
        state = AptSeries("8.2", {"php8.2-redis": "1"}, {"php8.2-imagick": "2"})
        with patch("libs.app.php_manager.apt_review._run", return_value=(
            "Inst libmagickcore-6.q16-6 (2 Ubuntu)\n"
            "Inst php8.2-imagick (2 Ubuntu)\nRemv php8.2-redis [1]\n"
        )) as apt:
            self.assertEqual(package_plan(state, {"php8.2-imagick"}), (
                "Inst libmagickcore-6.q16-6", "Inst php8.2-imagick", "Remv php8.2-redis",
            ))
        apt.assert_called_once_with("/usr/bin/apt-get", "--simulate", "install",
                                    "php8.2-imagick", "php8.2-redis-")

    def test_unavailable_candidate_and_arbitrary_packages_are_rejected(self):
        state = AptSeries("8.2", {}, {})
        with patch("libs.app.php_manager.apt_review._run") as apt:
            with self.assertRaisesRegex(ValueError, "No cached candidate"):
                package_plan(state, {"php8.2-redis"})
            with self.assertRaisesRegex(ValueError, "Invalid"):
                package_plan(state, {"openssh-server"})
            apt.assert_not_called()

    def test_installed_only_candidate_does_not_count_as_repository_source(self):
        state = AptSeries("8.2", {"php8.2-cli": "8.2.30"}, {"php8.2-cli": "8.2.30"})
        self.assertIn("no candidate source", update_summary(state))
