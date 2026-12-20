import unittest
from unittest.mock import patch

from libs.app.php_manager.apt_review import (
    AptSeries, apply_reviewed_transaction, review_module_changes, update_summary,
)


class AptReviewTests(unittest.TestCase):
    def test_module_choices_generate_one_install_remove_simulation(self):
        state = AptSeries("8.2", {"php8.2-redis": "1"}, {"php8.2-imagick": "2"},
                          frozenset({"php8.2-imagick"}))
        with patch("libs.app.php_manager.apt_review._run", return_value=(
            "Inst libmagickcore-6.q16-6 (2 Ubuntu)\n"
            "Inst php8.2-imagick (2 Ubuntu)\nRemv php8.2-redis [1]\n"
        )) as apt:
            self.assertEqual(review_module_changes(state, {"php8.2-imagick"}).operations, (
                "Install or upgrade libmagickcore-6.q16-6 to 2",
                "Install or upgrade php8.2-imagick to 2", "Remove php8.2-redis",
            ))
        apt.assert_called_once_with("/usr/bin/apt-get", "--simulate", "--no-install-recommends", "install",
                                    "php8.2-imagick=2", "php8.2-redis-")

    def test_unavailable_candidate_and_arbitrary_packages_are_rejected(self):
        state = AptSeries("8.2", {}, {})
        with patch("libs.app.php_manager.apt_review._run") as apt:
            with self.assertRaisesRegex(ValueError, "No cached repository candidate"):
                review_module_changes(state, {"php8.2-redis"})
            with self.assertRaisesRegex(ValueError, "Invalid"):
                review_module_changes(state, {"openssh-server"})
            apt.assert_not_called()

    def test_installed_only_candidate_does_not_count_as_repository_source(self):
        state = AptSeries("8.2", {"php8.2-cli": "8.2.30"}, {"php8.2-cli": "8.2.30"})
        self.assertIn("no candidate source", update_summary(state))

    def test_apply_plan_pins_versions_and_refuses_unrequested_removal(self):
        state = AptSeries("8.2", {}, {"php8.2-imagick": "2"}, frozenset({"php8.2-imagick"}))
        with patch("libs.app.php_manager.apt_review._run", return_value="Inst php8.2-imagick (2 Ubuntu)\n"):
            transaction = review_module_changes(state, {"php8.2-imagick"})
        self.assertIn("--no-remove", transaction.arguments)
        self.assertIn("php8.2-imagick=2", transaction.arguments)
        with patch("libs.app.php_manager.apt_review._run", return_value="Remv php8.2-fpm [2]\n"):
            with self.assertRaisesRegex(ValueError, "unrequested package"):
                review_module_changes(state, {"php8.2-imagick"})

    @unittest.skipUnless(hasattr(__import__("os"), "geteuid"), "POSIX root gate")
    def test_apply_checks_plan_again_before_running_apt(self):
        state = AptSeries("8.2", {}, {"php8.2-imagick": "2"}, frozenset({"php8.2-imagick"}))
        with patch("libs.app.php_manager.apt_review._run", return_value="Inst php8.2-imagick (2 Ubuntu)\n"):
            transaction = review_module_changes(state, {"php8.2-imagick"})
        with patch("libs.app.php_manager.apt_review.os.geteuid", return_value=0), \
                patch("libs.app.php_manager.apt_review.subprocess.run") as run:
            with self.assertRaisesRegex(ValueError, "simulation changed"):
                apply_reviewed_transaction(transaction, lambda: None)
            run.assert_not_called()
