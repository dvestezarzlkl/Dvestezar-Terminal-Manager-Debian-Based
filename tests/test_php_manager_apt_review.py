import unittest
from unittest.mock import patch

from libs.app.php_manager.apt_review import (
    AptSeries, apply_reviewed_transaction, read_apt_series, read_apt_series_batch,
    review_module_changes, review_upgrade, update_summary,
)


class AptReviewTests(unittest.TestCase):
    def test_batch_reads_cache_once_and_keeps_each_series_separate(self):
        with patch("libs.app.php_manager.apt_review._run", side_effect=[
            "php8.2-cli\tii \t8.2.30\nphp8.3-fpm\tii \t8.3.30\nphp8.20\tii \t8.20.1\n",
            "php8.2-cli:\n  Candidate: 8.2.36\nphp8.3-fpm:\n  Candidate: 8.3.30\n",
            " php8.2-cli | 8.2.36 | repo\n",
        ]) as apt:
            snapshots = read_apt_series_batch(("8.2", "8.3"))
        self.assertEqual(apt.call_count, 3)
        self.assertEqual(snapshots["8.2"].installed, {"php8.2-cli": "8.2.30"})
        self.assertEqual(snapshots["8.2"].repositories, {"php8.2-cli"})
        self.assertEqual(snapshots["8.3"].installed, {"php8.3-fpm": "8.3.30"})
        self.assertEqual(snapshots["8.3"].candidates, {"php8.3-fpm": "8.3.30"})
        self.assertEqual(snapshots["8.3"].repositories, set())

    def test_xdebug_can_be_selected_as_a_versioned_extension(self) -> None:
        state = AptSeries("7.0", {}, {"php7.0-xdebug": "2.7.2"}, frozenset({"php7.0-xdebug"}))
        with patch("libs.app.php_manager.apt_review._run", return_value="Inst php7.0-xdebug (2.7.2 repo)\n"):
            transaction = review_module_changes(state, {"php7.0-xdebug"})
        self.assertIn("php7.0-xdebug=2.7.2", transaction.arguments)

    def test_explicit_series_metapackage_is_inventoried_and_upgraded(self) -> None:
        with patch("libs.app.php_manager.apt_review._run", side_effect=[
            "php8.2\tii \t8.2.30\nphp8.2-cli\tii \t8.2.30\nphp8.20\tii \t8.20.1\n",
            "php8.2:\n  Candidate: 8.2.36\nphp8.2-cli:\n  Candidate: 8.2.36\n",
            " php8.2 | 8.2.36 | repo\n php8.2-cli | 8.2.36 | repo\n",
            "Inst php8.2 [8.2.30] (8.2.36 repo)\nInst php8.2-cli [8.2.30] (8.2.36 repo)\n",
        ]) as apt, patch("libs.app.php_manager.apt_review.subprocess.run") as compare:
            compare.return_value.returncode = 0
            snapshot = read_apt_series("8.2")
            transaction = review_upgrade(snapshot)
        self.assertEqual(transaction.baseline, (("php8.2", "8.2.30"), ("php8.2-cli", "8.2.30")))
        self.assertEqual(transaction.expected, (("php8.2", "8.2.36"), ("php8.2-cli", "8.2.36")))
        self.assertEqual(apt.call_args_list[0].args[-2:], ("php8.2", "php8.2-*"))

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
