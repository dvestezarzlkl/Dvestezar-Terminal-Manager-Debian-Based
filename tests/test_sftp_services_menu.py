from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

from libs.app.menus.app_33_sftpmanagr import menu_services as services


class SftpServicesMenuTests(unittest.TestCase):
    @staticmethod
    def _state(name: str, *, exists: bool = True, running: bool = True):
        return services._ServiceState(name, exists, running)

    def test_parent_summary_reports_services_and_managed_cifs(self):
        status = {
            "samba": self._state("smbd"),
            "ssh": self._state("ssh"),
            "mounted": 2,
            "configured": 3,
            "samba_config": None,
            "ssh_config": None,
        }
        with patch.object(
            services,
            "collect_services_status",
            return_value=status,
        ):
            summary = services.services_summary()
        self.assertIn("2/3", summary)
        self.assertIn(services.TXT_SFTP_SERVICES_RUNNING, summary)

    def test_menu_exposes_status_and_three_restart_actions(self):
        main = SimpleNamespace(basicTitle=MagicMock(return_value="TITLE"))
        screen = services.m_services(main)
        status = {
            "samba": self._state("smbd"),
            "ssh": self._state("ssh"),
            "mounted": 1,
            "configured": 1,
            "samba_config": True,
            "ssh_config": True,
        }
        with patch.object(
            services,
            "collect_services_status",
            return_value=status,
        ):
            screen.onShowMenu()

        self.assertEqual(screen.title, "TITLE")
        choices = {
            item.choice
            for item in screen.menu
            if item is not None and getattr(item, "choice", None)
        }
        self.assertEqual(choices, {"samba", "ssh", "all"})
        main.basicTitle.assert_called_once()

    def test_restart_all_validates_both_before_touching_services(self):
        main = SimpleNamespace()
        screen = services.m_services(main)
        with (
            patch.object(services, "confirm", return_value=True),
            patch.object(services, "validateSambaConfig", return_value=True),
            patch.object(services, "validate_sshd_config", return_value=False),
            patch.object(services, "restartSambaService") as samba_restart,
            patch.object(services, "restart_sshd") as ssh_restart,
        ):
            screen.restart_all(SimpleNamespace())

        samba_restart.assert_not_called()
        ssh_restart.assert_not_called()

    def test_restart_samba_uses_guarded_jblibs_helper(self):
        main = SimpleNamespace()
        screen = services.m_services(main)
        with (
            patch.object(services, "confirm", return_value=True),
            patch.object(services, "restartSambaService", return_value=True) as restart,
        ):
            screen.restart_samba(SimpleNamespace())
        restart.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
