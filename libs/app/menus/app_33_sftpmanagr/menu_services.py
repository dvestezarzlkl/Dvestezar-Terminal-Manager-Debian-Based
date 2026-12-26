from __future__ import annotations

from dataclasses import dataclass

from .lng.default import *
from libs.JBLibs.helper import loadLng

loadLng()

from libs.JBLibs.c_menu import c_menu, c_menu_item, c_menu_title_label, onSelReturn
from libs.JBLibs.input import confirm
from libs.JBLibs.sftp.sambaPoint import (
    restartSambaService,
    smbHelp,
    validateSambaConfig,
)
from libs.JBLibs.sftp.ssh import restart_sshd, validate_sshd_config
from libs.JBLibs.systemdService import c_service
from libs.JBLibs.term import en_color, text_color
from libs.app.runtime_lock import tracked_operation


@dataclass(frozen=True)
class _ServiceState:
    name: str
    exists: bool
    running: bool


def _service_state(*names: str) -> _ServiceState:
    for name in names:
        try:
            service = c_service(name)
            if service.exists():
                return _ServiceState(name, True, bool(service.running()))
        except Exception:
            continue
    return _ServiceState("/".join(names), False, False)


def _service_text(state: _ServiceState) -> str:
    if not state.exists:
        return TXT_SFTP_SERVICES_MISSING
    if state.running:
        return TXT_SFTP_SERVICES_RUNNING
    return TXT_SFTP_SERVICES_STOPPED


def _count_managed_cifs() -> tuple[int | None, int | None]:
    try:
        mounted = len(smbHelp.getMountedManagedCIFS())
    except Exception:
        mounted = None
    try:
        configured = len(smbHelp.getConfiguredManagedCIFS())
    except Exception:
        configured = None
    return mounted, configured


def collect_services_status(*, validate_configs: bool) -> dict:
    mounted, configured = _count_managed_cifs()
    return {
        "samba": _service_state("smbd"),
        "ssh": _service_state("ssh", "sshd"),
        "mounted": mounted,
        "configured": configured,
        "samba_config": validateSambaConfig() if validate_configs else None,
        "ssh_config": validate_sshd_config() if validate_configs else None,
    }


def services_summary() -> str:
    status = collect_services_status(validate_configs=False)
    mounted = "?" if status["mounted"] is None else str(status["mounted"])
    configured = "?" if status["configured"] is None else str(status["configured"])
    return TXT_SFTP_SERVICES_SUMMARY.format(
        samba=_service_text(status["samba"]),
        ssh=_service_text(status["ssh"]),
        mounted=mounted,
        configured=configured,
    )


class m_services(c_menu):
    """SFTP-related service status and guarded restart actions."""

    idleExitSafe = True

    ESC_is_quit = True

    def __init__(self, main_menu):
        super().__init__()
        self.main_menu = main_menu

    def onShowMenu(self) -> None:
        status = collect_services_status(validate_configs=True)
        mounted = "?" if status["mounted"] is None else str(status["mounted"])
        configured = "?" if status["configured"] is None else str(status["configured"])
        ssh_state = status["ssh"]
        samba_state = status["samba"]

        self.title = self.main_menu.basicTitle(
            add=[
                (TXT_SFTP_SERVICES_SAMBA, f"{samba_state.name}: {_service_text(samba_state)}"),
                (TXT_SFTP_SERVICES_SSH, f"{ssh_state.name}: {_service_text(ssh_state)}"),
                (
                    TXT_SFTP_SERVICES_SAMBA_CONFIG,
                    TXT_SFTP_SERVICES_VALID if status["samba_config"] else TXT_SFTP_SERVICES_INVALID,
                ),
                (
                    TXT_SFTP_SERVICES_SSH_CONFIG,
                    TXT_SFTP_SERVICES_VALID if status["ssh_config"] else TXT_SFTP_SERVICES_INVALID,
                ),
                (
                    TXT_SFTP_SERVICES_CIFS,
                    TXT_SFTP_SERVICES_CIFS_STATUS.format(
                        mounted=mounted,
                        configured=configured,
                    ),
                ),
            ],
            username=None,
        )

        self.menu = [
            c_menu_title_label(text_color(TXT_SFTP_SERVICES_ACTIONS, en_color.CYAN)),
            c_menu_item(
                TXT_SFTP_SERVICES_RESTART_SAMBA,
                "samba",
                self.restart_samba,
            ),
            c_menu_item(
                TXT_SFTP_SERVICES_RESTART_SSH,
                "ssh",
                self.restart_ssh,
            ),
            c_menu_item(
                text_color(TXT_SFTP_SERVICES_RESTART_ALL, en_color.BRIGHT_YELLOW),
                "all",
                self.restart_all,
            ),
        ]

    @tracked_operation("sftp.services.restart_samba")
    def restart_samba(self, sel_item: c_menu_item) -> onSelReturn:
        if not confirm(TXT_SFTP_SERVICES_CONFIRM_SAMBA):
            return onSelReturn().errRet(TXT_SFTP_MENU_CANCELLED)
        if not restartSambaService():
            return onSelReturn().errRet(TXT_SFTP_SERVICES_SAMBA_FAILED)
        return onSelReturn().okRet(TXT_SFTP_SERVICES_SAMBA_OK)

    @tracked_operation("sftp.services.restart_ssh")
    def restart_ssh(self, sel_item: c_menu_item) -> onSelReturn:
        if not confirm(TXT_SFTP_SERVICES_CONFIRM_SSH):
            return onSelReturn().errRet(TXT_SFTP_MENU_CANCELLED)
        if not restart_sshd():
            return onSelReturn().errRet(TXT_SFTP_SERVICES_SSH_FAILED)
        return onSelReturn().okRet(TXT_SFTP_SERVICES_SSH_OK)

    @tracked_operation("sftp.services.restart_all")
    def restart_all(self, sel_item: c_menu_item) -> onSelReturn:
        if not confirm(TXT_SFTP_SERVICES_CONFIRM_ALL):
            return onSelReturn().errRet(TXT_SFTP_MENU_CANCELLED)

        # Validate both configs before touching either service so the combined
        # action never performs a partial restart merely because the other
        # daemon already has an invalid configuration.
        if not validateSambaConfig():
            return onSelReturn().errRet(TXT_SFTP_SERVICES_SAMBA_CONFIG_INVALID)
        if not validate_sshd_config():
            return onSelReturn().errRet(TXT_SFTP_SERVICES_SSH_CONFIG_INVALID)
        if not restartSambaService():
            return onSelReturn().errRet(TXT_SFTP_SERVICES_SAMBA_FAILED)
        if not restart_sshd():
            return onSelReturn().errRet(TXT_SFTP_SERVICES_ALL_SSH_FAILED)
        return onSelReturn().okRet(TXT_SFTP_SERVICES_ALL_OK)
