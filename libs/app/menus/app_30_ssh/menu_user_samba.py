"""Local Samba user UI; shared JBLibs passdb owns all account mutations."""
from __future__ import annotations

import pwd
from .lng.default import *
from libs.JBLibs.helper import loadLng
loadLng()

from libs.JBLibs import samba_passdb as samba
from libs.JBLibs.c_menu import c_menu_item, c_menu_block_items, onSelReturn
from libs.JBLibs.input import confirm, get_pwd_confirm, get_username, select, select_item
from libs.JBLibs.systemUserManager import sshMng
from libs.JBLibs.ssh_security import password_state
from libs.JBLibs.sftp.glob import BASE_DIR
from libs.app.managed_user_profile_control import managed_profile_control
from libs.app.runtime_lock import RuntimeLockError, runtime_operation
from libs.app.user_access_profiles import LocalProfileError, profile_record, terminal_restricted
from .ssh_menu import ssh_menu


_EDITABLE = (samba.ABSENT, samba.PRESENT, samba.DISABLED)


def _ownership_reason(username: str, *, creating: bool = False) -> str:
    if username.lower() in ("root", samba.SERVICE_USER):
        return TXT_SAMBA_PROTECTED
    if managed_profile_control(username).authoritative:
        return TXT_SAMBA_MANAGED
    if not creating:
        try:
            user = pwd.getpwnam(username)
        except (KeyError, OSError):
            return TXT_SAMBA_UNKNOWN
        if user.pw_uid == 0:
            return TXT_SAMBA_PROTECTED
        if user.pw_dir == BASE_DIR or user.pw_dir.startswith(BASE_DIR + "/"):
            return TXT_SAMBA_SFTP
    try:
        from ..app_33_sftpmanagr.sftp_manager_hlp import load_config, find_user
        ok, _, config = load_config()
        if (
            not ok or not isinstance(config, dict)
            or not isinstance(config.get("users"), list)
            or any(not isinstance(item, dict) for item in config["users"])
        ):
            return TXT_SAMBA_UNKNOWN
        if find_user(config, username) is not None:
            return TXT_SAMBA_SFTP
    except Exception:
        return TXT_SAMBA_UNKNOWN
    return ""


def samba_status_label(username: str) -> str:
    if username.lower() in ("root", samba.SERVICE_USER):
        return TXT_SAMBA_STATE_PROTECTED
    return samba.inspect_account(username).state


def _uid(username: str) -> int:
    try:
        return pwd.getpwnam(username).pw_uid
    except (KeyError, OSError):
        raise samba.SambaPassdbError("Local system account no longer exists.") from None


def _select_sync(prompt: str, *, create: bool) -> bool | None:
    result = select(
        prompt,
        [
            select_item(TXT_SAMBA_UNIX_ONLY, data=False),
            select_item(TXT_SAMBA_UNIX_CREATE if create else TXT_SAMBA_UNIX_UPDATE, data=True),
        ],
        title=TXT_SAMBA_MENU, processingText="",
    ).item
    return None if result is None else bool(result.data)


def _perform(username: str, password: str | None, expected: samba.AccountStatus,
             uid: int, operation: str) -> samba.AccountStatus:
    reason = _ownership_reason(username)
    if reason:
        raise samba.SambaPassdbError(reason)
    with runtime_operation("ssh.samba"):
        reason = _ownership_reason(username)
        if reason or _uid(username) != uid or samba.inspect_account(username) != expected:
            raise samba.SambaPassdbError(reason or TXT_SAMBA_CHANGED)
        if operation == "create":
            return samba.create_account(username, password, expected_uid=uid, expected=expected)
        if operation == "update":
            return samba.change_password(username, password, expected_uid=uid, expected=expected)
        if operation == "delete":
            return samba.delete_account(username, expected_uid=uid, expected=expected)
        raise ValueError("Unsupported Samba action.")


def _select_create_mode():
    if samba.inspect_backend().state != samba.AVAILABLE:
        return "unix"
    result = select(
        TXT_SAMBA_CREATE_SELECT,
        [
            select_item(TXT_SAMBA_UNIX_ONLY, data="unix"),
            select_item(TXT_SAMBA_UNIX_CREATE, data="both"),
            select_item(TXT_SMB_PROFILE_CREATE, data="smb-only"),
        ],
        title=TXT_SAMBA_MENU, processingText="",
    ).item
    return None if result is None else result.data


def create_system_user():
    """Choose one account type; never persist the entered password."""
    mode = _select_create_mode()
    if mode is None:
        return None
    if mode == "smb-only":
        from .user_smb_profile import create_smb_only
        username = get_username(TXT_SMB_PROFILE_USERNAME, True)
        if not username:
            return None
        password = get_pwd_confirm()
        if not password or not confirm(TXT_SAMBA_CONFIRM_CREATE.format(user=username)):
            return None
        try:
            create_smb_only(username, password)
            return onSelReturn().okRet(TXT_SMB_PROFILE_CREATED)
        except (LocalProfileError, samba.SambaPassdbError, RuntimeLockError) as exc:
            return onSelReturn().errRet(str(exc))
    selected = None

    def before_create(username):
        nonlocal selected
        if terminal_restricted(username):
            return TXT_SMB_PROFILE_CHANGED
        state = samba.inspect_account(username)
        if state.state in (samba.PRESENT, samba.DISABLED):
            return TXT_SAMBA_ORPHAN
        if mode == "both":
            if state.state != samba.ABSENT or _ownership_reason(username, creating=True):
                return TXT_SAMBA_CHANGED
            selected = state
        return None

    def after_password(username, password):
        if selected is None:
            return None
        try:
            _perform(username, password, selected, _uid(username), "create")
        except (samba.SambaPassdbError, RuntimeLockError) as exc:
            return TXT_SAMBA_CREATE_PARTIAL.format(reason=str(exc))
        return None

    return sshMng.createSysUser(before_create=before_create, after_password=after_password)

def change_system_password(username: str):
    if terminal_restricted(username):
        return TXT_SMB_PROFILE_CHANGED
    state = samba.inspect_account(username)
    if state.state not in _EDITABLE or _ownership_reason(username):
        return sshMng.changeSystemUserPwd(username)
    choice = _select_sync(TXT_SAMBA_PASSWORD_SELECT, create=state.state == samba.ABSENT)
    if choice is None:
        return None
    if not choice:
        return sshMng.changeSystemUserPwd(username)
    return change_both_passwords(username, state)


def change_both_passwords(username: str, state: samba.AccountStatus):
    reason = _ownership_reason(username)
    if reason or state.state not in _EDITABLE:
        return reason or TXT_SAMBA_CHANGED
    restricted = terminal_restricted(username)
    if restricted:
        from .user_smb_profile import health
        if health(username):
            return TXT_SMB_PROFILE_UNKNOWN
    try:
        uid = _uid(username)
        if password_state(username).locked is None:
            return TXT_SAMBA_UNIX_LOCK_UNKNOWN
        if samba.inspect_account(username) != state:
            return TXT_SAMBA_CHANGED
    except samba.SambaPassdbError as exc:
        return str(exc)

    def after_password(name, password):
        try:
            _perform(name, password, state, uid,
                     "create" if state.state == samba.ABSENT else "update")
        except (samba.SambaPassdbError, RuntimeLockError) as exc:
            return TXT_SAMBA_PASSWORD_PARTIAL.format(reason=str(exc))
        return None

    with runtime_operation("ssh.samba.password"):
        if _uid(username) != uid or terminal_restricted(username) != restricted:
            return TXT_SAMBA_CHANGED
        try:
            return sshMng.changeSystemUserPwd(username, after_password=after_password)
        finally:
            if restricted and password_state(username).locked is not True:
                if sshMng.lockSystemUserPwd(username) or password_state(username).locked is not True:
                    raise LocalProfileError("Unix password lock could not be verified; repair SMB-only profile.")


def delete_system_user(username: str):
    """Existing confirmed backup/removal flow, with passdb removal before userdel."""
    from libs.app.remove_instance import remove_node_instance
    reason = _ownership_reason(username)
    if reason:
        return reason
    try:
        uid = _uid(username)
        record = profile_record(username)
        if record is not None and record.uid != uid:
            return TXT_SMB_PROFILE_UNKNOWN
        state = samba.inspect_account(username)
        if state.state not in (*_EDITABLE, samba.UNAVAILABLE):
            return TXT_SAMBA_DELETE_UNVERIFIED
        if state.state in (samba.PRESENT, samba.DISABLED):
            if not confirm(TXT_SAMBA_DELETE_WITH_UNIX.format(user=username)):
                return None
        removed = False

        def before_remove(name):
            nonlocal removed
            reason = _ownership_reason(name)
            if reason or _uid(name) != uid or samba.inspect_account(name) != state:
                return reason or TXT_SAMBA_CHANGED
            if state.state in (samba.PRESENT, samba.DISABLED):
                try:
                    _perform(name, None, state, uid, "delete")
                    removed = True
                except (samba.SambaPassdbError, RuntimeLockError) as exc:
                    return TXT_SAMBA_DELETE_ABORT.format(reason=str(exc))
            return None

        error = remove_node_instance(
            username, True, expected_uid=uid, before_user_delete=before_remove,
        )
        if error and removed:
            return TXT_SAMBA_DELETE_PARTIAL.format(reason=error)
        if not error and record is not None:
            try:
                pwd.getpwnam(username)
            except KeyError:
                from .user_smb_profile import cleanup_deleted_profile
                cleanup_deleted_profile(username, uid)
        return error
    except (samba.SambaPassdbError, RuntimeLockError, LocalProfileError) as exc:
        return str(exc)


class menu_user_samba(ssh_menu):

    idleExitSafe = True
    choiceBack = None
    choiceQuit = None
    ESC_is_quit = True

    def onShowMenu(self):
        username = self._mData.selectedUser.userName
        state = samba.inspect_account(username)
        reason = _ownership_reason(username)
        backend = samba.inspect_backend()
        self._setAppHeader(
            TXT_SAMBA_MENU, "",
            c_menu_block_items([
                (TXT_SAMBA_STATE, state.state),
                (TXT_SAMBA_BACKEND, state.backend or backend.backend or "-"),
                (TXT_SAMBA_SERVER_ROLE, backend.role or "-"),
                (TXT_SAMBA_GLOBAL_SYNC, {True: "yes", False: "no"}.get(backend.unix_password_sync, "-")),
            ]),
            username,
        )
        self.menu = []
        if reason:
            self.menu.append(c_menu_item(reason))
        elif state.state == samba.ABSENT:
            self.menu.append(c_menu_item(TXT_SAMBA_CREATE, "a", self.create))
        elif state.state in (samba.PRESENT, samba.DISABLED):
            self.menu.extend([
                c_menu_item(TXT_SAMBA_UPDATE, "p", self.update),
                c_menu_item(TXT_SAMBA_UPDATE_BOTH, "s", self.update_both),
                c_menu_item(TXT_SAMBA_DELETE, "d", self.delete),
            ])
        else:
            self.menu.append(c_menu_item(TXT_SAMBA_UNAVAILABLE))
        if backend.reason:
            self.menu.append(c_menu_item(backend.reason))
        self.menu.append(c_menu_item(TXT_SAMBA_LOCAL_NOTE))

    def create(self, selItem):
        return self._action("create")

    def update(self, selItem):
        return self._action("update")

    def update_both(self, selItem):
        username = self._mData.selectedUser.userName
        try:
            state = samba.inspect_account(username)
            if state.state not in (samba.PRESENT, samba.DISABLED):
                return onSelReturn().errRet(TXT_SAMBA_CHANGED)
            if not confirm(TXT_SAMBA_CONFIRM_BOTH.format(user=username)):
                return None
            self.menuRecycle = True
            return change_both_passwords(username, state)
        except (samba.SambaPassdbError, LocalProfileError, RuntimeLockError) as exc:
            return onSelReturn().errRet(str(exc))

    def delete(self, selItem):
        return self._action("delete")

    def _action(self, operation: str):
        username = self._mData.selectedUser.userName
        try:
            reason = _ownership_reason(username)
            if reason:
                return onSelReturn().errRet(reason)
            uid = _uid(username)
            state = samba.inspect_account(username)
            allowed = (samba.ABSENT,) if operation == "create" else (samba.PRESENT, samba.DISABLED)
            if state.state not in allowed:
                return onSelReturn().errRet(TXT_SAMBA_CHANGED)
            if not confirm({
                "create": TXT_SAMBA_CONFIRM_CREATE,
                "update": TXT_SAMBA_CONFIRM_UPDATE,
                "delete": TXT_SAMBA_CONFIRM_DELETE,
            }[operation].format(user=username)):
                return None
            password = None if operation == "delete" else get_pwd_confirm()
            if operation != "delete" and not password:
                return None
            result = _perform(username, password, state, uid, operation)
            self.menuRecycle = True
            return onSelReturn().okRet(TXT_SAMBA_DONE.format(state=result.state))
        except (samba.SambaPassdbError, RuntimeLockError) as exc:
            self.menuRecycle = True
            return onSelReturn().errRet(TXT_SAMBA_FAILED.format(reason=str(exc)))
