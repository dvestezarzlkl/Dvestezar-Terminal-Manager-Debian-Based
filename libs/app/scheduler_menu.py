"""Local scheduler controls and independent persisted job status."""
from __future__ import annotations

from datetime import datetime

from .lng.default import *
from libs.JBLibs.helper import loadLng
loadLng()

from libs.JBLibs.c_menu import c_menu, c_menu_block_items, c_menu_item, onSelReturn
from libs.JBLibs.input import confirm, select, select_item
from libs.app import cfg
from libs.app.hub.scheduler import set_schedule, timer_status
from libs.app.hub.sync_policy import effective_sync_mode
from libs.app.hub.systemd_diagnostics import inspect_timer_sync
from libs.app.scheduler_state import SchedulerStateError, load_history, load_pending
from libs.app.scheduler_tick import HUB_INTERVALS


def _date(value: int) -> str:
    if not value:
        return "-"
    try:
        return datetime.fromtimestamp(value).strftime("%Y-%m-%d %H:%M")
    except (ValueError, OSError, OverflowError):
        return "?"


class SchedulerMenu(c_menu):
    choiceBack = None
    ESC_is_quit = True

    def onShowMenu(self):
        self.title = c_menu_block_items([TXT_SCHEDULER_TITLE])
        self.subTitle = c_menu_block_items([
            (TXT_SCHEDULER_TIMER, timer_status()),
            (TXT_SCHEDULER_HUB_MODE, effective_sync_mode()),
        ])
        try:
            status = inspect_timer_sync()
            self.subTitle.append((TXT_SCHEDULER_NEXT, status.next_run))
        except (OSError, RuntimeError, ValueError):
            self.subTitle.append((TXT_SCHEDULER_NEXT, "?"))
        try:
            history = load_history()
            pending = load_pending()
            self.subTitle.append((TXT_SCHEDULER_RELEASE, history.available_version or "-"))
            for label, job in (
                (TXT_SCHEDULER_CHECK, history.check),
                (TXT_SCHEDULER_INSTALL, history.update),
                (TXT_SCHEDULER_HUB, history.hub),
            ):
                self.subTitle.append((label, job.result))
                self.subTitle.append((TXT_SCHEDULER_ATTEMPT, _date(job.attempt)))
                self.subTitle.append((TXT_SCHEDULER_SUCCESS, _date(job.success)))
            repair = pending is not None
        except SchedulerStateError:
            repair = True
        self.menu = [
            c_menu_item(TXT_SCHEDULER_CHECK, "c", self.toggle_check,
                        atRight="ON" if cfg.SCHEDULER_UPDATE_CHECK is True else "OFF"),
            c_menu_item(TXT_SCHEDULER_INSTALL, "a", self.toggle_install,
                        atRight="ON" if cfg.SCHEDULER_AUTO_INSTALL is True else "OFF"),
            c_menu_item(TXT_SCHEDULER_INTERVAL, "h", self.choose_interval,
                        atRight=f"{cfg.HUB_SYNC_INTERVAL_MINUTES} min"),
            c_menu_item(TXT_SCHEDULER_GATE),
        ]
        if repair:
            self.menu.append(c_menu_item(TXT_SCHEDULER_REPAIR))

    def toggle_check(self, selItem):
        old = cfg.SCHEDULER_UPDATE_CHECK
        new = old is not True
        if not confirm(TXT_SCHEDULER_CHECK_CONFIRM.format(state="ON" if new else "OFF")):
            return None
        try:
            set_schedule(effective_sync_mode(), update_check=new)
            cfg.SCHEDULER_UPDATE_CHECK = new
            cfg.save()
        except Exception:
            cfg.SCHEDULER_UPDATE_CHECK = old
            try:
                set_schedule(effective_sync_mode(), update_check=old is True)
            except Exception:
                pass
            return onSelReturn().errRet(TXT_SCHEDULER_SAVE_FAILED)
        self.menuRecycle = True
        return onSelReturn().okRet(TXT_SCHEDULER_SAVED)

    def toggle_install(self, selItem):
        old = cfg.SCHEDULER_AUTO_INSTALL
        new = old is not True
        if not confirm(TXT_SCHEDULER_INSTALL_CONFIRM.format(state="ON" if new else "OFF")):
            return None
        cfg.SCHEDULER_AUTO_INSTALL = new
        try:
            cfg.save()
        except Exception:
            cfg.SCHEDULER_AUTO_INSTALL = old
            return onSelReturn().errRet(TXT_SCHEDULER_SAVE_FAILED)
        self.menuRecycle = True
        return onSelReturn().okRet(TXT_SCHEDULER_SAVED)

    def choose_interval(self, selItem):
        result = select(
            TXT_SCHEDULER_INTERVAL,
            [select_item(f"{n} min" if n < 60 else f"{n // 60} h", str(n), n)
             for n in HUB_INTERVALS],
            title=TXT_SCHEDULER_TITLE, processingText="",
        )
        if result is None or result.item is None:
            return None
        value = result.item.data
        if type(value) is not int or value not in HUB_INTERVALS:
            return onSelReturn().errRet(TXT_SCHEDULER_SAVE_FAILED)
        old = cfg.HUB_SYNC_INTERVAL_MINUTES
        cfg.HUB_SYNC_INTERVAL_MINUTES = value
        try:
            cfg.save()
        except Exception:
            cfg.HUB_SYNC_INTERVAL_MINUTES = old
            return onSelReturn().errRet(TXT_SCHEDULER_SAVE_FAILED)
        self.menuRecycle = True
        return onSelReturn().okRet(TXT_SCHEDULER_SAVED)


def scheduler_menu_item():
    return c_menu_item(TXT_SCHEDULER_TITLE, "sched", SchedulerMenu())
