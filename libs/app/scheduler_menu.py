"""Local scheduler controls and independent persisted job status."""
from __future__ import annotations

from datetime import datetime
import time

from .lng.default import *
from libs.JBLibs.helper import loadLng
loadLng()

from libs.JBLibs.c_menu import c_menu, c_menu_block_items, c_menu_item, onSelReturn
from libs.JBLibs.input import confirm, select, select_item
from libs.JBLibs.term import en_color, text_color
from libs.app import cfg
from libs.app.hub.scheduler import set_schedule, timer_status
from libs.app.hub.sync_policy import effective_sync_mode
from libs.app.hub.systemd_diagnostics import inspect_timer_sync
from libs.app.self_updater import (
    UPDATE_CHANNEL_MAIN, UPDATE_CHANNEL_RELEASE, normalize_update_channel,
)
from libs.app.scheduler_state import (
    HUB_INTERVALS, UPDATE_CHECK_INTERVALS, Job, SchedulerStateError,
    load_history, load_pending, next_due_at,
)


def _date(value: int) -> str:
    if not value:
        return "-"
    try:
        return datetime.fromtimestamp(value).strftime("%Y-%m-%d %H:%M")
    except (ValueError, OSError, OverflowError):
        return "?"


def _interval_label(minutes: int) -> str:
    if type(minutes) is not int or minutes <= 0:
        return "?"
    if minutes < 60:
        return f"{minutes} min"
    hours, remainder = divmod(minutes, 60)
    return f"{hours} h" if remainder == 0 else f"{minutes} min"


def _toggle(value: bool) -> str:
    return text_color(
        "ON" if value else "OFF",
        en_color.BRIGHT_GREEN if value else en_color.BRIGHT_RED,
    )


_BUSY_RESULTS = frozenset({"busy", "checking", "installing", "running"})
_RETRY_RESULTS = frozenset({
    "blocked", "blocked-base", "blocked-hub", "blocked-policy", "failed",
    "repair-required", "unknown", "warning",
})


def _next_due_text(
    job: Job,
    *,
    enabled: bool,
    interval_minutes: object,
    now: int | None = None,
) -> str:
    if not enabled:
        return TXT_SCHEDULER_OFF
    if job.result in _BUSY_RESULTS:
        return TXT_SCHEDULER_BUSY
    if type(interval_minutes) is not int or interval_minutes <= 0:
        return TXT_SCHEDULER_UNKNOWN
    current = int(time.time()) if now is None else int(now)
    try:
        due_at = next_due_at(job, current, interval_minutes * 60)
    except ValueError:
        return TXT_SCHEDULER_UNKNOWN
    if due_at <= current:
        return TXT_SCHEDULER_DUE
    if job.result in _RETRY_RESULTS:
        return f"{TXT_SCHEDULER_RETRY}: {_date(due_at)}"
    return _date(due_at)


class SchedulerMenu(c_menu):

    idleExitSafe = True
    choiceBack = None
    ESC_is_quit = True

    def onShowMenu(self):
        self.title = c_menu_block_items([TXT_SCHEDULER_TITLE])
        self.subTitle = c_menu_block_items([
            (TXT_SCHEDULER_TIMER, timer_status()),
            (TXT_SCHEDULER_HUB_MODE, effective_sync_mode()),
            (
                TXT_SCHEDULER_UPDATE_CHANNEL,
                normalize_update_channel(
                    getattr(cfg, "SCHEDULER_UPDATE_CHANNEL", UPDATE_CHANNEL_MAIN)
                ),
            ),
        ])
        try:
            status = inspect_timer_sync()
            self.subTitle.append((TXT_SCHEDULER_NEXT, status.next_run))
        except (OSError, RuntimeError, ValueError):
            self.subTitle.append((TXT_SCHEDULER_NEXT, "?"))
        history = None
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
        if history is None:
            self.subTitle.append((TXT_SCHEDULER_NEXT_CHECK, TXT_SCHEDULER_UNKNOWN))
            self.subTitle.append((TXT_SCHEDULER_NEXT_HUB, TXT_SCHEDULER_UNKNOWN))
        else:
            self.subTitle.append((
                TXT_SCHEDULER_NEXT_CHECK,
                _next_due_text(
                    history.check,
                    enabled=cfg.SCHEDULER_UPDATE_CHECK is True,
                    interval_minutes=getattr(
                        cfg, "SCHEDULER_UPDATE_CHECK_INTERVAL_MINUTES", 15
                    ),
                ),
            ))
            self.subTitle.append((
                TXT_SCHEDULER_NEXT_HUB,
                _next_due_text(
                    history.hub,
                    enabled=(
                        cfg.HUB_ENABLED is True
                        and effective_sync_mode() == "timer"
                    ),
                    interval_minutes=cfg.HUB_SYNC_INTERVAL_MINUTES,
                ),
            ))
        self.menu = [
            c_menu_item(TXT_SCHEDULER_CHECK, "c", self.toggle_check,
                        atRight=_toggle(cfg.SCHEDULER_UPDATE_CHECK is True)),
            c_menu_item(TXT_SCHEDULER_INSTALL, "a", self.toggle_install,
                        atRight=_toggle(cfg.SCHEDULER_AUTO_INSTALL is True)),
            c_menu_item(
                TXT_SCHEDULER_CHECK_INTERVAL, "i", self.choose_check_interval,
                atRight=_interval_label(getattr(
                    cfg, "SCHEDULER_UPDATE_CHECK_INTERVAL_MINUTES", 15
                )),
            ),
            c_menu_item(
                TXT_SCHEDULER_UPDATE_CHANNEL,
                "r",
                self.choose_update_channel,
                atRight=normalize_update_channel(
                    getattr(cfg, "SCHEDULER_UPDATE_CHANNEL", UPDATE_CHANNEL_MAIN)
                ),
            ),
            c_menu_item(TXT_SCHEDULER_INTERVAL, "h", self.choose_interval,
                        atRight=_interval_label(cfg.HUB_SYNC_INTERVAL_MINUTES)),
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
            [select_item(_interval_label(n), str(n), n)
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

    def choose_check_interval(self, selItem):
        result = select(
            TXT_SCHEDULER_CHECK_INTERVAL,
            [select_item(_interval_label(n), str(n), n)
             for n in UPDATE_CHECK_INTERVALS],
            title=TXT_SCHEDULER_TITLE, processingText="",
        )
        if result is None or result.item is None:
            return None
        value = result.item.data
        if type(value) is not int or value not in UPDATE_CHECK_INTERVALS:
            return onSelReturn().errRet(TXT_SCHEDULER_SAVE_FAILED)
        old = getattr(cfg, "SCHEDULER_UPDATE_CHECK_INTERVAL_MINUTES", 15)
        cfg.SCHEDULER_UPDATE_CHECK_INTERVAL_MINUTES = value
        try:
            cfg.save()
        except Exception:
            cfg.SCHEDULER_UPDATE_CHECK_INTERVAL_MINUTES = old
            return onSelReturn().errRet(TXT_SCHEDULER_SAVE_FAILED)
        self.menuRecycle = True
        return onSelReturn().okRet(TXT_SCHEDULER_SAVED)

    def choose_update_channel(self, selItem):
        current = normalize_update_channel(
            getattr(cfg, "SCHEDULER_UPDATE_CHANNEL", UPDATE_CHANNEL_MAIN)
        )
        result = select(
            TXT_SCHEDULER_UPDATE_CHANNEL_PROMPT.format(current=current),
            [
                select_item(TXT_SCHEDULER_CHANNEL_MAIN, "M", UPDATE_CHANNEL_MAIN),
                select_item(
                    TXT_SCHEDULER_CHANNEL_RELEASE,
                    "P",
                    UPDATE_CHANNEL_RELEASE,
                ),
            ],
            title=TXT_SCHEDULER_UPDATE_CHANNEL,
            processingText="",
        )
        if result is None or result.item is None:
            return None
        value = normalize_update_channel(result.item.data)
        if value not in (UPDATE_CHANNEL_MAIN, UPDATE_CHANNEL_RELEASE):
            return onSelReturn().errRet(TXT_SCHEDULER_SAVE_FAILED)
        old = getattr(cfg, "SCHEDULER_UPDATE_CHANNEL", UPDATE_CHANNEL_MAIN)
        cfg.SCHEDULER_UPDATE_CHANNEL = value
        try:
            cfg.save()
        except Exception:
            cfg.SCHEDULER_UPDATE_CHANNEL = old
            return onSelReturn().errRet(TXT_SCHEDULER_SAVE_FAILED)
        self.menuRecycle = True
        return onSelReturn().okRet(TXT_SCHEDULER_SAVED)


def scheduler_menu_item():
    return c_menu_item(TXT_SCHEDULER_TITLE, "sched", SchedulerMenu())
