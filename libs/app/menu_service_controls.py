"""Shared SysApps service controls backed by JBLibs c_service."""

from typing import Callable, Mapping

from libs.JBLibs.c_menu import c_menu_item, onSelReturn
from libs.JBLibs.systemdService import ServiceAction, available_service_actions, c_service, c_service_status


def service_items(
    service: c_service,
    status: c_service_status,
    entries: Mapping[ServiceAction, tuple[str, str, Callable[[c_menu_item], onSelReturn | None]]],
) -> list[c_menu_item]:
    """Build the same lifecycle choices with app-provided labels and callbacks."""
    return [
        c_menu_item(label, key, callback, data=action)
        for action in available_service_actions(service, status)
        for label, key, callback in (entries[action],)
    ]
