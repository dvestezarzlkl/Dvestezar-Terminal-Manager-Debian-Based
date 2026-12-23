import inspect
from pathlib import Path
import unittest
from unittest.mock import patch

from libs.JBLibs.c_menu import c_menu_block_items
from libs.JBLibs.format import bytesTx
from libs.JBLibs.fs_utils import lsblkDiskInfo
from libs.JBLibs.term import en_color, text_color, text_remove_terminal_ASCII_ESC
from libs.app.menus.app_10_disk.device_policy import is_manageable_storage_device
from libs.app.menus.app_10_disk.menu import (
    _can_write_whole_disk,
    _collect_mountpoints,
    _format_mountpoints,
    m_disk_oper,
    menu,
)


def device(
    name: str,
    *,
    type_: str = "disk",
    mountpoints: list[str] | None = None,
    children: list[lsblkDiskInfo] | None = None,
    ptuuid: str = "disk-id",
) -> lsblkDiskInfo:
    return lsblkDiskInfo(
        name=name,
        label="",
        size=1024,
        fstype="ext4" if type_ == "part" else "",
        type=type_,
        uuid="",
        partuuid="",
        mountpoints=mountpoints or [],
        children=children or [],
        ptuuid=ptuuid,
    )


class DiskMenuSystemDiskTests(unittest.TestCase):
    def system_disk(self) -> lsblkDiskInfo:
        bios = device("sda1", type_="part")
        root = device("sda2", type_="part", mountpoints=["/"])
        return device("sda", children=[bios, root])

    def test_system_parent_is_read_only(self):
        disk = self.system_disk()

        self.assertTrue(disk.isSystemDisk)
        self.assertFalse(_can_write_whole_disk(disk))

    def test_regular_disk_allows_whole_disk_operations(self):
        data = device("sdb1", type_="part", mountpoints=["/mnt/data"])
        disk = device("sdb", children=[data])

        self.assertTrue(_can_write_whole_disk(disk))

    def test_mountpoints_are_collected_from_children_and_rendered_as_paths(self):
        disk = self.system_disk()

        self.assertEqual(_collect_mountpoints(disk), ["/"])
        self.assertEqual(_format_mountpoints(disk), "/")
        self.assertEqual(_format_mountpoints(device("sdc")), "-")

    def test_disk_table_clips_mountpoint_in_aligned_rows_and_keeps_each_disk(self):
        system = self.system_disk()
        part = device(
            "sdb1",
            type_="part",
            mountpoints=["/mnt/very-long-production-mountpoint"],
        )
        disk = device("sdb", children=[part])
        subject = menu()
        subject.curDir = None
        with patch(
            "libs.app.menus.app_10_disk.menu.lsblk_list_disks",
            return_value={"sda": system, "sdb": disk},
        ) as inventory, patch("libs.app.menus.app_10_disk.menu.basicTitle", return_value=c_menu_block_items()), patch(
            "libs.app.menus.app_10_disk.menu.c_other.getDiskDisplayName",
            side_effect=lambda item: text_color(item.name, en_color.BRIGHT_CYAN),
        ):
            subject.onShowMenu()

        inventory.assert_called_once_with(False)
        first, second = [item for item in subject.menu if isinstance(item.data, lsblkDiskInfo)]
        self.assertEqual((first.choice, second.choice), ("00", "01"))
        self.assertIs(first.data, system)
        self.assertIs(second.data, disk)
        self.assertIsInstance(second.onSelect, m_disk_oper)
        self.assertIn(text_color("sdb", en_color.BRIGHT_CYAN), second.label)
        first_text = text_remove_terminal_ASCII_ESC(first.label)
        second_text = text_remove_terminal_ASCII_ESC(second.label)
        self.assertEqual([i for i, char in enumerate(first_text) if char == "|"],
                         [i for i, char in enumerate(second_text) if char == "|"])
        self.assertEqual(len(second_text.split("|")[-1].strip()), 24)
        self.assertTrue(second_text.rstrip().endswith("…"))

    def test_partition_table_keeps_system_partition_read_only_and_editable_choice_bound(self):
        system = device("sda2", type_="part", mountpoints=["/"])
        regular = device("sda3", type_="part", mountpoints=["/srv/data"])
        disk = device("sda", children=[system, regular])
        subject = m_disk_oper()
        subject.diskName = disk.name
        with patch("libs.app.menus.app_10_disk.menu.getDiskyByName", return_value=disk), patch(
            "libs.app.menus.app_10_disk.menu.basicTitle", return_value=c_menu_block_items(),
        ), patch("libs.app.menus.app_10_disk.menu.c_other.getDiskDisplayName", return_value=disk.name), patch(
            "libs.app.menus.app_10_disk.menu.ptuuid_repair.get_pending_change", return_value=None,
        ):
            subject.onShowMenu()

        system_row = next(item for item in subject.menu if item.atRight == "systémová partition")
        editable = next(item for item in subject.menu if item.choice == "00")
        self.assertTrue(text_remove_terminal_ASCII_ESC(system_row.label).startswith("sda2"))
        self.assertFalse(system_row.choice)
        self.assertIsNone(system_row.onSelect)
        self.assertIs(editable.data, regular)

    def test_backup_and_restore_callbacks_reject_live_system_disk(self):
        operation = m_disk_oper()
        operation.diskInfo = self.system_disk()

        backup = operation.backup_disk(None)
        restore = operation.restore_disk(None)

        self.assertFalse(backup.ok)
        self.assertIn("živého systémového disku", backup.err)
        self.assertFalse(restore.ok)
        self.assertIn("živém systémovém disku", restore.err)

    def test_main_menu_loads_complete_disk_tree(self):
        source = inspect.getsource(menu.onShowMenu)

        self.assertIn("lsblk_list_disks(False)", source)
        self.assertNotIn("lsblk_list_disks(True)", source)

    def test_disk_detail_header_shows_ptuuid_after_disk_name(self):
        source = inspect.getsource(m_disk_oper.onShowMenu)

        disk_pos = source.index('("Disk"')
        ptuuid_pos = source.index('("PTUUID"')
        size_pos = source.index('("Size"')
        self.assertLess(disk_pos, ptuuid_pos)
        self.assertLess(ptuuid_pos, size_pos)
        self.assertIn("disk.ptuuid or '-'", source)

    def test_device_policy_keeps_storage_and_hides_internal_devices(self):
        for storage in (
            device("sda"),
            device("nvme0n1"),
            device("mmcblk0"),
            device("loop0", type_="loop"),
        ):
            self.assertTrue(is_manageable_storage_device(storage), storage.name)

        for internal in (
            device("zram0"),
            device("mtdblock0"),
            device("mmcblk0boot0"),
            device("mmcblk0boot1"),
            device("mmcblk0rpmb"),
        ):
            self.assertFalse(is_manageable_storage_device(internal), internal.name)

    def test_swap_menu_lists_all_swaps_but_edits_only_files(self):
        from libs.JBLibs.fs_swap import curMemInfo, swap_info
        from libs.app.menus.app_12_swap.menu import m_swap_img_mngr, menu as swap_menu

        partition = swap_info(Path("/dev/zram0"), "partition", bytesTx(1024), bytesTx(640), 100)
        swap_file = swap_info(Path("/swap.img"), "file", bytesTx(1024), bytesTx(900), -2)
        subject = swap_menu()
        with patch("libs.app.menus.app_12_swap.menu.basicTitle", return_value=c_menu_block_items()), patch(
            "libs.app.menus.app_12_swap.menu.swp.getCurMemInfo",
            return_value=curMemInfo(bytesTx(2048), bytesTx(1024), bytesTx(1024), bytesTx(512)),
        ), patch(
            "libs.app.menus.app_12_swap.menu.swp.getListOfActiveSwaps", return_value=[partition, swap_file],
        ) as inventory:
            subject.onShowMenu()

        inventory.assert_called_once_with(False)
        read_only = next(item for item in subject.menu if item.atRight == "informativní")
        editable = next(item for item in subject.menu if item.choice == "00")
        self.assertIn("/dev/zram0", read_only.label)
        self.assertIn("partition", read_only.label)
        self.assertIn(text_color(str(partition.used), en_color.BRIGHT_YELLOW), read_only.label)
        self.assertFalse(read_only.choice)
        self.assertIsNone(read_only.onSelect)
        self.assertIn(text_color(str(swap_file.used), en_color.BRIGHT_RED), editable.label)
        self.assertIs(editable.data, swap_file)
        self.assertIsInstance(editable.onSelect, m_swap_img_mngr)


if __name__ == "__main__":
    unittest.main()
