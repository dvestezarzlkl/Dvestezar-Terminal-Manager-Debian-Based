from pathlib import Path
from libs.JBLibs import fs_swap as swp
from libs.JBLibs.c_menu import (
    c_menu,
    c_menu_item,
    c_menu_title_label,
    c_menu_block_items,
    onSelReturn,
)
from libs.app.disk_hlp import c_other,disk_settings
from libs.JBLibs.helper import loadLng
from libs.JBLibs.input import (
    get_input,
    confirm,
    reset,
    inputCliSize,
    anyKey,
    text_color,
    en_color
)
from libs.JBLibs.table import TableField, render_table_rows
from .lng.default import *

loadLng()

def basicTitle(add:str|list=None, dir:str|Path|None=None) -> c_menu_block_items:
    return c_other.basicTitle(
        menuName=_MENU_NAME_,
        menuVer=menu._VERSION_,
        add=add,
        dir=dir
    )

_MENU_NAME_:str = "Swap manager"

class menu(c_menu):
    """Menu pro správu SWAP souborů
    """

    idleExitSafe = True
    
    _VERSION_:str="2.5.4"
    
    minMenuWidth=80
    
    def onEnterMenu(self) -> None:
        disk_settings.init()
    
    def onShowMenu(self) -> None:
        mem_nfo=swp.getCurMemInfo()
        
        self.title=basicTitle()
        self.subTitle=c_menu_block_items([
            (text_color("Total Memory", color=en_color.BRIGHT_BLUE),text_color(f"{mem_nfo.mem_total}", color=en_color.BRIGHT_BLUE)),
            ("Free Memory",f"{mem_nfo.mem_available}"),
            ("Used Memory",f"{mem_nfo.mem_used} {mem_nfo.mem_usage_percent:.2f}%"),
            (text_color("Total SWAP", color=en_color.BRIGHT_BLUE),text_color(f"{mem_nfo.swap_total}", color=en_color.BRIGHT_BLUE)),
            ("Free SWAP",f"{mem_nfo.swap_free}"),
            ("Used SWAP",f"{mem_nfo.swap_used} {mem_nfo.swap_usage_percent:.2f}%"),
        ])
        
        
        self.menu=[]
        self.menu.append( c_menu_title_label("SWAP Manager") )
        self.menu.append( c_menu_item("Přidat SWAP soubor", "a", self.create_swap_img) )
        self.menu.append( c_menu_item("Ukaž procesy využívající SWAP", "p", self.show_swap_processes) )

        self.menu.append( c_menu_title_label(text_color("Aktivní SWAP", color=en_color.BRIGHT_CYAN) ) )
        swaps = swp.getListOfActiveSwaps(False)
        if not swaps:
            self.menu.append( c_menu_item( text_color("Žádný aktivní SWAP.",color=en_color.BRIGHT_RED) ) )
        else:
            fields = {
                "device": TableField(TXT_SWAP_TABLE_DEVICE),
                "type": TableField(TXT_SWAP_TABLE_TYPE),
                "size": TableField(TXT_SWAP_TABLE_SIZE, align="right"),
                "used": TableField(TXT_SWAP_TABLE_USED, str, align="right"),
                "priority": TableField(TXT_SWAP_TABLE_PRIORITY, align="right"),
            }
            data = []
            for swap in swaps:
                used = str(swap.used)
                size = int(swap.size)
                if size > 0:
                    percent = round(int(swap.used) / size * 100, 2)
                    color = en_color.BRIGHT_GREEN
                    if percent > 80:
                        color = en_color.BRIGHT_RED
                    elif percent > 50:
                        color = en_color.BRIGHT_YELLOW
                    used = text_color(used, color)
                data.append((swap.file, swap.type, swap.size, used, swap.priority))

            heading, *rows = render_table_rows(data, fields).rows
            self.menu.append(c_menu_item(text_color(heading, en_color.BRIGHT_BLACK)))
            choice = 0
            for swap, row in zip(swaps, rows, strict=True):
                itm = c_menu_item(row)
                if swap.type == "file":
                    itm.choice=f"{choice:02}"
                    itm.onSelect=m_swap_img_mngr()
                    itm.data=swap
                    itm.atRight="menu"
                    choice+=1
                else:
                    itm.atRight="informativní"
                self.menu.append( itm )
                
    def create_swap_img(self,selItem:c_menu_item) -> None|onSelReturn:
        ret = onSelReturn()
        reset()
        flnm=get_input(
            "Zadejte název pro nový SWAP .img soubor, bez přípony",
            minMessageWidth=self.minMenuWidth,
        )
        flnm = Path("/") / flnm
        flnm=flnm.with_suffix(".img")
        if flnm.is_file():
            return ret.errRet(f"SWAP .img soubor již existuje: {str(flnm)}")
         
        return swp.swap_mng.create_swap_img(
            flnm,
            None,
            minMessageWidth=self.minMenuWidth
        )
        
    def show_swap_processes(self,selItem:c_menu_item) -> None|onSelReturn:
        ret = onSelReturn()
        from libs.JBLibs.fs_swap_nfo import print_table
        try:
            print_table()
        except Exception as e:
            return ret.errRet(f"Chyba při získávání procesů využívajících SWAP: {e}")
        anyKey()
        return ret
            

class m_swap_img_mngr(c_menu):
    """Menu pro správu vybraného SWAP .img souboru
    """

    idleExitSafe = True
    
    minMenuWidth=80
    selectedImage:swp.swap_info=None
    
    def onEnterMenu(self) -> None:
        x:swp.swap_info=self._mData
        self.selectedImage=x
    
    def onShowMenu(self) -> None:
        self.title=basicTitle()
        self.title.append( ("SWAP Image Manager",'c') )
        self.subTitle=c_menu_block_items([
            (f"SWAP Device",f"{self.selectedImage.file}"),
            (f"Type",f"{self.selectedImage.type}"),
            (f"Size",f"{self.selectedImage.size}"),
            (f"Used",f"{self.selectedImage.used}"),
            (f"Priority",f"{self.selectedImage.priority}"),
        ])
        
        self.menu=[]
        self.menu.append( c_menu_title_label(f"SWAP Image Menu: {self.selectedImage.file}") )
        self.menu.append( c_menu_item(text_color("Odebrat SWAP image", color=en_color.BRIGHT_RED), "r", self.remove_swap) )
        self.menu.append( c_menu_item("Změnit velikost SWAP .img souboru", "s", self.resize_swap_img) )
            
    def resize_swap_img(self,selItem:c_menu_item) -> None|onSelReturn:
        ret = onSelReturn()
        reset()
        x = inputCliSize(
            "100MB",
            minMessageWidth=self.minMenuWidth
        )
        if x is None:
            return ret.errRet("Zrušeno uživatelem.")
        
        print(f"Měním velikost SWAP .img souboru {self.selectedImage.file} na {x}...")
        self.menuRecycle=True
        return swp.swap_mng.modifySizeSwapFile(
            self.selectedImage.file,
            x.inBytes
        )
    
    def remove_swap(self,selItem:c_menu_item) -> None|onSelReturn:
        if not confirm(text_color(f" Opravdu chcete odebrat SWAP image {self.selectedImage.file}? ", color=en_color.BRIGHT_RED,inverse=True,bold=True)):
            return onSelReturn(err="Zrušeno uživatelem.")
        
        print(f"Odebírám SWAP image {self.selectedImage.file}...")
        x=swp.swap_mng.remove_swap_img(self.selectedImage.file)
        x:onSelReturn
        x.endMenu=True # po odebrání se vracíme o úroveň výš
        return x
