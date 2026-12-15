from .lng.default import * 
from libs.JBLibs.helper import loadLng,getUserHome
loadLng()

# cspell:ignore userdel
import os, shutil, pwd
from libs.JBLibs.systemUserManager import remove_system_user, SystemUserLifecycleError
from .backup import backup_node_instance_for
from .instanceHelper import instanceCheck
from .c_service_node import c_service_node
from libs.JBLibs.input import confirm,anyKey
from libs.JBLibs.term import cls

def remove_node_instance(username: str,ignoreCheckInstance:bool=False, noAnyKey:bool=False, *, expected_uid: int | None = None, before_user_delete=None) -> str:
    """
    Odstraní adresář uživatele systému, ale nejdřív jej zazálohuje.
    Primárně je určeno pro odstranění uživatelského adresáře s konfigurací node-red.  
    Ale lze použít i pro uživatele bez instance, tzn jakéhokoliv uživatele.    
    
    Parameters:
        username (str): Uživatelské jméno uživatele systému
        ignoreCheckInstance (bool): Ignorovat kontrolu existence instance, pak lze mazat i uživatele bez instance
        noAnyKey (bool): Nečekat na stisk klávesy po dokončení
        
    
    """
    if not ignoreCheckInstance and not instanceCheck(username):
        return TX_REM_ERR1
        
    guarded_home = None
    if expected_uid is not None:
        try:
            entry = pwd.getpwnam(username)
        except (KeyError, OSError):
            return TX_REM_ERR2
        if (
            entry.pw_uid != expected_uid or expected_uid <= 0
            or entry.pw_dir != '/home/' + username
            or os.path.islink(entry.pw_dir)
        ):
            return TXT_REM_SAFE_HOME
        guarded_home = entry.pw_dir

    cls()
    if not confirm(TXT_MENU_INSTN_del_inst0):
        return TX_REM_CANCEL
    
    if confirm(TXT_MENU_INSTN_del_inst1):
        return TX_REM_CANCEL
        
    # Confirm deletion
    confirm_username = input(f"Confirm removal by re-entering the username: ")
    if confirm_username != username:
        return TX_REM_ERR2

    srv=c_service_node(username)
    if not srv.ok and not ignoreCheckInstance:
        return TX_REM_ERR3
    
    if not srv.exists() and not ignoreCheckInstance:
        return TX_REM_ERR4.format(name=username)
    
    # Stop and disable the service
    if srv.running():
        print(TX_REM_TXT0)
        srv.stop()
        if srv.running() and not ignoreCheckInstance:
            return TX_REM_ERR5
    
    if srv.enabled():
        print(TX_REM_TXT1)
        srv.disable()
        if srv.enabled() and not ignoreCheckInstance:
            return TX_REM_ERR6

    print(TX_REM_TXT2)
    print("")
    # Create backup of user's home directory
    if guarded_home is not None:
        if os.path.exists(guarded_home):
            backup_result = backup_node_instance_for(username)
            if backup_result != TX_OK:
                return TXT_REM_BACKUP_FAILED.format(reason=backup_result)
        try:
            current = pwd.getpwnam(username)
            if current.pw_uid != expected_uid or current.pw_dir != guarded_home:
                return TX_REM_ERR2
            if before_user_delete is not None:
                error = before_user_delete(username)
                if error:
                    return error
            current = pwd.getpwnam(username)
            if current.pw_uid != expected_uid or current.pw_dir != guarded_home:
                return TX_REM_ERR2
            remove_system_user(username, expected_home=guarded_home)
        except (KeyError, OSError, SystemUserLifecycleError) as exc:
            return TXT_REM_VERIFY_FAILED.format(reason=str(exc))
        print(TX_REM_TXT_OK.format(name=username))
        if not noAnyKey:
            anyKey()
        return None

    backup_node_instance_for(username)

    # Remove the user from the system (legacy Node-RED path)
    os.system(f'sudo userdel -r {username}')

    # Clean up remaining files in home directory
    p=getUserHome(username)
    if os.path.exists(p):        
        shutil.rmtree(p)

    print(TX_REM_TXT_OK.format(name=username))
    if not noAnyKey:
        anyKey()
    return None