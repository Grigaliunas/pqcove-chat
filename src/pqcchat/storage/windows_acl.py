"""Owner-only access control lists for Windows, where POSIX file modes do nothing."""

from __future__ import annotations

import sys
from pathlib import Path

# SDDL names for the two accounts that keep access besides the current user,
# as they do inside a Windows user profile: SYSTEM and local Administrators.
_KEPT_ACCOUNTS = ("SY", "BA")


if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    _TOKEN_QUERY = 0x0008
    _TOKEN_USER = 1
    _SDDL_REVISION_1 = 1
    _SE_FILE_OBJECT = 1
    _DACL_SECURITY_INFORMATION = 0x00000004
    _PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    _kernel32.GetCurrentProcess.argtypes = []
    _kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL
    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.LocalFree.restype = ctypes.c_void_p

    _advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    _advapi32.OpenProcessToken.restype = wintypes.BOOL
    _advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    _advapi32.GetTokenInformation.restype = wintypes.BOOL
    _advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    _advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.ULONG),
    ]
    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
    _advapi32.GetSecurityDescriptorDacl.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.BOOL),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.BOOL),
    ]
    _advapi32.GetSecurityDescriptorDacl.restype = wintypes.BOOL
    _advapi32.SetNamedSecurityInfoW.argtypes = [
        wintypes.LPCWSTR,
        ctypes.c_int,
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    _advapi32.SetNamedSecurityInfoW.restype = wintypes.DWORD

    def _current_user_sid() -> str:
        """Security identifier of the account this process runs as, as ``S-1-...``."""
        token = wintypes.HANDLE()
        if not _advapi32.OpenProcessToken(
            _kernel32.GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(token)
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            size = wintypes.DWORD()
            # The first call only reports how large the buffer must be.
            _advapi32.GetTokenInformation(token, _TOKEN_USER, None, 0, ctypes.byref(size))
            buffer = ctypes.create_string_buffer(size.value)
            if not _advapi32.GetTokenInformation(
                token, _TOKEN_USER, buffer, size, ctypes.byref(size)
            ):
                raise ctypes.WinError(ctypes.get_last_error())
            # TOKEN_USER begins with a pointer to the identifier, which is in the same buffer.
            sid = ctypes.c_void_p.from_buffer(buffer)
            text = ctypes.c_void_p()
            if not _advapi32.ConvertSidToStringSidW(sid, ctypes.byref(text)):
                raise ctypes.WinError(ctypes.get_last_error())
            try:
                return ctypes.wstring_at(text)
            finally:
                _kernel32.LocalFree(text)
        finally:
            _kernel32.CloseHandle(token)

    def _set_access_list(path: Path, sddl: str) -> None:
        """Replace the access control list of ``path`` with the one ``sddl`` describes."""
        descriptor = ctypes.c_void_p()
        if not _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, _SDDL_REVISION_1, ctypes.byref(descriptor), None
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            present = wintypes.BOOL()
            defaulted = wintypes.BOOL()
            access_list = ctypes.c_void_p()
            if not _advapi32.GetSecurityDescriptorDacl(
                descriptor,
                ctypes.byref(present),
                ctypes.byref(access_list),
                ctypes.byref(defaulted),
            ):
                raise ctypes.WinError(ctypes.get_last_error())
            # Windows reads a missing list as "everyone may do anything", so never apply one.
            if not present.value or not access_list.value:
                raise OSError("the security descriptor has no access control list")
            error = _advapi32.SetNamedSecurityInfoW(
                str(path),
                _SE_FILE_OBJECT,
                _DACL_SECURITY_INFORMATION | _PROTECTED_DACL_SECURITY_INFORMATION,
                None,
                None,
                access_list,
                None,
            )
            if error:
                raise ctypes.WinError(error)
        finally:
            _kernel32.LocalFree(descriptor)

    def restrict_to_owner(path: Path, *, directory: bool = False) -> None:
        """Limit ``path`` to the current user, SYSTEM and Administrators.

        The new access control list replaces the old one and stops inheritance
        from the parent folder, so entries for other accounts or groups are
        gone. For a directory the list also applies to everything created
        inside it.

        Raises OSError when Windows refuses, for example on a volume without
        access control lists.
        """
        inherit = "OICI" if directory else ""
        trustees = (_current_user_sid(), *_KEPT_ACCOUNTS)
        # "D:P" is a protected list: nothing is inherited. "A" allows, "FA" is full access.
        _set_access_list(path, "D:P" + "".join(f"(A;{inherit};FA;;;{t})" for t in trustees))

else:

    def restrict_to_owner(path: Path, *, directory: bool = False) -> None:
        """Do nothing: other systems use file modes instead."""
