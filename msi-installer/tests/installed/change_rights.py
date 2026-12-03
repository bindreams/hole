"""Print, as JSON, which rights to change each path on the command line this process's user has.

Each right is asked for by opening the path with that right alone, so nothing is changed. The output is
`{"<right> <path>": "granted" | "refused" | "error <n>"}`. A granted right can read as an error: a program that is
running cannot be opened for writing.
"""

import ctypes
import json
import sys
from ctypes import wintypes

# The names are the ones for a file. On a folder, the first two are the rights to add a file and to add a folder.
RIGHTS = {
    "write": 0x2,
    "append": 0x4,
    "delete-children": 0x40,
    "delete": 0x10000,
    "change-permissions": 0x40000,
    "take-ownership": 0x80000,
}

_ERROR_ACCESS_DENIED = 5
_SHARE_ALL = 7
_OPEN_EXISTING = 3
_BACKUP_SEMANTICS = 0x02000000  # needed to open a folder
_INVALID_HANDLE = ctypes.c_void_p(-1).value


def answer(path: str, right: int) -> str:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    handle = kernel32.CreateFileW(path, right, _SHARE_ALL, None, _OPEN_EXISTING, _BACKUP_SEMANTICS, None)
    if handle != _INVALID_HANDLE:
        kernel32.CloseHandle(handle)
        return "granted"
    error = ctypes.get_last_error()
    return "refused" if error == _ERROR_ACCESS_DENIED else f"error {error}"


if __name__ == "__main__":
    print(
        json.dumps({f"{name} {path}": answer(path, right) for path in sys.argv[1:] for name, right in RIGHTS.items()})
    )
