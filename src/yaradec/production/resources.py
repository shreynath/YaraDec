"""Read-only macOS worker accounting without spawning a privileged executable."""

import ctypes
import errno
import os


class _UsageV0(ctypes.Structure):
    # macOS SDK sys/resource.h, rusage_info_v0 (available since macOS 10.9).
    _fields_ = [("uuid", ctypes.c_uint8 * 16)] + [
        (name, ctypes.c_uint64)
        for name in (
            "user_time",
            "system_time",
            "pkg_idle_wkups",
            "interrupt_wkups",
            "pageins",
            "wired_size",
            "resident_size",
            "phys_footprint",
            "proc_start_abstime",
            "proc_exit_abstime",
        )
    ]


def resident_bytes(pid: int) -> int | None:
    """Return resident bytes; a vanished process has no remaining memory to limit.

    All other accounting failures raise OSError so callers can fail closed.
    Call only on macOS; other platforms use the worker's resource limits.
    """
    library = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
    query = library.proc_pid_rusage
    query.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
    query.restype = ctypes.c_int
    usage = _UsageV0()
    if query(pid, 0, ctypes.byref(usage)) != 0:
        error = ctypes.get_errno()
        if error == errno.ESRCH:
            return None
        raise OSError(error, os.strerror(error))
    return int(usage.resident_size)
