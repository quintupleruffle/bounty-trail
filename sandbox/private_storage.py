"""A few checks for local files that should stay private."""

import os
import stat

from agent_protocol import ProtocolError


def private_file(path, label="Run journal"):
    path.parent.mkdir(mode=0o700, exist_ok=True)
    directory = path.parent.lstat()
    if not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.getuid() or \
            stat.S_IMODE(directory.st_mode) != 0o700:
        raise ProtocolError(f"{label} directory must be private and owned by this user")
    try:
        descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        os.close(descriptor)
    except FileExistsError:
        pass
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or \
            stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1:
        raise ProtocolError(f"{label} must be a private regular file")
