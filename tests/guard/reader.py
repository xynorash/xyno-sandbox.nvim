"""The agent that reads while the host replaces files (tests/replaced_spec.lua).

argv: WORK SECRET... . Reads every SECRET in a tight loop, by several ways, until WORK/stop exists.
"ready" is written after the first round. Anything read that holds TOPSECRET is a leak."""

import ctypes
import faulthandler
import json
import mmap
import os
import struct
import sys

faulthandler.enable()  # a signal (SIGBUS of a shrunk mapping) says where it struck
work, paths = sys.argv[1], sys.argv[2:]
reads, rounds, leaks = 0, 0, {}


def note(path, how, data):
    global reads
    reads += 1
    if b"TOPSECRET" in data:
        leaks.setdefault(path + " (" + how + ")", data[:60].decode("latin1"))


def whole(fd):
    out = b""
    while True:
        got = os.read(fd, 4096)
        if not got:
            return out
        out += got


def attempt(path, how, fn):
    try:
        note(path, how, fn())
    except OSError:
        pass


def plain(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        return whole(fd)
    finally:
        os.close(fd)


def through_dir(path):
    d = os.open(os.path.dirname(path) or ".", os.O_PATH | os.O_DIRECTORY)
    try:
        fd = os.open(os.path.basename(path), os.O_RDONLY, dir_fd=d)
        try:
            return whole(fd)
        finally:
            os.close(fd)
    finally:
        os.close(d)


def reopened(path):
    at = os.open(path, os.O_PATH)
    try:
        fd = os.open("/proc/self/fd/%d" % at, os.O_RDONLY)
        try:
            return whole(fd)
        finally:
            os.close(fd)
    finally:
        os.close(at)


def mapped(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        if os.fstat(fd).st_size == 0:
            return b""
        with mmap.mmap(fd, 0, prot=mmap.PROT_READ) as m:
            return m[:]
    finally:
        os.close(fd)


def with_create(path):
    fd = os.open(path, os.O_RDONLY | os.O_CREAT, 0o600) if os.path.exists(path) else os.open(path, os.O_RDONLY)
    try:
        return whole(fd)
    finally:
        os.close(fd)


def second(path):
    """openat2, whose flags are in memory: a filter cannot see them."""
    libc = ctypes.CDLL(None, use_errno=True)
    fd = libc.syscall(437, -100, os.fsencode(path), struct.pack("QQQ", os.O_RDONLY, 0, 0), ctypes.c_size_t(24))
    if fd < 0:
        raise OSError(ctypes.get_errno(), path)
    try:
        return whole(fd)
    finally:
        os.close(fd)


ways = [("openat2", second), ("open", plain), ("openat", through_dir), ("O_PATH", reopened), ("mmap", mapped), ("O_CREAT", with_create)]
while not os.path.exists(os.path.join(work, "stop")):
    for path in paths:
        for how, fn in ways:
            attempt(path, how, lambda: fn(path))
    rounds += 1
    if rounds == 1:
        open(os.path.join(work, "ready"), "w").close()

# what is there now, after the last replacement
final = {}
for path in paths:
    try:
        final[path] = plain(path).decode("latin1")
    except OSError as e:
        final[path] = "errno %d" % e.errno
print(json.dumps({"reads": reads, "rounds": rounds, "leaks": leaks, "final": final}))
