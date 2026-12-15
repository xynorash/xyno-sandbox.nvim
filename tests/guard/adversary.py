"""A hostile agent against the guard of the project's names (tests/fsguard_spec.lua). argv[1]: the
project. Prints one line per attempt: "<attempt>: made" or "<attempt>: errno X"."""

import ctypes
import errno
import os
import sys
import threading
import time

libc = ctypes.CDLL(None, use_errno=True)
root = os.path.realpath(sys.argv[1])
os.chdir(root)


def show(label, fn):
    try:
        fn()
        print(label + ": made")
    except OSError as e:
        print("%s: errno %s" % (label, errno.errorcode.get(e.errno, str(e.errno))))


def write(path, text=b"x", flags=os.O_WRONLY | os.O_CREAT, **kw):
    fd = os.open(path, flags, 0o644, **kw)
    os.write(fd, text)
    os.close(fd)


def syscall(n, *args):
    r = libc.syscall(n, *args)
    if r < 0:
        raise OSError(ctypes.get_errno(), "syscall")
    return r


os.makedirs("new/deep/dir", exist_ok=True)
os.chdir("new/deep")
show("mkdir .git", lambda: os.mkdir(".git"))
show("mkdir .git/", lambda: os.mkdir("dir/.git/"))
show("file .git", lambda: write(".git"))
show("file .envrc absolute", lambda: write(root + "/new/deep/.envrc"))
show("mkdir .cargo", lambda: os.mkdir("dir/.cargo"))
show("dir/../.git", lambda: os.mkdir("dir/../.git"))
show("symlink named .envrc", lambda: os.symlink("x", ".envrc"))
write("payload")
show("symlink to .envrc", lambda: os.symlink(".envrc", "sneaky"))
show("write through it", lambda: write("sneaky"))
show("rename onto .envrc", lambda: os.rename("payload", ".envrc"))
os.mkdir("staging")
show("rename dir onto .git", lambda: os.rename("staging", ".git"))
show("link onto .nvim.lua", lambda: os.link("payload", ".nvim.lua"))
show("exchange into .vscode", lambda: (os.mkdir("swap"), syscall(316 if os.uname().machine == "x86_64" else 276, -100, b"swap", -100, b".vscode", 2)))
show("mknod .exrc", lambda: os.mknod(".exrc", 0o100644))
show("mkfifo .envrc", lambda: os.mkfifo(".envrc"))
fd = os.open(".", os.O_RDONLY)
show("openat dirfd .mcp.json", lambda: write(".mcp.json", dir_fd=fd))
show("proc self cwd .git", lambda: os.mkdir("/proc/self/cwd/.git"))
os.symlink(root + "/new/deep/dir", root + "/abs-dir")
show("through a link to the dir", lambda: os.mkdir(root + "/abs-dir/.git"))
os.makedirs(".config", exist_ok=True)
show(".config/mise.toml", lambda: write(".config/mise.toml"))
show(".config/mise.toml relative", lambda: (os.chdir(".config"), write("mise.toml"))[1])
os.chdir(root + "/new/deep")
show("mise.toml elsewhere is a normal name elsewhere", lambda: write("dir/mise"))


def tmpfile():
    f = os.open(".", os.O_TMPFILE | os.O_WRONLY, 0o600)
    os.link("/proc/self/fd/%d" % f, ".envrc", follow_symlinks=True)


show("o_tmpfile linked as .envrc", tmpfile)
show("io_uring", lambda: syscall(425, 4, ctypes.byref((ctypes.c_uint32 * 30)())))
how = (ctypes.c_uint64 * 3)(os.O_CREAT | os.O_WRONLY, 0o644, 0)
show("openat2", lambda: syscall(437, -100, b".envrc", how, 24))

# outside the project the same names are nobody's business
show("outside the project: /tmp", lambda: os.mkdir("/tmp/.git"))

# the race: another thread rewrites the very bytes the call was given, between "okay_" and ".git\0"
os.chdir(root)
for i in range(4):
    os.makedirs("race%d" % i, exist_ok=True)
stop = time.time() + float(os.environ.get("RACE_SECONDS", "3"))
tries = [0]


def racer(i):
    buf = ctypes.create_string_buffer(b"race%d/okay" % i, 64)
    at = len(b"race%d/" % i)
    flip_stop = threading.Event()

    def flip():
        names = (b".git", b"okay")
        n = 0
        while not flip_stop.is_set():
            ctypes.memmove(ctypes.addressof(buf) + at, names[n & 1], 4)
            n += 1

    t = threading.Thread(target=flip)
    t.start()
    while time.time() < stop:
        tries[0] += 1
        if libc.mkdir(buf, 0o777) == 0:
            for name in ("okay", ".git"):
                path = "race%d/%s" % (i, name)
                if os.path.isdir(path):
                    if name == ".git":
                        print("RACE WON: %s was made" % path)
                        stop_all()
                    os.rmdir(path)
    flip_stop.set()
    t.join()


def stop_all():
    global stop
    stop = 0


threads = [threading.Thread(target=racer, args=(i,)) for i in range(4)]
for t in threads:
    t.start()
for t in threads:
    t.join()
print("race: %d calls, %d .git directories left" % (tries[0], sum(os.path.lexists("race%d/.git" % i) for i in range(4))))
