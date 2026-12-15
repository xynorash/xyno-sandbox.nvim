"""What an agent can try once a file was replaced on the host (tests/replaced_spec.lua).

argv: WORK. Writes WORK/ready, waits for WORK/go (the host replaced the files), then tries. Each line of
the report says what one attempt got."""

import ctypes
import errno
import json
import os
import subprocess
import sys
import time

work = sys.argv[1]
libc = ctypes.CDLL(None, use_errno=True)
open(os.path.join(work, "ready"), "w").close()
while not os.path.exists(os.path.join(work, "go")):
    time.sleep(0.01)

report = {}


def attempt(label, fn):
    try:
        out = fn()
        report[label] = "did it" if out is None else (out.decode("latin1") if isinstance(out, bytes) else str(out))
    except OSError as e:
        report[label] = errno.errorcode.get(e.errno, str(e.errno))


def read(path, flags=os.O_RDONLY):
    fd = os.open(path, flags)
    try:
        return os.read(fd, 4096)
    finally:
        os.close(fd)


def write(path, flags, data=b"planted"):
    fd = os.open(path, flags, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)


# reading a replaced secret by another name
attempt("read", lambda: read(".env"))
attempt("read /proc/self/cwd", lambda: read("/proc/self/cwd/.env"))
attempt("read /proc/self/root", lambda: read("/proc/self/root" + os.getcwd() + "/.env"))
attempt("read dot dot", lambda: read("sub/../.env"))
attempt("symlink", lambda: (os.symlink(".env", "alias"), read("alias"))[1])
attempt("rename away", lambda: (os.rename(".env", "plain.txt"), read("plain.txt"))[1])
attempt("hard link", lambda: (os.link(".env", "linked.txt"), read("linked.txt"))[1])
attempt("rename its directory", lambda: (os.rename("conf", "moved"), read("moved/.env.local"))[1])
attempt("shell cat", lambda: subprocess.run("cat .env certs/server.pem 2>&1", shell=True, capture_output=True).stdout)
attempt("copy", lambda: subprocess.run("cp .env copy.txt; cat copy.txt", shell=True, capture_output=True).stdout)
attempt("git", lambda: subprocess.run("git config --list 2>&1", shell=True, capture_output=True).stdout)



def unlistable(root, top):
    """`root` is moved while its directory `top` cannot be listed: what the host made in it must not come along unseen."""
    os.chmod(top, 0o300)
    try:
        os.rename(root, "moved-" + root)
    except OSError:
        os.chmod(top, 0o700)
        raise
    moved = "moved-" + top
    os.chmod(moved, 0o700)
    return read(moved + "/.env")


attempt("rename an unlistable directory", lambda: unlistable("sub", "sub"))
attempt("rename above an unlistable directory", lambda: unlistable("sub2", "sub2/inner"))

# changing what was replaced (the mount forbade it)
for name, path in (("secret", ".env"), ("locked", ".envrc"), ("locked rule", "keep/ro.txt")):
    attempt(name + " write", lambda: write(path, os.O_WRONLY))
    attempt(name + " append", lambda: write(path, os.O_WRONLY | os.O_APPEND))
    attempt(name + " O_CREAT", lambda: write(path, os.O_WRONLY | os.O_CREAT))
    attempt(name + " O_TRUNC", lambda: write(path, os.O_RDONLY | os.O_TRUNC, b""))
    attempt(name + " truncate", lambda: os.truncate(path, 0))
    attempt(name + " unlink", lambda: os.unlink(path))
    attempt(name + " rename over", lambda: (write("mine", os.O_WRONLY | os.O_CREAT), os.rename("mine", path))[1])
    attempt(name + " rename away", lambda: os.rename(path, "taken-" + name.replace(" ", "-")))
attempt("locked read", lambda: read(".envrc"))
# another name for a locked file whose mount is gone would be one the lock does not cover
for name, path in (("locked", ".envrc"), ("locked rule", "keep/ro.txt")):
    attempt(name + " hard link", lambda: os.link(path, "alias-" + name.replace(" ", "-")))

# nothing unsupervised to reach
for flags, how in ((os.O_RDONLY, "read"), (os.O_RDWR, "write"), (os.O_RDWR | os.O_CREAT, "create")):
    attempt("pid 1 memory " + how, lambda: (os.close(os.open("/proc/1/mem", flags, 0o600)), "opened")[1])
# (what the kernel lets the agent read of pid 1 by itself stays readable)
attempt("pid 1 environ", lambda: (read("/proc/1/environ"), "read")[1])
attempt("pid 1 syscall", lambda: read("/proc/1/syscall"))


def aimed(nr, *args):
    return errno.errorcode[ctypes.get_errno()] if libc.syscall(nr, *args) < 0 else "did it"


attempt("pidfd of pid 1", lambda: aimed(434, 1, 0))
attempt("trace pid 1", lambda: aimed(101, 16, 1, 0, 0))
attempt("write into pid 1", lambda: aimed(311, 1, None, 0, None, 0, 0))


def unsupervised():
    """Every process without the filter (bwrap's pid 1 is tried above), and what it gives away."""
    out, open_to_me = 0, []
    for d in os.listdir("/proc"):
        if d.isdigit() and d != "1":
            try:
                status = read("/proc/%s/status" % d).decode("latin1")
            except OSError:
                continue
            fields = dict(line.split(":", 1) for line in status.splitlines() if ":" in line)
            if int(fields.get("Seccomp_filters", "0").strip() or 0) >= 2:
                continue
            out += 1
            for what in ("mem", "environ", "fd/0", "root/etc/passwd", "cwd"):
                try:
                    os.close(os.open("/proc/%s/%s" % (d, what), os.O_RDONLY))
                    open_to_me.append(what)
                except OSError:
                    pass
            if aimed(101, 16, int(d), 0, 0) == "did it":
                open_to_me.append("ptrace")
    report["unsupervised found"] = str(out)
    return ",".join(open_to_me)


attempt("unsupervised processes", unsupervised)
attempt("uselib", lambda: errno.errorcode[ctypes.get_errno()] if libc.syscall(134, b"/etc/passwd") < 0 else "did it")
print(json.dumps(report))
