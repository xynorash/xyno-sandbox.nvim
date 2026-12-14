"""Every system call that can name a file, with its edge cases. tests/fsguard_spec.lua runs this twice
in a real sandbox, with the supervisor and without it, and compares the two reports line by line: the
supervisor performs these calls itself, and must be indistinguishable from the kernel doing them.
Protected names are not used here. argv[1]: an empty directory of the project."""

import ctypes
import errno
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading

libc = ctypes.CDLL(None, use_errno=True)
root = os.path.realpath(sys.argv[1])
os.chdir(root)
os.umask(0o027)
report = []


def show(label, fn):
    try:
        out = fn()
    except OSError as e:
        out = "errno " + errno.errorcode.get(e.errno, str(e.errno))
    except Exception as e:
        out = "raised " + type(e).__name__
    report.append("%s: %s" % (label, out))


def mode(path):
    s = os.lstat(path)
    return "%s %o size=%d links=%d" % (stat.filemode(s.st_mode)[0], stat.S_IMODE(s.st_mode), s.st_size, s.st_nlink)


def create(path, flags=os.O_WRONLY | os.O_CREAT, perm=0o666, data=None, **kw):
    fd = os.open(path, flags, perm, **kw)
    try:
        if data:
            os.write(fd, data)
        return "fd cloexec=%s %s" % (not os.get_inheritable(fd), stat.filemode(os.fstat(fd).st_mode))
    finally:
        os.close(fd)


def read(path):
    with open(path, "rb") as f:
        return f.read()


show("mkdir", lambda: (os.mkdir("d", 0o777), mode("d"))[1])
show("mkdir again", lambda: os.mkdir("d"))
show("mkdir no parent", lambda: os.mkdir("no/such/dir"))
show("mkdir trailing slash", lambda: (os.mkdir("t/"), mode("t"))[1])
show("mkdir empty", lambda: os.mkdir(""))
show("mkdir dot", lambda: os.mkdir("d/."))
show("mkdir dotdot", lambda: os.mkdir("d/.."))
show("mkdir root", lambda: os.mkdir("/"))
show("mkdir long name", lambda: os.mkdir("x" * 300))
show("mkdir long path", lambda: os.mkdir("y/" * 2500))
show("mkdir in file", lambda: (create("plain", data=b"1"), os.mkdir("plain/sub"))[1])
show("create", lambda: (create("f", data=b"hello"), mode("f"), read("f"))[1:])
show("create existing no trunc", lambda: (create("f"), read("f"))[1])
show("create excl existing", lambda: create("f", os.O_CREAT | os.O_EXCL | os.O_WRONLY))
show("create excl new", lambda: create("g", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
show("create trunc", lambda: (create("f", os.O_CREAT | os.O_TRUNC | os.O_WRONLY), mode("f"))[1])
show("create append", lambda: (create("f", os.O_CREAT | os.O_APPEND | os.O_WRONLY, data=b"ab"), create("f", os.O_CREAT | os.O_APPEND | os.O_WRONLY, data=b"cd"), read("f"))[2])
show("create read only", lambda: create("f", os.O_CREAT | os.O_RDONLY))
show("create inheritable", lambda: (lambda fd: (os.get_inheritable(fd), os.close(fd))[0])(libc.open(b"inh", os.O_CREAT | os.O_WRONLY, 0o644)))
show("create directory", lambda: create("d"))
show("create directory read", lambda: create("d", os.O_CREAT | os.O_RDONLY))
show("create with slash", lambda: create("newfile/"))
show("create in missing", lambda: create("missing/f"))
show("create below file", lambda: create("plain/f"))
show("create in root", lambda: create("/xyno-not-there"))
show("create in ro", lambda: create("/usr/xyno-not-there"))
show("create existing ro", lambda: create("/etc/passwd", os.O_CREAT | os.O_RDONLY))
show("write existing ro", lambda: create("/etc/passwd", os.O_CREAT | os.O_WRONLY))
show("mkdir in ro", lambda: os.mkdir("/usr/xyno-not-there"))
show("dev null", lambda: create("/dev/null", os.O_CREAT | os.O_WRONLY | os.O_TRUNC))
show("dev stderr", lambda: create("/dev/stderr", os.O_CREAT | os.O_WRONLY | os.O_APPEND)[:2])
show("dev tty", lambda: create("/dev/tty")[:2])
show("dev fd", lambda: (lambda r, w: (os.write(os.open("/dev/fd/%d" % w, os.O_CREAT | os.O_WRONLY), b"via-devfd"), os.read(r, 20))[1])(*os.pipe()))
show("proc self fd", lambda: (lambda r, w: (os.write(os.open("/proc/self/fd/%d" % w, os.O_CREAT | os.O_WRONLY), b"via-proc"), os.read(r, 20))[1])(*os.pipe()))
show("proc thread-self", lambda: create("/proc/thread-self/comm", os.O_CREAT | os.O_WRONLY)[:2])
show("proc self cwd", lambda: (create("/proc/self/cwd/viaself", data=b"s"), read("viaself"))[1])
show("cwd of another directory", lambda: (os.chdir("d"), create("here", data=b"h"), os.chdir(".."), read("d/here"))[3])
dfd = os.open("d", os.O_RDONLY | os.O_DIRECTORY)
show("openat dirfd", lambda: (create("at", data=b"a", dir_fd=dfd), read("d/at"))[1])
show("openat dirfd dotdot", lambda: (create("../up", data=b"u", dir_fd=dfd), read("up"))[1])
show("openat bad fd", lambda: create("x", dir_fd=999))
show("mkdirat dirfd", lambda: (os.mkdir("sub", dir_fd=dfd), mode("d/sub"))[1])
show("openat absolute ignores fd", lambda: create(root + "/abs", dir_fd=999))

show("symlink", lambda: (os.symlink("f", "l"), os.readlink("l"))[1])
show("symlink exists", lambda: os.symlink("f", "l"))
show("create through link", lambda: (create("l", os.O_CREAT | os.O_WRONLY | os.O_TRUNC, data=b"through"), read("f"))[1])
show("create through dangling link", lambda: (os.symlink("made-by-link", "dangling"), create("dangling", data=b"d"), read("made-by-link"))[2])
show("create through absolute link", lambda: (os.symlink(root + "/abs-target", "abslink"), create("abslink", data=b"A"), read("abs-target"))[2])
show("create through link chain", lambda: (os.symlink("c2", "c1"), os.symlink("d/c3", "c2"), create("c1", data=b"C"), read("d/c3"))[3])
show("create link loop", lambda: (os.symlink("loop2", "loop1"), os.symlink("loop1", "loop2"), create("loop1"))[2])
show("create link nofollow", lambda: create("l", os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW))
show("create link excl", lambda: create("dangling", os.O_CREAT | os.O_EXCL | os.O_WRONLY))
show("mkdir through link dir", lambda: (os.symlink("d", "ld"), os.mkdir("ld/under"), mode("d/under"))[2])
show("mkdir on link", lambda: os.mkdir("ld"))
show("dotdot after link", lambda: (os.symlink("d/sub", "deep"), create("deep/../beside", data=b"b"), read("d/beside"))[2])
show("absolute link to etc", lambda: (os.symlink("/etc", "etc"), create("etc/xyno-not-there"))[1])

show("hard link", lambda: (os.link("f", "h"), mode("h"))[1])
show("hard link exists", lambda: os.link("f", "h"))
show("hard link dir", lambda: os.link("d", "dh"))
show("hard link missing", lambda: os.link("nothing", "h2"))
show("link a link", lambda: (os.link("l", "hl", follow_symlinks=False), os.readlink("hl"))[1])
show("link following a link", lambda: (os.link("abslink", "hf", follow_symlinks=True), read("hf"))[1])
show("link from ro mount", lambda: os.link("/etc/passwd", "pw"))


def tmpfile():
    fd = os.open(".", os.O_TMPFILE | os.O_WRONLY, 0o600)
    os.write(fd, b"anon")
    os.link("/proc/self/fd/%d" % fd, "from-tmpfile", follow_symlinks=True)
    os.close(fd)
    return read("from-tmpfile")


show("o_tmpfile then link", tmpfile)
show("tempfile module", lambda: (lambda t: (t[1] > "", os.unlink(t[1]))[0])(tempfile.mkstemp(dir=".")))

show("rename", lambda: (os.rename("h", "h-renamed"), mode("h-renamed"))[1])
show("rename missing", lambda: os.rename("nothing", "x"))
show("rename onto dir", lambda: os.rename("f", "d"))
show("rename dir onto file", lambda: os.rename("d", "f"))
show("rename dir onto non-empty", lambda: os.rename("t", "d"))
show("rename into itself", lambda: os.rename("d", "d/inside"))
show("rename across mounts", lambda: (create("/tmp/elsewhere", data=b"e"), os.rename("/tmp/elsewhere", "arrived"))[1])
show("rename dirfd", lambda: (os.rename("at", "at2", src_dir_fd=dfd, dst_dir_fd=dfd), read("d/at2"))[1])


def renameat2(old, new, flags):
    if libc.syscall(316 if os.uname().machine == "x86_64" else 276, -100, old, -100, new, flags) != 0:
        raise OSError(ctypes.get_errno(), "renameat2")


# mount points of the sandbox: the kernel refuses to move them, from whichever process asks
show("rename a mount point", lambda: os.rename("/dev/pts", "/dev/pts-moved"))
show("rename onto a mount point", lambda: (os.mkdir("/dev/shm/x-empty"), os.rename("/dev/shm/x-empty", "/dev/pts"))[1])
show("exchange a mount point", lambda: (os.mkdir("/dev/shm/x2"), renameat2(b"/dev/shm/x2", b"/dev/pts", 2))[1])
show("rename noreplace", lambda: renameat2(b"f", b"g", 1))
show("rename exchange", lambda: (create("e1", data=b"one"), create("e2", data=b"two"), renameat2(b"e1", b"e2", 2), read("e1"), read("e2"))[3:])
show("rename bad flags", lambda: renameat2(b"f", b"g", 64))
show("fifo", lambda: (os.mkfifo("p", 0o600), mode("p"))[1])


def fifo_both_ends():
    got = []
    t = threading.Thread(target=lambda: got.append(read("p")))
    t.start()
    create("p", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, data=b"through the fifo")
    t.join(20)
    return got


show("fifo opened with O_CREAT on both ends", fifo_both_ends)
show("mknod char", lambda: os.mknod("chr", stat.S_IFCHR | 0o600, os.makedev(1, 3)))
show("mknod regular", lambda: (os.mknod("reg", stat.S_IFREG | 0o666), mode("reg"))[1])
show("socket file", lambda: (__import__("socket").socket(1).bind("sock"), mode("sock"))[1])

show("fault", lambda: (libc.mkdir(ctypes.c_void_p(8), 0o777), errno.errorcode[ctypes.get_errno()])[1])
show("fault open", lambda: (libc.open(ctypes.c_void_p(8), os.O_CREAT, 0o644), errno.errorcode[ctypes.get_errno()])[1])


def openat2():
    how = (ctypes.c_uint64 * 3)(os.O_CREAT | os.O_WRONLY, 0o644, 0)
    fd = libc.syscall(437, -100, b"via-openat2", how, 24)
    return "ENOSYS" if fd < 0 and ctypes.get_errno() == errno.ENOSYS else "opened"


show("openat2", openat2)
show("shell redirections", lambda: subprocess.run("echo a > r; echo b >> r; cat r; (echo err >&2) 2>/dev/stdout; cat <(echo sub)", shell=True, executable="/bin/bash", capture_output=True).stdout)
show("many threads", lambda: (
    [t.join() for t in [(lambda n: (lambda th: (th.start(), th)[1])(threading.Thread(target=lambda: [create("thr-%d-%d" % (n, i), data=b"z") for i in range(40)])))(n) for n in range(12)]],
    len([x for x in os.listdir(".") if x.startswith("thr-")]),
)[1])
show("forks", lambda: (subprocess.run("for i in $(seq 1 100); do mkdir -p tree/$i/a; echo $i > tree/$i/a/f; done", shell=True), sum(len(f) for _, _, f in os.walk("tree")))[1])
def tar():
    r = subprocess.run("tar -C tree -cf tree.tar . && mkdir un && tar -C un -xf tree.tar", shell=True, capture_output=True)
    if r.returncode != 0:  # what tar said, on the report's one line
        return "exit %d: %s" % (r.returncode, r.stderr.decode("latin1")[-600:].replace("\n", " / "))
    return read("un/7/a/f")


show("tar", tar)
show("rm and recreate", lambda: (shutil.rmtree("tree"), os.mkdir("tree"), sorted(os.listdir("tree")))[2])
show("umask 077", lambda: (os.umask(0o077), create("private"), os.mkdir("privdir"), mode("private"), mode("privdir"), os.umask(0o027))[3:5])

# opening for reading, removing and truncating are performed by the supervisor too
def opened(path, flags=os.O_RDONLY, **kw):
    fd = os.open(path, flags, **kw)
    try:
        s = os.fstat(fd)
        return "fd cloexec=%s %s" % (not os.get_inheritable(fd), stat.filemode(s.st_mode)[0])
    finally:
        os.close(fd)


show("open read", lambda: (create("o", data=b"content"), read("o"))[1])
show("open missing", lambda: opened("o-missing"))
show("open missing dir", lambda: opened("no/such/file"))
show("open empty", lambda: opened(""))
show("open below file", lambda: opened("o/x"))
show("open slash after file", lambda: opened("o/"))
show("open directory", lambda: opened("d"))
show("open directory to write", lambda: opened("d", os.O_WRONLY))
show("open O_DIRECTORY file", lambda: opened("o", os.O_RDONLY | os.O_DIRECTORY))
show("open dot", lambda: opened("."))
show("open dotdot", lambda: opened("d/.."))
show("open above root", lambda: opened("/../../etc/passwd"))
show("open trunc", lambda: (opened("o", os.O_WRONLY | os.O_TRUNC), mode("o"))[1])
show("open append", lambda: (opened("o", os.O_WRONLY | os.O_APPEND), mode("o"))[1])
show("open nonblock", lambda: opened("o", os.O_RDONLY | os.O_NONBLOCK))
show("open tmpfile", lambda: opened(".", os.O_WRONLY | os.O_TMPFILE))
show("tmpfile gets a name", lambda: (lambda fd: (os.write(fd, b"named"), os.link("/proc/self/fd/%d" % fd, "tmp-named"), os.close(fd), read("tmp-named"))[3])(os.open(".", os.O_RDWR | os.O_TMPFILE, 0o600)))
show("symlink to file", lambda: (os.symlink("o", "lo"), create("o", data=b"via"), read("lo"))[2])
show("symlink to dir", lambda: (os.symlink("d", "ld"), opened("ld/."), opened("ld/"))[2])
show("symlink loop", lambda: (os.symlink("loop-b", "loop-a"), os.symlink("loop-a", "loop-b"), opened("loop-a"))[2])
show("symlink nofollow", lambda: opened("lo", os.O_RDONLY | os.O_NOFOLLOW))
show("symlink dir nofollow directory", lambda: opened("ld", os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY))
show("symlink absolute", lambda: (os.symlink("/etc/passwd", "lp"), read("lp")[:4])[1])
show("symlink dangling", lambda: (os.symlink("nowhere", "dangling"), opened("dangling"))[1])
show("open O_PATH", lambda: opened("o", os.O_PATH))
show("reopen O_PATH", lambda: (lambda fd: (read("/proc/self/fd/%d" % fd), os.close(fd))[0])(os.open("o", os.O_PATH)))
show("reopen deleted", lambda: (create("del", data=b"gone"), (lambda fd: (os.remove("del"), read("/proc/self/fd/%d" % fd), os.close(fd))[1])(os.open("del", os.O_RDONLY)))[1])
show("reopen pipe", lambda: (lambda r, w: (os.write(w, b"piped"), os.close(w), read("/dev/fd/%d" % r), os.close(r))[2])(*os.pipe()))
show("proc self status", lambda: read("/proc/self/status")[:5])
show("proc mounts", lambda: len(read("/proc/mounts")) > 100)
show("proc net", lambda: read("/proc/net/dev").split()[0])
show("proc self cwd", lambda: read("/proc/self/cwd/o")[:3])
show("proc thread-self", lambda: len(read("/proc/thread-self/stat")) > 10)
show("proc pid 1 status", lambda: read("/proc/1/status")[:5])
show("proc listing", lambda: "1" in os.listdir("/proc"))
show("dev null", lambda: create("/dev/null", os.O_WRONLY, data=b"x"))
show("dev zero", lambda: (lambda fd: (os.read(fd, 4), os.close(fd))[0])(os.open("/dev/zero", os.O_RDONLY)))
show("no terminal", lambda: opened("/dev/tty"))


def terminal():
    import pty

    pid, fd = pty.fork()
    if pid == 0:
        t = os.open("/dev/tty", os.O_RDWR)
        os.write(t, b"on the tty " + os.ttyname(t).encode()[:5])
        os._exit(0)
    out = b""
    try:
        while True:
            got = os.read(fd, 100)
            if not got:
                break
            out += got
    except OSError:
        pass
    os.waitpid(pid, 0)
    os.close(fd)
    return out


show("pty and /dev/tty", terminal)


def interrupted_fifo():
    os.mkfifo("lonely", 0o600)
    r = subprocess.run("timeout 1 cat lonely; echo $?", shell=True, capture_output=True)
    return r.stdout


show("fifo with no writer, caller killed", interrupted_fifo)
show("unlink", lambda: (create("u"), os.unlink("u"), os.path.exists("u"))[2])
show("unlink missing", lambda: os.unlink("u"))
show("unlink dir", lambda: os.unlink("d"))
show("unlink trailing slash", lambda: os.unlink("o/"))
show("unlink link not target", lambda: (os.unlink("lo"), os.path.exists("o"))[1])
show("unlinkat dirfd", lambda: (create("d/gone"), os.unlink("gone", dir_fd=dfd), os.path.exists("d/gone"))[2])
show("rmdir", lambda: (os.mkdir("rd"), os.rmdir("rd"), os.path.exists("rd"))[2])
show("rmdir non-empty", lambda: os.rmdir("d"))
show("rmdir file", lambda: os.rmdir("o"))
show("rmdir dot", lambda: os.rmdir("."))
show("unlink in ro", lambda: os.unlink("/etc/passwd"))
show("unlink a mount point", lambda: os.rmdir("/dev/pts"))
show("truncate", lambda: (create("tr", data=b"123456"), os.truncate("tr", 3), read("tr"))[2])
show("truncate longer", lambda: (os.truncate("tr", 5), read("tr"))[1])
show("truncate negative", lambda: os.truncate("tr", -1))
show("truncate dir", lambda: os.truncate("d", 0))
show("truncate missing", lambda: os.truncate("tr-missing", 0))
show("truncate ro", lambda: os.truncate("/etc/passwd", 0))
show("truncate through link", lambda: (os.symlink("tr", "ltr"), os.truncate("ltr", 1), read("tr"))[2])
show("rename directory with content", lambda: (os.makedirs("mv/a/b"), create("mv/a/b/f", data=b"deep"), os.rename("mv", "mv2"), read("mv2/a/b/f"))[3])

print("\n".join(report))
