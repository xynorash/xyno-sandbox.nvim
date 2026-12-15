-- The supervisor of the sandbox: no new .git, .envrc, .cargo ... anywhere in the project DURING the
-- run, and no secret or locked file opened because a program outside replaced it.
--
-- A mount can only protect a name that exists (or one empty placeholder per directory and name), the
-- agent can make directories that do not exist yet, and a mount sits on a directory ENTRY: when a
-- program outside renames a new file over it (an atomic save) or removes it, the kernel takes the mount
-- away with the old entry. Landlock rules name directories and inodes, not names; fanotify has no
-- permission event without CAP_SYS_ADMIN. What is left is seccomp user notification. Answering
-- "continue" after looking at the path would be useless: another thread rewrites the path in between,
-- and another program the file (seccomp_unotify(2)). So nothing is ever continued. Every system call
-- that can give a file a name, take it away or OPEN it is PERFORMED HERE, outside the sandbox, from one
-- private copy of its arguments, and only its result goes back:
--   mkdir mknod symlink link rename unlink rmdir truncate (all forms), and every open but O_PATH (which
--   cannot read or write; a later open of its /proc/self/fd entry is one more open).
-- openat2 is performed here too, always (its flags are in memory the filter cannot read), with its
-- RESOLVE_* limits kept by the walk: not every program falls back to openat (GNU tar of Ubuntu 26.04
-- could not extract a directory). io_uring_setup answers ENOSYS, so programs fall back to plain calls;
-- the x32 ABI and uselib are refused.
--
-- The call is performed in the sandbox's own view: path resolution starts at its root, its working
-- directory or its descriptor (/proc/TID/...), so its mounts apply (read-only stays read-only); an
-- absolute link target starts at the SANDBOX's root, ".." stops there, /proc/self means the caller. A
-- name is refused (EACCES, EEXIST when it is there) when it is one of the protected names and its
-- directory is inside the project.
--
-- An open resolves once, to a descriptor that can do nothing (O_PATH), and what is judged is that very
-- object: its path as the kernel gives it (rules.lua). Then the same object is opened. A secret that is
-- no longer covered by its mount reads as the empty file the mount showed, one the agent created itself
-- stays its own, and a locked file cannot be written. Nothing the agent does between the steps changes
-- which object they are about.
--
-- The supervisor has more rights than the agent has (it must read the agent's memory), so it never opens
-- for the agent anything of a process that does not carry the filter: that process's memory would be a
-- way out of it.
--
-- Two halves:
--   install   runs inside the sandbox (nvim -l THIS xyno-install FD READS -- CMD...): installs the
--             filter, sends the listener to the supervisor over the inherited socket FD, execs CMD.
--   serve     the supervisor, a process of the lifeline outside the sandbox.
-- If either fails the agent does not start; if the supervisor dies, the calls answer ENOSYS.
local ffi = require("ffi")
local bit = require("bit")
local uv = vim.uv

local G = {}

pcall(
  ffi.cdef,
  [[
  typedef struct { uint16_t code; uint8_t jt; uint8_t jf; uint32_t k; } xg_filter;
  typedef struct { uint16_t len; xg_filter *filter; } xg_prog;
  typedef struct {
    uint64_t id; uint32_t pid; uint32_t flags;
    int32_t nr; uint32_t arch; uint64_t ip; uint64_t args[6];
  } xg_notif;
  typedef struct { uint64_t id; int64_t val; int32_t error; uint32_t flags; } xg_resp;
  typedef struct { uint64_t id; uint32_t flags, srcfd, newfd, newfd_flags; } xg_addfd;
  typedef struct { void *base; size_t len; } xg_iovec;
  typedef struct {
    void *name; uint32_t namelen; xg_iovec *iov; size_t iovlen; void *control; size_t controllen; int flags;
  } xg_msghdr;
  typedef struct { size_t len; int level; int type; int fd; int pad; } xg_cmsg;
  typedef struct { long type; long rest[31]; } xg_statfs;
  typedef struct { int fd; short events; short revents; } xg_pollfd;
  typedef struct { int64_t sec; uint32_t nsec; int32_t pad; } xg_sts;
  typedef struct {
    uint32_t mask, blksize; uint64_t attributes; uint32_t nlink, uid, gid; uint16_t mode, spare0;
    uint64_t ino, size, blocks, attributes_mask;
    xg_sts atime, btime, ctime, mtime;
    uint32_t rdev_major, rdev_minor, dev_major, dev_minor;
    uint64_t spare[14];
  } xg_stx;
  typedef struct { uint64_t flags, mode, resolve; } xg_how;
  int xg_unlinkat(int dirfd, const char *path, int flags) __asm__("unlinkat");
  int xg_ftruncate(int fd, int64_t length) __asm__("ftruncate");
  long xg_write(int fd, const char *buf, size_t n) __asm__("write");
  int xg_siginterrupt(int sig, int flag) __asm__("siginterrupt");
  unsigned int xg_alarm(unsigned int seconds) __asm__("alarm");
  int xg_getpid(void) __asm__("getpid");
  int xg_poll(xg_pollfd *fds, unsigned long n, int timeout) __asm__("poll");
  long syscall(long number, ...);
  int prctl(int option, ...);
  int ioctl(int fd, unsigned long request, ...);
  long sendmsg(int fd, const xg_msghdr *msg, int flags);
  long recvmsg(int fd, xg_msghdr *msg, int flags);
  int execvp(const char *file, const char *const argv[]);
  int execvpe(const char *file, const char *const argv[], const char *const envp[]);
  int openat(int dirfd, const char *path, int flags, ...);
  int close(int fd);
  int fcntl(int fd, int cmd, ...);
  long readlinkat(int dirfd, const char *path, char *buf, size_t n);
  int mkdirat(int dirfd, const char *path, unsigned int mode);
  int mknodat(int dirfd, const char *path, unsigned int mode, unsigned long dev);
  int symlinkat(const char *target, int dirfd, const char *path);
  int linkat(int olddirfd, const char *old, int newdirfd, const char *new, int flags);
  long pread(int fd, void *buf, size_t n, int64_t offset);
  int fstatfs(int fd, xg_statfs *buf);
  unsigned int umask(unsigned int mask);
  int fork(void);
  int setns(int fd, int nstype);
  int waitpid(int pid, int *status, int options);
  void *signal(int sig, void *handler);
  void _exit(int status);
]]
)
local C = ffi.C

local ARCH = ffi.arch -- "x64" | "arm64"
local X86_64, I386, AARCH64, ARM = 0xc000003e, 0x40000003, 0xc00000b7, 0x40000028

-- system call numbers per audit architecture: what is notified, what is refused
local TABLES = {
  [X86_64] = {
    open = 2,
    creat = 85,
    openat = 257,
    mkdir = 83,
    mkdirat = 258,
    mknod = 133,
    mknodat = 259,
    symlink = 88,
    symlinkat = 266,
    link = 86,
    linkat = 265,
    rename = 82,
    renameat = 264,
    renameat2 = 316,
    truncate = 76,
    unlink = 87,
    unlinkat = 263,
    rmdir = 84,
    openat2 = 437,
    io_uring_setup = 425,
    uselib = 134,
    ptrace = 101,
    process_vm_readv = 310,
    process_vm_writev = 311,
    pidfd_open = 434,
  },
  [I386] = {
    open = 5,
    creat = 8,
    openat = 295,
    mkdir = 39,
    mkdirat = 296,
    mknod = 14,
    mknodat = 297,
    symlink = 83,
    symlinkat = 304,
    link = 9,
    linkat = 303,
    rename = 38,
    renameat = 302,
    renameat2 = 353,
    truncate = 92,
    truncate64 = 193,
    unlink = 10,
    unlinkat = 301,
    rmdir = 40,
    openat2 = 437,
    io_uring_setup = 425,
    uselib = 86,
    ptrace = 26,
    process_vm_readv = 347,
    process_vm_writev = 348,
    pidfd_open = 434,
  },
  [AARCH64] = {
    openat = 56,
    mkdirat = 34,
    mknodat = 33,
    symlinkat = 36,
    linkat = 37,
    renameat = 38,
    renameat2 = 276,
    truncate = 45,
    unlinkat = 35,
    openat2 = 437,
    io_uring_setup = 425,
    ptrace = 117,
    process_vm_readv = 270,
    process_vm_writev = 271,
    pidfd_open = 434,
  },
  [ARM] = {
    open = 5,
    creat = 8,
    openat = 322,
    mkdir = 39,
    mkdirat = 323,
    mknod = 14,
    mknodat = 324,
    symlink = 83,
    symlinkat = 331,
    link = 9,
    linkat = 330,
    rename = 38,
    renameat = 329,
    renameat2 = 382,
    truncate = 92,
    truncate64 = 193,
    unlink = 10,
    unlinkat = 328,
    rmdir = 40,
    openat2 = 437,
    io_uring_setup = 425,
    ptrace = 26,
    process_vm_readv = 376,
    process_vm_writev = 377,
    pidfd_open = 434,
  },
}
local IOCTL_SET_FLAGS = 0x40082104 -- SECCOMP_IOCTL_NOTIF_SET_FLAGS; SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP = 1
local NS_GET_USERNS, CLONE_NEWNS, CLONE_NEWUSER = 0xb701, 0x20000, 0x10000000
local HOST = ({
  x64 = {
    audit = X86_64,
    compat = I386,
    seccomp = 317,
    capset = 126,
    renameat2 = 316,
    pidfd_open = 434,
    statx = 332,
    vm_readv = 310,
    memfd_create = 319,
    O_NOFOLLOW = 0x20000,
    O_DIRECTORY = 0x10000,
  },
  arm64 = {
    audit = AARCH64,
    compat = ARM,
    seccomp = 277,
    capset = 91,
    renameat2 = 276,
    pidfd_open = 434,
    statx = 291,
    vm_readv = 270,
    memfd_create = 279,
    O_NOFOLLOW = 0x8000,
    O_DIRECTORY = 0x4000,
  },
})[ARCH]

local O_WRONLY, O_CREAT, O_EXCL, O_NOCTTY, O_TRUNC, O_CLOEXEC, O_PATH = 1, 0x40, 0x80, 0x100, 0x200, 0x80000, 0x200000
local AT_FDCWD, AT_SYMLINK_FOLLOW = -100, 0x400
local RENAME_EXCHANGE = 2
local ENOENT, EIO, ENXIO, EACCES, EEXIST, ENOTDIR, EINVAL, ENOSYS, ELOOP, EBADF, ENAMETOOLONG =
  2, 5, 6, 13, 17, 20, 22, 38, 40, 9, 36
local EINTR, EBUSY, EXDEV, EISDIR, EROFS = 4, 16, 18, 21, 30
local O_NONBLOCK, O_TMPFILE_BIT = 0x800, 0x400000
local AT_REMOVEDIR, AT_EMPTY_PATH, AT_NOFOLLOW = 0x200, 0x1000, 0x100
local RESOLVE_NO_MAGICLINKS, RESOLVE_NO_SYMLINKS, SYS_OPENAT2 = 2, 4, 437
local RESOLVE_NO_XDEV, RESOLVE_BENEATH, RESOLVE_IN_ROOT, RESOLVE_CACHED = 1, 8, 16, 32
local EFAULT, E2BIG, EAGAIN = 14, 7, 11
local resolve_how = nil -- made once, below
local TMPFS_MAGIC, MOUNT_ROOT = 0x01021994, 0x2000
local WALK_MAX = 20000 -- entries of a renamed directory looked at; a larger one is moved by copying (EXDEV)
local IOCTL_RECV, IOCTL_SEND, IOCTL_ID_VALID, IOCTL_ADDFD = 0xc0502100, 0xc0182101, 0x40082102, 0x40182103
local RET_ALLOW, RET_NOTIFY, RET_ERRNO = 0x7fff0000, 0x7fc00000, 0x00050000
local PROC_SUPER_MAGIC = 0x9fa0

G.supported = HOST ~= nil

-- ------------------------------------------------------------------ filter

--- The seccomp program: notify the naming calls, openat2 and the opens (all but O_PATH; only those with
--- O_CREAT when `reads` is false), ENOSYS for io_uring and for any other architecture than this machine's
--- two.
local function program(reads)
  local insns, labels = {}, {}
  local function emit(code, k, jt, jf)
    insns[#insns + 1] = { code = code, k = k, jt = jt, jf = jf }
  end
  local LD, JEQ, JSET, JGE, RET = 0x20, 0x15, 0x45, 0x35, 0x06
  emit(LD, 4) -- arch
  emit(JEQ, HOST.audit, "native", nil)
  emit(JEQ, HOST.compat, "compat", nil)
  emit(RET, RET_ERRNO + ENOSYS)
  local function block(label, arch)
    labels[label] = #insns + 1
    local t = TABLES[arch]
    emit(LD, 0) -- nr
    if arch == X86_64 then
      emit(JGE, 0x40000000, "nosys", nil) -- x32
    end
    emit(JEQ, t.openat2, "notify", nil) -- the flags are behind a pointer: every one
    emit(JEQ, t.io_uring_setup, "nosys", nil)
    if t.uselib then
      emit(JEQ, t.uselib, "nosys", nil)
    end
    for _, name in ipairs({
      "creat",
      "mkdir",
      "mkdirat",
      "mknod",
      "mknodat",
      "symlink",
      "symlinkat",
      "link",
      "linkat",
      "rename",
      "renameat",
      "renameat2",
      "truncate",
      "truncate64",
      "unlink",
      "unlinkat",
      "rmdir",
    }) do
      if t[name] then
        emit(JEQ, t[name], "notify", nil)
      end
    end
    if t.open then
      emit(JEQ, t.open, label .. "_open", nil)
    end
    emit(JEQ, t.openat, label .. "_openat", nil)
    -- bwrap's pid 1 has no filter and the agent's own user namespace: nothing may be aimed at it
    emit(JEQ, t.ptrace, label .. "_arg1", nil)
    for _, name in ipairs({ "process_vm_readv", "process_vm_writev", "pidfd_open" }) do
      emit(JEQ, t[name], label .. "_arg0", nil)
    end
    emit(RET, RET_ALLOW)
    for i = 0, 1 do
      labels[label .. "_arg" .. i] = #insns + 1
      emit(LD, 16 + 8 * i)
      emit(JEQ, 1, "eperm", "allow")
    end
    if t.open then
      labels[label .. "_open"] = #insns + 1
      emit(LD, 16 + 8) -- args[1]
      if reads then
        emit(JSET, O_PATH, "allow", "notify")
      else
        emit(JSET, O_CREAT, "notify", "allow")
      end
    end
    labels[label .. "_openat"] = #insns + 1
    emit(LD, 16 + 16) -- args[2]
    if reads then
      emit(JSET, O_PATH, "allow", "notify")
    else
      emit(JSET, O_CREAT, "notify", "allow")
    end
  end
  block("native", HOST.audit)
  block("compat", HOST.compat)
  labels.notify = #insns + 1
  emit(RET, RET_NOTIFY)
  labels.allow = #insns + 1
  emit(RET, RET_ALLOW)
  labels.nosys = #insns + 1
  emit(RET, RET_ERRNO + ENOSYS)
  labels.eperm = #insns + 1
  emit(RET, RET_ERRNO + 1)
  local out = ffi.new("xg_filter[?]", #insns)
  for i, ins in ipairs(insns) do
    local function jump(to)
      if to == nil then
        return 0
      end
      local d = assert(labels[to], to) - i - 1
      assert(d >= 0 and d < 256, "seccomp jump out of range")
      return d
    end
    out[i - 1].code, out[i - 1].k, out[i - 1].jt, out[i - 1].jf = ins.code, ins.k, jump(ins.jt), jump(ins.jf)
  end
  return out, #insns
end

-- ----------------------------------------------------------------- install

local function send_fd(sock, fd)
  local byte = ffi.new("char[1]", "f")
  local iov = ffi.new("xg_iovec[1]")
  iov[0].base, iov[0].len = byte, 1
  local cmsg = ffi.new("xg_cmsg")
  cmsg.len, cmsg.level, cmsg.type, cmsg.fd = ffi.offsetof("xg_cmsg", "fd") + 4, 1, 1, fd -- SOL_SOCKET, SCM_RIGHTS
  local msg = ffi.new("xg_msghdr")
  msg.iov, msg.iovlen, msg.control, msg.controllen = iov, 1, cmsg, ffi.sizeof(cmsg)
  return tonumber(C.sendmsg(sock, msg, 0x4000)) == 1 -- MSG_NOSIGNAL
end

local function recv_fd(sock)
  local byte = ffi.new("char[1]")
  local iov = ffi.new("xg_iovec[1]")
  iov[0].base, iov[0].len = byte, 1
  local cmsg = ffi.new("xg_cmsg")
  local msg = ffi.new("xg_msghdr")
  msg.iov, msg.iovlen, msg.control, msg.controllen = iov, 1, cmsg, ffi.sizeof(cmsg)
  local n = tonumber(C.recvmsg(sock, msg, 0x40000000)) -- MSG_CMSG_CLOEXEC
  if n ~= 1 or cmsg.level ~= 1 or cmsg.type ~= 1 or msg.controllen == 0 then
    return nil
  end
  return cmsg.fd
end

--- Inside the sandbox: `FD READS -- CMD...`. Ends only by exec'ing CMD or with status 125.
local function install(args)
  local function fail(why)
    io.stderr:write(
      "xyno-sandbox: the guard of the project's names could not be set up ("
        .. why
        .. "), "
        .. "the agent is NOT started (policy.guard_new = false with policy.guard_reads = false turns it off)\n"
    )
    os.exit(125)
  end
  local sock, reads = tonumber(args[1]), args[2] == "reads"
  if not HOST or not sock or args[3] ~= "--" or not args[4] then
    fail("this architecture or command line is not supported")
  end
  local major, minor = vim.uv.os_uname().release:match("^(%d+)%.(%d+)")
  if major and (tonumber(major) < 5 or tonumber(major) == 5 and tonumber(minor) < 9) then
    fail("it needs Linux 5.9 or newer, this is " .. major .. "." .. minor)
  end
  -- the environment this process was given, not Neovim's own additions to it
  local f = io.open("/proc/self/environ", "rb")
  local raw = f and f:read("*a")
  if f then
    f:close()
  end
  local env = vim.split(raw or "", "\0", { plain = true, trimempty = true })
  local envp = ffi.new("const char *[?]", #env + 1)
  for i, e in ipairs(env) do
    envp[i - 1] = e
  end
  local cmd = vim.list_slice(args, 4)
  local argv = ffi.new("const char *[?]", #cmd + 1)
  for i, a in ipairs(cmd) do
    argv[i - 1] = a
  end
  pcall(function()
    for _, addr in ipairs(vim.fn.serverlist()) do
      vim.fn.serverstop(addr)
    end
  end)
  local insns, n = program(reads)
  local prog = ffi.new("xg_prog", { n, insns })
  C.prctl(
    38,
    ffi.new("unsigned long", 1),
    ffi.new("unsigned long", 0),
    ffi.new("unsigned long", 0),
    ffi.new("unsigned long", 0)
  ) -- PR_SET_NO_NEW_PRIVS
  local function load(flags)
    return tonumber(C.syscall(HOST.seccomp, ffi.new("long", 1), ffi.new("long", flags), prog))
  end
  -- NEW_LISTENER, and WAIT_KILLABLE_RECV (5.19): once a call was taken, only a fatal signal ends the wait
  local listener = load(8 + 32)
  if listener < 0 then
    listener = load(8)
  end
  if listener < 0 then
    fail("seccomp: errno " .. ffi.errno())
  end
  if not send_fd(sock, listener) then
    fail("the listener could not be handed over: errno " .. ffi.errno())
  end
  C.close(listener)
  C.close(sock)
  C.execvpe(argv[0], argv, envp)
  io.stderr:write("xyno-sandbox: cannot run " .. cmd[1] .. "\n")
  os.exit(127)
end

-- -------------------------------------------------------------- supervisor

local function errno()
  return ffi.errno()
end

local function open_at(dirfd, path, flags, mode)
  local fd = C.openat(dirfd, path, ffi.new("int", bit.bor(flags, O_CLOEXEC)), ffi.new("unsigned int", mode or 0))
  if fd < 0 then
    return nil, errno()
  end
  return fd
end

local function close(fd)
  if fd then
    C.close(fd)
  end
end

local function same(a, b)
  local x, y = uv.fs_fstat(a), uv.fs_fstat(b)
  return x and y and x.dev == y.dev and x.ino == y.ino
end

local link_buf = ffi.new("char[4096]")
local function readlink(dirfd, path)
  local n = tonumber(C.readlinkat(dirfd, path, link_buf, 4096))
  if n < 0 then
    return nil, errno()
  end
  return ffi.string(link_buf, n)
end

--- statx of `path` below `dirfd` (of `dirfd` itself for ""), not following a link: nil when not there.
local stx = ffi.new("xg_stx")
local function stat(dirfd, path)
  local flags = AT_NOFOLLOW + (path == "" and AT_EMPTY_PATH or 0)
  if C.syscall(HOST.statx, ffi.new("long", dirfd), path, ffi.new("long", flags), ffi.new("long", 0x1fff), stx) ~= 0 then
    return nil, errno()
  end
  local kind = bit.band(stx.mode, 0xf000)
  return {
    dir = kind == 0x4000,
    file = kind == 0x8000,
    link = kind == 0xa000,
    fifo = kind == 0x1000,
    tty = kind == 0x2000 and stx.rdev_major == 5 and stx.rdev_minor == 0,
    size = tonumber(stx.size),
    ctime = tonumber(stx.ctime.sec),
    mount_root = bit.band(tonumber(stx.attributes % 0x100000000), MOUNT_ROOT) ~= 0,
    born = bit.band(stx.mask, 0x800) ~= 0,
    mnt = tonumber(stx.spare[0]), -- stx_mnt_id
    major = stx.dev_major,
    minor = stx.dev_minor,
    ino = stx.ino,
    born_sec = stx.btime.sec,
    born_nsec = stx.btime.nsec,
  }
end

--- What names one inode for good: device, inode, birth time.
local function identity(st)
  return ("%d:%d:%s:%s:%d"):format(st.major, st.minor, tostring(st.ino), tostring(st.born_sec), st.born_nsec)
end

local function on_proc(fd)
  local s = ffi.new("xg_statfs")
  return C.fstatfs(fd, s) == 0 and tonumber(s.type) == PROC_SUPER_MAGIC
end

-- The host's /proc, held by descriptor: the supervisor moves into the sandbox's mount namespace
-- (G.enter), where "/proc" is the sandbox's own.
local hostproc
local function proc(path, flags)
  return open_at(hostproc, path, flags or O_PATH)
end

local function slurp(path)
  local fd = proc(path, 0)
  if not fd then
    return nil
  end
  local out, buf, at = {}, ffi.new("char[4096]"), 0
  local n = tonumber(C.pread(fd, buf, 4096, 0))
  while n > 0 do
    out[#out + 1] = ffi.string(buf, n)
    at = at + n
    n = tonumber(C.pread(fd, buf, 4096, at))
  end
  close(fd)
  return table.concat(out)
end

--- The thread that made the call: its ids as the sandbox sees them and its umask, read from /proc
--- only for the calls that need one of them (the read costs more than the rest of most calls).
local function thread(tid)
  return setmetatable({ tid = tid }, {
    __index = function(self, key)
      if key ~= "umask" and key ~= "nstid" and key ~= "nstgid" then
        return nil
      end
      local status = slurp(tid .. "/status") or ""
      local function last(field)
        local line = status:match(field .. ":%s*([^\n]+)") or ""
        return line:match("(%d+)%s*$")
      end
      self.nstid, self.nstgid = last("NSpid"), last("NStgid")
      self.umask = tonumber(status:match("Umask:%s*(%d+)") or "22", 8)
      return rawget(self, key)
    end,
  })
end

local Walk = {}
Walk.__index = Walk

--- Is one of the RESOLVE_* limits of this walk (an openat2's; none otherwise) set?
function Walk:limited(flag)
  return bit.band(rawget(self, "scope") or 0, flag) ~= 0
end

--- RESOLVE_NO_XDEV: `fd` (taken over) on the mount the walk started on, else EXDEV.
function Walk:same_mount(fd, e)
  local mnt = rawget(self, "mnt")
  if fd and mnt then
    local st = stat(fd, "")
    if not st or st.mnt ~= mnt then
      close(fd)
      return nil, EXDEV
    end
  end
  return fd, e
end

--- Keep the RESOLVE_* limits `scope` of an openat2 whose path starts at `base` (nil: at the root). An
--- errno when they cannot be kept.
function Walk:limit(scope, base, path)
  if bit.band(scope, RESOLVE_CACHED) ~= 0 then
    return EAGAIN -- "not from the cache": the caller asks again without it
  end
  self.scope = scope
  if bit.band(scope, RESOLVE_BENEATH + RESOLVE_IN_ROOT) ~= 0 then
    -- the caller's directory is the root of this walk (the reply closes it)
    local root, e = open_at(base, ".", O_PATH)
    if not root then
      return e
    end
    rawset(self, "root", root)
  end
  if bit.band(scope, RESOLVE_NO_XDEV) ~= 0 then
    local from = (not base or path:sub(1, 1) == "/") and self.root or base
    local st, e = stat(from, "")
    if not st then
      return e
    end
    self.mnt = st.mnt
  end
end

--- May a link of the kernel's own (/proc/PID/fd/N, cwd, ...), at `path`, be followed? An errno if not.
function Walk:magic(path)
  if self:limited(RESOLVE_NO_MAGICLINKS + RESOLVE_NO_SYMLINKS) then
    return ELOOP
  elseif self:limited(RESOLVE_BENEATH + RESOLVE_IN_ROOT) then
    return EXDEV
  elseif not self.guard:proc_allowed(path, self.who, false) then
    return EACCES
  end
end

--- One step from directory `cur` (kept by the caller) into `name`: the new descriptor, links followed.
function Walk:step(cur, name, depth)
  if name == "" or name == "." then
    return open_at(cur, ".", O_PATH)
  end
  if name == ".." then
    if same(cur, self.root) then
      if self:limited(RESOLVE_BENEATH) then
        return nil, EXDEV
      end
      return open_at(cur, ".", O_PATH)
    end
    return self:same_mount(open_at(cur, "..", O_PATH))
  end
  local fd, e = open_at(cur, name, bit.bor(O_PATH, HOST.O_NOFOLLOW))
  if not fd then
    return nil, e
  end
  local st = stat(fd, "")
  if not st or not st.link then
    return self:same_mount(fd)
  end
  close(fd)
  if self:limited(RESOLVE_NO_SYMLINKS) then
    return nil, ELOOP
  end
  if on_proc(cur) then
    if name == "self" then
      return self:steps(cur, { self.who.nstgid }, depth)
    elseif name == "thread-self" then
      return self:steps(cur, { self.who.nstgid, "task", self.who.nstid }, depth)
    end
    local at = self.guard:path_of(cur)
    if at ~= "/proc" then -- a link of the kernel's own (/proc/PID/fd/N, cwd, ...)
      local why = self:magic(at .. "/" .. name)
      if why then
        return nil, why
      end
      return self:same_mount(open_at(cur, name, O_PATH))
    end
    -- /proc/mounts, /proc/net: ordinary links to self/..., followed below
  end
  depth.n = depth.n + 1
  if depth.n > 40 then
    return nil, ELOOP
  end
  local target, why = readlink(cur, name)
  if not target then
    return nil, why
  end
  if target:sub(1, 1) == "/" and self:limited(RESOLVE_BENEATH) then
    return nil, EXDEV
  end
  local parts = vim.split(target, "/", { plain = true })
  return self:steps(target:sub(1, 1) == "/" and self.root or cur, parts, depth)
end

function Walk:steps(from, parts, depth)
  local cur, e = self:same_mount(open_at(from, ".", O_PATH))
  if not cur then
    return nil, e
  end
  for _, name in ipairs(parts) do
    local nxt, why = self:step(cur, name, depth)
    close(cur)
    if not nxt then
      return nil, why
    end
    cur = nxt
  end
  return cur
end

--- The directory that holds the last component of `path` (from `base`), and that component (with its
--- trailing slash if it had one). The caller closes the descriptor.
function Walk:parent(base, path)
  if path == "" then
    return nil, ENOENT
  end
  local slash = path:match("/+$") and "/" or ""
  local parts = vim.split((path:gsub("/+$", "")), "/", { plain = true })
  local last = table.remove(parts)
  if last == nil or (#parts == 0 and last == "") then
    parts, last, slash = {}, ".", ""
  elseif last == "." or last == ".." then
    parts[#parts + 1], last = last, "." -- ".." never goes to the kernel: it stops at the sandbox's root here
  end
  if path:sub(1, 1) == "/" and self:limited(RESOLVE_BENEATH) then
    return nil, EXDEV
  end
  local from = path:sub(1, 1) == "/" and self.root or base
  local dir, e = self:steps(from, parts, { n = 0 })
  if not dir then
    return nil, e
  end
  return dir, (path:sub(1, 1) == "/" and last == "") and "." or last .. slash
end

--- The object `path` names, as an O_PATH descriptor: every link of the way followed here, the last one
--- too unless `nofollow`. A trailing slash (or `directory`) wants a directory.
function Walk:object(base, path, nofollow, directory)
  local dir, name = self:parent(base, path)
  if not dir then
    return nil, name
  end
  local bare = (name:gsub("/+$", ""))
  if bare ~= name then
    directory, nofollow, name = true, false, bare
  end
  for i = 1, 41 do
    local fd, e = open_at(dir, name, bit.bor(O_PATH, HOST.O_NOFOLLOW))
    local st = fd and stat(fd, "")
    if st and st.link and not nofollow and i <= 40 then
      close(fd)
      if self:limited(RESOLVE_NO_SYMLINKS) then
        close(dir)
        return nil, ELOOP
      end
      local at = on_proc(dir) and self.guard:path_of(dir)
      if at and at ~= "/proc" then
        local why = self:magic(at .. "/" .. name)
        if why then
          close(dir)
          return nil, why
        end
        fd, e = open_at(dir, name, O_PATH)
        st = fd and stat(fd, "")
      elseif at and (name == "self" or name == "thread-self") then
        local to, why = self:step(dir, name, { n = 0 })
        close(dir)
        return to, why
      else
        local target, why = readlink(dir, name)
        if not target then
          close(dir)
          return nil, why
        end
        local nd, nn = self:parent(dir, target)
        close(dir)
        if not nd then
          return nil, nn
        end
        dir, name = nd, (nn:gsub("/+$", ""))
        directory = directory or target:sub(-1) == "/"
        goto continue
      end
    end
    close(dir)
    if not fd then
      return nil, e
    end
    if st and st.link and not nofollow then
      close(fd)
      return nil, ELOOP
    end
    if directory and st and not st.dir then
      close(fd)
      return nil, ENOTDIR
    end
    do
      return self:same_mount(fd)
    end
    ::continue::
  end
  close(dir)
  return nil, ELOOP
end

local Guard = {}
Guard.__index = Guard

--- Is the directory `fd` the project or below it? (By identity, not by name: up through "..".)
function Guard:inside(fd)
  local cur = open_at(fd, ".", O_PATH)
  for _ = 1, 512 do
    local st = cur and uv.fs_fstat(cur)
    if not st then
      break
    end
    if st.dev == self.dev and st.ino == self.ino then
      close(cur)
      return true
    end
    local up = open_at(cur, "..", O_PATH)
    if not up then
      break
    end
    if same(up, cur) then -- the root
      close(up)
      close(cur)
      return false
    end
    close(cur)
    cur = up
  end
  close(cur)
  return true -- cannot tell: protect
end

--- May a file get the name `name` in directory `dir`?
function Guard:protected(dir, name)
  local base = (name:gsub("/+$", ""))
  if self.names[base] then
    return self:inside(dir)
  end
  local two = self.pairs[base]
  if two then
    local real = readlink(hostproc, "self/fd/" .. dir)
    if real and real:match("([^/]*)$") == two then
      return self:inside(dir)
    end
  end
  return false
end

--- The path of the object behind a descriptor, in the sandbox's view.
function Guard:path_of(fd)
  local p = readlink(hostproc, "self/fd/" .. fd)
  if p and p:sub(-10) == " (deleted)" then
    return p:sub(1, -11)
  end
  return p
end

--- The path of the name `name` in directory `dir`.
function Guard:name_path(dir, name)
  local d = self:path_of(dir)
  local base = (name:gsub("/+$", ""))
  if not d or base == "." or base == "" then
    return d
  end
  return (d == "/" and "" or d) .. "/" .. base
end

-- ---- what the agent made itself

--- Remember a file or directory the sandbox created, or was able to read and moved: it stays readable
--- under any name, its content came from the sandbox. Identified by device, inode and birth time; where
--- the filesystem keeps no birth time the inode is held, so its number cannot name another file.
function Guard:own_add(fd, st)
  st = st or (fd and stat(fd, ""))
  local key = st and identity(st)
  if not key or self.own[key] then
    return
  end
  if not st.born then
    local held = fd and self.pinned < 4096 and open_at(hostproc, "self/fd/" .. fd, O_PATH)
    if not held then
      return
    end
    self.pinned = self.pinned + 1
  end
  self.own[key] = true
end

function Guard:own_name(dir, name)
  local fd = open_at(dir, (name:gsub("/+$", "")), bit.bor(O_PATH, HOST.O_NOFOLLOW))
  if fd then
    self:own_add(fd)
    close(fd)
  end
end

-- ---- what is secret or locked, and whether its mount still covers it

--- Is the mount the launch made on `path` still there? Only the sandbox's launcher made mounts in it,
--- and one that is gone never comes back, so "still there" after an object was resolved means it was
--- there when it was.
local function covering(st, path)
  if not st or not st.mount_root then
    return false
  end
  if not st.dir then
    return st.size == 0 -- the empty file
  end
  local fd = open_at(AT_FDCWD, path, bit.bor(O_PATH, HOST.O_NOFOLLOW))
  local s = ffi.new("xg_statfs")
  local tmpfs = fd and C.fstatfs(fd, s) == 0 and tonumber(s.type) == TMPFS_MAGIC
  close(fd)
  return tmpfs == true
end

--- May the object with status `st` at `path` not be read? Returns what makes it secret.
function Guard:hidden(path, st)
  if not self.rules or st.link then
    return nil
  end
  local anchor = self.rules.secret(path, st.dir, st.ctime)
  if not anchor or self.own[identity(st)] then
    return nil
  end
  if covering(anchor == path and st or stat(AT_FDCWD, anchor), anchor) then
    return nil
  end
  self.rules.hold(anchor) -- a host file the mounts do not cover: its path stays the host's
  return anchor
end

--- Is `path` locked by a mount that is gone?
function Guard:unlocked(path)
  local at = self.rules and self.rules.locked(path)
  if not at then
    return false
  end
  local st = stat(AT_FDCWD, at)
  return not (st and st.mount_root)
end

--- May something new get the path `path`? (An errno, or nil.) Not below a lock whose mount is gone, not
--- where the host keeps a secret whose file is away, and not inside a secret directory that is no longer
--- the empty one of the run.
function Guard:no_room(path)
  if not self.rules or not path then
    return nil
  end
  if self:unlocked(path) then
    return EROFS
  end
  if self.rules.held(path) then
    return EACCES
  end
  local anchor = self.rules.secret(path, false)
  if anchor and anchor ~= path then
    local st = stat(AT_FDCWD, anchor)
    if st and st.dir and not self.own[identity(st)] and not covering(st, anchor) then
      return EACCES
    end
  end
  return nil
end

-- The one process of the sandbox without the filter is bwrap's pid 1. The supervisor has a right the
-- agent has not (to trace it): what would take that right, or write, is not opened for the agent.
local PROC_TRACED = { mem = true, syscall = true, stack = true, personality = true }

local PROC_PUBLIC =
  { status = true, stat = true, statm = true, cmdline = true, comm = true, cgroup = true, limits = true }

function Guard:proc_allowed(path, who, write)
  local pid, rest = path:match("^/proc/(%d+)(.*)$")
  if not pid or pid == who.nstgid or pid == who.nstid then
    return true
  end
  local fd = open_at(AT_FDCWD, "/proc/" .. pid .. "/status", 0)
  local buf = ffi.new("char[4096]")
  local n = fd and tonumber(C.pread(fd, buf, 4096, 0)) or 0
  close(fd)
  local status = n > 0 and ffi.string(buf, n) or ""
  local filters = tonumber(status:match("Seccomp_filters:%s*(%d+)"))
  if filters and filters >= 2 then -- bwrap's own is one, ours the second
    return true
  end
  local last = rest:match("([^/]*)$")
  if write or PROC_TRACED[last] or rest:find("/map_files", 1, true) then
    return false
  end
  -- not dumpable (the network relay): the agent reads only what anyone may
  local st = uv.fs_stat("/proc/" .. pid .. "/environ")
  return PROC_PUBLIC[last] == true or (st ~= nil and st.uid == uv.getuid())
end

--- Refuse a new protected name: EEXIST when something is there (what mkdir would have said).
function Guard:refuse(dir, name)
  local fd = open_at(dir, (name:gsub("/+$", "")), bit.bor(O_PATH, HOST.O_NOFOLLOW))
  close(fd)
  return fd and EEXIST or EACCES
end

local function ok_or_errno(r)
  if r == 0 then
    return 0
  end
  return errno()
end

local function there(dir, name)
  local st = stat(dir, (name:gsub("/+$", "")))
  return st
end

--- The calls with one new name: mkdir, mknod, symlink.
local function creation(make)
  return function(self, w, c)
    local dir, name = w:parent(c.base, c.path)
    if not dir then
      return name
    end
    local e
    if self:protected(dir, name) then
      e = self:refuse(dir, name)
    else
      e = not there(dir, name) and self:no_room(self:name_path(dir, name)) or nil
      if not e then
        C.umask(w.who.umask)
        e = ok_or_errno(make(c, dir, name))
        if e == 0 then
          self:own_name(dir, name)
        end
      end
    end
    close(dir)
    return e
  end
end

local OPS = {}
OPS.mkdir = creation(function(c, dir, name)
  return C.mkdirat(dir, name, c.mode)
end)
OPS.mknod = creation(function(c, dir, name)
  return C.mknodat(dir, name, c.mode, c.dev)
end)
OPS.symlink = creation(function(c, dir, name)
  return C.symlinkat(c.target, dir, name)
end)

--- May the existing name `name` of `dir` be taken away (removed, renamed, replaced)? (An errno, or nil.)
--- What a mount still covers the kernel refuses itself (EBUSY); a link holds no secret.
function Guard:kept(dir, name, st)
  local path = self:name_path(dir, name)
  if not self.rules or not path then
    return nil
  end
  if self:unlocked(path) then
    return EROFS
  end
  if st and self:hidden(path, st) then
    return EBUSY
  end
  return nil
end

--- A directory moves from `from` to `to`: nothing secret or locked below it may move with it, or the
--- rules, which go by path, would not find it again. What the agent could read before stays readable.
function Guard:moves(from, to)
  if not self.rules or not (self.rules.matters(from) or self.rules.matters(to)) then
    return nil, {}
  end
  local found, seen, queue = {}, 0, { "" }
  while #queue > 0 do
    local rel = table.remove(queue)
    local scan = uv.fs_scandir(from .. rel)
    if not scan then
      return EACCES -- what cannot be listed cannot be judged: a secret in it could move out of its rules
    end
    while scan do
      local name = uv.fs_scandir_next(scan)
      if not name then
        break
      end
      seen = seen + 1
      if seen > WALK_MAX then
        return EXDEV -- mv copies instead: every file is opened, and judged, one by one
      end
      local sub = rel .. "/" .. name
      local st = stat(AT_FDCWD, from .. sub)
      if st then
        if self:unlocked(from .. sub) then
          return EROFS
        end
        if self:hidden(from .. sub, st) then
          return EBUSY
        end
        if self.rules.held(to .. sub) and not there(AT_FDCWD, to .. sub) then
          return EACCES
        end
        if not st.link and self.rules.secret(to .. sub, st.dir) then
          found[#found + 1] = st
        end
        if st.dir then
          queue[#queue + 1] = sub
        end
      end
    end
  end
  return nil, found
end

function OPS.rename(self, w, c)
  local od, on = w:parent(c.base, c.path)
  if not od then
    return on
  end
  local nd, nn = w:parent(c.newbase, c.newpath)
  if not nd then
    close(od)
    return nn
  end
  local exchange = bit.band(c.flags, RENAME_EXCHANGE) ~= 0
  local e
  if self:protected(nd, nn) or (exchange and self:protected(od, on)) then
    e = self:refuse(nd, nn)
  end
  local src, dst = there(od, on), there(nd, nn)
  local moved = {}
  if not e then
    e = src and self:kept(od, on, src) or (dst and self:kept(nd, nn, dst))
    if not e and src and not dst then
      e = self:no_room(self:name_path(nd, nn))
    end
  end
  local dirs = {}
  if not e and src and self.rules then
    local from, to = self:name_path(od, on), self:name_path(nd, nn)
    for _, side in ipairs({ { src, from, to }, { exchange and dst or nil, to, from } }) do
      if not e and side[1] and side[1].dir then
        local why, found = self:moves(side[2], side[3])
        e = why
        vim.list_extend(moved, found or {})
        dirs[#dirs + 1] = { side[2], side[3] }
      end
    end
  end
  if not e then
    e = ok_or_errno(
      tonumber(C.syscall(HOST.renameat2, ffi.new("long", od), on, ffi.new("long", nd), nn, ffi.new("long", c.flags)))
    )
    if e == 0 then
      for _, d in ipairs(dirs) do
        self.rules.moved(d[1], d[2])
      end
      moved[#moved + 1] = src
      moved[#moved + 1] = exchange and dst or nil
      for _, st in ipairs(moved) do
        if st.born then
          self.own[identity(st)] = true
        end
      end
    end
  end
  close(od)
  close(nd)
  return e
end

function OPS.link(self, w, c)
  if bit.band(c.flags, bit.bnot(AT_SYMLINK_FOLLOW + 0x1000)) ~= 0 then
    return EINVAL
  end
  if c.path == "" then
    return ENOENT -- AT_EMPTY_PATH needs a capability the sandbox does not have
  end
  local od, on = w:parent(c.base, c.path)
  if not od then
    return on
  end
  local flags = 0
  if bit.band(c.flags, AT_SYMLINK_FOLLOW) ~= 0 then
    for _ = 1, 40 do
      if on_proc(od) then
        flags = AT_SYMLINK_FOLLOW -- /proc/self/fd/N of an O_TMPFILE: the kernel's own link
        break
      end
      local target = readlink(od, (on:gsub("/+$", "")))
      if not target then
        break
      end
      local nd, nn = w:parent(od, target)
      close(od)
      if not nd then
        return nn
      end
      od, on = nd, nn
    end
  end
  local nd, nn = w:parent(c.newbase, c.newpath)
  if not nd then
    close(od)
    return nn
  end
  local e, src, source
  if flags ~= 0 and not self:proc_allowed(self:name_path(od, on) or "", w.who, false) then
    e = EACCES
  elseif self:protected(nd, nn) then
    e = self:refuse(nd, nn)
  else
    -- what is linked (through the kernel's link for /proc/self/fd/N), judged by where it is
    source = open_at(od, on, flags ~= 0 and O_PATH or bit.bor(O_PATH, HOST.O_NOFOLLOW))
    src = source and stat(source, "")
    local path = src and self:path_of(source)
    if path and path:sub(1, 1) == "/" and self:hidden(path, src) then
      e = EACCES -- another name for a secret would not be one
    elseif path and path:sub(1, 1) == "/" and self:unlocked(path) then
      e = EROFS -- the host replaced a locked file: its new name would be written through, the lock gone
    elseif not there(nd, nn) then
      e = self:no_room(self:name_path(nd, nn))
    end
    if not e then
      e = ok_or_errno(C.linkat(od, on, nd, nn, flags))
      if e == 0 then
        self:own_add(source, src)
      end
    end
  end
  close(source)
  close(od)
  close(nd)
  return e
end

function OPS.unlink(self, w, c)
  local dir, name = w:parent(c.base, c.path)
  if not dir then
    return name
  end
  local st = there(dir, name)
  local e = st and self:kept(dir, name, st)
  if not e then
    e = ok_or_errno(C.xg_unlinkat(dir, name, c.flags))
  end
  close(dir)
  return e
end

-- ---- opening

--- A descriptor of the object the call names, that can do nothing (O_PATH). One system call when no link
--- is on the way; else every step is taken here (the sandbox's root, /proc/self).
function Guard:resolve(w, c, path, flags)
  local nofollow = bit.band(flags, HOST.O_NOFOLLOW) ~= 0
  resolve_how = resolve_how or ffi.new("xg_how")
  local how = resolve_how
  how.flags = bit.bor(O_PATH, O_CLOEXEC, bit.band(flags, bit.bor(HOST.O_NOFOLLOW, HOST.O_DIRECTORY)))
  how.resolve = RESOLVE_NO_SYMLINKS + RESOLVE_NO_MAGICLINKS
  if path == "" then
    return nil, ENOENT
  end
  local fd =
    tonumber(C.syscall(SYS_OPENAT2, ffi.new("long", c.base or AT_FDCWD), path, how, ffi.new("long", ffi.sizeof(how))))
  if fd >= 0 then
    return fd
  end
  local e = errno()
  if e ~= ELOOP then
    return nil, e
  end
  return w:object(c.base, path, nofollow, bit.band(flags, HOST.O_DIRECTORY) ~= 0)
end

local function memfd(text)
  local fd = tonumber(C.syscall(HOST.memfd_create, "xyno-config", ffi.new("long", 1)))
  if fd < 0 then
    return nil, errno()
  end
  local at = 0
  while at < #text do
    local n = tonumber(C.xg_write(fd, text:sub(at + 1), #text - at))
    if n <= 0 then
      close(fd)
      return nil, EIO
    end
    at = at + n
  end
  return fd
end

--- The object the empty file or directory is shown instead of.
function Guard:empty(dir)
  return open_at(AT_FDCWD, dir and self.empty_dir or self.empty_file, bit.bor(O_PATH, HOST.O_NOFOLLOW))
end

--- Open the object behind `obj` (closed here) with the call's flags, after judging it. Returns errno, or
--- 0 and the descriptor to hand over, or "forked".
function Guard:deliver(w, c, obj, flags)
  local st = stat(obj, "")
  if not st then
    close(obj)
    return EIO
  end
  if st.link then
    close(obj)
    return ELOOP -- O_NOFOLLOW on a link
  end
  local tmpfile = bit.band(flags, O_TMPFILE_BIT) ~= 0
  local write = bit.band(flags, 3) ~= 0 or bit.band(flags, O_TRUNC) ~= 0
  local path = self:path_of(obj)
  if path and path:sub(1, 1) == "/" then
    if path:sub(1, 6) == "/proc/" and not self:proc_allowed(path, w.who, write) then
      close(obj)
      return EACCES
    end
    local anchor = self:hidden(path, st)
    if self.rules and self.rules.config(path) and not st.mount_root and not self.own[identity(st)] then
      -- a git config the host rewrote: the copy without credentials, made now
      local source = open_at(hostproc, "self/fd/" .. obj, 0)
      local parts, buf, at = {}, ffi.new("char[4096]"), 0
      local n = source and tonumber(C.pread(source, buf, 4096, 0)) or 0
      while n > 0 do
        parts[#parts + 1], at = ffi.string(buf, n), at + n
        n = tonumber(C.pread(source, buf, 4096, at))
      end
      close(source)
      close(obj)
      if write then
        return EROFS
      end
      local copy, e = memfd((XYNO_SANITIZE.git_config(table.concat(parts))))
      if not copy then
        return e
      end
      local fd = open_at(hostproc, "self/fd/" .. copy, bit.band(flags, bit.bnot(O_CREAT + O_EXCL + HOST.O_NOFOLLOW)))
      close(copy)
      return fd and 0 or EIO, fd
    elseif anchor then
      close(obj)
      if anchor ~= path then
        return ENOENT -- below a secret directory, which shows empty
      end
      obj = self:empty(st.dir) -- read-only: writing gives EROFS, as on the mount
      if not obj then
        return EACCES
      end
      st = stat(obj, "")
    elseif (write or tmpfile) and self:unlocked(path) then
      close(obj)
      return EROFS
    end
  end
  -- /dev/tty is the CALLER's terminal, not ours
  if st.tty then
    close(obj)
    local rest = (slurp(w.tid .. "/stat") or ""):match("^.*%) (.*)$")
    local tty = rest and tonumber(vim.split(rest, " ", { plain = true })[5]) or 0
    if tty == 0 then
      return ENXIO
    end
    local minor = bit.bor(bit.band(tty, 0xff), bit.band(bit.rshift(tty, 12), 0xfff00))
    obj = open_at(AT_FDCWD, "/dev/pts/" .. minor, bit.bor(O_PATH, HOST.O_NOFOLLOW))
    if not obj then
      return ENXIO
    end
  end
  local open_flags = bit.bor(bit.band(flags, bit.bnot(HOST.O_NOFOLLOW)), O_NOCTTY)
  if bit.band(open_flags, O_CREAT) ~= 0 then
    open_flags = bit.band(open_flags, bit.bnot(O_CREAT + O_EXCL))
  end
  -- opening a fifo waits for the other end, and the other end may be a call that waits for us
  if st.fifo and bit.band(flags, O_NONBLOCK) == 0 and bit.band(flags, 3) ~= 2 then
    local pid = C.fork()
    if pid == 0 then
      -- (the wait ends when the caller is gone: an alarm interrupts it to look)
      C.signal(14, C.xg_getpid)
      C.xg_siginterrupt(14, 1)
      local fd, e
      repeat
        C.xg_alarm(1)
        fd, e = open_at(hostproc, "self/fd/" .. obj, open_flags, c.mode)
      until fd or e ~= EINTR or not self:waiting(c.id)
      C.xg_alarm(0)
      self:answer(c, fd and 0 or e, fd)
      C._exit(0)
    end
    close(obj)
    return pid > 0 and "forked" or EIO
  end
  if tmpfile then
    C.umask(w.who.umask)
  end
  local fd, e = open_at(hostproc, "self/fd/" .. obj, open_flags, c.mode)
  close(obj)
  if not fd then
    return e
  end
  if tmpfile then
    self:own_add(fd)
  end
  return 0, fd
end

--- open. Returns errno, or 0 and the descriptor to hand over, or "forked".
function OPS.open(self, w, c)
  local flags = c.flags
  if c.resolve then -- openat2
    local e = w:limit(c.resolve, c.base, c.path)
    if e then
      return e
    end
  end
  if bit.band(flags, O_CREAT) == 0 then
    local obj, e
    if c.resolve then
      local nofollow, directory = bit.band(flags, HOST.O_NOFOLLOW) ~= 0, bit.band(flags, HOST.O_DIRECTORY) ~= 0
      obj, e = w:object(c.base, c.path, nofollow, directory)
    else
      obj, e = self:resolve(w, c, c.path, flags)
    end
    if not obj then
      return e
    end
    if bit.band(flags, O_PATH) ~= 0 then
      -- the kernel hands no O_PATH descriptor over (SECCOMP_IOCTL_NOTIF_ADDFD: EBADF). A directory, the
      -- one kind programs hold this way to work below (openat, mkdirat), is opened for reading instead,
      -- judged like any open; for the rest, and a directory that cannot be read, ENOSYS as before
      local st = stat(obj, "")
      if not st or not st.dir then
        close(obj)
        return ENOSYS
      end
      local e2, fd = self:deliver(w, c, obj, bit.bor(bit.band(flags, bit.bnot(O_PATH)), HOST.O_DIRECTORY))
      return e2 == EACCES and ENOSYS or e2, fd
    end
    return self:deliver(w, c, obj, flags)
  end
  local dir, name = w:parent(c.base, c.path)
  if not dir then
    return name
  end
  if name:sub(-1) == "/" then
    close(dir)
    return EISDIR
  end
  -- what is there now; a link as the last component: the file is created where it POINTS, so that
  -- is the name to check
  local follow = bit.band(flags, bit.bor(O_EXCL, HOST.O_NOFOLLOW)) == 0
  for _ = 1, 8 do
    local found
    for i = 1, 41 do
      found = stat(dir, name)
      if not follow or not found or not found.link then
        break
      end
      if w:limited(RESOLVE_NO_SYMLINKS) then
        close(dir)
        return ELOOP
      end
      if on_proc(dir) and self:path_of(dir) ~= "/proc" then
        -- the kernel's own link: what it leads to is judged like any open
        close(dir)
        local obj, e = w:object(c.base, c.path, false, false)
        if not obj then
          return e
        end
        return self:deliver(w, c, obj, flags)
      end
      if on_proc(dir) and (name == "self" or name == "thread-self") then
        close(dir)
        return EISDIR
      end
      local target = readlink(dir, name)
      if not target or i == 41 then
        close(dir)
        return ELOOP
      end
      local nd, nn = w:parent(dir, target)
      close(dir)
      if not nd then
        return nn
      end
      dir, name = nd, nn
    end
    if found then
      local e
      if bit.band(flags, O_EXCL) ~= 0 then
        e = EEXIST
      elseif found.dir then
        e = EISDIR
      end
      local obj
      if not e then
        obj, e = w:same_mount(open_at(dir, name, bit.bor(O_PATH, HOST.O_NOFOLLOW)))
      end
      close(dir)
      if not obj then
        return e
      end
      return self:deliver(w, c, obj, flags) -- open what is there, never make one
    end
    if self:protected(dir, name) then
      close(dir)
      return EACCES
    end
    local e = self:no_room(self:name_path(dir, name))
    if e then
      close(dir)
      return e
    end
    C.umask(w.who.umask)
    -- O_EXCL: what is opened here is a file this call made, never one that appeared meanwhile
    local fd, why = open_at(dir, name, bit.bor(flags, O_EXCL, O_NOCTTY), c.mode)
    if fd then
      close(dir)
      self:own_add(fd)
      return 0, fd
    end
    if why ~= EEXIST or bit.band(flags, O_EXCL) ~= 0 then
      close(dir)
      return why
    end
  end
  close(dir)
  return EIO
end

function OPS.truncate(self, w, c)
  local obj, e = self:resolve(w, c, c.path, 0)
  if not obj then
    return e
  end
  local st = stat(obj, "")
  if not st or not st.file then
    close(obj)
    return st and st.dir and EISDIR or EINVAL
  end
  local path = self:path_of(obj)
  if path and path:sub(1, 1) == "/" then
    if path:sub(1, 6) == "/proc/" and not self:proc_allowed(path, w.who, true) then
      close(obj)
      return EACCES
    end
    if self:hidden(path, st) or self:unlocked(path) then
      close(obj)
      return EROFS
    end
  end
  local fd, why = open_at(hostproc, "self/fd/" .. obj, bit.bor(O_WRONLY, O_NOCTTY))
  close(obj)
  if not fd then
    return why
  end
  e = ok_or_errno(C.xg_ftruncate(fd, c.length))
  close(fd)
  return e
end

-- ---- one notification

--- openat2's `struct open_how` (`size` bytes at `addr` of thread `tid`), judged by the kernel itself:
--- with an empty path it says what is wrong with the structure, or else ENOENT. Returns the three values.
function Guard:open_how(tid, addr, size)
  if size < 24 then
    error(EINVAL, 0)
  elseif size > 4096 then
    error(E2BIG, 0)
  end
  local buf = ffi.new("char[?]", size)
  local here, there_ = ffi.new("xg_iovec[1]"), ffi.new("xg_iovec[1]")
  here[0].base, here[0].len = buf, size
  there_[0].base, there_[0].len = ffi.cast("void *", ffi.cast("uintptr_t", addr)), size
  local one, none = ffi.new("long", 1), ffi.new("long", 0)
  if tonumber(C.syscall(HOST.vm_readv, ffi.new("long", tid), here, one, there_, one, none)) ~= size then
    error(EFAULT, 0)
  end
  local fd = tonumber(C.syscall(SYS_OPENAT2, ffi.new("long", AT_FDCWD), "", buf, ffi.new("long", size)))
  local e = fd < 0 and errno() or 0
  if fd >= 0 or e ~= ENOENT then
    close(fd >= 0 and fd or nil)
    error(fd >= 0 and EINVAL or e, 0)
  end
  local how = ffi.cast("xg_how *", buf)
  return tonumber(how.flags), tonumber(how.mode), tonumber(how.resolve)
end

local mem_buf = ffi.new("char[?]", 4096)
local mem_here, mem_there = ffi.new("xg_iovec[1]"), ffi.new("xg_iovec[1]")

function Guard:memory(tid, addr, max)
  local buf, here, there_ = mem_buf, mem_here, mem_there
  local out, got = nil, 0
  while got < max do
    -- up to the end of the page, so that an unmapped next page does not fail the whole read
    local at = addr + got
    local n = math.min(max - got, 4096 - tonumber(at % 4096))
    here[0].base, here[0].len = buf, n
    there_[0].base, there_[0].len = ffi.cast("void *", ffi.cast("uintptr_t", at)), n
    local r = tonumber(
      C.syscall(
        HOST.vm_readv,
        ffi.new("long", tid),
        here,
        ffi.new("long", 1),
        there_,
        ffi.new("long", 1),
        ffi.new("long", 0)
      )
    )
    if r <= 0 then
      return nil, 14 -- EFAULT
    end
    local chunk = ffi.string(buf, r)
    local zero = chunk:find("\0", 1, true)
    if zero then
      local last = chunk:sub(1, zero - 1)
      if not out then
        return last
      end
      out[#out + 1] = last
      return table.concat(out)
    end
    out = out or {}
    out[#out + 1] = chunk
    got = got + r
  end
  return nil, ENAMETOOLONG
end

--- The arguments of the call, as private copies: { op, base, path, newbase, newpath, flags, mode }.
function Guard:decode(req, who)
  local arch, nr = req.arch, req.nr
  local t = TABLES[arch]
  if not t then
    return nil, ENOSYS
  end
  local name = self.calls[arch][nr]
  local tid = who.tid
  local function int(i)
    return tonumber(ffi.cast("int32_t", ffi.cast("uint32_t", req.args[i])))
  end
  local function uint(i)
    return tonumber(ffi.cast("uint32_t", req.args[i]))
  end
  local fds = {}
  local function keep(fd)
    fds[#fds + 1] = fd
    return fd
  end
  local c = { flags = 0, mode = 0, fds = fds }
  local function path(i)
    local s, e = self:memory(tid, req.args[i], 4096)
    if not s then
      error(e, 0)
    end
    return s
  end
  --- the directory a relative path starts at
  local function base(dirfd, p)
    if p:sub(1, 1) == "/" then
      return nil
    end
    local at = (dirfd == nil or dirfd == AT_FDCWD) and "cwd" or ("fd/" .. dirfd)
    local fd = proc(tid .. "/" .. at)
    if not fd then
      error(EBADF, 0)
    end
    return keep(fd)
  end
  local ok, e = pcall(function()
    if name == "mkdir" or name == "mknod" or name == "creat" or name == "open" then
      c.path = path(0)
      c.base = base(nil, c.path)
      if name == "mkdir" or name == "creat" then
        c.mode = uint(1)
      elseif name == "mknod" then
        c.mode, c.dev = uint(1), uint(2)
      else
        c.flags, c.mode = uint(1), uint(2)
      end
    elseif name == "mkdirat" or name == "mknodat" or name == "openat" then
      c.path = path(1)
      c.base = base(int(0), c.path)
      if name == "mkdirat" then
        c.mode = uint(2)
      elseif name == "mknodat" then
        c.mode, c.dev = uint(2), uint(3)
      else
        c.flags, c.mode = uint(2), uint(3)
      end
    elseif name == "openat2" then
      c.flags, c.mode, c.resolve = self:open_how(tid, req.args[2], tonumber(req.args[3]))
      c.path = path(1)
      if c.path == "" then
        error(ENOENT, 0)
      end
      -- under BENEATH and IN_ROOT the descriptor is the root, also for an absolute path
      local rooted = bit.band(c.resolve, RESOLVE_BENEATH + RESOLVE_IN_ROOT) ~= 0
      c.base = base(int(0), rooted and "." or c.path)
    elseif name == "unlink" or name == "rmdir" then
      c.path = path(0)
      c.base = base(nil, c.path)
      c.flags = name == "rmdir" and AT_REMOVEDIR or 0
    elseif name == "unlinkat" then
      c.path = path(1)
      c.base = base(int(0), c.path)
      c.flags = uint(2)
    elseif name == "truncate" or name == "truncate64" then
      c.path = path(0)
      c.base = base(nil, c.path)
      if arch == X86_64 or arch == AARCH64 then
        c.length = ffi.cast("int64_t", req.args[1])
      elseif name == "truncate" then
        c.length = ffi.cast("int64_t", int(1))
      else -- (two registers; ARM aligns the pair)
        local low = arch == ARM and 2 or 1
        c.length = ffi.cast("int64_t", uint(low + 1)) * 0x100000000LL + uint(low)
      end
    elseif name == "symlink" then
      c.target, c.path = path(0), path(1)
      c.base = base(nil, c.path)
    elseif name == "symlinkat" then
      c.target, c.path = path(0), path(2)
      c.base = base(int(1), c.path)
    elseif name == "rename" or name == "link" then
      c.path, c.newpath = path(0), path(1)
      c.base, c.newbase = base(nil, c.path), base(nil, c.newpath)
    elseif name == "renameat" or name == "renameat2" or name == "linkat" then
      c.path, c.newpath = path(1), path(3)
      c.base, c.newbase = base(int(0), c.path), base(int(2), c.newpath)
      c.flags = name == "renameat" and 0 or uint(4)
    else
      error(ENOSYS, 0)
    end
  end)
  c.op = name == "creat" and "open"
    or (name == "openat" or name == "openat2") and "open"
    or name == "mkdirat" and "mkdir"
    or name == "mknodat" and "mknod"
    or name == "symlinkat" and "symlink"
    or name == "linkat" and "link"
    or (name == "renameat" or name == "renameat2") and "rename"
    or (name == "rmdir" or name == "unlinkat") and "unlink"
    or name == "truncate64" and "truncate"
    or name
  if name == "creat" then
    c.flags = O_CREAT + O_WRONLY + O_TRUNC
  end
  if not ok then
    for _, fd in ipairs(fds) do
      close(fd)
    end
    return nil, type(e) == "number" and e or EINVAL
  end
  return c
end

local addfd, response, call_id = ffi.new("xg_addfd"), ffi.new("xg_resp"), ffi.new("uint64_t[1]")

function Guard:answer(c, e, fd)
  local val = 0
  if fd then
    local add = addfd
    add.id, add.flags, add.srcfd, add.newfd = c.id, 2, fd, 0 -- SECCOMP_ADDFD_FLAG_SEND (5.14): install and answer at once
    add.newfd_flags = bit.band(c.flags, O_CLOEXEC)
    local r = C.ioctl(self.listener, ffi.cast("unsigned long", IOCTL_ADDFD), add)
    if r >= 0 then
      close(fd)
      return
    end
    e = errno()
    if e == EINVAL then -- an older kernel: install first, then answer with the number
      add.flags = 0
      r = C.ioctl(self.listener, ffi.cast("unsigned long", IOCTL_ADDFD), add)
      e = r >= 0 and 0 or errno()
      val = r >= 0 and r or 0
    end
    close(fd)
    if e == ENOENT then -- the caller is gone
      return
    end
  end
  response.id, response.val, response.error, response.flags = c.id, val, -e, 0
  C.ioctl(self.listener, ffi.cast("unsigned long", IOCTL_SEND), response)
end

--- Is the thread that made call `id` still waiting for it? (Else what was read of it may be another's.)
function Guard:waiting(id)
  call_id[0] = id
  return C.ioctl(self.listener, ffi.cast("unsigned long", IOCTL_ID_VALID), call_id) == 0
end

--- What a call needs besides its arguments, made when first asked for: the caller's ids, the sandbox's
--- root (for the steps of a path taken here).
local Call = {}
Call.__index = function(w, key)
  if key == "who" then
    w.who = thread(w.tid)
    return w.who
  elseif key == "root" then
    w.root = assert(proc(w.tid .. "/root"), "no root of " .. w.tid)
    return w.root
  end
  return Walk[key]
end

function Guard:reply(w, c, ok, result, fd)
  if not ok then
    io.stderr:write("xyno-sandbox: guard: " .. tostring(result) .. "\n")
    result, fd = EIO, nil
  end
  close(rawget(w, "root"))
  if result ~= "forked" then
    self:answer(c, result, fd)
  end
end

--- open and openat without O_CREAT: nearly every call there is. (No closure is made here: LuaJIT can
--- compile the path.)
function Guard:handle_open(req, at, flags)
  local tid = req.pid
  local path, e = self:memory(tid, req.args[at], 4096)
  local base
  if path and path:byte(1) ~= 47 then
    local dirfd = at == 1 and tonumber(ffi.cast("int32_t", ffi.cast("uint32_t", req.args[0]))) or AT_FDCWD
    base = proc(tid .. (dirfd == AT_FDCWD and "/cwd" or ("/fd/" .. dirfd)))
    if not base then
      path, e = nil, EBADF
    end
  end
  local c = self.current
  c.id, c.flags, c.base = req.id, flags, base
  c.mode = tonumber(ffi.cast("uint32_t", req.args[at + 2]))
  if not self:waiting(c.id) then
    close(base)
    return
  end
  if not path then
    return self:answer(c, e)
  end
  local w = setmetatable({ tid = tid, guard = self }, Call)
  local obj
  local ok, result, fd = true, nil, nil
  ok, obj, e = pcall(self.resolve, self, w, c, path, flags)
  if not ok then
    result = obj
  elseif obj then
    ok, result, fd = pcall(self.deliver, self, w, c, obj, flags)
  else
    result = e
  end
  close(base)
  self:reply(w, c, ok, result, fd)
end

function Guard:handle(req)
  local calls = self.calls[req.arch]
  local name = calls and calls[req.nr]
  if name == "openat" or name == "open" then
    local at = name == "openat" and 1 or 0
    local flags = tonumber(ffi.cast("uint32_t", req.args[at + 1]))
    if bit.band(flags, O_CREAT) == 0 then
      return self:handle_open(req, at, flags)
    end
  end
  local who = thread(req.pid)
  local c, e = self:decode(req, who)
  -- the copies are of a thread that still waits (not of one that died and whose id was reused)
  if not self:waiting(req.id) then
    for _, fd in ipairs(c and c.fds or {}) do
      close(fd)
    end
    return
  end
  if not c then
    return self:answer({ id = req.id, flags = 0 }, e)
  end
  c.id = req.id
  local w = setmetatable({ tid = req.pid, who = who, guard = self }, Call)
  local ok, r, f = pcall(OPS[c.op], self, w, c)
  for _, d in ipairs(c.fds) do
    close(d)
  end
  self:reply(w, c, ok, r, f)
end

--- Move into the mount namespace of thread `tid` of the sandbox. A rename done from outside would
--- not see the sandbox's mount points: the kernel refuses to rename one (EBUSY) only when it is a
--- mount point in the CALLER's namespace, so from here it would carry the sandbox's mounts away (the
--- locks of git write mode, the memory mask). Entering takes its owner user namespace first; of the
--- capabilities that gives only CAP_SYS_PTRACE is kept (to read the sandbox's threads), none that
--- changes what a file permission allows.
local function enter(tid)
  local mnt = proc(tid .. "/ns/mnt", 0)
  if not mnt then
    return false, "no mount namespace of " .. tid
  end
  local ns_fds = {}
  for _, ns in ipairs({ "net", "ipc", "uts" }) do
    ns_fds[ns] = proc(tid .. "/ns/" .. ns, 0)
  end
  local user = C.ioctl(mnt, ffi.cast("unsigned long", NS_GET_USERNS))
  if user < 0 then
    return false, "NS_GET_USERNS: errno " .. errno()
  end
  if C.setns(user, CLONE_NEWUSER) ~= 0 then
    return false, "setns (user): errno " .. errno()
  end
  close(user)
  if C.setns(mnt, CLONE_NEWNS) ~= 0 then
    return false, "setns (mnt): errno " .. errno()
  end
  close(mnt)
  -- what some files of /proc show depends on who opens them: the sandbox's network, ipc and host name
  for _, ns in ipairs({ { "net", 0x40000000 }, { "ipc", 0x08000000 }, { "uts", 0x04000000 } }) do
    local other = ns_fds[ns[1]]
    if other then
      C.setns(other, ns[2]) -- (refused where the namespace is the host's own: it then stays)
      close(other)
    end
  end
  local header = ffi.new("uint32_t[2]", { 0x20080522, 0 }) -- _LINUX_CAPABILITY_VERSION_3, this thread
  local data = ffi.new("uint32_t[6]") -- { effective, permitted, inheritable } twice
  data[0], data[1] = bit.lshift(1, 19), bit.lshift(1, 19) -- CAP_SYS_PTRACE
  if C.syscall(HOST.capset, header, data) ~= 0 then
    return false, "capset: errno " .. errno()
  end
  return true
end

--- The supervisor: take the listener from `sock`, then serve it until no process uses the filter.
--- cfg: { project = the project's path, names = protected names ("dir/name" for two components) or nil,
---        rules = what is secret and locked (rules.lua) or nil, empty_file, empty_dir }
function G.serve(sock, cfg)
  local listener = recv_fd(sock)
  C.close(sock)
  if not listener then
    return 1
  end
  local st = assert(uv.fs_stat(cfg.project))
  hostproc = assert(open_at(AT_FDCWD, "/proc", O_PATH))
  local entered = false
  local self = setmetatable({
    listener = listener,
    dev = st.dev,
    ino = st.ino,
    names = {},
    pairs = {},
    own = {},
    pinned = 0,
    empty_file = cfg.empty_file,
    empty_dir = cfg.empty_dir,
    calls = {},
    current = { id = 0, flags = 0, mode = 0 },
  }, Guard)
  for arch, t in pairs(TABLES) do
    self.calls[arch] = {}
    for name, nr in pairs(t) do
      self.calls[arch][nr] = name
    end
  end
  for _, n in ipairs(cfg.names or {}) do
    local dir, name = n:match("^(.*)/([^/]+)$")
    if dir then
      self.pairs[name] = dir:match("([^/]+)$")
    else
      self.names[n] = true
    end
  end
  C.signal(17, ffi.cast("void *", 1)) -- SIGCHLD ignored: the helpers that open fifos reap themselves
  -- wake the two sides on one CPU, as a call and its answer (Linux 6.6; an older kernel says EINVAL)
  C.ioctl(listener, ffi.cast("unsigned long", IOCTL_SET_FLAGS), ffi.new("unsigned long", 1))
  local p = ffi.new("xg_pollfd[1]")
  p[0].fd, p[0].events = listener, 1
  local req = ffi.new("xg_notif")
  while true do
    if C.xg_poll(p, 1, -1) > 0 then
      if bit.band(p[0].revents, 1) ~= 0 then
        ffi.fill(req, ffi.sizeof(req))
        if C.ioctl(listener, ffi.cast("unsigned long", IOCTL_RECV), req) == 0 then
          if not entered then
            local ok, why = enter(req.pid)
            if not ok then
              -- without it nothing is performed: the listener closes and the calls answer ENOSYS
              io.stderr:write("xyno-sandbox: guard: " .. why .. "\n")
              return 1
            end
            entered = true
            if cfg.rules then
              self.rules = XYNO_RULES.new(XYNO_RULES.canonical(cfg.rules, uv.fs_realpath))
            end
          end
          self:handle(req)
        end
      elseif bit.band(p[0].revents, 0x18) ~= 0 then
        return 0 -- POLLERR / POLLHUP: every process of the sandbox is gone
      end
    end
  end
end

G.install = install
if arg and arg[1] == "xyno-install" then
  install(vim.list_slice(arg, 2))
end
return G
