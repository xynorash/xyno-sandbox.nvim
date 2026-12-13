-- No new .git, .envrc, .cargo ... anywhere in the project, DURING the run.
--
-- A mount can only protect a name that exists (or one empty placeholder per directory and name), and
-- the agent can make directories that do not exist yet. Landlock rules name directories, not file
-- names; fanotify has no permission event for creation (and none at all without CAP_SYS_ADMIN). What
-- is left is seccomp user notification. Answering "continue" after looking at the path would be
-- useless: another thread rewrites the path in between (seccomp_unotify(2)). So nothing is ever
-- continued. Every system call that can give a file a name is PERFORMED HERE, outside the sandbox,
-- from one private copy of its arguments, and only its result goes back:
--   mkdir mknod symlink link rename (all forms), and open with O_CREAT (the descriptor is injected).
-- openat2 and io_uring_setup answer ENOSYS (their arguments are in memory the filter cannot read),
-- so programs fall back to openat; the x32 ABI is refused.
--
-- The call is performed in the sandbox's own view: path resolution starts at its root, its working
-- directory or its descriptor (/proc/TID/...), so its mounts apply (read-only stays read-only), and
-- is done component by component here: an absolute link target starts at the SANDBOX's root, ".."
-- stops there, /proc/self means the caller. A name is refused (EACCES, EEXIST when it is there) when
-- it is one of the protected names and its directory is inside the project.
--
-- Two halves:
--   install   runs inside the sandbox (nvim -l THIS xyno-install FD -- CMD...): installs the filter,
--             sends the listener to the supervisor over the inherited socket FD, execs CMD.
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
    openat2 = 437,
    io_uring_setup = 425,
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
    openat2 = 437,
    io_uring_setup = 425,
  },
  [AARCH64] = {
    openat = 56,
    mkdirat = 34,
    mknodat = 33,
    symlinkat = 36,
    linkat = 37,
    renameat = 38,
    renameat2 = 276,
    openat2 = 437,
    io_uring_setup = 425,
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
    openat2 = 437,
    io_uring_setup = 425,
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
    O_NOFOLLOW = 0x8000,
    O_DIRECTORY = 0x4000,
  },
})[ARCH]

local O_WRONLY, O_CREAT, O_EXCL, O_NOCTTY, O_TRUNC, O_CLOEXEC, O_PATH = 1, 0x40, 0x80, 0x100, 0x200, 0x80000, 0x200000
local AT_FDCWD, AT_SYMLINK_FOLLOW = -100, 0x400
local RENAME_EXCHANGE = 2
local ENOENT, EIO, ENXIO, EACCES, EEXIST, ENOTDIR, EINVAL, ENOSYS, ELOOP, EBADF, ENAMETOOLONG =
  2, 5, 6, 13, 17, 20, 22, 38, 40, 9, 36
local IOCTL_RECV, IOCTL_SEND, IOCTL_ID_VALID, IOCTL_ADDFD = 0xc0502100, 0xc0182101, 0x40082102, 0x40182103
local RET_ALLOW, RET_NOTIFY, RET_ERRNO = 0x7fff0000, 0x7fc00000, 0x00050000
local PROC_SUPER_MAGIC = 0x9fa0

G.supported = HOST ~= nil

-- ------------------------------------------------------------------ filter

--- The seccomp program: notify the naming calls (open only with O_CREAT), ENOSYS for the calls
--- whose arguments it cannot see, and for any other architecture than this machine's two.
local function program()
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
    emit(JEQ, t.openat2, "nosys", nil)
    emit(JEQ, t.io_uring_setup, "nosys", nil)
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
    }) do
      if t[name] then
        emit(JEQ, t[name], "notify", nil)
      end
    end
    if t.open then
      emit(JEQ, t.open, label .. "_open", nil)
    end
    emit(JEQ, t.openat, label .. "_openat", nil)
    emit(RET, RET_ALLOW)
    if t.open then
      labels[label .. "_open"] = #insns + 1
      emit(LD, 16 + 8) -- args[1]
      emit(JSET, O_CREAT, "notify", "allow")
    end
    labels[label .. "_openat"] = #insns + 1
    emit(LD, 16 + 16) -- args[2]
    emit(JSET, O_CREAT, "notify", "allow")
  end
  block("native", HOST.audit)
  block("compat", HOST.compat)
  labels.notify = #insns + 1
  emit(RET, RET_NOTIFY)
  labels.allow = #insns + 1
  emit(RET, RET_ALLOW)
  labels.nosys = #insns + 1
  emit(RET, RET_ERRNO + ENOSYS)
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

--- Inside the sandbox: `FD -- CMD...`. Ends only by exec'ing CMD or with status 125.
local function install(args)
  local function fail(why)
    io.stderr:write(
      "xyno-sandbox: the guard of the project's names could not be set up ("
        .. why
        .. "), "
        .. "the agent is NOT started (policy.guard_new = false turns it off)\n"
    )
    os.exit(125)
  end
  local sock = tonumber(args[1])
  if not HOST or not sock or args[2] ~= "--" or not args[3] then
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
  local cmd = vim.list_slice(args, 3)
  local argv = ffi.new("const char *[?]", #cmd + 1)
  for i, a in ipairs(cmd) do
    argv[i - 1] = a
  end
  pcall(function()
    for _, addr in ipairs(vim.fn.serverlist()) do
      vim.fn.serverstop(addr)
    end
  end)
  local insns, n = program()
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

local function readlink(dirfd, path)
  local buf = ffi.new("char[4096]")
  local n = tonumber(C.readlinkat(dirfd, path, buf, 4096))
  if n < 0 then
    return nil, errno()
  end
  return ffi.string(buf, n)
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

--- One step from directory `cur` (kept by the caller) into `name`: the new descriptor, links followed.
function Walk:step(cur, name, depth)
  if name == "" or name == "." then
    return open_at(cur, ".", O_PATH)
  end
  if name == ".." then
    if same(cur, self.root) then
      return open_at(cur, ".", O_PATH)
    end
    return open_at(cur, "..", O_PATH)
  end
  local fd, e = open_at(cur, name, bit.bor(O_PATH, HOST.O_NOFOLLOW))
  if not fd then
    return nil, e
  end
  local st = uv.fs_fstat(fd)
  if not st or st.type ~= "link" then
    return fd
  end
  close(fd)
  if on_proc(cur) then
    if name == "self" then
      return self:steps(cur, { self.who.nstgid }, depth)
    elseif name == "thread-self" then
      return self:steps(cur, { self.who.nstgid, "task", self.who.nstid }, depth)
    end
    return open_at(cur, name, O_PATH) -- a link of the kernel's own (/proc/PID/fd/N, cwd, ...)
  end
  depth.n = depth.n + 1
  if depth.n > 40 then
    return nil, ELOOP
  end
  local target, why = readlink(cur, name)
  if not target then
    return nil, why
  end
  local parts = vim.split(target, "/", { plain = true })
  return self:steps(target:sub(1, 1) == "/" and self.root or cur, parts, depth)
end

function Walk:steps(from, parts, depth)
  local cur, e = open_at(from, ".", O_PATH)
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
  local from = path:sub(1, 1) == "/" and self.root or base
  local dir, e = self:steps(from, parts, { n = 0 })
  if not dir then
    return nil, e
  end
  return dir, (path:sub(1, 1) == "/" and last == "") and "." or last .. slash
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
      C.umask(w.who.umask)
      e = ok_or_errno(make(c, dir, name))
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
  local e
  if self:protected(nd, nn) or (bit.band(c.flags, RENAME_EXCHANGE) ~= 0 and self:protected(od, on)) then
    e = self:refuse(nd, nn)
  else
    e = ok_or_errno(
      tonumber(C.syscall(HOST.renameat2, ffi.new("long", od), on, ffi.new("long", nd), nn, ffi.new("long", c.flags)))
    )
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
  local e
  if self:protected(nd, nn) then
    e = self:refuse(nd, nn)
  else
    e = ok_or_errno(C.linkat(od, on, nd, nn, flags))
  end
  close(od)
  close(nd)
  return e
end

--- open with O_CREAT. Returns errno, or 0 and the descriptor to hand over, or "forked".
function OPS.open(self, w, c)
  local dir, name = w:parent(c.base, c.path)
  if not dir then
    return name
  end
  local flags = bit.bor(c.flags, O_NOCTTY)
  local magic = false
  -- what is there now; a link as the last component: the file is created where it POINTS, so that
  -- is the name to check
  local follow = bit.band(flags, bit.bor(O_EXCL, HOST.O_NOFOLLOW)) == 0
  local there
  for i = 1, 41 do
    local fd = open_at(dir, name, bit.bor(O_PATH, HOST.O_NOFOLLOW))
    there = fd and uv.fs_fstat(fd)
    close(fd)
    if not follow or not there or there.type ~= "link" then
      break
    end
    if on_proc(dir) then
      if name == "self" or name == "thread-self" then
        close(dir)
        return 21 -- EISDIR
      end
      magic = true
      local through = open_at(dir, name, O_PATH)
      there = through and uv.fs_fstat(through)
      close(through)
      break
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
  if not magic and self:protected(dir, name) then
    if not there or bit.band(flags, O_EXCL) ~= 0 then
      local e = there and EEXIST or EACCES
      close(dir)
      return e
    end
    flags = bit.band(flags, bit.bnot(O_CREAT)) -- open what is there, never make one
  end
  -- /dev/tty is the CALLER's terminal, not ours
  if there and there.type == "char" and name == "tty" and there.rdev == 1280 then
    local rest = (slurp(w.who.tid .. "/stat") or ""):match("^.*%) (.*)$")
    local tty = rest and tonumber(vim.split(rest, " ", { plain = true })[5]) or 0
    close(dir)
    if tty == 0 then
      return ENXIO
    end
    local minor = bit.bor(bit.band(tty, 0xff), bit.band(bit.rshift(tty, 12), 0xfff00))
    local d, n = w:parent(w.root, "/dev/pts/" .. minor)
    if not d then
      return n
    end
    dir, name = d, n
  end
  if not magic then
    flags = bit.bor(flags, HOST.O_NOFOLLOW)
  end
  C.umask(w.who.umask)
  -- opening a fifo waits for the other end, and the other end may be a call that waits for us
  if there and there.type == "fifo" then
    local pid = C.fork()
    if pid == 0 then
      local fd, e = open_at(dir, name, flags, c.mode)
      self:answer(c, fd and 0 or e, fd)
      C._exit(0)
    end
    close(dir)
    return pid > 0 and "forked" or EIO
  end
  local fd, e = open_at(dir, name, flags, c.mode)
  close(dir)
  if not fd then
    return e
  end
  return 0, fd
end

-- ---- one notification

function Guard:memory(tid, addr, max)
  local f = proc(tid .. "/mem", 0)
  if not f then
    return nil, EACCES
  end
  local buf = ffi.new("char[?]", 4096)
  local out, got = {}, 0
  while got < max do
    -- up to the end of the page, so that an unmapped next page does not fail the whole read
    local at = addr + got
    local n = math.min(max - got, 4096 - tonumber(at % 4096))
    local r = tonumber(C.pread(f, buf, n, ffi.cast("int64_t", at)))
    if r <= 0 then
      close(f)
      return nil, 14 -- EFAULT
    end
    local chunk = ffi.string(buf, r)
    local zero = chunk:find("\0", 1, true)
    if zero then
      out[#out + 1] = chunk:sub(1, zero - 1)
      close(f)
      return table.concat(out)
    end
    out[#out + 1] = chunk
    got = got + r
  end
  close(f)
  return nil, ENAMETOOLONG
end

--- The arguments of the call, as private copies: { op, base, path, newbase, newpath, flags, mode }.
function Guard:decode(req, who)
  local arch, nr = req.arch, req.nr
  local t = TABLES[arch]
  if not t then
    return nil, ENOSYS
  end
  local name
  for k, v in pairs(t) do
    if v == nr then
      name = k
      break
    end
  end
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
    or name == "openat" and "open"
    or name == "mkdirat" and "mkdir"
    or name == "mknodat" and "mknod"
    or name == "symlinkat" and "symlink"
    or name == "linkat" and "link"
    or (name == "renameat" or name == "renameat2") and "rename"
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

function Guard:answer(c, e, fd)
  local val = 0
  if fd then
    local add = ffi.new("xg_addfd")
    add.id, add.flags, add.srcfd = c.id, 2, fd -- SECCOMP_ADDFD_FLAG_SEND (5.14): install and answer at once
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
  local resp = ffi.new("xg_resp")
  resp.id, resp.val, resp.error = c.id, val, -e
  C.ioctl(self.listener, ffi.cast("unsigned long", IOCTL_SEND), resp)
end

function Guard:handle(req)
  local who = thread(req.pid)
  local id = ffi.new("uint64_t[1]", req.id)
  local c, e = self:decode(req, who)
  -- the copies are of a thread that still waits (not of one that died and whose id was reused)
  if C.ioctl(self.listener, ffi.cast("unsigned long", IOCTL_ID_VALID), id) ~= 0 then
    for _, fd in ipairs(c and c.fds or {}) do
      close(fd)
    end
    return
  end
  if not c then
    return self:answer({ id = req.id, flags = 0 }, e)
  end
  c.id = req.id
  local root = proc(req.pid .. "/root")
  local result, fd = EACCES, nil
  if root then
    local w = setmetatable({ root = root, who = who }, Walk)
    local ok, r, f = pcall(OPS[c.op], self, w, c)
    if ok then
      result, fd = r, f
    else
      io.stderr:write("xyno-sandbox: guard: " .. tostring(r) .. "\n")
      result = EIO
    end
    close(root)
  end
  for _, d in ipairs(c.fds) do
    close(d)
  end
  if result ~= "forked" then
    self:answer(c, result, fd)
  end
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
  local header = ffi.new("uint32_t[2]", { 0x20080522, 0 }) -- _LINUX_CAPABILITY_VERSION_3, this thread
  local data = ffi.new("uint32_t[6]") -- { effective, permitted, inheritable } twice
  data[0], data[1] = bit.lshift(1, 19), bit.lshift(1, 19) -- CAP_SYS_PTRACE
  if C.syscall(HOST.capset, header, data) ~= 0 then
    return false, "capset: errno " .. errno()
  end
  return true
end

--- The supervisor: take the listener from `sock`, then serve it until no process uses the filter.
--- cfg: { project = the project's path, names = protected names, "dir/name" for two components }
function G.serve(sock, cfg)
  local listener = recv_fd(sock)
  C.close(sock)
  if not listener then
    return 1
  end
  local st = assert(uv.fs_stat(cfg.project))
  hostproc = assert(open_at(AT_FDCWD, "/proc", O_PATH))
  local entered = false
  local self = setmetatable({ listener = listener, dev = st.dev, ino = st.ino, names = {}, pairs = {} }, Guard)
  for _, n in ipairs(cfg.names) do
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
