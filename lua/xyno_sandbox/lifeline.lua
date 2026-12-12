-- Runs OUTSIDE the sandbox, as the job the launcher starts:
--   env -i <passed env> nvim -u NONE -i NONE --headless -l lifeline.lua OWNER_PID OWNER_START -- bwrap ...
--
-- Why it exists: bwrap's --die-with-parent alone lets a sandbox outlive its launcher. It arms
-- PR_SET_PDEATHSIG late (the outer bwrap only after it has cloned the sandbox, the sandbox's pid 1
-- only after every mount is made) and never checks that the parent is still there when it does.
--   * the launcher dies before the outer bwrap armed it: both bwraps and the agent run on forever;
--   * the outer bwrap dies before pid 1 armed it: pid 1 and the agent run on forever;
--   * the outer bwrap dies before it let the clone continue: the clone stays blocked forever.
--
-- So two processes of our own keep the sandbox, neither of them visible inside it:
--   front (the job the launcher sees) holds the write end of a pipe, and nothing else does;
--   holder (a fork of front, in a session of its own, so a signal to the job's process group does not
--   reach it) is a child subreaper: every process of the sandbox is its descendant and stays one
--   whatever dies in between. It starts bwrap and watches the pipe (front is gone), front's parent (the
--   launcher) and the Neovim that built the command (the owner). When one of them is gone, or bwrap
--   ends, it kills its children until it has none. Killing the sandbox's pid 1 from outside its pid
--   namespace takes every process of the namespace.
-- front is a subreaper too: if the holder itself is killed, its orphans come to front, which kills them.
-- The agent cannot hold or close any of this: the pipe is close-on-exec, and both processes are
-- outside its pid namespace.
--
-- Nothing is started when it cannot be kept (exit 125). It is run by path and must not require any
-- plugin module.
local ffi = require("ffi")
local bit = require("bit")

ffi.cdef([[
  typedef struct { unsigned char b[128]; } xy_sigset;
  struct xy_pollfd { int fd; short events; short revents; };
  int prctl(int option, ...);
  int pipe2(int fd[2], int flags);
  int fork(void);
  int setsid(void);
  int getpid(void);
  int getppid(void);
  int close(int fd);
  long read(int fd, void *buf, size_t n);
  long write(int fd, const void *buf, size_t n);
  int kill(int pid, int sig);
  int raise(int sig);
  int waitpid(int pid, int *status, int options);
  int poll(struct xy_pollfd *fds, unsigned long n, int timeout);
  int usleep(unsigned int us);
  long syscall(long number, ...);
  void *signal(int sig, void *handler);
  int sigemptyset(xy_sigset *set);
  int sigaddset(xy_sigset *set, int sig);
  int sigprocmask(int how, const xy_sigset *set, xy_sigset *old);
  int signalfd(int fd, const xy_sigset *mask, int flags);
  int execvpe(const char *file, const char *const argv[], const char *const envp[]);
  void _exit(int status);
]])
local C = ffi.C

-- Linux values (the same on x86_64 and aarch64)
local PR_SET_CHILD_SUBREAPER, SYS_PIDFD_OPEN = 36, 434
local O_CLOEXEC, WNOHANG, POLLIN = 0x80000, 1, 1
local SIGHUP, SIGINT, SIGQUIT, SIGKILL, SIGTERM, SIGSTOP = 1, 2, 3, 9, 15, 19
local SIG_BLOCK, SIG_SETMASK = 0, 2
local NOT_STARTED = 125

local function say(msg)
  io.stderr:write("xyno-sandbox: " .. msg .. "\n")
  io.stderr:flush()
end

-- --------------------------------------------------------------- processes

local function slurp(path)
  local f = io.open(path, "rb")
  if not f then
    return nil
  end
  local s = f:read("*a")
  f:close()
  return s
end

--- state, parent and start time of a process (nil: there is no such process).
local function stat(pid)
  local rest = (slurp("/proc/" .. pid .. "/stat") or ""):match("^.*%) (.*)$")
  if not rest then
    return nil
  end
  local f = vim.split(rest, " ", { plain = true })
  return f[1], tonumber(f[2]), f[20]
end

--- Is the process that had `start` as its start time still running? (A reused pid has another one.)
local function alive(pid, start)
  local state, _, now = stat(pid)
  return state ~= nil and state ~= "Z" and state ~= "X" and now == start
end

local function exit_code(status)
  local sig = bit.band(status, 0x7f)
  return sig == 0 and bit.rshift(bit.band(status, 0xff00), 8) or 128 + sig
end

--- SIGKILL every child of this process, and every one it inherits by that, until there is none. As a
--- subreaper this process inherits the whole tree, so afterwards nothing below it is left.
local function children()
  local me = C.getpid()
  -- the kernel's own list where it has one (CONFIG_PROC_CHILDREN), else every process is looked at
  local list = slurp(("/proc/%d/task/%d/children"):format(me, me))
  local out = {}
  if list then
    for pid in list:gmatch("%d+") do
      out[#out + 1] = tonumber(pid)
    end
    return out
  end
  for name in vim.fs.dir("/proc") do
    local pid = tonumber(name)
    if pid then
      local _, parent = stat(pid)
      if parent == me then
        out[#out + 1] = pid
      end
    end
  end
  return out
end

local function kill_children()
  local status = ffi.new("int[1]")
  while true do
    local reaped = C.waitpid(-1, status, WNOHANG)
    while reaped > 0 do
      reaped = C.waitpid(-1, status, WNOHANG)
    end
    if reaped < 0 then
      return -- ECHILD: no child is left, so nothing below this process is
    end
    for _, pid in ipairs(children()) do
      C.kill(pid, SIGKILL) -- (our own unreaped child: the pid cannot have been reused)
    end
    C.usleep(1000)
  end
end

local function become_subreaper()
  local zero = ffi.new("unsigned long", 0)
  return C.prctl(PR_SET_CHILD_SUBREAPER, ffi.new("unsigned long", 1), zero, zero, zero) == 0
end

--- The process that adopts an orphan of ours (init, or the nearest subreaper above us). Asked before
--- this process becomes a subreaper itself.
local function adopter()
  local p, out = ffi.new("int[2]"), ffi.new("int[1]")
  if C.pipe2(p, O_CLOEXEC) ~= 0 then
    return nil
  end
  local middle = C.fork()
  if middle == 0 then
    local me = C.getpid()
    if C.fork() == 0 then
      while C.getppid() == me do
        C.usleep(200)
      end
      out[0] = C.getppid()
      C.write(p[1], out, 4)
    end
    C._exit(0)
  end
  C.close(p[1])
  local got = nil
  if middle > 0 then
    C.waitpid(middle, nil, 0)
    if tonumber(C.read(p[0], out, 4)) == 4 then
      got = out[0]
    end
  end
  C.close(p[0])
  return got
end

local function is_ancestor(pid, of)
  local x = of
  for _ = 1, 1000 do
    if pid <= 1 then
      return true
    end
    local _, parent = stat(x)
    if not parent or parent < 1 then
      return false
    end
    if parent == pid then
      return true
    end
    x = parent
  end
  return false
end

local function pidfd(pid)
  -- (only wakes poll() early: -1, an older kernel, is ignored by it and the timeout does the rest)
  return tonumber(C.syscall(SYS_PIDFD_OPEN, ffi.new("long", pid), ffi.new("long", 0)))
end

local function sigset(...)
  local set = ffi.new("xy_sigset")
  C.sigemptyset(set)
  for _, s in ipairs({ ... }) do
    C.sigaddset(set, s)
  end
  return set
end

--- Every signal back to its default action (Neovim catches many; a child would inherit ignored ones).
local function default_signals()
  for s = 1, 64 do
    if s ~= SIGKILL and s ~= SIGSTOP then
      C.signal(s, nil)
    end
  end
end

local function poll_set(list)
  local fds = ffi.new("struct xy_pollfd[?]", #list)
  for i, fd in ipairs(list) do
    fds[i - 1].fd, fds[i - 1].events = fd, POLLIN
  end
  return fds, #list
end

-- ------------------------------------------------------------------ holder

local function holder(lifeline, watched, argv, envp)
  local function gone()
    for _, w in ipairs(watched) do
      if not alive(w.pid, w.start) then
        return true
      end
    end
    return false
  end
  local list = { lifeline }
  for _, w in ipairs(watched) do
    list[#list + 1] = pidfd(w.pid)
  end
  local probe, n = poll_set({ lifeline })
  if C.poll(probe, n, 0) ~= 0 or gone() then
    say("the launcher is gone, nothing was started")
    return NOT_STARTED
  end
  local child = C.fork()
  if child < 0 then
    say("cannot fork, nothing was started")
    return NOT_STARTED
  end
  if child == 0 then
    C.execvpe(argv[0], argv, envp)
    say("cannot run " .. ffi.string(argv[0]))
    C._exit(127)
  end
  list[#list + 1] = pidfd(child)
  local fds, count = poll_set(list)
  local status = ffi.new("int[1]")
  while true do
    C.poll(fds, count, 100)
    local reaped = C.waitpid(-1, status, WNOHANG)
    while reaped > 0 do
      if reaped == child then
        local code = exit_code(status[0])
        kill_children() -- what the agent left behind
        return code
      end
      reaped = C.waitpid(-1, status, WNOHANG)
    end
    -- the pipe reports its write end gone (front is dead) through revents
    if fds[0].revents ~= 0 or gone() then
      kill_children()
      return 128 + SIGKILL
    end
  end
end

-- ------------------------------------------------------------------- front

local function front()
  -- the environment this process was given, before Neovim added to its own copy of it
  local env = vim.split(slurp("/proc/self/environ") or "", "\0", { plain = true, trimempty = true })
  local owner_pid, owner_start = tonumber(arg[1]), arg[2]
  local cmd = vim.list_slice(arg, 4)
  if not owner_pid or not owner_start or arg[3] ~= "--" or #cmd == 0 then
    say("usage: lifeline.lua OWNER_PID OWNER_START -- COMMAND...")
    return NOT_STARTED
  end
  local launcher = C.getppid()
  local _, _, launcher_start = stat(launcher)
  -- Neovim's own RPC socket and the directory made for it: nothing may connect, and a kill -9 of this
  -- process must not leave them behind
  pcall(function()
    local dir = vim.fs.dirname(vim.fn.tempname())
    for _, addr in ipairs(vim.fn.serverlist()) do
      vim.fn.serverstop(addr)
    end
    vim.uv.fs_rmdir(dir)
  end)
  if not alive(owner_pid, owner_start) then
    say("the Neovim that built this sandbox is gone, nothing was started")
    return NOT_STARTED
  end
  -- A launcher that died before the getppid() above: its orphan belongs to init or a subreaper, one
  -- that stands above the Neovim the launcher came from.
  local orphaned = false
  if launcher ~= owner_pid then
    local reaper = adopter()
    orphaned = reaper == nil or (launcher == reaper and is_ancestor(launcher, owner_pid))
  end
  if C.getppid() ~= launcher or orphaned or not launcher_start then
    say("the process that started the sandbox is gone, nothing was started")
    return NOT_STARTED
  end
  if not become_subreaper() then
    say("cannot become a child subreaper, nothing was started")
    return NOT_STARTED
  end
  local argv = ffi.new("const char *[?]", #cmd + 1)
  for i, a in ipairs(cmd) do
    argv[i - 1] = a
  end
  local envp = ffi.new("const char *[?]", #env + 1)
  for i, e in ipairs(env) do
    envp[i - 1] = e
  end
  local ends = ffi.new("int[2]")
  if C.pipe2(ends, O_CLOEXEC) ~= 0 then
    say("cannot make the lifeline pipe, nothing was started")
    return NOT_STARTED
  end
  default_signals()
  local ending = sigset(SIGHUP, SIGINT, SIGQUIT, SIGTERM)
  C.sigprocmask(SIG_BLOCK, ending, nil)
  local child = C.fork()
  if child == 0 then
    C.close(ends[1])
    C.setsid()
    C.sigprocmask(SIG_SETMASK, sigset(), nil) -- bwrap and the agent start with nothing blocked
    local ok, code = pcall(function()
      assert(become_subreaper(), "cannot become a child subreaper")
      local watched = { { pid = launcher, start = launcher_start }, { pid = owner_pid, start = owner_start } }
      return holder(ends[0], watched, argv, envp)
    end)
    if not ok then
      say(tostring(code))
      pcall(kill_children)
    end
    C._exit(ok and code or NOT_STARTED)
  end
  C.close(ends[0])
  if child < 0 then
    say("cannot fork, nothing was started")
    return NOT_STARTED
  end

  -- A signal to the job ends it by that signal, but only once the sandbox is gone: the launcher's
  -- on_exit looks at what the run left behind.
  local signals = C.signalfd(-1, ending, O_CLOEXEC)
  local fds, count = poll_set({ signals, pidfd(child) })
  local status, info = ffi.new("int[1]"), ffi.new("uint32_t[32]") -- struct signalfd_siginfo
  while true do
    C.poll(fds, count, 100)
    if C.waitpid(child, status, WNOHANG) == child then
      kill_children() -- a holder that was killed leaves its orphans here
      C.close(ends[1])
      return exit_code(status[0])
    end
    if bit.band(fds[0].revents, POLLIN) ~= 0 and tonumber(C.read(signals, info, 128)) == 128 then
      local sig = tonumber(info[0])
      C.close(ends[1])
      C.waitpid(child, status, 0)
      kill_children()
      C.sigprocmask(SIG_SETMASK, sigset(), nil)
      C.raise(sig)
      return 128 + sig
    end
  end
end

os.exit(front())
