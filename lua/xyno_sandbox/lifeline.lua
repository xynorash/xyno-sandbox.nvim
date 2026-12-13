-- Runs OUTSIDE the sandbox, as the job the launcher starts:
--   env -i <passed env> [perl FRONT --] nvim -u NONE -i NONE --headless --cmd <run this script>
--     -l /dev/null OWNER_PID OWNER_START FRONT_PID GUARD -- bwrap ...
-- GUARD: "-", or what the supervisor guards, as JSON (fsguard.lua; its code is put in front of this script,
-- as XYNO_FSGUARD, XYNO_RULES and XYNO_SANITIZE). Its rules_file is a sealed memory file with the rules.
-- The script is run before anything else of Neovim's start-up (--cmd), from the copy the owning
-- Neovim holds in a sealed memory file: what is on disk now (which an agent may have rewritten) is
-- never run here.
--
-- Why it exists: bwrap's --die-with-parent alone lets a sandbox outlive its launcher. It arms
-- PR_SET_PDEATHSIG late (the outer bwrap only after it has cloned the sandbox, the sandbox's pid 1
-- only after every mount is made) and never checks that the parent is still there when it does.
--   * the launcher dies before the outer bwrap armed it: both bwraps and the agent run on forever;
--   * the outer bwrap dies before pid 1 armed it: pid 1 and the agent run on forever;
--   * the outer bwrap dies before it let the clone continue: the clone stays blocked forever.
--
-- The job the launcher sees is a small perl process (init.FRONT_PERL, the "job front") with no work
-- but to pass a stop on and to end as this script did or by the signal it got; FRONT_PID names it.
-- Where there is no perl this script is the job itself. Below it two processes of our own keep the
-- sandbox, none of them visible inside it:
--   front (this script) holds the write end of a pipe, and nothing else does;
--   holder (a fork of front, in a session of its own, so a signal to the job's process group does not
--   reach it) is a child subreaper: every process of the sandbox is its descendant and stays one
--   whatever dies in between. It starts bwrap and watches the pipe (front is gone), front's parent (the
--   launcher) and the Neovim that built the command (the owner). When one of them is gone, or bwrap
--   ends, it kills its children until it has none. Killing the sandbox's pid 1 from outside its pid
--   namespace takes every process of the namespace.
-- front is a subreaper too: if the holder itself is killed, its orphans come to front, which kills them.
-- If BOTH are killed, the kernel's --die-with-parent chain is all that is left, and it only holds once
-- armed. So the command inside the sandbox starts through a gate (plan.GATE_SCRIPT) that waits for
-- pid 1 to be armed and then writes to a pipe only the holder reads: with the holder gone the write
-- fails and the agent is never started (the outer bwrap armed before the gate could run at all).
-- The agent cannot hold or close any of this: the pipes are close-on-exec or closed by the gate, and
-- both processes are outside its pid namespace.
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
  int dup2(int fd, int to);
  int fcntl(int fd, int cmd, ...);
  int socketpair(int domain, int type, int protocol, int fd[2]);
  void _exit(int status);
]])
local C = ffi.C

-- Linux values (the same on x86_64 and aarch64)
local PR_SET_DUMPABLE, PR_SET_CHILD_SUBREAPER, SYS_PIDFD_OPEN = 4, 36, 434
local O_CLOEXEC, O_NONBLOCK, WNOHANG, POLLIN = 0x80000, 0x800, 1, 1
local F_GETFD, F_SETFD, FD_CLOEXEC, F_DUPFD_CLOEXEC = 1, 2, 1, 1030
local SIGHUP, SIGINT, SIGQUIT, SIGKILL, SIGTERM, SIGSTOP = 1, 2, 3, 9, 15, 19
local SIG_BLOCK, SIG_SETMASK = 0, 2
local NOT_STARTED = 125
-- the signals that end the job (and, first, its sandbox), by the names Neovim prints
local ENDING = { SIGHUP = SIGHUP, SIGINT = SIGINT, SIGQUIT = SIGQUIT, SIGTERM = SIGTERM }
-- a seccomp program that allows everything (BPF_RET | SECCOMP_RET_ALLOW): see plan.GATE_SCRIPT
local ALLOW_ALL = "\6\0\0\0\0\0\255\127"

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

--- End this process by `sig` (its default action), without a core file for SIGQUIT.
local function die(sig)
  local zero = ffi.new("unsigned long", 0)
  C.prctl(PR_SET_DUMPABLE, zero, zero, zero, zero)
  C.signal(sig, nil)
  C.sigprocmask(SIG_SETMASK, sigset(), nil)
  C.raise(sig)
  C._exit(128 + sig)
end

--- From here on the signals that end the job wait in the kernel (front reads them when it has a
--- sandbox to take down first). What arrived before is not there: Neovim's own handlers took it at
--- their own time, and only acts on it at a turn of its event loop, which this script would otherwise
--- never give it. So block, then give it that turn: Neovim says which signal it was and starts to
--- exit, and VimLeavePre ends this process by that signal. Nothing has been started yet.
local function take_signals()
  local ending = sigset(SIGHUP, SIGINT, SIGQUIT, SIGTERM)
  C.sigprocmask(SIG_BLOCK, ending, nil)
  local p = ffi.new("int[2]")
  if C.pipe2(p, O_CLOEXEC + O_NONBLOCK) ~= 0 then
    say("cannot make a pipe, nothing was started")
    os.exit(NOT_STARTED)
  end
  -- what Neovim says goes into the pipe for this moment
  local stderr = C.fcntl(2, F_DUPFD_CLOEXEC, ffi.new("int", 10))
  C.dup2(p[1], 2)
  C.close(p[1])
  local function restore()
    local buf, said = ffi.new("char[4096]"), {}
    local n = tonumber(C.read(p[0], buf, 4096))
    while n > 0 do
      said[#said + 1] = ffi.string(buf, n)
      n = tonumber(C.read(p[0], buf, 4096))
    end
    C.close(p[0])
    C.dup2(stderr, 2)
    C.close(stderr)
    return table.concat(said)
  end
  local leaving = vim.api.nvim_create_autocmd("VimLeavePre", {
    callback = function()
      local said = restore()
      local sig = ENDING[said:match("deadly signal '(SIG%u+)'") or ""]
      if sig then
        die(sig)
      end
      io.stderr:write(said)
    end,
  })
  -- until the loop has polled: a check handle runs after the poll that reads the signals
  local polled, check = false, vim.uv.new_check()
  check:start(function()
    polled = true
  end)
  vim.wait(1000, function()
    return polled
  end, 1)
  check:close()
  vim.api.nvim_del_autocmd(leaving)
  io.stderr:write(restore())
  return ending
end

local function poll_set(list)
  local fds = ffi.new("struct xy_pollfd[?]", #list)
  for i, fd in ipairs(list) do
    fds[i - 1].fd, fds[i - 1].events = fd, POLLIN
  end
  return fds, #list
end

-- ------------------------------------------------------------------ holder

--- A descriptor number a shell can name in a redirection (3 to 9) that the command after the exec
--- does not already have (libuv's own are close-on-exec: the exec frees them).
local function free_fd(...)
  for n = 3, 9 do
    local flags = C.fcntl(n, F_GETFD)
    if not vim.tbl_contains({ ... }, n) and (flags < 0 or bit.band(flags, FD_CLOEXEC) ~= 0) then
      return n
    end
  end
end

--- Start the supervisor of the project's names. Returns the end of its socket that goes into the
--- sandbox (close-on-exec), or nil.
local function start_guard(cfg)
  local pair = ffi.new("int[2]")
  if C.socketpair(1, 1 + O_CLOEXEC, 0, pair) ~= 0 then -- AF_UNIX, SOCK_STREAM
    return nil
  end
  local pid = C.fork()
  if pid == 0 then
    C.close(pair[0])
    local ok, code = pcall(XYNO_FSGUARD.serve, pair[1], cfg)
    if not ok then
      say("the guard of the project's names: " .. tostring(code))
    end
    C._exit(ok and code or NOT_STARTED)
  end
  C.close(pair[1])
  if pid < 0 then
    C.close(pair[0])
    return nil
  end
  return pair[0]
end

local function holder(lifeline, watched, cmd, envp, guard_cfg)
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
  -- the gate's pipe (only this process reads it) and the program pid 1 applies once it is armed
  local gate, filter = ffi.new("int[2]"), ffi.new("int[2]")
  if C.pipe2(gate, O_CLOEXEC) ~= 0 or C.pipe2(filter, O_CLOEXEC) ~= 0 then
    say("cannot make the pipes of the gate, nothing was started")
    return NOT_STARTED
  end
  C.write(filter[1], ALLOW_ALL, #ALLOW_ALL)
  C.close(filter[1])
  local gate_fd = free_fd(filter[0])
  if not gate_fd then
    say("no descriptor from 3 to 9 is free for the gate, nothing was started")
    return NOT_STARTED
  end
  local numbers = { ["@xyno-gate-fd@"] = tostring(gate_fd), ["@xyno-filter-fd@"] = tostring(filter[0]) }
  local guard_end, guard_fd
  if guard_cfg then
    guard_end = start_guard(guard_cfg)
    guard_fd = guard_end and free_fd(filter[0], gate_fd, guard_end)
    if not guard_fd then
      say("the guard of the project's names could not be started, nothing was started")
      return NOT_STARTED
    end
    numbers["@xyno-guard-fd@"] = tostring(guard_fd)
  end
  local argv = ffi.new("const char *[?]", #cmd + 1)
  local words = {} -- (keeps the strings argv points at alive)
  for i, a in ipairs(cmd) do
    words[i] = numbers[a] or a
    numbers[a] = nil -- the first one is ours; anything later is the agent's own word
    argv[i - 1] = words[i]
  end
  local child = C.fork()
  if child < 0 then
    say("cannot fork, nothing was started")
    return NOT_STARTED
  end
  if child == 0 then
    if gate[1] ~= gate_fd then
      C.dup2(gate[1], gate_fd)
    end
    C.fcntl(gate_fd, F_SETFD, ffi.new("int", 0))
    C.fcntl(filter[0], F_SETFD, ffi.new("int", 0))
    if guard_end then
      C.dup2(guard_end, guard_fd)
      C.fcntl(guard_fd, F_SETFD, ffi.new("int", 0))
    end
    C.execvpe(argv[0], argv, envp)
    say("cannot run " .. words[1])
    C._exit(127)
  end
  C.close(gate[1])
  C.close(filter[0])
  if guard_end then
    C.close(guard_end)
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
  local ending = take_signals()
  -- the environment this process was given, before Neovim added to its own copy of it
  local env = vim.split(slurp("/proc/self/environ") or "", "\0", { plain = true, trimempty = true })
  local owner_pid, owner_start = tonumber(arg[1]), arg[2]
  local cmd = vim.list_slice(arg, 6)
  local guard_cfg
  if arg[4] and arg[4] ~= "-" then
    guard_cfg = vim.json.decode(arg[4])
    if guard_cfg.rules_file then
      local text = slurp(guard_cfg.rules_file)
      if not text then
        say("what the supervisor guards cannot be read, nothing was started")
        return NOT_STARTED
      end
      guard_cfg.rules = vim.json.decode(text, { luanil = { object = true, array = true } })
    end
  end
  if not owner_pid or not owner_start or not arg[3] or arg[5] ~= "--" or #cmd == 0 then
    say("usage: lifeline.lua OWNER_PID OWNER_START FRONT_PID GUARD -- COMMAND...")
    return NOT_STARTED
  end
  -- the job front, our parent (nil: this script is the job itself); the launcher is the job's parent
  local job = tonumber(arg[3])
  local job_start, launcher
  if job then
    local _, parent, started = stat(job)
    if C.getppid() ~= job or not started then
      say("the process that started the sandbox is gone, nothing was started")
      return NOT_STARTED
    end
    job_start, launcher = started, parent
  else
    launcher = C.getppid()
  end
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
  local parent_now = C.getppid()
  if job then
    local _, above = stat(job)
    orphaned = orphaned or parent_now ~= job or above ~= launcher
  else
    orphaned = orphaned or parent_now ~= launcher
  end
  if orphaned or not launcher_start then
    say("the process that started the sandbox is gone, nothing was started")
    return NOT_STARTED
  end
  if not become_subreaper() then
    say("cannot become a child subreaper, nothing was started")
    return NOT_STARTED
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
  default_signals() -- (the ending ones stay blocked: one that waits is read below)
  local child = C.fork()
  if child == 0 then
    C.close(ends[1])
    C.setsid()
    C.sigprocmask(SIG_SETMASK, sigset(), nil) -- bwrap and the agent start with nothing blocked
    local ok, code = pcall(function()
      assert(become_subreaper(), "cannot become a child subreaper")
      local watched = { { pid = launcher, start = launcher_start }, { pid = owner_pid, start = owner_start } }
      if job then
        watched[#watched + 1] = { pid = job, start = job_start }
      end
      return holder(ends[0], watched, cmd, envp, guard_cfg)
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
      die(sig)
    end
  end
end

os.exit(front())
