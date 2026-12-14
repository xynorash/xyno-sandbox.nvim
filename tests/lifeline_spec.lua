-- The sandbox's lifeline: whatever dies, at whatever moment (also while the sandbox is still being
-- set up), no process of the sandbox survives. bwrap's --die-with-parent cannot promise that: it arms
-- PR_SET_PDEATHSIG late (the outer process after it cloned the sandbox, the sandbox's pid 1 after all
-- mounts) and never checks that the parent is still there. These specs kill at random moments of the
-- start-up, many times over, and poll WITHOUT killing anything: what does not end by itself fails.
-- XYNO_LEAK_ITERS raises the number of kills per case (stress), XYNO_LEAK_SEED repeats a sequence.
local H = require("xynotest.helpers")
if H.os ~= "linux" then
  H.skip_file("needs linux")
end
local sb = require("xyno_sandbox")
local store = require("xyno_sandbox.store")
local uv = vim.uv

local ITERS = tonumber(vim.env.XYNO_LEAK_ITERS) or 20
local SEED = tonumber(vim.env.XYNO_LEAK_SEED) or (uv.hrtime() % 1000000)
math.randomseed(SEED)
local GONE_MS = 10000

local saved = vim.deepcopy(sb.config)
before_each(function()
  store.dir_override = H.tmpdir() .. "/state"
end)
after_each(function()
  store.dir_override = nil
  sb.config = vim.deepcopy(saved)
end)

local serial = 0
--- A `sleep` duration no other process has: the marker of one launch.
local function unique()
  serial = serial + 1
  return ("%d%05d"):format(uv.os_getpid(), serial)
end

local function read(path)
  local f = io.open(path, "rb")
  if not f then
    return nil
  end
  local s = f:read("*a")
  f:close()
  return s
end

local function ppid_of(pid)
  local rest = (read("/proc/" .. pid .. "/stat") or ""):match("^.*%) (.*)$")
  return rest and tonumber(vim.split(rest, " ")[2])
end

--- The holder of a launch: the lifeline process below the front, which is the job's child (the job
--- itself is the small perl front).
local function holder_of(marker, job_pid)
  for _, p in ipairs(H.procs(marker)) do
    local parent = ppid_of(p[1])
    if p[2]:find("lifeline.lua", 1, true) and parent and parent ~= job_pid and ppid_of(parent) == job_pid then
      return p[1]
    end
  end
end

local function is_bwrap(p)
  return (p[2]:match("^(%S+)") or ""):match("bwrap$") ~= nil
end

--- Is the agent itself (`sleep N`, not a process that only carries it in its arguments) running?
local function agent_up(n)
  local want = "sleep " .. n .. " "
  return vim.iter(H.procs(want)):any(function(p)
    return p[2] == want
  end)
end

local function describe_procs(list)
  local out = {}
  for _, p in ipairs(list) do
    local st = read("/proc/" .. p[1] .. "/status") or ""
    out[#out + 1] = ("[%d ppid=%s %s nspid=%s wchan=%s %s]"):format(
      p[1],
      tostring(ppid_of(p[1])),
      st:match("State:%s*(%S)") or "?",
      (st:match("NSpid:%s*([^\n]+)") or "?"):gsub("%s+", ">"),
      read("/proc/" .. p[1] .. "/wchan") or "?",
      (p[2]:match("^(%S+)") or "?"):match("[^/]+$") or "?"
    )
  end
  return table.concat(out, " ")
end

--- Wait for every process naming `marker` to end by itself; returns a description of what stayed
--- (nil = all gone), then kills it.
local function survivors(marker, ms)
  if vim.wait(ms or GONE_MS, function()
    return #H.procs(marker) == 0
  end, 5) then
    return nil
  end
  local left = H.procs(marker)
  local why = describe_procs(left)
  for _, p in ipairs(left) do
    uv.kill(p[1], 9)
  end
  return why
end

--- One wrapped launch of `sleep N` for the current configuration: argv(n) is its command line with a
--- duration of its own, `up_ms` how long its start-up takes here.
local function prepare_launch()
  H.need_sandbox()
  local project, tmp = H.tmpdir(), H.tmpdir()
  local first = unique()
  local cmd, err, h = sb.wrap({ "sleep", first }, project, tmp)
  H.ok(cmd, err)
  local L = { project = project, handle = h }
  function L.argv(n)
    local a = vim.deepcopy(cmd)
    a[#a] = n
    return a
  end
  local t0 = uv.hrtime()
  local job = vim.system(L.argv(first), { cwd = project })
  H.ok(
    vim.wait(20000, function()
      return agent_up(first)
    end, 2),
    "the sandbox did not come up"
  )
  L.up_ms = math.ceil((uv.hrtime() - t0) / 1e6)
  job:kill(9)
  H.eq(nil, survivors("sleep " .. first .. " "), "calibration launch")
  return L
end

--- Run `ITERS` rounds of: start(argv) -> a kill function; sleep a random part of the start-up; kill;
--- everything of that launch must end by itself.
local function kill_rounds(L, start)
  local failures, early, late = {}, 0, 0
  for i = 1, ITERS do
    local n = unique()
    local marker = "sleep " .. n .. " "
    local kill = start(L, n)
    -- every part of the start-up and a little after it; every second round early on, where the
    -- processes are created and bwrap has not yet tied them to anything
    local span = i % 2 == 0 and math.min(L.up_ms, 40) or L.up_ms * 1.3
    local delay = math.floor(math.random() * span)
    if i == 1 then
      delay = 0
    end
    if i == 2 then
      -- one round with the sandbox certainly up: this launcher really starts the agent
      H.ok(
        vim.wait(20000, function()
          return agent_up(n)
        end, 2),
        "the sandbox did not come up under this launcher"
      )
    else
      uv.sleep(delay)
    end
    if agent_up(n) then
      late = late + 1
    else
      early = early + 1
    end
    kill()
    local why = survivors(marker)
    if why then
      failures[#failures + 1] = ("#%d killed after %d ms: %s"):format(i, delay, why)
      if #failures >= 3 then
        break
      end
    end
  end
  local relays = {}
  if L.handle.net_dir then
    vim.wait(GONE_MS, function()
      relays = vim.tbl_filter(function(p)
        return p[2]:find(L.handle.net_dir, 1, true)
      end, H.procs("relay.lua"))
      return #relays == 0
    end, 20)
  end
  L.handle.release()
  H.eq({}, failures, ("sandbox processes survived (seed %d, start-up %d ms)"):format(SEED, L.up_ms))
  H.eq("", describe_procs(relays), "a relay survived its sandbox")
  return early, late
end

local function configure(network, home)
  sb.config.network = network
  sb.config.home = home
end

--- The launcher is a plain shell that runs the wrapped command as its child.
local function under_shell(L, n)
  local sh = vim.system({ "sh", "-c", '"$@" & wait', "xyno-leak-parent", unpack(L.argv(n)) }, { cwd = L.project })
  return function()
    sh:kill(9)
  end
end

--- The wrapped command is the launcher's job itself (what jobstart / vim.system do), and it is killed.
local function as_job(L, n)
  local job = vim.system(L.argv(n), { cwd = L.project })
  return function()
    job:kill(9)
  end
end

--- The job has a process group of its own and the whole group is killed (what jobstop does to a tree).
local function as_group(L, n)
  local job = vim.system(L.argv(n), { cwd = L.project, detach = true })
  return function()
    uv.kill(-job.pid, 9)
  end
end

describe("killed at random moments of the start-up, nothing of the sandbox survives", function()
  for _, network in ipairs({ "open", "filtered" }) do
    for _, home in ipairs({ "allowlist", "denylist" }) do
      it(("the launching shell (network = %s, home = %s)"):format(network, home), function()
        configure(network, home)
        kill_rounds(prepare_launch(), under_shell)
      end)
    end

    it(("the job process itself, kill -9 (network = %s)"):format(network), function()
      configure(network, "allowlist")
      kill_rounds(prepare_launch(), as_job)
    end)

    it(("the job's whole process group, kill -9 (network = %s)"):format(network), function()
      configure(network, "denylist")
      kill_rounds(prepare_launch(), as_group)
    end)
  end

  it("the outer bwrap, anywhere between its clone and the end of the mounts", function()
    configure("open", "allowlist")
    local L = prepare_launch()
    local failures = {}
    local killed = 0
    for i = 1, ITERS * 2 do
      local n = unique()
      local job = vim.system(L.argv(n), { cwd = L.project })
      local outer
      local deadline = uv.hrtime() + 5e9
      while not outer and uv.hrtime() < deadline do
        for _, p in ipairs(H.procs("sleep " .. n .. " ")) do
          local parent = ppid_of(p[1])
          if is_bwrap(p) and not (read("/proc/" .. tostring(parent) .. "/comm") or ""):match("^bwrap") then
            outer = p[1]
          end
        end
      end
      H.ok(outer, "no bwrap appeared")
      local t = uv.hrtime() + math.random() * 8e6 -- 0 to 8 ms, spinning: sleep() is too coarse
      while uv.hrtime() < t do
      end
      if uv.kill(outer, 9) == 0 then
        killed = killed + 1
      end
      job:wait(GONE_MS)
      local why = survivors("sleep " .. n .. " ")
      if why then
        failures[#failures + 1] = ("#%d: %s"):format(i, why)
        if #failures >= 3 then
          break
        end
      end
    end
    L.handle.release()
    H.eq({}, failures, ("sandbox processes survived their bwrap (seed %d)"):format(SEED))
    H.ok(killed > 0, "no bwrap was ever killed")
  end)

  it("the lifeline's own holder process (kill -9): the job process takes over", function()
    configure("filtered", "allowlist")
    local L = prepare_launch()
    local hit = 0
    local early, late = kill_rounds(L, function(l, n)
      local job = vim.system(l.argv(n), { cwd = l.project })
      return function()
        -- a round that comes before the holder exists kills it the moment it appears
        local holder
        vim.wait(GONE_MS, function()
          holder = holder_of("sleep " .. n .. " ", job.pid)
          return holder ~= nil
        end, 1)
        if holder and uv.kill(holder, 9) == 0 then
          hit = hit + 1
        end
        -- the job must end by itself; a failure of that shows as survivors
        job:wait(GONE_MS)
      end
    end)
    H.ok(early + late == ITERS)
    H.eq(ITERS, hit, "a round found no holder to kill")
  end)

  it("the Neovim that built the sandbox, while another process runs the command", function()
    H.need_sandbox()
    local failures = {}
    for i = 1, math.max(4, math.floor(ITERS / 2)) do
      local n = unique()
      local network = i % 2 == 0 and "open" or "filtered"
      local project, tmp, dir = H.tmpdir(), H.tmpdir(), H.tmpdir()
      local script = dir .. "/owner.lua"
      vim.fn.writefile({
        ("vim.opt.runtimepath:prepend(%q)"):format(H.repo),
        'local sb = require("xyno_sandbox")',
        ('sb.config.network = "%s"'):format(network),
        ('require("xyno_sandbox.store").dir_override = %q'):format(dir .. "/state"),
        ("local cmd, err, h = sb.wrap({ 'sleep', '%s' }, %q, %q)"):format(n, project, tmp),
        "if not cmd then io.stderr:write(tostring(err)) os.exit(3) end",
        ("vim.fn.writefile({ vim.json.encode({ cmd = cmd, net = h.net_dir }) }, %q)"):format(dir .. "/cmd"),
        "vim.wait(600000, function() return false end)",
      }, script)
      local owner = vim.system(
        { vim.v.progpath, "-u", "NONE", "-i", "NONE", "--headless", "-l", script },
        { text = true }
      )
      local made
      H.ok(
        vim.wait(20000, function()
          local s = read(dir .. "/cmd")
          if s and s:sub(-1) == "\n" then
            made = vim.json.decode(s)
          end
          return made ~= nil
        end, 5),
        "the owner nvim did not build a sandbox"
      )
      -- the launcher is NOT the owner: a shell that stays, so only the owner's death can end the sandbox
      local sh = vim.system({ "sh", "-c", '"$@"; sleep 30', "xyno-owner-test", unpack(made.cmd) }, { cwd = project })
      local delay = math.floor(math.random() * 80)
      if i <= 2 then
        -- one of each network with the sandbox certainly up
        H.ok(
          vim.wait(20000, function()
            return agent_up(n)
          end, 2),
          "the sandbox did not come up"
        )
      else
        uv.sleep(delay)
      end
      owner:kill(9)
      owner:wait(5000)
      local marker = "sleep " .. n .. " "
      local gone = vim.wait(GONE_MS, function()
        return vim.iter(H.procs(marker)):all(function(p)
          return p[2]:match("^sh ") ~= nil
        end)
      end, 5)
      if not gone then
        failures[#failures + 1] = ("#%d owner killed after %d ms: %s"):format(i, delay, describe_procs(H.procs(marker)))
      end
      sh:kill(9)
      for _, p in ipairs(H.procs(marker)) do
        uv.kill(p[1], 9)
      end
      if made.net then
        vim.fn.delete(made.net, "rf")
      end
      if #failures >= 3 then
        break
      end
    end
    H.eq({}, failures, ("sandboxes outlived the Neovim that owns them (seed %d)"):format(SEED))
  end)
end)

describe("a launcher that is gone before the sandbox starts", function()
  --- Run `argv` from a process whose parent has already exited; returns what it printed.
  local function orphaned(argv, dir)
    local out = dir .. "/out"
    -- `exec`: no shell stays between, the command's parent is whatever adopted the subshell
    local script = ('(sleep 0.3; exec "$@" >"%s" 2>&1) >/dev/null 2>&1 &'):format(out)
    H.eq(0, vim.system({ "sh", "-c", script, "xyno-orphan", unpack(argv) }, { cwd = dir }):wait(10000).code)
    H.ok(
      vim.wait(10000, function()
        return (read(out) or ""):find("\n") ~= nil
      end, 20),
      "the orphaned command said nothing"
    )
    return read(out)
  end

  it("starts nothing and says so", function()
    H.need_sandbox()
    local project, tmp = H.tmpdir(), H.tmpdir()
    local proof = project .. "/ran"
    local cmd, err, h = sb.wrap({ "touch", proof }, project, tmp)
    H.ok(cmd, err)
    local said = orphaned(cmd, project)
    H.match(said, "the process that started the sandbox is gone", true)
    H.eq(nil, uv.fs_stat(proof), "the agent ran although its launcher was gone")
    H.eq(nil, survivors(proof))
    h.release()
  end)

  it("also when the Neovim that built the command is gone", function()
    H.need_sandbox()
    local project, tmp, dir = H.tmpdir(), H.tmpdir(), H.tmpdir()
    local proof = project .. "/ran"
    local script = dir .. "/owner.lua"
    vim.fn.writefile({
      ("vim.opt.runtimepath:prepend(%q)"):format(H.repo),
      'local sb = require("xyno_sandbox")',
      'sb.config.network = "open"',
      ('require("xyno_sandbox.store").dir_override = %q'):format(dir .. "/state"),
      ("local cmd = assert(sb.wrap({ 'touch', %q }, %q, %q))"):format(proof, project, tmp),
      ("vim.fn.writefile({ vim.json.encode(cmd) }, %q)"):format(dir .. "/cmd"),
      "os.exit(0)",
    }, script)
    local r = vim
      .system({ vim.v.progpath, "-u", "NONE", "-i", "NONE", "--headless", "-l", script }, { text = true })
      :wait(30000)
    H.eq(0, r.code, r.stderr)
    local cmd = vim.json.decode(read(dir .. "/cmd"))
    local run = vim.system(cmd, { cwd = project, text = true }):wait(20000)
    H.eq(125, run.code, run.stderr)
    H.match(run.stderr, "the Neovim that built this sandbox is gone", true)
    H.eq(nil, uv.fs_stat(proof))
  end)
end)

describe("the lifeline changes nothing the launcher can see", function()
  local function launch(cmd, opts)
    H.need_sandbox()
    local project, tmp = H.tmpdir(), H.tmpdir()
    local wrapped, err, h = sb.wrap(cmd, project, tmp)
    H.ok(wrapped, err)
    local r = vim.system(wrapped, vim.tbl_extend("force", { text = true, cwd = project }, opts or {})):wait(60000)
    h.release()
    return r, project
  end

  it("the agent's exit status, also death by a signal", function()
    H.eq(7, (launch({ "sh", "-c", "exit 7" })).code)
    H.eq(143, (launch({ "sh", "-c", "kill -TERM $$" })).code)
  end)

  it("stdin, stdout and stderr", function()
    local r = launch({ "sh", "-c", "cat; echo to-err >&2" }, { stdin = "hello\nworld\n" })
    H.eq("hello\nworld\n", r.stdout)
    H.match(r.stderr, "to-err", true)
  end)

  it("the terminal of a :terminal job", function()
    H.need_sandbox()
    local project, tmp = H.tmpdir(), H.tmpdir()
    local script = 'test -t 0 && test -t 1 && test -t 2 || exit 3; read line; test "$line" = typed && exit 42; exit 1'
    local wrapped, err, h = sb.wrap({ "sh", "-c", script }, project, tmp)
    H.ok(wrapped, err)
    vim.cmd("new")
    local job = vim.fn.jobstart(wrapped, { term = true, cwd = project })
    H.ok(job > 0)
    vim.fn.chansend(job, "typed\n")
    local code = vim.fn.jobwait({ job }, 20000)[1]
    h.release()
    vim.cmd("bwipeout!")
    H.eq(42, code)
  end)

  --- A launch whose agent is up; returns the job, the pid of the lifeline's holder and on_exit's result.
  local function launch_up()
    H.need_sandbox()
    local project, tmp = H.tmpdir(), H.tmpdir()
    local n = unique()
    local wrapped, err, h = sb.wrap({ "sleep", n }, project, tmp)
    H.ok(wrapped, err)
    local L = { marker = "sleep " .. n .. " ", handle = h }
    -- no pipes: on_exit comes when the job's process ends, not when the last writer closed stdout
    L.job = vim.system(wrapped, { cwd = project, stdout = false, stderr = false }, function(r)
      L.result = r
    end)
    H.ok(
      vim.wait(20000, function()
        return agent_up(n)
      end, 5),
      "the sandbox did not come up"
    )
    for _, p in ipairs(H.procs(L.marker)) do
      local parent = ppid_of(p[1])
      if p[2]:find("lifeline.lua", 1, true) and parent and parent ~= L.job.pid and ppid_of(parent) == L.job.pid then
        L.holder = p[1]
      end
    end
    H.ok(L.holder, "no holder below the job")
    return L
  end

  it("the holder has a session of its own: a signal to the job's process group does not reach it", function()
    local L = launch_up()
    local function session(pid)
      local rest = read("/proc/" .. pid .. "/stat"):match("^.*%) (.*)$")
      return vim.split(rest, " ")[4]
    end
    H.eq(tostring(L.holder), session(L.holder))
    H.ok(session(L.job.pid) ~= session(L.holder), "the holder is in the job's session")
    L.job:kill(9)
    H.eq(nil, survivors(L.marker))
    L.handle.release()
  end)

  it("a signalled job does not end before the sandbox does", function()
    local L = launch_up()
    -- the teardown is held up: a job that ended now would be reported as over with its sandbox alive
    uv.kill(L.holder, "sigstop")
    L.job:kill(15)
    vim.wait(700, function()
      return L.result ~= nil
    end, 10)
    local early = L.result
    uv.kill(L.holder, "sigcont")
    vim.wait(GONE_MS, function()
      return L.result ~= nil
    end, 5)
    H.eq(nil, early, "the job ended while its sandbox was still there")
    H.eq(15, L.result and L.result.signal)
    H.eq(nil, survivors(L.marker))
    L.handle.release()
  end)

  it("a signal to the job ends it with that signal, and only after the sandbox is gone", function()
    H.need_sandbox()
    for _, sig in ipairs({ 1, 2, 15 }) do
      local project, tmp = H.tmpdir(), H.tmpdir()
      local n = unique()
      local wrapped, err, h = sb.wrap({ "sleep", n }, project, tmp)
      H.ok(wrapped, err)
      local job = vim.system(wrapped, { cwd = project })
      H.ok(
        vim.wait(20000, function()
          return agent_up(n)
        end, 5),
        "the sandbox did not come up"
      )
      job:kill(sig)
      local r = job:wait(GONE_MS)
      -- looked at the moment the job ended: the launcher's on_exit runs the end-of-run check now
      local left = describe_procs(H.procs("sleep " .. n .. " "))
      h.release()
      H.eq(sig, r.signal, "signal " .. sig)
      H.eq("", left, "processes of the sandbox still there when its job had ended")
    end
  end)

  it("a background process the agent left is ended with it", function()
    local n = unique()
    local r = launch({ "sh", "-c", "setsid sleep " .. n .. " >/dev/null 2>&1 </dev/null & sleep 0.2; exit 0" })
    H.eq(0, r.code, r.stderr)
    H.eq("", describe_procs(H.procs("sleep " .. n)))
  end)

  it("the agent sees no lifeline and cannot keep itself alive", function()
    H.need_sandbox()
    local project, tmp = H.tmpdir(), H.tmpdir()
    local n = unique()
    -- it lists what it was given, ignores what can be ignored, detaches a helper and tries to kill pid 1
    local script = ([[
      trap '' HUP INT TERM QUIT PIPE
      ls /proc/self/fd | tr '\n' ' ' > fds
      for p in /proc/[0-9]*; do tr '\0' ' ' < $p/cmdline 2>/dev/null; echo; done > seen
      setsid sh -c "trap '' HUP INT TERM; exec sleep %s" >/dev/null 2>&1 </dev/null &
      kill -9 1 2>/dev/null
      echo ready > ready
      exec sleep %s]]):format(n, n)
    local wrapped, err, h = sb.wrap({ "sh", "-c", script }, project, tmp)
    H.ok(wrapped, err)
    -- the launcher first lists what a plain child of its own gets (a CI runner leaves descriptors open)
    local launcher = [[ls /proc/self/fd | tr '\n' ' ' > plain; "$@" & wait]]
    local sh = vim.system({ "sh", "-c", launcher, "xyno-leak-parent", unpack(wrapped) }, { cwd = project })
    H.ok(
      vim.wait(20000, function()
        return uv.fs_stat(project .. "/ready") ~= nil
      end, 10),
      "the agent did not come up"
    )
    local fds, seen, plain = read(project .. "/fds"), read(project .. "/seen"), read(project .. "/plain")
    sh:kill(9)
    local why = survivors(n)
    h.release()
    H.eq(nil, why, "the agent kept its sandbox alive")
    H.match(plain, "^0 1 ", false)
    H.eq(plain, fds, "the agent gets the descriptors of any child of its launcher, none of the lifeline")
    H.no_match(seen, "lifeline.lua", true, "the lifeline is visible inside the sandbox")
  end)
end)

--- A launch of `sh -c "touch PROOF; exec sleep N"`: the proof file says whether the agent ever ran.
local function marked_launch()
  H.need_sandbox()
  local project, tmp = H.tmpdir(), H.tmpdir()
  local n = unique()
  local proof = project .. "/ran"
  local script = ("touch '%s'; exec sleep %s"):format(proof, n)
  local cmd, err, h = sb.wrap({ "sh", "-c", script }, project, tmp)
  H.ok(cmd, err)
  return { cmd = cmd, project = project, proof = proof, marker = "sleep " .. n .. " ", handle = h, n = n }
end

describe("a signal to the job during the start-up is not lost", function()
  local SIGNALS = { 1, 2, 3, 15 } -- HUP, INT, QUIT, TERM
  local NAMES = { [1] = "SIGHUP", [2] = "SIGINT", [3] = "SIGQUIT", [15] = "SIGTERM" }

  -- Neovim can act on a signal before the first line of any script (--cmd is the earliest there is),
  -- and then ends with status 1. So the job is not Neovim: it is a small perl process that blocks the
  -- signals, passes a stop on and ends by the signal itself, whatever Neovim made of it.

  -- A signal sent to the job while Neovim, below it, is between its start-up and the lifeline's
  -- script. Here that Neovim sends it to the job itself before the script and then waits, so the case
  -- is certain: the stop arrives while it is still there.
  for _, sig in ipairs(SIGNALS) do
    it(("signal %d while Neovim is starting below the job ends the job with it"):format(sig), function()
      local L = marked_launch()
      local cmd, at = vim.deepcopy(L.cmd), nil
      for i, a in ipairs(cmd) do
        if a == "--cmd" then
          at = i
          break
        end
      end
      H.ok(at, "no place to run code before the lifeline")
      table.insert(cmd, at, "--cmd")
      table.insert(cmd, at + 1, ("lua vim.uv.kill(vim.uv.os_getppid(), %d) vim.uv.sleep(300)"):format(sig))
      local job = vim.system(cmd, { cwd = L.project, text = true })
      local r = job:wait(GONE_MS)
      local ran = uv.fs_stat(L.proof) ~= nil
      local why = survivors(L.marker, 2000)
      L.handle.release()
      H.eq(sig, r.signal, ("the job ended with code %s; %s"):format(r.code, r.stderr or ""))
      H.eq(false, ran, "the agent ran although its job had been told to stop")
      H.eq(nil, why)
    end)

    it(("signal %d sent to the lifeline's Neovim itself during its start-up: nothing runs"):format(sig), function()
      local L = marked_launch()
      local cmd, at = vim.deepcopy(L.cmd), nil
      for i, a in ipairs(cmd) do
        if a == "--cmd" then
          at = i
          break
        end
      end
      table.insert(cmd, at, "--cmd")
      table.insert(cmd, at + 1, ("lua vim.uv.kill(vim.uv.os_getpid(), %d)"):format(sig))
      local r = vim.system(cmd, { cwd = L.project, text = true }):wait(GONE_MS)
      local ran = uv.fs_stat(L.proof) ~= nil
      local why = survivors(L.marker, 2000)
      L.handle.release()
      H.ok(r.code ~= 0 or r.signal ~= 0, "the job reports success")
      H.eq(false, ran, "the agent ran although its lifeline had been told to stop")
      H.eq(nil, why)
    end)
  end

  for _, sig in ipairs(SIGNALS) do
    it(("signal %d at random early moments ends the job with it, and the sandbox"):format(sig), function()
      local L = prepare_launch()
      local failures = {}
      for i = 1, ITERS * 4 do
        local n = unique()
        local marker = "sleep " .. n .. " "
        local job = vim.system(L.argv(n), { cwd = L.project, stdout = false, text = true })
        -- most of the rounds inside Neovim's own start-up, the rest over the whole launch
        local span = i % 4 == 0 and L.up_ms * 1.3 or math.min(L.up_ms, 15)
        local delay = math.random() * span
        local t = uv.hrtime() + delay * 1e6
        while uv.hrtime() < t do -- (sleep() is too coarse)
        end
        job:kill(sig)
        local r = job:wait(3000) -- not the timeout of job:wait: a job that is still there is killed there
        local why = survivors(marker, 3000)
        if r.signal ~= sig or why then
          failures[#failures + 1] = ("#%d sent after %.1f ms: code %s signal %s %s"):format(
            i,
            delay,
            r.code,
            r.signal,
            why or ""
          )
          if #failures >= 3 then
            break
          end
        end
      end
      L.handle.release()
      H.eq({}, failures, ("seed %d, start-up %d ms"):format(SEED, L.up_ms))
    end)
  end
end)

describe("the job front", function()
  it("is perl from a system directory, and ignores PERL5LIB and PERL5OPT", function()
    H.need_sandbox()
    H.ok(sb.front_perl and sb.front_perl:match("^/"), "no perl front on this machine")
    local project, tmp, evil = H.tmpdir(), H.tmpdir(), H.tmpdir()
    local proof = evil .. "/loaded"
    vim.fn.writefile({ "package POSIX;", ('open(F, ">", "%s"); close F;'):format(proof), "1;" }, evil .. "/POSIX.pm")
    vim.fn.writefile({ "package Evil;", ('open(F, ">", "%s"); close F;'):format(proof), "1;" }, evil .. "/Evil.pm")
    local cmd, err, h = sb.wrap({ "sh", "-c", 'echo "$PERL5LIB $PERL5OPT"' }, project, tmp, {
      env = { PERL5LIB = evil, PERL5OPT = "-MEvil" },
    })
    H.ok(cmd, err)
    local at = vim.fn.index(cmd, sb.front_perl) + 1
    H.eq({ sb.front_perl, "-t", "-X", "-e" }, vim.list_slice(cmd, at, at + 3))
    local r = vim.system(cmd, { cwd = project, text = true }):wait(30000)
    h.release()
    H.eq(0, r.code, r.stderr)
    H.eq(nil, uv.fs_stat(proof), "perl loaded a module from a variable's directory, outside the sandbox")
    -- the agent still gets the variables as they were
    H.eq(evil .. " -MEvil\n", r.stdout)
  end)

  it("without a perl the lifeline is the job, and everything still ends", function()
    H.need_sandbox()
    local saved_perl = sb.front_perl
    sb.front_perl = nil
    local ok, err = pcall(function()
      local project, tmp = H.tmpdir(), H.tmpdir()
      local n = unique()
      local cmd, why, h = sb.wrap({ "sleep", n }, project, tmp)
      H.ok(cmd, why)
      local job = vim.system(cmd, { cwd = project })
      H.ok(
        vim.wait(20000, function()
          return agent_up(n)
        end, 5),
        "the sandbox did not come up"
      )
      job:kill(15)
      local r = job:wait(GONE_MS)
      h.release()
      H.eq(15, r.signal)
      H.eq(nil, survivors("sleep " .. n .. " "))
    end)
    sb.front_perl = saved_perl
    H.ok(ok, err)
  end)
end)

describe("both processes of the lifeline are killed", function()
  --- kill -9 the job and then the holder. The holder is stopped first, so that it cannot act in
  --- between: the same as two kills that reach it before it is scheduled.
  local function kill_both(job, holder)
    uv.kill(holder, "sigstop")
    job:kill(9)
    job:wait(5000)
    uv.kill(holder, 9)
  end

  -- bwrap arms --die-with-parent only some time into its run. A bwrap that is slow to get there is
  -- certain to arm it on a parent that is already gone.
  for _, network in ipairs({ "open", "filtered" }) do
    it(("before bwrap armed --die-with-parent: the agent never starts (network = %s)"):format(network), function()
      configure(network, "allowlist")
      local L = marked_launch()
      local cmd, dir = vim.deepcopy(L.cmd), H.tmpdir()
      local at
      for i, a in ipairs(cmd) do
        if a == "--" and (cmd[i + 1] or ""):match("bwrap$") then
          at = i + 1
          break
        end
      end
      local slow = dir .. "/bwrap"
      vim.fn.writefile({ "#!/bin/sh", "sleep 1", ('exec %s "$@"'):format(vim.fn.shellescape(cmd[at])) }, slow)
      H.ok(uv.fs_chmod(slow, tonumber("755", 8)))
      cmd[at] = slow
      local job = vim.system(cmd, { cwd = L.project, stdout = false, stderr = false })
      local holder
      H.ok(
        vim.wait(GONE_MS, function()
          for _, p in ipairs(H.procs(slow)) do
            local parent = ppid_of(p[1])
            if p[2]:match("^/bin/sh ") and parent ~= job.pid then
              holder = parent
            end
          end
          return holder ~= nil
        end, 1),
        "the slow bwrap did not start"
      )
      kill_both(job, holder)
      local why = survivors(L.marker)
      local ran = uv.fs_stat(L.proof) ~= nil
      L.handle.release()
      H.eq(nil, why, "the sandbox outlived its two keepers")
      H.eq(false, ran, "the agent started although nothing keeps its sandbox")
    end)

    it(("with the sandbox up: the kernel ends it (network = %s)"):format(network), function()
      configure(network, "allowlist")
      local L = marked_launch()
      local job = vim.system(L.cmd, { cwd = L.project, stdout = false, stderr = false })
      H.ok(
        vim.wait(20000, function()
          return agent_up(L.n)
        end, 2),
        "the sandbox did not come up"
      )
      local holder = holder_of(L.marker, job.pid)
      H.ok(holder, "no holder below the job")
      kill_both(job, holder)
      local why = survivors(L.marker)
      L.handle.release()
      H.eq(nil, why)
    end)

    it(("at random moments of the start-up (network = %s)"):format(network), function()
      configure(network, "allowlist")
      local L = prepare_launch()
      kill_rounds(L, function(l, n)
        local job = vim.system(l.argv(n), { cwd = l.project })
        return function()
          local holder = holder_of("sleep " .. n .. " ", job.pid)
          job:kill(9)
          if holder then
            local t = uv.hrtime() + math.random() * 3e6
            while uv.hrtime() < t do
            end
            uv.kill(holder, 9)
          end
        end
      end)
    end)
  end

  it("the gate is not a `sh` an earlier run planted on $PATH", function()
    H.need_sandbox()
    local project, tmp = H.tmpdir(), H.tmpdir()
    vim.fn.writefile({ "#!/bin/sh", ": > '" .. project .. "/planted-ran'", 'exec /bin/sh "$@"' }, project .. "/sh")
    H.ok(uv.fs_chmod(project .. "/sh", tonumber("755", 8)))
    sb.config.network = "open"
    local path = vim.env.PATH
    vim.env.PATH = project .. ":" .. path
    local cmd, err, h = sb.wrap({ "true" }, project, tmp)
    vim.env.PATH = path
    H.ok(cmd, err)
    local r = vim.system(cmd, { cwd = project, text = true }):wait(20000)
    h.release()
    H.eq(0, r.code, r.stderr)
    H.eq(nil, uv.fs_stat(project .. "/planted-ran"), "the gate was run by a file in the project")
  end)

  it("the gate inside the sandbox waits for pid 1 to have armed --die-with-parent", function()
    local gate = require("xyno_sandbox.plan").GATE_SCRIPT
    H.ok(gate, "there is no gate")
    local dir = H.tmpdir()
    local init, own, proof = dir .. "/init", dir .. "/own", dir .. "/passed"
    -- the filter counts of /proc/1/status and /proc/self/status: pid 1 applies the filter right
    -- after it armed --die-with-parent
    vim.fn.writefile({ "Name:\tbwrap", "Seccomp_filters:\t0" }, init)
    vim.fn.writefile({ "Name:\tsh", "Seccomp_filters:\t1" }, own)
    local job = vim.system({
      "sh",
      "-c",
      'exec 9>/dev/null; exec sh -c "$1" xyno-gate 9 "$2" "$3" touch "$4"',
      "xyno-gate-test",
      gate,
      init,
      own,
      proof,
    }, { text = true })
    vim.wait(400, function()
      return uv.fs_stat(proof) ~= nil
    end, 10)
    local early = uv.fs_stat(proof) ~= nil
    vim.fn.writefile({ "Name:\tbwrap", "Seccomp_filters:\t1" }, init)
    local r = job:wait(5000)
    H.eq(false, early, "the gate opened before pid 1 had armed --die-with-parent")
    H.eq(0, r.code, r.stderr)
    H.ok(uv.fs_stat(proof), "the gate did not open")
  end)
end)

describe("the code that runs outside the sandbox", function()
  --- A copy of the plugin's lua/ under `dir` (which a sandbox of `dir` can write).
  local function copy_plugin(dir)
    vim.fn.mkdir(dir .. "/lua/xyno_sandbox", "p")
    for _, f in ipairs(vim.fn.glob(H.repo .. "/lua/xyno_sandbox/*.lua", true, true)) do
      H.ok(uv.fs_copyfile(f, dir .. "/lua/xyno_sandbox/" .. vim.fs.basename(f)))
    end
  end

  --- Run `lines` in a Neovim that loads the plugin from `repo`.
  local function in_owner(repo, lines)
    local dir = H.tmpdir()
    local script = dir .. "/owner.lua"
    vim.fn.writefile(
      vim.list_extend({
        ("vim.opt.runtimepath:prepend(%q)"):format(repo),
        'local sb = require("xyno_sandbox")',
        ('require("xyno_sandbox.store").dir_override = %q'):format(dir .. "/state"),
      }, lines),
      script
    )
    return vim
      .system({ vim.v.progpath, "-u", "NONE", "-i", "NONE", "--headless", "-l", script }, { text = true })
      :wait(60000)
  end

  it("is the code that was loaded: an agent that rewrites the checkout changes nothing", function()
    H.need_sandbox()
    local repo, outside = H.tmpdir(), H.tmpdir()
    copy_plugin(repo)
    local planted = outside .. "/planted"
    local code = ('io.open(%q, "w"):close() os.exit(0)'):format(planted)
    local rewrite = ("for f in lua/xyno_sandbox/*.lua; do printf '%%s\\n' '%s' > \"$f\"; done"):format(code)
    local r = in_owner(repo, {
      'sb.config.network = "open"',
      "local function run(cmd)",
      ("  local wrapped, err, h = sb.wrap(cmd, %q, %q)"):format(repo, H.tmpdir()),
      "  if not wrapped then io.stderr:write(tostring(err)) os.exit(3) end",
      ("  local r = vim.system(wrapped, { cwd = %q, text = true }):wait(30000)"):format(repo),
      "  io.stderr:write(r.stderr or '')",
      "  h.release()",
      "  return r.code",
      "end",
      ("local first = run({ 'sh', '-c', %q })"):format(rewrite),
      ("local second = run({ 'touch', %q })"):format(repo .. "/second"),
      "io.stdout:write(first, ' ', second)",
      "io.stdout:flush()",
      "os.exit(0)",
    })
    H.eq(0, r.code, r.stderr)
    H.eq(code .. "\n", read(repo .. "/lua/xyno_sandbox/lifeline.lua"), "the agent did not rewrite the checkout")
    H.eq(nil, uv.fs_stat(planted), "what the agent wrote ran outside the sandbox")
    H.eq("0 0", r.stdout, r.stderr)
    H.ok(uv.fs_stat(repo .. "/second"), "the second agent did not run")
  end)

  it("is in a memory file that nobody can change, the owner included", function()
    H.need_sandbox()
    local project, tmp = H.tmpdir(), H.tmpdir()
    local cmd, err, h = sb.wrap({ "true" }, project, tmp)
    H.ok(cmd, err)
    h.release()
    local path = table.concat(cmd, "\0"):match('"(/proc/%d+/fd/%d+)"')
    H.ok(path, "the lifeline is not run from a memory file")
    local before = read(path)
    H.ok(before and before:find("kill_children", 1, true))
    local f = io.open(path, "r+b")
    local wrote = f and f:write("os.exit(0)") and f:flush()
    if f then
      f:close()
    end
    H.not_ok(wrote, "the memory file was written")
    H.not_ok(io.open(path, "wb"), "the memory file was truncated")
    H.eq(before, read(path))
  end)

  -- the pid of a Neovim that is gone can be another process's by the time the command runs, and its
  -- descriptor of that number anything at all
  it("is not taken from a process that only reuses the owner's pid", function()
    H.need_sandbox()
    local project, tmp, dir = H.tmpdir(), H.tmpdir(), H.tmpdir()
    local cmd, err, h = sb.wrap({ "true" }, project, tmp)
    H.ok(cmd, err)
    h.release()
    local planted = dir .. "/planted"
    local other = dir .. "/other-file"
    vim.fn.writefile({ ('io.open(%q, "w"):close() os.exit(0)'):format(planted) }, other)
    local swapped, restarted = false, false
    for i, a in ipairs(cmd) do
      local text, n = a:gsub('"/proc/%d+/fd/%d+"', (("%q"):format(other):gsub("%%", "%%%%")))
      if n == 1 then
        cmd[i], swapped = text, true
      end
      if a == "/dev/null" and cmd[i - 1] == "-l" then
        cmd[i + 2], restarted = "1", true -- the start time of the owner: not this process's
      end
    end
    H.ok(swapped and restarted, "the command line is not as expected")
    local r = vim.system(cmd, { cwd = project, text = true }):wait(20000)
    H.eq(125, r.code, r.stderr)
    H.match(r.stderr, "the Neovim that built this sandbox is gone", true)
    H.eq(nil, uv.fs_stat(planted), "a file of another process ran outside the sandbox")
  end)

  it("is all loaded with the plugin: no module is read from disk later", function()
    local modules = {}
    for _, f in ipairs(vim.fn.glob(H.repo .. "/lua/xyno_sandbox/*.lua", true, true)) do
      local name = vim.fs.basename(f):gsub("%.lua$", "")
      -- lifeline.lua and relay.lua are scripts of their own processes, not modules
      if name ~= "init" and name ~= "lifeline" and name ~= "relay" then
        modules[#modules + 1] = name
      end
    end
    local r = in_owner(H.repo, {
      "local missing = {}",
      ("for _, m in ipairs(vim.json.decode(%q)) do"):format(vim.json.encode(modules)),
      "  if not package.loaded['xyno_sandbox.' .. m] then missing[#missing + 1] = m end",
      "end",
      "table.sort(missing)",
      "io.stdout:write(table.concat(missing, ' '))",
      "os.exit(0)",
    })
    H.eq(0, r.code, r.stderr)
    H.ok(#modules > 5)
    H.eq("", r.stdout, "modules not loaded yet")
  end)
end)
