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
          for _, p in ipairs(H.procs("sleep " .. n .. " ")) do
            if p[2]:find("lifeline.lua", 1, true) and ppid_of(p[1]) == job.pid then
              holder = p[1]
            end
          end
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
      if p[2]:find("lifeline.lua", 1, true) and ppid_of(p[1]) == L.job.pid then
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
