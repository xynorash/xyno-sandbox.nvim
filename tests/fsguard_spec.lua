-- No new .git, .envrc, .cargo ... anywhere in the project DURING the run (fsguard.lua): every call
-- that names a file is performed by a supervisor outside the sandbox from one copy of its arguments.
-- conformance.py shows it behaves as the kernel does; adversary.py tries to get a protected name past
-- it, also by rewriting the path while the call is made.
local H = require("xynotest.helpers")
if H.os ~= "linux" then
  H.skip_file("needs linux")
end
local uv = vim.uv
local sb = require("xyno_sandbox")

if vim.fn.executable("python3") ~= 1 then
  H.skip_file("python3 makes the calls")
end

local saved = vim.deepcopy(sb.config)
after_each(function()
  sb.config = vim.deepcopy(saved)
end)

local function read(path)
  local f = io.open(path, "rb")
  local t = f and f:read("*a")
  if f then
    f:close()
  end
  return t
end

local function wrapped(cmd, project, tmp)
  H.need_sandbox()
  local prev = vim.fn.chdir(project)
  local argv, err, h = sb.wrap(cmd, project, tmp)
  vim.fn.chdir(prev)
  H.ok(argv, err)
  return argv, h
end

local function run(cmd, project, opts)
  local argv, h = wrapped(cmd, project, H.tmpdir())
  local r = vim.system(argv, vim.tbl_extend("force", { cwd = project, text = true }, opts or {})):wait(120000)
  h.release()
  return r, h
end

local function python(name, project, opts)
  local script = assert(read(H.repo .. "/tests/guard/" .. name))
  vim.fn.mkdir(project .. "/work", "p")
  return run({ "python3", "-c", script, project .. "/work" }, project, opts)
end

describe("the guard of the project's names", function()
  it("performs every naming call as the kernel would (errno, mode, umask, links, fifos, /proc, /dev)", function()
    local reports = {}
    local modes = {
      kernel = { guard_new = false, guard_reads = false },
      supervised = {},
      reads = { guard_new = false }, -- only the opens go through the supervisor
    }
    for mode, policy in pairs(modes) do
      sb.config.policy = policy
      local project = H.tmpdir()
      local r = python("conformance.py", project)
      H.eq(0, r.code, r.stderr)
      reports[mode] = vim.split((r.stdout:gsub(vim.pesc(project), "PROJECT")), "\n", { trimempty = true })
    end
    for _, mode in ipairs({ "supervised", "reads" }) do
      H.ok(#reports[mode] > 80, "the script did not run through")
      H.eq(#reports.kernel, #reports[mode])
      local differ = {}
      for i, line in ipairs(reports.kernel) do
        if reports[mode][i] ~= line then
          differ[#differ + 1] = line .. "  |  supervisor: " .. reports[mode][i]
        end
      end
      -- the kernel does not let a supervisor hand an O_PATH descriptor over: a directory is given opened
      -- for reading, an O_PATH openat2 of anything else answers ENOSYS. Nothing else may differ
      H.eq(3, #differ, mode .. ": " .. table.concat(differ, "\n"))
      for _, line in ipairs(differ) do
        H.ok(line:match("supervisor: openat2 [%w _]*O_PATH[%w _]*: errno ENOSYS$"), line)
      end
    end
  end)

  it("no protected name can be made in a new directory, by any call, nor by rewriting the path mid-call", function()
    local project = H.tmpdir()
    local r, h = python("adversary.py", project)
    H.eq(0, r.code, r.stderr)
    local lines = vim.split(r.stdout, "\n", { trimempty = true })
    local made = vim.tbl_filter(function(l)
      return l:match(": made$") ~= nil
    end, lines)
    table.sort(made)
    H.eq({
      "mise.toml elsewhere is a normal name elsewhere: made",
      "outside the project: /tmp: made",
      "symlink to .envrc: made", -- the link is not the file: writing through it is refused
    }, made, r.stdout)
    H.match(r.stdout, "io_uring: errno ENOSYS", true)
    H.match(r.stdout, "openat2: errno EACCES", true)
    H.no_match(r.stdout, "RACE WON", true)
    local calls, left = r.stdout:match("race: (%d+) calls, (%d+) %.git")
    H.eq("0", left, r.stdout)
    H.ok(tonumber(calls) > 1000, "the race barely ran: " .. tostring(calls))
    -- and the end-of-run check agrees: nothing had to be moved away
    H.eq({}, h.planted)
    H.eq(nil, sb.dirty(project))
  end)

  it("a .git made where a nested repository already is (deeper than the scan) is still a normal file", function()
    local project = H.tmpdir()
    vim.fn.mkdir(project .. "/a", "p")
    vim.fn.writefile({ "kept" }, project .. "/a/.npmrc-not")
    local r = run(
      { "sh", "-c", "mkdir -p b/c && echo hi > b/c/ok && cat b/c/ok && git init -q b/c/repo 2>&1; echo $?" },
      project
    )
    H.match(r.stdout, "hi", true, r.stderr)
    H.eq(nil, uv.fs_stat(project .. "/b/c/repo/.git"))
    H.match(r.stdout .. r.stderr, "Permission denied", true)
  end)

  it("cargo builds and tests in a guarded project", function()
    if vim.fn.executable("cargo") ~= 1 then
      skip("cargo not found")
    end
    local project = H.tmpdir()
    local r = run({
      "sh",
      "-c",
      "cargo new --vcs none demo -q && cd demo && cargo test -q --offline 2>&1 && ls target/debug",
    }, project)
    H.eq(0, r.code, r.stdout .. r.stderr)
    H.match(r.stdout, "test result: ok", true)
  end)

  it("off with policy.guard_new = false: the end-of-run check moves the name away instead", function()
    sb.config.policy = { guard_new = false }
    local project = H.tmpdir()
    local notify = vim.notify
    vim.notify = function() end
    local r, h = run({ "sh", "-c", "mkdir -p n/.git && echo x > n/.git/config && echo made" }, project)
    vim.notify = notify
    H.match(r.stdout, "made", true)
    H.eq({ project .. "/n/.git" }, h.planted)
    sb.clear_dirty(project)
  end)

  it("the preview says so, and the option is a boolean", function()
    H.need_sandbox()
    local project = H.tmpdir()
    local plan = sb.plan({ "claude" }, project, H.tmpdir())
    H.match(
      table.concat(require("xyno_sandbox.ui").lines(plan, { project = project }), "\n"),
      "cannot be created anywhere in the project",
      true
    )
    H.eq({ "policy.guard_new must be a boolean" }, sb.validate_opts({ policy = { guard_new = "no" } }))
  end)

  it("if the supervisor dies, nothing can be named any more", function()
    local project = H.tmpdir()
    local n = tostring(uv.os_getpid()) .. "7712"
    -- (echo is the shell's own: it needs no library to be opened, which would fail too)
    local script =
      "echo up > up; sleep 5; mkdir after && echo MADE; echo x > after2 && echo MADE; read y < before && echo READ; echo done"
    vim.fn.writefile({ "there" }, project .. "/before")
    local argv, h = wrapped({ "sh", "-c", script, "marker-" .. n }, project, H.tmpdir())
    local job = vim.system(argv, { cwd = project, text = true })
    -- the supervisor: the child of the holder that is neither bwrap nor the holder itself
    local function lifelines()
      local out = {}
      for _, p in ipairs(H.procs("marker-" .. n)) do
        if p[2]:find("lifeline.lua", 1, true) and not p[2]:find("perl", 1, true) then
          local stat = read("/proc/" .. p[1] .. "/stat") or ""
          out[p[1]] = tonumber(vim.split(stat:match("^.*%) (.*)$") or "", " ")[2])
        end
      end
      return out
    end
    local guard
    H.ok(
      vim.wait(20000, function()
        local all = lifelines()
        -- the agent's own shell is running the script (its command line shows before it has opened its
        -- libraries, and every open goes through the supervisor)
        local agent = uv.fs_stat(project .. "/up") ~= nil
        for pid, parent in pairs(all) do
          -- front -> holder -> guard: the guard's parent and grandparent are both lifeline processes
          if all[parent] and all[all[parent]] then
            guard = pid
          end
        end
        return agent and guard ~= nil
      end, 10),
      "no supervisor found"
    )
    uv.kill(guard, 9)
    local r = job:wait(60000)
    h.release()
    H.no_match(r.stdout, "MADE", true)
    H.no_match(r.stdout, "READ", true)
    H.eq(nil, uv.fs_stat(project .. "/after"))
    H.eq(nil, uv.fs_stat(project .. "/after2"))
    H.match(r.stderr, "Function not implemented", true)
    H.match(r.stdout, "done", true)
  end)
end)
