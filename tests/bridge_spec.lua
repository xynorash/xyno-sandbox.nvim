-- The IDE bridge (opts.bridge): ONE port of this editor's loopback and ONE lock file, reachable from
-- inside a sandbox with a filtered network, and the read view (M.sees / read_visible / write_visible)
-- an editor integration must hold itself to: it may show the agent nothing the agent could not read,
-- and change nothing the agent could not change.
local H = require("xynotest.helpers")
if H.os ~= "linux" then
  H.skip_file("needs linux")
end
local uv = vim.uv
local real_mod = require("xyno_sandbox")
local plan_mod = require("xyno_sandbox.plan")
local MOD = "xyno_sandbox"

local function fake_home()
  local base = uv.os_homedir() .. "/.cache"
  vim.fn.mkdir(base, "p")
  local dir = assert(uv.fs_mkdtemp(base .. "/xyno-sandbox-spec-XXXXXX"))
  H._dirs[#H._dirs + 1] = dir
  dir = uv.fs_realpath(dir)
  vim.fn.mkdir(dir .. "/.claude", "p")
  return dir
end

local function load_for(home)
  local old = uv.os_getenv("HOME")
  uv.os_setenv("HOME", home)
  package.loaded[MOD] = nil
  local m = require(MOD)
  uv.os_setenv("HOME", old)
  package.loaded[MOD] = real_mod
  return m
end

local function write(path, text)
  vim.fn.mkdir(vim.fs.dirname(path), "p")
  local f = assert(io.open(path, "wb"))
  f:write(text)
  f:close()
end

local function read(path)
  local f = io.open(path, "rb")
  local t = f and f:read("*a")
  if f then
    f:close()
  end
  return t
end

local servers = {}
after_each(function()
  for _, s in ipairs(servers) do
    pcall(s.close, s)
  end
  servers = {}
end)

--- A listener on the HOST's loopback that answers every connection with `tag` and what it was sent.
local function host_server(tag)
  local s = assert(uv.new_tcp())
  assert(s:bind("127.0.0.1", 0))
  local hits = {}
  s:listen(32, function()
    local c = uv.new_tcp()
    s:accept(c)
    c:read_start(function(err, chunk)
      if err or not chunk then
        return c:close()
      end
      hits[#hits + 1] = { data = chunk, peer = c:getpeername().port }
      c:write(tag .. ":" .. chunk, function()
        c:close()
      end)
    end)
  end)
  servers[#servers + 1] = s
  return s:getsockname().port, hits
end

--- Home with secrets, a project, a lock file of "this editor" and one of another editor.
local function world()
  local home = fake_home()
  write(home .. "/.ssh/id_rsa", "PRIVATE-KEY-BYTES\n")
  local project = home .. "/proj"
  write(project .. "/src/main.rs", "fn main() {}\n")
  write(project .. "/.env", "API_TOKEN=hidden-token\n")
  assert(uv.fs_symlink(home .. "/.ssh/id_rsa", project .. "/link-out"))
  assert(uv.fs_symlink(project .. "/.env", project .. "/link-env"))
  assert(uv.fs_symlink(project .. "/src/main.rs", project .. "/link-in"))
  local tmp = home .. "/scratch"
  vim.fn.mkdir(tmp, "p")
  local sb = load_for(home)
  local old = uv.os_getenv("HOME")
  return home, project, tmp, sb, old
end

local function with_home(home, fn)
  local old = uv.os_getenv("HOME")
  uv.os_setenv("HOME", home)
  local ok, a, b = pcall(fn)
  uv.os_setenv("HOME", old)
  if not ok then
    error(a, 0)
  end
  return a, b
end

local function run_in(sb, home, project, tmp, script, opts)
  return with_home(home, function()
    local prev = vim.fn.chdir(project)
    local cmd, err, handle = sb.wrap({ "bash", "-c", script }, project, tmp, opts)
    vim.fn.chdir(prev)
    assert(cmd, err)
    local r = vim.system(cmd, { cwd = project, text = true }):wait(30000)
    if handle then
      handle.release()
    end
    return r, handle
  end)
end

describe("IDE bridge", function()
  before_each(function()
    H.need_sandbox()
  end)

  it("reaches exactly the one forwarded port of the host's loopback, and no other", function()
    local home, project, tmp, sb = world()
    local port, hits = host_server("ide")
    local other, other_hits = host_server("other")
    local script = ([[
      try() { if exec 3<>/dev/tcp/127.0.0.1/$1; then echo ping >&3; read -t 5 l <&3; echo "got[$l]"; else echo "no[$1]"; fi; exec 3>&- 2>/dev/null; }
      try %d
      try %d
      echo "np=$NO_PROXY"
    ]]):format(port, other)
    local r = run_in(sb, home, project, tmp, script, { bridge = { port = port } })
    H.match(r.stdout, "got[ide:ping]", true, r.stderr)
    H.match(r.stdout, "no[" .. other .. "]", true, r.stderr)
    H.eq(0, #other_hits, "a port that was not forwarded was reached")
    H.eq(1, #hits)
    -- loopback must not be sent to the filtering proxy
    H.match(r.stdout, "np=127.0.0.1,localhost", true)
  end)

  it("without a bridge the same port is not reachable", function()
    local home, project, tmp, sb = world()
    local port, hits = host_server("ide")
    local r = run_in(sb, home, project, tmp, ("exec 3<>/dev/tcp/127.0.0.1/%d && echo CONNECTED"):format(port))
    H.no_match(r.stdout, "CONNECTED", true)
    H.eq(0, #hits)
  end)

  it("the forwarder knows which connections are the sandbox's and is gone after release", function()
    local home, project, tmp, sb = world()
    local port, hits = host_server("ide")
    local handle
    with_home(home, function()
      local prev = vim.fn.chdir(project)
      local script = ("exec 3<>/dev/tcp/127.0.0.1/%d; echo ping >&3; read -t 5 l <&3; echo $l"):format(port)
      local cmd, err, h = sb.wrap({ "bash", "-c", script }, project, tmp, { bridge = { port = port } })
      vim.fn.chdir(prev)
      assert(cmd, err)
      handle = h
      local r = vim.system(cmd, { cwd = project, text = true }):wait(30000)
      H.match(r.stdout, "ide:ping", true, r.stderr)
    end)
    H.ok(handle.bridge, "the handle carries the forwarder")
    H.ok(handle.bridge.owns(hits[1].peer), "the sandbox's connection is recognised by its peer port")
    H.not_ok(handle.bridge.owns(port))
    local sock = handle.bridge.sock
    H.ok(uv.fs_stat(sock))
    handle.release()
    H.not_ok(uv.fs_stat(sock))
  end)

  it("shows this editor's lock file read-only and no other editor's", function()
    for _, mode in ipairs({ "allowlist", "denylist" }) do
      local home, project, tmp, sb = world()
      sb.config.home = mode
      local port = host_server("ide")
      local mine = home .. "/.claude/ide/" .. port .. ".lock"
      write(mine, '{"authToken":"mine"}')
      write(home .. "/.claude/ide/1111.lock", '{"authToken":"not-yours"}')
      local script = ([[
        cat %q; echo; ls %q
        echo x >> %q 2>/dev/null && echo WROTE
        rm -f %q 2>/dev/null; [ -e %q ] && echo STILL
      ]]):format(mine, home .. "/.claude/ide", mine, mine, mine)
      local r = run_in(sb, home, project, tmp, script, { bridge = { port = port, lock = mine } })
      H.match(r.stdout, '"mine"', true, mode .. " " .. r.stderr)
      H.no_match(r.stdout, "1111.lock", true, mode)
      H.no_match(r.stdout, "WROTE", true, mode)
      H.match(r.stdout, "STILL", true, mode)
      H.eq('{"authToken":"mine"}', read(mine))
    end
  end)

  it("with an open network the lock file is shown and nothing is forwarded", function()
    local home, project, tmp, sb = world()
    sb.config.network = "open"
    local port = host_server("ide")
    local mine = home .. "/.claude/ide/" .. port .. ".lock"
    write(mine, "LOCK-OK")
    local r = run_in(sb, home, project, tmp, ("cat %q"):format(mine), { bridge = { port = port, lock = mine } })
    H.match(r.stdout, "LOCK-OK", true, r.stderr)
  end)

  it("refuses to start for a port or lock file that is not the editor's", function()
    local home, project, tmp, sb = world()
    local net = require("xyno_sandbox.net")
    local good = home .. "/.claude/ide/5555.lock"
    write(good, "x")
    write(home .. "/.claude/ide/6666.lock", "x")
    write(home .. "/secrets/5555.lock", "x")
    assert(uv.fs_symlink(home .. "/.ssh/id_rsa", home .. "/.claude/ide/7777.lock"))
    for _, bad in ipairs({
      { port = 80 },
      { port = 0 },
      { port = 70000 },
      { port = "5555" },
      { port = 5555.5 },
      { port = net.PORT },
      { port = 5555, lock = home .. "/.claude/ide/6666.lock" },
      { port = 5555, lock = home .. "/secrets/5555.lock" },
      { port = 5555, lock = home .. "/.ssh/id_rsa" },
      { port = 7777, lock = home .. "/.claude/ide/7777.lock" },
      { port = 8888, lock = home .. "/.claude/ide/8888.lock" },
      { port = 5555, lock = "ide/5555.lock" },
    }) do
      with_home(home, function()
        local cmd, err = sb.wrap({ "true" }, project, tmp, { bridge = bad })
        H.eq(nil, cmd, vim.inspect(bad))
        H.match(err, "IDE bridge", true)
      end)
    end
    H.eq(0, sb.running())
  end)

  it("the preview names the port and the lock file", function()
    local home, project, tmp, sb = world()
    local mine = home .. "/.claude/ide/5555.lock"
    write(mine, "x")
    with_home(home, function()
      local plan = sb.plan({ "claude" }, project, tmp, { bridge = { port = 5555, lock = mine } })
      local text =
        table.concat(require("xyno_sandbox.ui").lines(plan, { project = project, status = sb.status() }), "\n")
      H.match(text, "IDE bridge", true)
      H.match(text, "127.0.0.1:5555", true)
      H.match(text, "5555.lock", true)
    end)
  end)
end)

describe("the sandbox's read view", function()
  before_each(function()
    H.need_sandbox()
  end)

  it("sees() answers exactly what a real sandbox can read", function()
    local home, project, tmp, sb = world()
    write(home .. "/.cargo/credentials.toml", "token = 'x'\n")
    write(home .. "/private/notes.txt", "private\n")
    write(project .. "/sub/ok.txt", "ok\n")
    local outside_tmp = vim.fn.tempname()
    write(outside_tmp, "in the host tmp\n")
    local paths = {
      project .. "/src/main.rs",
      project .. "/sub/ok.txt",
      project .. "/link-in",
      project .. "/link-out",
      project .. "/link-env",
      project .. "/.env",
      home .. "/.ssh/id_rsa",
      home .. "/.cargo/credentials.toml",
      home .. "/private/notes.txt",
      "/etc/passwd",
      "/usr/bin/env",
      outside_tmp,
    }
    local script = {}
    for i, p in ipairs(paths) do
      -- readable AND it has the host's content (a hidden file reads as empty)
      script[#script + 1] = ("[ -s %q ] && cat %q >/dev/null 2>&1 && echo yes%d || echo no%d"):format(p, p, i, i)
    end
    local r = run_in(sb, home, project, tmp, table.concat(script, "\n"))
    with_home(home, function()
      local plan = sb.plan({ "bash" }, project, tmp)
      for i, p in ipairs(paths) do
        local real_readable = r.stdout:find("yes" .. i .. "\n", 1, true) ~= nil
        local seen = sb.sees(plan, p)
        H.eq(real_readable, seen ~= nil, p .. " (" .. r.stderr .. ")")
      end
    end)
    vim.uv.fs_unlink(outside_tmp)
  end)

  it(
    "sees() refuses /proc, /dev, /sys, relative paths and dangling links, and says which paths are writable",
    function()
      local home, project, tmp, sb = world()
      assert(uv.fs_symlink(home .. "/.ssh/nothing", project .. "/dangling"))
      with_home(home, function()
        local plan = sb.plan({ "bash" }, project, tmp)
        for _, p in ipairs({
          "/proc/self/environ",
          "/proc/" .. uv.os_getpid() .. "/environ",
          "/dev/null",
          "/sys/kernel/hostname",
          "src/main.rs",
          project .. "/dangling",
          project .. "/dangling/x",
          project .. "/../.ssh/id_rsa",
        }) do
          H.eq(nil, (sb.sees(plan, p)), p)
        end
        local real, mode = sb.sees(plan, project .. "/src/main.rs")
        H.eq({ project .. "/src/main.rs", "rw" }, { real, mode })
        H.eq({ project .. "/new/file.rs", "rw" }, { sb.sees(plan, project .. "/new/file.rs") })
        H.eq("ro", select(2, sb.sees(plan, "/etc/passwd")))
      end)
    end
  )

  it("read_visible and write_visible never follow a link that appears after the check", function()
    local home, project, tmp, sb = world()
    with_home(home, function()
      local plan = sb.plan({ "bash" }, project, tmp)
      H.eq("fn main() {}\n", (sb.read_visible(plan, project .. "/src/main.rs")))
      H.eq(nil, (sb.read_visible(plan, project .. "/link-out")))
      H.eq(nil, (sb.read_visible(plan, home .. "/.ssh/id_rsa")))
      -- the file is swapped for a link to a secret AFTER sees() resolved it: the open itself refuses
      local victim = project .. "/victim"
      write(victim, "mine\n")
      local orig = sb.sees
      local swapped = 0
      sb.sees = function(...)
        local a, b = orig(...)
        if swapped == 0 and a then
          swapped = 1
          uv.fs_unlink(victim)
          assert(uv.fs_symlink(home .. "/.ssh/id_rsa", victim))
        end
        return a, b
      end
      local data = sb.read_visible(plan, victim)
      sb.sees = orig
      H.eq(nil, data)
      -- the same for a write, through a swapped parent directory
      write(project .. "/dir/f", "old")
      swapped = 0
      sb.sees = function(...)
        local a, b = orig(...)
        if swapped == 0 and a then
          swapped = 1
          assert(uv.fs_rename(project .. "/dir", project .. "/dir.old"))
          assert(uv.fs_symlink(home .. "/.ssh", project .. "/dir"))
        end
        return a, b
      end
      local ok = sb.write_visible(plan, project .. "/dir/f", "PWNED")
      sb.sees = orig
      H.not_ok(ok)
      H.eq(nil, read(home .. "/.ssh/f"))
      H.eq("PRIVATE-KEY-BYTES\n", read(home .. "/.ssh/id_rsa"))
    end)
  end)

  it("write_visible writes a writable file of the view and nothing else", function()
    local home, project, tmp, sb = world()
    write(project .. "/.envrc", "locked\n")
    with_home(home, function()
      local plan = sb.plan({ "bash" }, project, tmp)
      H.ok((sb.write_visible(plan, project .. "/src/main.rs", "fn main() { 1; }\n")))
      H.eq("fn main() { 1; }\n", read(project .. "/src/main.rs"))
      H.ok((sb.write_visible(plan, project .. "/src/new.rs", "new\n")))
      H.eq("new\n", read(project .. "/src/new.rs"))
      for _, p in ipairs({
        project .. "/.envrc",
        project .. "/.env",
        home .. "/.bashrc",
        "/etc/passwd",
        project .. "/link-out",
      }) do
        local before = read(p)
        H.not_ok((sb.write_visible(plan, p, "PWNED")), p)
        H.eq(before, read(p), p)
      end
    end)
  end)
end)
