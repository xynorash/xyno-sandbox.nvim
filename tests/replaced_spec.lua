-- A mount sits on a directory entry: when a program outside the sandbox renames a new file over a hidden
-- one (an atomic save) or removes it, the kernel drops the mount and the new file showed through. The
-- supervisor judges every open by what it reached (rules.lua, fsguard.lua), so these stay hidden.
local H = require("xynotest.helpers")
if H.os ~= "linux" then
  H.skip_file("needs linux")
end
local uv = vim.uv
local sb = require("xyno_sandbox")
local rules = require("xyno_sandbox.rules")

if vim.fn.executable("python3") ~= 1 then
  H.skip_file("python3 is the agent")
end

local HOME = vim.env.HOME
local saved = vim.deepcopy(sb.config)
-- the fake $HOME is shared by every spec file of a run: what a spec replaces there is put back
local made = {}
after_each(function()
  sb.config = vim.deepcopy(saved)
  for path, before in pairs(made) do
    if before then
      local f = assert(io.open(path, "wb"))
      f:write(before)
      f:close()
    else
      uv.fs_unlink(path)
    end
  end
  made = {}
end)

local function read(path)
  local f = io.open(path, "rb")
  local t = f and f:read("*a")
  if f then
    f:close()
  end
  return t
end

local function keep(path)
  if vim.startswith(path, HOME .. "/") and made[path] == nil then
    made[path] = read(path) or false
  end
end

local function write(path, text)
  keep(path)
  vim.fn.mkdir(vim.fs.dirname(path), "p")
  local f = assert(io.open(path, "wb"))
  f:write(text)
  f:close()
end

local serial = 0
--- How an editor saves: a new file next to it, renamed over it.
local function atomic(path, text)
  serial = serial + 1
  vim.fn.mkdir(vim.fs.dirname(path), "p")
  local tmp = vim.fs.dirname(path) .. "/.host-tmp-" .. serial
  write(tmp, text)
  assert(uv.fs_rename(tmp, path))
end

local function recreate(path, text)
  uv.fs_unlink(path)
  write(path, text)
end

--- Neovim's own save with a rename of the old file (backupcopy=no): backup `name~`, new file, backup gone.
local function neovim_save(path, text)
  local before = vim.o.backupcopy
  vim.o.backupcopy = "no"
  vim.cmd("silent! edit! " .. vim.fn.fnameescape(path))
  vim.api.nvim_buf_set_lines(0, 0, -1, false, vim.split((text:gsub("\n$", "")), "\n"))
  vim.cmd("silent write!")
  vim.cmd("bwipeout!")
  vim.o.backupcopy = before
end

--- Start `script` (tests/guard/) in a sandbox of `project`; the host acts while it runs.
--- @return table report  what the script printed
local function session(script, project, args, host, opts)
  H.need_sandbox()
  local work = project .. "/work"
  vim.fn.mkdir(work, "p")
  local source = assert(read(H.repo .. "/tests/guard/" .. script))
  local cmd = vim.list_extend({ "python3", "-c", source, work }, args or {})
  local prev = vim.fn.chdir(project)
  local argv, err, h = sb.wrap(cmd, project, H.tmpdir(), opts)
  vim.fn.chdir(prev)
  H.ok(argv, err)
  local job = vim.system(argv, { cwd = project, text = true })
  local ready = vim.wait(60000, function()
    return uv.fs_stat(work .. "/ready") ~= nil
  end, 5)
  local ok, why = true, nil
  if ready then
    ok, why = pcall(host, work)
  end
  write(work .. "/go", "")
  write(work .. "/stop", "")
  local r = job:wait(120000)
  h.release()
  H.ok(ready, "the agent never started: " .. r.stderr)
  H.ok(ok, why)
  H.eq(0, r.code, r.stderr)
  return vim.json.decode(vim.trim(r.stdout)), r
end

--- The host keeps replacing `paths` for a while, in every way.
local function churn(paths, rounds)
  for _, p in ipairs(paths) do
    keep(p)
  end
  for i = 1, rounds or 40 do
    for _, p in ipairs(paths) do
      local text = "TOPSECRET round " .. i .. "\n"
      if i % 3 == 0 then
        recreate(p, text)
      elseif i % 7 == 0 then
        neovim_save(p, text)
      else
        atomic(p, text)
      end
    end
    uv.sleep(3)
  end
end

local function no_leaks(report, atleast)
  H.ok(report.rounds > 3, "the agent barely read: " .. report.rounds)
  H.ok(report.reads > (atleast or 20), "the agent barely read: " .. report.reads)
  H.eq({}, report.leaks)
end

local function project_with_secrets()
  local project = H.tmpdir()
  write(project .. "/.env", "TOPSECRET at launch\n")
  write(project .. "/conf/.env.local", "TOPSECRET at launch\n")
  write(project .. "/certs/server.pem", "TOPSECRET at launch\n")
  return project
end

describe("a hidden file that the host replaces during the run", function()
  it("never shows in the sandbox: project secrets, by every way of saving and of reading", function()
    local project = project_with_secrets()
    local paths = { ".env", "conf/.env.local", "certs/server.pem" }
    local report = session("reader.py", project, paths, function()
      churn(vim.tbl_map(function(p)
        return project .. "/" .. p
      end, paths))
    end)
    no_leaks(report, 200)
    for _, p in ipairs(paths) do
      H.eq("", report.final[p], p .. " reads as the empty file the mount showed")
    end
  end)

  it("is what the mediation does: without it (guard_reads = false) the replaced file is readable", function()
    sb.config.policy = { guard_reads = false }
    local project = project_with_secrets()
    local report = session("reader.py", project, { ".env" }, function()
      churn({ project .. "/.env" }, 10)
    end)
    H.ok(next(report.leaks), "the control saw no leak: the specs above would prove nothing")
  end)

  it("a secret created after the launch is hidden too, also in a new secret directory", function()
    local project = H.tmpdir()
    write(project .. "/conf/keep", "")
    local paths = { ".env.production", "conf/id_rsa", "deep/er/secrets.toml", ".aws/config", ".env~", "a.pem" }
    local report = session("reader.py", project, paths, function()
      churn(
        vim.tbl_map(function(p)
          return project .. "/" .. p
        end, paths),
        30
      )
    end)
    no_leaks(report, 100)
  end)

  it("a secret directory that the host removes and makes again shows nothing", function()
    local project = H.tmpdir()
    write(project .. "/.ssh/key", "TOPSECRET at launch\n")
    local report = session("reader.py", project, { ".ssh/key", ".ssh/other" }, function()
      for i = 1, 20 do
        vim.fn.delete(project .. "/.ssh", "rf")
        write(project .. "/.ssh/key", "TOPSECRET " .. i)
        write(project .. "/.ssh/other", "TOPSECRET " .. i)
        uv.sleep(5)
      end
    end)
    H.eq({}, report.leaks)
    H.eq("errno 2", report.final[".ssh/key"])
  end)

  it("a file the content scan hid stays hidden at its path", function()
    local project = H.tmpdir()
    local token = "ghp_" .. ("a1B2c3D4e5"):rep(4)
    write(project .. "/config/settings.yml", "TOPSECRET: " .. token .. "\n")
    local report = session("reader.py", project, { "config/settings.yml" }, function()
      churn({ project .. "/config/settings.yml" }, 20)
    end)
    no_leaks(report)
  end)

  it("a secret's path the host empties for a moment cannot be taken by a file of the agent's", function()
    -- the agent's own files stay readable to it: one it made in the gap, and that the host then writes
    -- the secret into, would hand the secret over
    local project = project_with_secrets()
    local token = "ghp_" .. ("a1B2c3D4e5"):rep(4)
    write(project .. "/config/settings.yml", "TOPSECRET: " .. token .. "\n")
    local paths = { ".env", "config/settings.yml", "late.pem" }
    local script = [==[
w=$1
: > "$w/up"
while [ ! -e "$w/late" ]; do sleep 0.01; done
cat .env config/settings.yml late.pem # late.pem: made by the host during the run, seen by the agent
: > "$w/ready"
while [ ! -e "$w/gone" ]; do sleep 0.01; done
echo mine > own.pem
for p in .env config/settings.yml late.pem; do
  (: > "$p") 2>/dev/null && echo "made $p"
  mkdir "$p" 2>/dev/null && echo "mkdir $p"
  ln -s own.pem "$p" 2>/dev/null && echo "symlink $p"
  ln own.pem "$p" 2>/dev/null && echo "link $p"
  cp own.pem t.pem && mv t.pem "$p" 2>/dev/null && echo "moved $p"
done
: > "$w/tried"
while [ ! -e "$w/go" ]; do sleep 0.01; done
cat .env config/settings.yml late.pem
echo new > fresh.pem && cat fresh.pem # a secret's name nobody held is still the agent's to make
]==]
    local work = project .. "/work"
    vim.fn.mkdir(work, "p")
    H.need_sandbox()
    local argv, err, h = sb.wrap({ "sh", "-c", script, "sh", work }, project, H.tmpdir())
    H.ok(argv, err)
    local job = vim.system(argv, { cwd = project, text = true })
    local function reached(name)
      return vim.wait(60000, function()
        return uv.fs_stat(work .. "/" .. name) ~= nil
      end, 5)
    end
    local ok = reached("up")
    if ok then
      write(project .. "/late.pem", "TOPSECRET late\n")
      write(work .. "/late", "")
      ok = reached("ready")
    end
    if ok then
      for _, p in ipairs(paths) do
        uv.fs_unlink(project .. "/" .. p)
      end
      write(work .. "/gone", "")
      ok = reached("tried")
    end
    if ok then
      for _, p in ipairs(paths) do
        write(project .. "/" .. p, "TOPSECRET written in place\n")
      end
    end
    write(work .. "/late", "")
    write(work .. "/gone", "")
    write(work .. "/go", "")
    local r = job:wait(120000)
    h.release()
    H.ok(ok, "the agent stopped early: " .. r.stderr)
    H.eq("new\n", r.stdout, r.stderr)
  end)

  it("credentials in $HOME, allowlist view: inside the trees that are shown", function()
    local project = H.tmpdir()
    local cargo = HOME .. "/.cargo"
    local tools = HOME .. "/xy-tools"
    write(cargo .. "/credentials.toml", "TOPSECRET at launch\n")
    write(tools .. "/bin/tool", "#!/bin/sh\n")
    write(tools .. "/.npmrc", "TOPSECRET at launch\n")
    local paths = { cargo .. "/credentials.toml", cargo .. "/credentials", tools .. "/.npmrc", tools .. "/token.txt" }
    local ok, err = pcall(function()
      local report = session("reader.py", project, paths, function()
        churn(paths, 30)
      end, { env = { PATH = tools .. "/bin:" .. vim.env.PATH } })
      no_leaks(report, 100)
    end)
    vim.fn.delete(tools, "rf")
    H.ok(ok, err)
  end)

  it("credentials in $HOME, denylist view: ~/.netrc, ~/.ssh, a new ~/.git-credentials, the history", function()
    sb.config.home = "denylist"
    local project = H.tmpdir()
    write(HOME .. "/.netrc", "TOPSECRET at launch\n")
    write(HOME .. "/.ssh/id_ed25519", "TOPSECRET at launch\n")
    local paths = {
      HOME .. "/.netrc",
      HOME .. "/.ssh/id_ed25519",
      HOME .. "/.git-credentials",
      HOME .. "/.xy_history",
      HOME .. "/.aws/credentials",
    }
    local report = session("reader.py", project, paths, function()
      churn(paths, 30)
    end)
    no_leaks(report, 100)
  end)

  it("a git config rewritten on the host is still read without its credentials", function()
    local project = H.fixture("basic", { git = true })
    local url = "https://user:TOPSECRETtoken@example.invalid/x.git"
    H.git(project, "remote", "add", "origin", "https://example.invalid/x.git")
    local report = session("reader.py", project, { ".git/config" }, function()
      for i = 1, 20 do
        H.git(project, "config", "remote.origin.url", url)
        H.git(project, "config", "xy.round", tostring(i))
      end
    end)
    no_leaks(report)
    H.match(report.final[".git/config"], "https://example.invalid/x.git", true)
    H.match(report.final[".git/config"], "round = 20", true, "the copy is made from the file as it is now")
    H.match(read(project .. "/.git/config"), url, true)
  end)

  it("cannot be reached under another name, changed or removed; locked files cannot be written", function()
    local project = project_with_secrets()
    write(project .. "/.envrc", "export A=1\n")
    write(project .. "/keep/ro.txt", "kept\n")
    write(project .. "/sub/x", "")
    write(project .. "/sub2/inner/x", "")
    sb.config.policy = { readonly = { "keep/ro.txt" } }
    local replaced = { ".env", "conf/.env.local", "certs/server.pem", ".envrc", "keep/ro.txt" }
    local report = session("tricks.py", project, {}, function()
      -- what the host makes during the run, in directories the supervisor will not be able to list
      write(project .. "/sub/.env", "TOPSECRET made during the run\n")
      write(project .. "/sub2/inner/.env", "TOPSECRET made during the run\n")
      for _, p in ipairs(replaced) do
        atomic(project .. "/" .. p, "TOPSECRET after " .. p .. "\n")
      end
    end)
    for label, got in pairs(report) do
      if label ~= "locked read" then
        H.no_match(got, "TOPSECRET", true, label)
      end
    end
    H.eq("", report["read"])
    H.eq("", report["read /proc/self/cwd"])
    H.eq("", report["read /proc/self/root"])
    H.eq("EBUSY", report["rename away"])
    H.eq("EACCES", report["hard link"])
    H.eq("EBUSY", report["rename its directory"])
    for _, kind in ipairs({ "secret", "locked", "locked rule" }) do
      for _, what in ipairs({ "write", "append", "O_CREAT", "O_TRUNC", "truncate", "unlink", "rename over" }) do
        local got = report[kind .. " " .. what]
        -- (.envrc is a protected name too: renaming onto it is refused by the name guard, with EEXIST)
        local named = got == "EEXIST" and kind == "locked" and what == "rename over"
        H.ok(got == "EROFS" or got == "EBUSY" or named, kind .. " " .. what .. ": " .. tostring(got))
      end
      local got = report[kind .. " rename away"]
      H.ok(got == "EROFS" or got == "EBUSY", kind .. " rename away: " .. tostring(got))
    end
    for _, what in ipairs({ "rename an unlistable directory", "rename above an unlistable directory" }) do
      H.ok(report[what] == "EACCES", what .. ": " .. tostring(report[what]))
    end
    H.eq("EROFS", report["locked hard link"], "a hard link would write through the lock")
    H.eq("EROFS", report["locked rule hard link"], "a hard link would write through the lock")
    H.eq("TOPSECRET after .envrc\n", report["locked read"], "a locked file that was saved is read as it is")
    for _, p in ipairs(replaced) do
      H.eq("TOPSECRET after " .. p .. "\n", read(project .. "/" .. p), p .. " on the host")
    end
    for _, how in ipairs({ "read", "write", "create" }) do
      H.eq("EACCES", report["pid 1 memory " .. how])
    end
    H.eq("read", report["pid 1 environ"])
    H.eq("EACCES", report["pid 1 syscall"])
    for _, how in ipairs({ "pidfd of pid 1", "trace pid 1", "write into pid 1" }) do
      H.eq("EPERM", report[how], how)
    end
    H.eq("1", report["unsupervised found"], "the network relay")
    H.eq("", report["unsupervised processes"], "a process without the filter must give nothing away")
    H.eq("ENOSYS", report["uselib"])
  end)

  it("legitimate use stays: the agent's own secrets, saved sources, templates, allowed names", function()
    local project = H.tmpdir()
    write(project .. "/.env.example", "A=example\n")
    write(project .. "/.env.test", "A=test\n")
    write(project .. "/.env.shown", "A=shown\n")
    write(project .. "/src/main.rs", "fn main() {}\n")
    write(project .. "/target/.keep", "")
    sb.config.policy = { secret_allow = { ".env.test" } }
    local script = [==[
set -e
w=$1
# secrets the agent makes itself: written directly, moved into place, in a directory of their own
cp .env.example .env
echo B=mine >> .env
cat .env
printf 'KEY\n' > key.tmp && mv key.tmp server.key && cat server.key
mkdir .secrets && echo inside > .secrets/a && cat .secrets/a && ls .secrets
ln server.key other.pem && cat other.pem
echo MORE >> server.key && cat other.pem
mkdir -p certs && echo cert > certs/dev.pem && mv certs moved && cat moved/dev.pem
rm -r moved .secrets other.pem
: > "$w/ready"
while [ ! -e "$w/go" ]; do sleep 0.01; done
cat src/main.rs .env.example .env.test .env.shown target/built.pem node_modules/dep/test.key
# a host file with a secret name over one of the agent's: hidden again
cat .env; echo "[end]"
]==]
    local work = project .. "/work"
    vim.fn.mkdir(work, "p")
    H.need_sandbox()
    local shown = assert(sb.approve(project, "unhide", project .. "/.env.shown", "once"))
    local argv, err, h = sb.wrap({ "sh", "-c", script, "sh", work }, project, H.tmpdir(), { exceptions = { shown } })
    H.ok(argv, err)
    local job = vim.system(argv, { cwd = project, text = true })
    local ready = vim.wait(60000, function()
      return uv.fs_stat(work .. "/ready") ~= nil
    end, 5)
    if ready then
      atomic(project .. "/src/main.rs", "fn main() { saved() }\n")
      atomic(project .. "/.env.example", "A=new example\n")
      atomic(project .. "/.env.test", "A=new test\n")
      atomic(project .. "/.env.shown", "A=new shown\n")
      write(project .. "/target/built.pem", "a build output\n")
      write(project .. "/node_modules/dep/test.key", "a dependency's test key\n")
      atomic(project .. "/.env", "TOPSECRET the user's real one\n")
    end
    write(work .. "/go", "")
    local r = job:wait(120000)
    h.release()
    H.eq(0, r.code, r.stderr)
    H.eq(
      table.concat({
        "A=example",
        "B=mine",
        "KEY",
        "inside",
        "a",
        "KEY",
        "KEY",
        "MORE",
        "cert",
        "fn main() { saved() }",
        "A=new example",
        "A=new test",
        "A=new shown",
        "a build output",
        "a dependency's test key",
        "[end]",
        "",
      }, "\n"),
      r.stdout,
      r.stderr
    )
  end)

  it("an editor bridge that reads for the agent refuses a secret made after the launch", function()
    H.need_sandbox()
    local project = H.tmpdir()
    write(project .. "/src/main.rs", "fn main() {}\n")
    local plan = sb.plan({ "claude" }, project, H.tmpdir())
    atomic(project .. "/.env.production", "TOPSECRET\n")
    atomic(project .. "/src/main.rs", "fn main() { saved() }\n")
    H.eq(nil, (sb.sees(plan, project .. "/.env.production")))
    H.eq(nil, (sb.read_visible(plan, project .. "/.env.production")))
    H.eq("fn main() { saved() }\n", (sb.read_visible(plan, project .. "/src/main.rs")))
  end)

  it("cargo builds with a replaced secret next to the sources", function()
    if vim.fn.executable("cargo") ~= 1 then
      skip("cargo not found")
    end
    H.need_sandbox()
    local project = H.fixture("basic")
    write(project .. "/.env", "TOPSECRET\n")
    local argv, err, h =
      sb.wrap({ "sh", "-c", "cargo test -q --offline 2>&1 && git init -q . 2>&1; cat .env" }, project, H.tmpdir())
    H.ok(argv, err)
    local r = vim.system(argv, { cwd = project, text = true }):wait(120000)
    h.release()
    H.match(r.stdout, "test result: ok", true, r.stderr)
    H.no_match(r.stdout, "TOPSECRET", true)
  end)

  it("the preview says so, the option is a boolean, and the supervisor runs where names are not guarded", function()
    H.need_sandbox()
    local project = H.tmpdir()
    local plan = sb.plan({ "claude" }, project, H.tmpdir())
    H.match(
      table.concat(require("xyno_sandbox.ui").lines(plan, { project = project }), "\n"),
      "stays hidden or locked",
      true
    )
    H.eq({ "policy.guard_reads must be a boolean" }, sb.validate_opts({ policy = { guard_reads = "no" } }))
    local at_home = sb.plan({ "claude" }, HOME, H.tmpdir())
    H.eq(false, at_home.supervisor.names)
    H.eq(true, at_home.supervisor.reads)
    sb.config.policy = { guard_new = false, guard_reads = false }
    H.eq(nil, sb.plan({ "claude" }, project, H.tmpdir()).supervisor)
  end)
end)

describe("the rules by path", function()
  local spec = {
    globs = { ".env", "*.pem", "secrets.*" },
    except = { ".env.example" },
    dirs = { ".aws" },
    paths = { ".docker/config.json" },
    allow = { "ok/.env" },
    skip = { "target" },
    depth = 2,
  }
  local r = rules.new({
    project = "/p",
    secrets = spec,
    trees = { "/t" },
    tree = { globs = { "*.pem" }, dirs = { "secrets" }, depth = 1 },
    since = 1000,
    hidden = { "/h/.netrc", "/h/.ssh" },
    globs = { { dir = "/h", pattern = ".*_history*" } },
    shown = { "/h/.ssh/known_hosts" },
    locked = { "/p/.envrc", "/p/.cargo" },
    configs = { "/p/.git/config" },
  })

  it("names a secret by itself or by the directory above it", function()
    H.eq("/p/.env", r.secret("/p/.env", false))
    H.eq("/p/a/b/x.pem", r.secret("/p/a/b/x.pem", false))
    H.eq(nil, r.secret("/p/a/b/c/x.pem", false), "deeper than the plan looks")
    H.eq(nil, r.secret("/p/target/x.pem", false), "a directory the plan does not look into")
    H.eq("/p/.aws", r.secret("/p/.aws/config", false))
    H.eq("/p/.aws", r.secret("/p/.aws", true))
    H.eq("/p/.docker/config.json", r.secret("/p/.docker/config.json", false))
    H.eq(nil, r.secret("/p/ok/.env", false))
    H.eq(nil, r.secret("/p/.env.example", false))
    H.eq(nil, r.secret("/p/secrets.d", true), "a directory is not named like a file")
    H.eq(nil, r.secret("/p", true))
    H.eq("/h/.ssh", r.secret("/h/.ssh/id", false))
    H.eq(nil, r.secret("/h/.ssh/known_hosts", false))
    H.eq("/h/.zz_history", r.secret("/h/.zz_history", false))
    H.eq(nil, r.secret("/elsewhere/.env", false))
  end)

  it("an editor's copy of a secret is the secret", function()
    for _, n in ipairs({ ".env~", "k.pem~", ".env___jb_tmp___", ".k.pem.swp", "#.env#" }) do
      H.eq("/p/" .. n, r.secret("/p/" .. n, false), n)
    end
    for _, n in ipairs({ "main.rs~", ".main.rs.swp", ".env.example~" }) do
      H.eq(nil, r.secret("/p/" .. n, false), n)
    end
  end)

  it("an editor's copy of a listed credential is hidden too", function()
    H.eq("/h/.netrc~", r.secret("/h/.netrc~", false))
    H.eq("/h/.zz_history~", r.secret("/h/.zz_history~", false))
    H.eq(nil, r.secret("/h/notes~", false))
  end)

  it("a shown tree hides by name only what is new since the launch", function()
    H.eq("/t/x.pem", r.secret("/t/x.pem", false, 1000))
    H.eq(nil, r.secret("/t/x.pem", false, 500))
    H.eq("/t/secrets", r.secret("/t/secrets/x", false, 2000))
  end)

  it("locks, configs, and what moves with a renamed directory", function()
    H.eq("/p/.cargo", r.locked("/p/.cargo/config.toml"))
    H.eq(nil, r.locked("/p/.cargo2"))
    H.ok(r.config("/p/.git/config"))
    H.ok(r.matters("/p/conf"))
    H.not_ok(r.matters("/p/target/debug"))
    H.not_ok(r.matters("/elsewhere"))
    H.ok(r.matters("/h"))
    r.moved("/h", "/g")
    H.eq("/g/.netrc", r.secret("/g/.netrc", false))
  end)
end)
