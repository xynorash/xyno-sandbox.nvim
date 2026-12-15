-- setup claude_config = true: the sandboxed agent gets the user's Claude configuration (read-only, no
-- tokens, no other project's transcripts); hooks, MCP servers and plugins that run something only once
-- approved; folder trust kept per project. The claude here is tests/guard/claude.py.
local H = require("xynotest.helpers")
if H.os ~= "linux" then
  H.skip_file("needs linux")
end
local uv = vim.uv
local sb = require("xyno_sandbox")
local store = require("xyno_sandbox.store")
local agent_config = require("xyno_sandbox.agent_config")

if vim.fn.executable("python3") ~= 1 then
  H.skip_file("python3 is the agent")
end

local HOME = vim.env.HOME
local DOT = HOME .. "/.claude"
local saved = vim.deepcopy(sb.config)

local function read(path)
  local f = io.open(path, "rb")
  local t = f and f:read("*a")
  if f then
    f:close()
  end
  return t
end

local function write(path, text)
  vim.fn.mkdir(vim.fs.dirname(path), "p")
  local f = assert(io.open(path, "wb"))
  f:write(text)
  f:close()
end

-- the fake $HOME is shared by every spec file of a run: what was there is put back
local made = {}
local function remember(path)
  if made[path] == nil then
    made[path] = read(path) or false
  end
end
local function home_file(path, text)
  remember(path)
  write(path, text)
end

local HOOK = "echo hook-ran"

--- A user with settings, memory, commands, skills, a hook, MCP servers and two plugins.
local function a_user(project, over)
  local settings = vim.tbl_extend("force", {
    model = "opus",
    theme = "dark",
    permissions = { deny = { "Read(./vault)" } },
    env = { EDITOR_HINT = "nvim", GITHUB_TOKEN = "TOPSECRET-env", SERVICE_URL = "https://u:TOPSECRET@x.invalid/" },
    apiKeyHelper = "cat ~/TOPSECRET",
    awsAuthRefresh = "echo TOPSECRET",
    enableAllProjectMcpServers = true,
    hooks = { SessionStart = { { hooks = { { type = "command", command = HOOK } } } } },
    statusLine = { type = "command", command = "echo status" },
    enabledPlugins = { ["quiet@m"] = true, ["active@m"] = true },
  }, over or {})
  home_file(DOT .. "/settings.json", vim.json.encode(settings))
  home_file(DOT .. "/CLAUDE.md", "be brief\n")
  home_file(DOT .. "/commands/review.md", "review this\n")
  home_file(DOT .. "/skills/fmt/SKILL.md", "format\n")
  home_file(DOT .. "/skills/fmt/.env", "KEY=TOPSECRET-skill\n")
  home_file(DOT .. "/skills/fmt/notes.md", "token ghp_" .. ("a1B2c3D4e5"):rep(4) .. " TOPSECRET\n")
  home_file(DOT .. "/projects/-other-project/session.jsonl", "TOPSECRET transcript\n")
  home_file(DOT .. "/history.jsonl", "TOPSECRET prompt\n")
  local quiet, active = DOT .. "/plugins/cache/m/quiet/1", DOT .. "/plugins/cache/m/active/1"
  home_file(quiet .. "/commands/q.md", "quiet\n")
  home_file(active .. "/hooks/hooks.json", "{}")
  home_file(DOT .. "/plugins/data/m/memory.jsonl", "TOPSECRET said in another project\n")
  home_file(DOT .. "/hooks/notify.sh", "echo notify\n")
  home_file(
    DOT .. "/plugins/installed_plugins.json",
    vim.json.encode({
      version = 2,
      plugins = {
        ["quiet@m"] = { { installPath = quiet, version = "1" } },
        ["active@m"] = { { installPath = active, version = "1" } },
      },
    })
  )
  home_file(
    HOME .. "/.claude.json",
    vim.json.encode({
      primaryApiKey = "TOPSECRET-key",
      mcpServers = {
        docs = {
          command = "docs-server",
          args = { "--api-key", "TOPSECRET-arg", "--port=1" },
          env = { DOCS_ROOT = "/usr/share", DOCS_TOKEN = "TOPSECRET-mcp" },
        },
      },
      projects = {
        [project] = { mcpServers = { ["local"] = { type = "http", url = "https://mcp.invalid/sse" } } },
        ["/somewhere/else"] = { history = { "TOPSECRET other" } },
      },
    })
  )
end

local function fresh()
  sb.config = vim.deepcopy(saved)
  sb.config.claude_config = true
  store.dir_override = H.tmpdir() .. "/state"
end

before_each(fresh)
after_each(function()
  sb.config = vim.deepcopy(saved)
  store.dir_override = nil
  for p, before in pairs(made) do
    if before then
      write(p, before)
    else
      uv.fs_unlink(p)
    end
  end
  made = {}
  for _, d in ipairs({ "commands", "skills", "plugins", "hooks", "projects/-other-project" }) do
    vim.fn.delete(DOT .. "/" .. d, "rf")
  end
end)

--- One run of the stand-in claude in `project`, approved as `exceptions` say.
local function claude(project, exceptions, identity)
  H.need_sandbox()
  local script = assert(read(H.repo .. "/tests/guard/claude.py"))
  local prev = vim.fn.chdir(project)
  local opts = { exceptions = exceptions, identity = identity }
  local argv, err, h = sb.wrap({ "python3", "-c", script, project }, project, H.tmpdir(), opts)
  vim.fn.chdir(prev)
  H.ok(argv, err)
  local r = vim.system(argv, { cwd = project, text = true }):wait(120000)
  h.release()
  H.eq(0, r.code, r.stderr)
  return vim.json.decode(vim.trim(r.stdout)), h.plan
end

local function items(project)
  local plan = sb.plan({ "claude" }, project, H.tmpdir())
  local out = {}
  for _, it in ipairs(plan.claude.config.items) do
    out[#out + 1] = it
  end
  return out, plan
end

local function item(list, kind, pattern)
  for _, it in ipairs(list) do
    if it.kind == kind and it.label:find(pattern, 1, true) then
      return it
    end
  end
  error("no " .. kind .. " item " .. pattern .. " in " .. vim.inspect(list))
end

describe("the user's Claude configuration in the sandbox", function()
  it("is off by default: the agent sees its login and this project's transcripts, nothing of the settings", function()
    sb.config.claude_config = false
    local project = H.tmpdir()
    a_user(project)
    local seen = claude(project)
    H.eq(nil, seen.files["settings.json"])
    H.eq(nil, seen.files["CLAUDE.md"])
    H.eq(nil, seen.files["commands/review.md"])
  end)

  it("shows settings, memory, commands, skills and plugins read-only, and no token anywhere", function()
    local project = H.tmpdir()
    a_user(project)
    local seen = claude(project)
    H.eq({}, seen.leaks)
    H.eq({}, seen.writable)
    H.eq("be brief\n", seen.files["CLAUDE.md"])
    H.eq("review this\n", seen.files["commands/review.md"])
    H.eq("format\n", seen.files["skills/fmt/SKILL.md"])
    H.eq("quiet\n", seen.files["plugins/cache/m/quiet/1/commands/q.md"])
    H.eq("", seen.files["skills/fmt/.env"], "a secret name inside what is shown")
    H.eq("", seen.files["skills/fmt/notes.md"], "a token inside what is shown")
    H.eq(nil, seen.files["projects/-other-project/session.jsonl"])
    H.eq(nil, seen.files["history.jsonl"])
    H.eq(nil, seen.files["plugins/data/m/memory.jsonl"], "what plugins keep")
    H.eq(nil, seen.files["hooks/notify.sh"], "no hook approved")
    local s = seen.settings
    H.eq("opus", s.model)
    H.eq({ deny = { "Read(./vault)" } }, s.permissions)
    H.eq("nvim", s.env.EDITOR_HINT)
    H.eq(nil, s.env.GITHUB_TOKEN)
    H.eq(nil, s.apiKeyHelper)
    H.eq(nil, s.awsAuthRefresh)
    H.eq(nil, s.enableAllProjectMcpServers)
    H.eq(nil, seen.config.primaryApiKey)
    -- nothing runs that was not approved
    H.eq(nil, s.hooks)
    H.eq(nil, s.statusLine)
    H.eq({ ["quiet@m"] = true, ["active@m"] = false }, s.enabledPlugins)
    H.eq({}, seen.mcp)
    H.eq({}, seen.local_mcp)
    H.eq({}, seen.hooks_ran)
  end)

  it("lists in the preview what would run, without a token, and runs what was approved", function()
    local project = H.tmpdir()
    a_user(project)
    local list, plan = items(project)
    local lines = table.concat(require("xyno_sandbox.ui").lines(plan, { project = project, full = true }), "\n")
    H.match(lines, "not run   SessionStart: " .. HOOK, true)
    H.match(lines, "statusLine: echo status", true)
    H.match(lines, "MCP server docs: docs-server --api-key --port=1 (never passed in: DOCS_TOKEN)", true)
    H.match(lines, "MCP server local: https://mcp.invalid/sse", true)
    H.match(lines, "plugin active@m: ships hooks", true)
    H.no_match(lines, "TOPSECRET", true)

    local approved = {}
    for _, want in ipairs({
      item(list, "hook", "SessionStart"),
      item(list, "mcp", "docs"),
      item(list, "mcp", "local"),
      item(list, "plugin", "active@m"),
    }) do
      approved[#approved + 1] = assert(sb.approve(project, want.kind, want.id, "once"))
    end
    local seen = claude(project, approved)
    H.eq({ "hook-ran" }, seen.hooks_ran)
    H.eq("echo notify\n", seen.files["hooks/notify.sh"], "the scripts of an approved hook")
    H.eq(nil, seen.settings.statusLine, "not approved")
    H.eq(true, seen.settings.enabledPlugins["active@m"])
    H.eq("docs-server", seen.mcp.docs.command)
    H.eq({ "--api-key", "", "--port=1" }, seen.mcp.docs.args)
    H.eq({ DOCS_ROOT = "/usr/share" }, seen.mcp.docs.env)
    H.eq("https://mcp.invalid/sse", seen.local_mcp["local"].url)
    H.eq({}, seen.leaks)
    local log = read(store.log_path())
    H.match(log, '"kind":"hook"', true)
    H.match(log, item(list, "hook", "SessionStart").id, true)
    H.no_match(log, "TOPSECRET", true)
    -- "once" is not remembered
    H.eq({}, sb.approvals(project))
  end)

  it("remembers an approval for the project, and asks again when the definition changes", function()
    local project = H.tmpdir()
    a_user(project)
    local hook = item((items(project)), "hook", "SessionStart")
    sb.approve(project, "hook", hook.id, "project")
    H.eq({ "hook-ran" }, claude(project).hooks_ran)
    a_user(project, { hooks = { SessionStart = { { hooks = { { type = "command", command = "echo other" } } } } } })
    local list, plan = items(project)
    H.not_ok(item(list, "hook", "echo other").approved)
    H.eq("hook", plan.rejected[1].kind)
    H.eq({}, claude(project).hooks_ran)
  end)

  it("opens the preview again when something new needs a decision", function()
    local project, tmp = H.tmpdir(), H.tmpdir()
    a_user(project)
    local run, ui = require("xyno_sandbox.run"), require("xyno_sandbox.ui")
    local has_ui, show = run.has_ui, ui.show
    local shown = 0
    run.has_ui = function()
      return true
    end
    ui.show = function(o)
      shown = shown + 1
      o.on_done(true, o.build({}), {})
    end
    sb.config.preview = "once"
    local ok, err = pcall(function()
      H.need_sandbox()
      for _ = 1, 2 do
        sb.confirm({ "claude" }, project, tmp, function() end)
      end
      H.eq(1, shown)
      a_user(project, { hooks = { Stop = { { hooks = { { type = "command", command = "echo new" } } } } } })
      sb.confirm({ "claude" }, project, tmp, function() end)
      H.eq(2, shown)
    end)
    run.has_ui, ui.show = has_ui, show
    H.ok(ok, err)
  end)

  it("keeps the folder-trust answer of a project for its next run, and never touches the real config", function()
    local project = H.tmpdir()
    a_user(project)
    local before = read(HOME .. "/.claude.json")
    H.eq(false, claude(project).trusted_at_start)
    H.eq(before, read(HOME .. "/.claude.json"))
    H.eq({ hasTrustDialogAccepted = true, enabledMcpjsonServers = { "project-server" } }, store.trust(project))
    H.match(read(store.log_path()), '"kind":"trust"', true)
    H.eq(true, claude(project).trusted_at_start)
    local other = H.tmpdir()
    H.eq(false, claude(other).trusted_at_start, "one project's answer is not another's")
  end)

  it("a worktree of a project has the project's MCP servers, and its trust answer is the project's", function()
    local project, one, two = H.tmpdir(), H.tmpdir(), H.tmpdir()
    a_user(project)
    local list = items(project)
    sb.approve(project, "mcp", item(list, "mcp", "local").id, "project")
    local seen = claude(one, nil, project)
    H.eq(false, seen.trusted_at_start)
    H.eq(true, store.trust(project) and store.trust(project).hasTrustDialogAccepted, "kept for the project")
    H.eq(nil, store.trust(one), "not for the worktree, which is deleted later")
    H.eq(true, claude(two, nil, project).trusted_at_start)
    H.eq(true, claude(project).trusted_at_start)
    -- claude keys a worktree by the repository's main directory: the approved server is there
    local script = "import json,os,sys;d=json.load(open(os.environ['HOME']+'/.claude.json'));"
      .. "print(json.dumps(d['projects'].get(sys.argv[1], {})))"
    local argv, err, h = sb.wrap({ "python3", "-c", script, project }, two, H.tmpdir(), { identity = project })
    H.ok(argv, err)
    local r = vim.system(argv, { cwd = two, text = true }):wait(120000)
    h.release()
    local entry = vim.json.decode(vim.trim(r.stdout))
    H.eq(true, entry.hasTrustDialogAccepted)
    H.eq("https://mcp.invalid/sse", entry.mcpServers and entry.mcpServers["local"] and entry.mcpServers["local"].url)
  end)

  it("keeps trust also for a user without any ~/.claude.json", function()
    local project = H.tmpdir()
    remember(HOME .. "/.claude.json")
    uv.fs_unlink(HOME .. "/.claude.json")
    H.eq(false, claude(project).trusted_at_start)
    H.eq(true, claude(project).trusted_at_start)
    H.eq(nil, uv.fs_stat(HOME .. "/.claude.json"))
  end)

  it("the option is a boolean", function()
    H.eq({ "claude_config must be a boolean" }, sb.validate_opts({ claude_config = "yes" }))
    H.eq({ "--token=", "a", "--token", "", "--x" }, agent_config.redact({ "--token=abc", "a", "--token", "v", "--x" }))
  end)
end)
