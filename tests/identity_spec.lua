-- opts.identity: a launch in a directory that stands for another project (a session's git worktree of
-- it). What the operator approved for the project applies there, what is approved from that launch's
-- preview is remembered for the project (the worktree is deleted later), and preview = "once" shows the
-- first such launch of the project, not every new worktree.
local H = require("xynotest.helpers")
local sb = require("xyno_sandbox")
local run = require("xyno_sandbox.run")
local ui = require("xyno_sandbox.ui")
local store = require("xyno_sandbox.store")

local saved = vim.deepcopy(sb.config)
local old_has_ui, old_select, old_input, old_show = run.has_ui, vim.ui.select, vim.ui.input, ui.show
local project, tmp

before_each(function()
  store.dir_override = H.tmpdir() .. "/state"
  project, tmp = H.tmpdir(), H.tmpdir()
  vim.uv.os_setenv("AA_XS_TEST_API_KEY", "TOPSECRETVALUE")
end)
after_each(function()
  store.dir_override = nil
  sb.config = vim.deepcopy(saved)
  run.has_ui, vim.ui.select, vim.ui.input, ui.show = old_has_ui, old_select, old_input, old_show
  vim.uv.os_unsetenv("AA_XS_TEST_API_KEY")
end)

local function need_bwrap()
  if sb.status_blocking().mode ~= "bwrap" then
    require("xynotest.harness").skip("needs a working bwrap to build a bwrap plan")
  end
end

local function plan_of(dir, identity)
  return sb.plan(
    { "agent" },
    dir,
    tmp,
    { identity = identity, aux = { empty = "/aux/empty", claude_json = "/aux/cj" } }
  )
end

local function kept(plan, name)
  return vim.tbl_contains(plan.env_kept, name)
end

describe("identity", function()
  it("the project's remembered approvals apply to a launch that stands for it, and only to that one", function()
    need_bwrap()
    local worktree, other = H.tmpdir(), H.tmpdir()
    sb.approve(project, "env", "AA_XS_TEST_API_KEY", "project")
    H.eq(true, kept(plan_of(worktree, project), "AA_XS_TEST_API_KEY"))
    H.eq(false, kept(plan_of(worktree), "AA_XS_TEST_API_KEY"), "without identity it is another project")
    H.eq(false, kept(plan_of(other, H.tmpdir()), "AA_XS_TEST_API_KEY"))
    -- the launch itself (the plan wrap() builds) takes it too
    local argv, err, handle = sb.wrap({ "true" }, worktree, tmp, { identity = project })
    H.eq(nil, err)
    H.eq(true, argv ~= nil)
    H.eq(true, kept(handle.plan, "AA_XS_TEST_API_KEY"), "the launched plan keeps the variable")
    handle.release()
  end)

  it("an approval decided from the preview of such a launch is remembered for the project", function()
    need_bwrap()
    local worktree = H.tmpdir()
    vim.ui.select = function(items, opts, cb)
      if opts.prompt == "Exception to consider" then
        for _, c in ipairs(items) do
          if c.kind == "env" and c.value == "AA_XS_TEST_API_KEY" then
            return cb(c)
          end
        end
        return cb(nil)
      end
      cb(items[2], 2) -- approve for this project
    end
    local done = false
    ui.pick_exception(plan_of(worktree, project), worktree, function()
      done = true
    end, project)
    H.eq(true, done)
    H.eq(1, #sb.approvals(project))
    H.eq(0, #sb.approvals(worktree))
  end)

  it("preview = 'once' shows the first launch for the project, not every worktree of it", function()
    need_bwrap()
    run.has_ui = function()
      return true
    end
    sb.config.preview = "once"
    local shown = {}
    ui.show = function(opts)
      shown[#shown + 1] = opts
      opts.on_done(true, opts.build({}), {})
    end
    sb.confirm({ "true" }, H.tmpdir(), tmp, function() end, { identity = project })
    sb.confirm({ "true" }, H.tmpdir(), tmp, function() end, { identity = project })
    H.eq(1, #shown)
    H.eq(project, shown[1].identity, "the preview remembers its decisions under the project")
    -- the project itself shows its own preview (it allows the whole tree, the worktree launch did not)
    sb.confirm({ "true" }, project, tmp, function() end)
    H.eq(2, #shown)
  end)

  it("inside, the agent finds the project's trust answer and reads its memory, not its transcripts", function()
    need_bwrap()
    local uv = vim.uv
    vim.fn.mkdir(uv.os_homedir() .. "/.cache", "p")
    local home = uv.fs_realpath(assert(uv.fs_mkdtemp(uv.os_homedir() .. "/.cache/xyno-identity-spec-XXXXXX")))
    H._dirs[#H._dirs + 1] = home
    local function write(path, text)
      vim.fn.mkdir(vim.fs.dirname(path), "p")
      local f = assert(io.open(path, "wb"))
      f:write(text)
      f:close()
    end
    local main, worktree = home .. "/proj", home .. "/worktrees/one"
    vim.fn.mkdir(main, "p")
    vim.fn.mkdir(worktree, "p")
    local function slug(p)
      return (p:gsub("[^%w]", "-"))
    end
    write(home .. "/.claude/projects/" .. slug(main) .. "/memory/MEMORY.md", "PROJECT-MEMORY\n")
    write(home .. "/.claude/projects/" .. slug(main) .. "/old.jsonl", "OLD-TRANSCRIPT\n")
    write(
      home .. "/.claude.json",
      vim.json.encode({
        projects = {
          [main] = { hasTrustDialogAccepted = true },
          [home .. "/another"] = { hasTrustDialogAccepted = true },
        },
      })
    )
    local old = uv.os_getenv("HOME")
    uv.os_setenv("HOME", home)
    package.loaded["xyno_sandbox"] = nil
    local m = require("xyno_sandbox")
    uv.os_setenv("HOME", old)
    package.loaded["xyno_sandbox"] = sb
    uv.os_setenv("HOME", home)
    local sh = table.concat({
      "cat '" .. home .. "/.claude.json'",
      "echo",
      "cat '" .. home .. "/.claude/projects/" .. slug(main) .. "/memory/MEMORY.md'",
      "cat '" .. home .. "/.claude/projects/" .. slug(main) .. "/old.jsonl' || echo NO-TRANSCRIPT",
      "echo x > '" .. home .. "/.claude/projects/" .. slug(main) .. "/memory/MEMORY.md' || echo READ-ONLY",
    }, "; ")
    local argv, err, handle = m.wrap({ "sh", "-c", sh }, worktree, H.tmpdir(), { identity = main })
    uv.os_setenv("HOME", old)
    H.ok(argv, tostring(err))
    local r = vim.system(argv, { cwd = worktree, text = true }):wait(30000)
    handle.release()
    local out = r.stdout .. r.stderr
    H.match(out, "PROJECT-MEMORY", true)
    H.match(out, "NO-TRANSCRIPT", true)
    H.match(out, "READ-ONLY", true)
    local json = vim.json.decode((r.stdout:match("^[^\n]*")))
    H.eq(true, json.projects[main] and json.projects[main].hasTrustDialogAccepted)
    H.eq(nil, json.projects[home .. "/another"], "other projects are still dropped")
  end)
end)
