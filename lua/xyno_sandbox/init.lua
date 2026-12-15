-- Runs a command-line coding agent inside bubblewrap. The whole filesystem is
-- read-only except the project, a scratch dir, and the few paths the agent and
-- cargo must write.
-- Everything that would later run UNSANDBOXED (git hooks/config, agent
-- settings/hooks/plugins, direnv, editor task files, cargo config, the agent
-- binary) is read-only even inside the writable binds. Credential dirs/files
-- are hidden, credential env vars are stripped, pid/ipc/uts namespaces are
-- unshared, capabilities dropped, nested user namespaces disabled.
-- Network egress is default-deny: the sandbox gets a private network namespace and reaches the
-- internet only through a local filtering proxy that allows a short list of host names
-- (xyno_sandbox.net). If that cannot be set up the agent does not start; network = "open" is the
-- explicit opt-out.
--
-- Fails CLOSED. bubblewrap exists only on Linux, so without a working
-- backend (Windows, macOS, Linux without bwrap) wrap() refuses (nil, reason)
-- and the agent does not start. Two explicit booleans (0, "false", 1 do
-- not count) lead to an unsandboxed run:
--   setup({ sandbox = false })             deliberate OFF, even where bwrap works
--   setup({ allow_unsandboxed = true })    run anyway when NO backend exists
--                                          (never disables a working sandbox)
-- Linux+bwrap: sandboxed (only sandbox=false turns it off). No backend:
-- refused (sandbox=false or allow_unsandboxed=true: unsandboxed).
local plan_mod = require("xyno_sandbox.plan")
local store = require("xyno_sandbox.store")
local probe = require("xyno_sandbox.probe")
local guard = require("xyno_sandbox.guard")

local M = {}

--- The hosts allowed by default (the agent's API, crates.io); copy it to extend: allow_hosts =
--- vim.list_extend(vim.deepcopy(require("xyno_sandbox").default_hosts), { "github.com" })
M.default_hosts = vim.deepcopy(require("xyno_sandbox.net").DEFAULT_HOSTS)

--- Policy switches. `sandbox` and `allow_unsandboxed` are read at every status()/wrap() call;
--- only the booleans `false` / `true` count (0, "false", 1, "true" do not). Either may also be a
--- function returning the value, evaluated at every call.
M.config = {
  sandbox = true, -- false: deliberate opt-out, run unsandboxed even where bwrap works
  allow_unsandboxed = false, -- true: run unsandboxed when NO backend exists
  keymaps = false, -- false, or { status = "<lhs>", policy = "<lhs>" }
  commands = true,
  preview = "once", -- the policy preview before a launch: "always" | "once" (per project) | "never"
  strip_skip_permissions = false, -- true: remove --dangerously-skip-permissions from the command
  home = "allowlist", -- "allowlist": $HOME is empty except explicitly allowed paths | "denylist": all of $HOME readable except the hidden credential paths
  expert_exceptions = false, -- true: "env" exceptions for variables that decide which code runs (LD_PRELOAD, PATH, ...) may be approved
  claude_config = false, -- true: the agent also gets your Claude settings, CLAUDE.md, commands, agents, skills, rules and plugins (read-only, without secrets); what runs by itself only once approved in the preview
  network = "filtered", -- "filtered" (default-deny egress, allowlist) | "open" (no restriction, shown as OPEN)
  allow_hosts = nil, -- nil: the default list (xyno_sandbox.default_hosts); a list REPLACES it
  policy = {}, -- additive policy lists, see validate_opts()
  agent_cmd = nil, -- command shown by :XynoSandboxPolicy when nothing was launched yet
}

local home = vim.uv.os_homedir()
local pwd = vim.uv.os_get_passwd() -- uid is -1 or the call fails on Windows
local uid = pwd and pwd.uid or -1

-- ------------------------------------------------------------------ options

local POLICY_LISTS = {
  "readonly",
  "writable",
  "hidden",
  "guard_dirs",
  "guard_files",
  "home_allow",
  "keep_run",
  "secret_files",
  "secret_allow",
  "claude_share",
}
local PREVIEW = { always = true, once = true, never = true }

local function str_list(name, v, errs, check)
  if type(v) ~= "table" or vim.islist and not vim.islist(v) then
    errs[#errs + 1] = name .. " must be a list of strings"
    return
  end
  for i, e in ipairs(v) do
    if type(e) ~= "string" or e == "" then
      errs[#errs + 1] = ("%s[%d] must be a non-empty string"):format(name, i)
    elseif check then
      local why = check(e)
      if why then
        errs[#errs + 1] = ("%s[%d] %q: %s"):format(name, i, e, why)
      end
    end
  end
end

local function path_check(allow_relative, forbid_whole)
  return function(e)
    if e:find("..", 1, true) and (e:match("^%.%./") or e:match("/%.%./") or e:match("/%.%.$") or e == "..") then
      return "'..' is not allowed"
    end
    local abs = e:sub(1, 1) == "/" or e:sub(1, 2) == "~/"
    if not abs and not allow_relative then
      return "must be absolute or start with ~/"
    end
    if forbid_whole and (e == "/" or e == "~" or e == "~/" or plan_mod.normalize(e) == home) then
      return "would expose all of / or $HOME"
    end
  end
end

--- Check setup() options; returns a list of problems (empty when valid).
--- policy = {
---   readonly    = { "rel/or/abs", ... }  extra read-only locks (project-relative, absolute, or ~/)
---   writable    = { "/abs", "~/x" }      extra writable paths (never / or $HOME)
---   hidden      = { "/abs", "~/x" }      extra hidden paths (dir -> empty tmpfs, file -> empty)
---   guard_dirs  = { "rel" }              dirs masked read-only when absent
---   guard_files = { "rel" }              files bound read-only (empty) when absent
---   scrub       = { contains = {}, prefix = {}, exact = {} }  more env var names to strip
---   scan_depth  = 8                      how deep nested .git / members are looked for (1..32)
---   home_allow  = { "~/x" }              more $HOME paths shown read-only in home = "allowlist" mode
---   keep_run    = { "/run/x" }           paths under the masked /run bound back read-only (no sockets!)
---   git_write   = false                  true: "git write mode" - the agent can git add / git commit. The project's .git
---                                        directories stay writable except hooks/, config, info/ and config.worktree
---                                        (read-only as before); each is a mount point (cannot be renamed), commondir is pinned,
---                                        rebase/sequencer/remotes/branches/worktrees state is read-only (no rebase, am, worktree add).
---                                        It can still move refs and rewrite history. Shown in the preview.
---   project_secrets = true               hide .env, *.pem, ... in the project (false: do not)
---   secret_files = { "*.secret" }        more project file name globs to hide
---   secret_allow = { ".env.test" }       project file names (or project-relative paths) never hidden
---   claude_share = { "settings.json", "CLAUDE.md" }  names below ~/.claude shown read-only in the sandbox (allowlist view;
---                                        default none: the agent sees only its login and this project's transcripts)
---   content_scan = true                  look inside project files for known token formats (cloud/forge tokens,
---                                        private keys) and hide the files that contain one (false: do not)
---   tree_secrets = true                  hide secret NAMES (.ssh, .npmrc, credentials, secrets/ ...) inside the trees shown
---                                        whole from $HOME (a $PATH entry's parent, toolchains); false: do not
---   guard_new   = true                   refuse, during the run, to create .git, .envrc, .cargo ... anywhere in the
---                                        project (fsguard.lua: every naming system call goes through a supervisor);
---                                        false: only the end-of-run check moves them away
---   guard_reads = true                   check every open for reading in the sandbox against the hidden and locked paths
---                                        and the secret names (the same supervisor), so that a file a program outside
---                                        replaces during the run stays hidden; false: the mounts alone, which the kernel
---                                        drops when the file under them is replaced
---   symlinks    = "warn"                 "warn" (list them in the preview) | "refuse" (do not start when a
---                                        symlink leaves the project and its target is readable)
--- }
--- The lists only ADD to the built-in policy; nothing can be removed from it.
function M.validate_opts(opts)
  local errs = {}
  local known = {
    sandbox = true,
    allow_unsandboxed = true,
    keymaps = true,
    commands = true,
    preview = true,
    strip_skip_permissions = true,
    policy = true,
    agent_cmd = true,
    network = true,
    allow_hosts = true,
    home = true,
    expert_exceptions = true,
    claude_config = true,
  }
  for k in pairs(opts) do
    if not known[k] then
      errs[#errs + 1] = "unknown option " .. tostring(k)
    end
  end
  if opts.commands ~= nil and type(opts.commands) ~= "boolean" then
    errs[#errs + 1] = "commands must be a boolean"
  end
  if opts.preview ~= nil and not PREVIEW[opts.preview] then
    errs[#errs + 1] = 'preview must be "always", "once" or "never"'
  end
  if opts.network ~= nil and opts.network ~= "filtered" and opts.network ~= "open" then
    errs[#errs + 1] = 'network must be "filtered" or "open"'
  end
  if opts.home ~= nil and opts.home ~= "allowlist" and opts.home ~= "denylist" then
    errs[#errs + 1] = 'home must be "allowlist" or "denylist"'
  end
  if opts.expert_exceptions ~= nil and type(opts.expert_exceptions) ~= "boolean" then
    errs[#errs + 1] = "expert_exceptions must be a boolean"
  end
  if opts.claude_config ~= nil and type(opts.claude_config) ~= "boolean" then
    errs[#errs + 1] = "claude_config must be a boolean"
  end
  if opts.allow_hosts ~= nil then
    str_list("allow_hosts", opts.allow_hosts, errs, function(e)
      local _, why = require("xyno_sandbox.net").parse_entry(e)
      return why
    end)
  end
  if opts.strip_skip_permissions ~= nil and type(opts.strip_skip_permissions) ~= "boolean" then
    errs[#errs + 1] = "strip_skip_permissions must be a boolean"
  end
  if opts.agent_cmd ~= nil then
    str_list("agent_cmd", opts.agent_cmd, errs)
  end
  if opts.keymaps ~= nil and opts.keymaps ~= false and type(opts.keymaps) ~= "table" then
    errs[#errs + 1] = "keymaps must be false or a table"
  end
  local p = opts.policy
  if p ~= nil then
    if type(p) ~= "table" then
      errs[#errs + 1] = "policy must be a table"
    else
      local pknown = {
        scrub = true,
        scan_depth = true,
        git_write = true,
        project_secrets = true,
        symlinks = true,
        content_scan = true,
        tree_secrets = true,
        guard_new = true,
        guard_reads = true,
      }
      for _, k in ipairs(POLICY_LISTS) do
        pknown[k] = true
      end
      for k in pairs(p) do
        if not pknown[k] then
          errs[#errs + 1] = "unknown policy key " .. tostring(k)
        end
      end
      if p.readonly ~= nil then
        str_list("policy.readonly", p.readonly, errs, path_check(true, false))
      end
      if p.writable ~= nil then
        str_list("policy.writable", p.writable, errs, path_check(false, true))
      end
      if p.hidden ~= nil then
        str_list("policy.hidden", p.hidden, errs, path_check(false, true))
      end
      if p.guard_dirs ~= nil then
        str_list("policy.guard_dirs", p.guard_dirs, errs, path_check(true, true))
      end
      if p.guard_files ~= nil then
        str_list("policy.guard_files", p.guard_files, errs, path_check(true, true))
      end
      if p.home_allow ~= nil then
        str_list("policy.home_allow", p.home_allow, errs, path_check(false, true))
      end
      if p.keep_run ~= nil then
        str_list("policy.keep_run", p.keep_run, errs, function(e)
          local why = path_check(false, true)(e)
          if why then
            return why
          end
          if not (e:sub(1, 5) == "/run/" or e:sub(1, 9) == "/var/tmp/") then
            return "must be below /run or /var/tmp (the masked directories)"
          end
        end)
      end
      if p.claude_share ~= nil then
        str_list("policy.claude_share", p.claude_share, errs, function(e)
          if not plan_mod.claude_share_ok((e:gsub("^/+", ""))) then
            return "not shareable (the login is always shared; transcripts, history and sessions never are; no '..')"
          end
        end)
      end
      if p.secret_files ~= nil then
        str_list("policy.secret_files", p.secret_files, errs, function(e)
          if e:find("/", 1, true) then
            return "a file name glob, without a directory"
          end
        end)
      end
      if p.secret_allow ~= nil then
        str_list("policy.secret_allow", p.secret_allow, errs)
      end
      if p.git_write ~= nil and type(p.git_write) ~= "boolean" then
        errs[#errs + 1] = "policy.git_write must be a boolean"
      end
      if p.project_secrets ~= nil and type(p.project_secrets) ~= "boolean" then
        errs[#errs + 1] = "policy.project_secrets must be a boolean"
      end
      if p.tree_secrets ~= nil and type(p.tree_secrets) ~= "boolean" then
        errs[#errs + 1] = "policy.tree_secrets must be a boolean"
      end
      if p.content_scan ~= nil and type(p.content_scan) ~= "boolean" then
        errs[#errs + 1] = "policy.content_scan must be a boolean"
      end
      if p.guard_new ~= nil and type(p.guard_new) ~= "boolean" then
        errs[#errs + 1] = "policy.guard_new must be a boolean"
      end
      if p.guard_reads ~= nil and type(p.guard_reads) ~= "boolean" then
        errs[#errs + 1] = "policy.guard_reads must be a boolean"
      end
      if p.symlinks ~= nil and p.symlinks ~= "warn" and p.symlinks ~= "refuse" then
        errs[#errs + 1] = 'policy.symlinks must be "warn" or "refuse"'
      end
      if
        p.scan_depth ~= nil
        and not (
          type(p.scan_depth) == "number"
          and p.scan_depth >= 1
          and p.scan_depth <= 32
          and p.scan_depth == math.floor(p.scan_depth)
        )
      then
        errs[#errs + 1] = "policy.scan_depth must be an integer from 1 to 32"
      end
      if p.scrub ~= nil then
        if type(p.scrub) ~= "table" then
          errs[#errs + 1] = "policy.scrub must be a table"
        else
          for k in pairs(p.scrub) do
            if k ~= "contains" and k ~= "prefix" and k ~= "exact" then
              errs[#errs + 1] = "unknown policy.scrub key " .. tostring(k)
            end
          end
          for _, k in ipairs({ "contains", "prefix", "exact" }) do
            if p.scrub[k] ~= nil then
              str_list("policy.scrub." .. k, p.scrub[k], errs, function(e)
                if not e:match("^[%w_]+$") then
                  return "environment variable names use letters, digits and _"
                end
              end)
            end
          end
        end
      end
    end
  end
  return errs
end

--- A switch that may be a function (evaluated now).
local function flag(name)
  local v = M.config[name]
  if type(v) == "function" then
    local ok, r = pcall(v)
    if ok then
      v = r
    else
      v = nil
    end
  end
  return v
end

local function exists(p)
  return vim.uv.fs_stat(p) ~= nil
end

--- Names to `--unsetenv`, computed from the live environment (and policy.scrub).
--- @param env? table<string,string> defaults to vim.fn.environ()
--- @param file_login? boolean defaults to: ~/.claude/.credentials.json exists
--- @return string[]
function M.scrub_names(env, file_login)
  env = env or vim.fn.environ()
  if file_login == nil then
    file_login = exists(home .. "/.claude/.credentials.json")
  end
  return plan_mod.scrub_names(env, file_login, (M.config.policy or {}).scrub)
end

--- "open" only for the exact string "open" (a function returning it counts); anything else is
--- filtered, so a typo cannot open the network.
function M.net_mode()
  return flag("network") == "open" and "open" or "filtered"
end

local function cfg_view()
  return {
    network = M.net_mode(),
    allow_hosts = flag("allow_hosts"),
    policy = M.config.policy or {},
    strip_skip_permissions = M.config.strip_skip_permissions == true,
    home = flag("home") == "denylist" and "denylist" or "allowlist",
    expert_exceptions = flag("expert_exceptions") == true,
    claude_config = flag("claude_config") == true,
  }
end

--- Paths re-bound read-only on top of the writable binds.
--- @param project string
--- @return string[] ro, string[] masks  masks: absent dirs to cover with an empty read-only tmpfs
function M.readonly_paths(project)
  local p = plan_mod.build({
    project = project,
    tmp_dir = "/nonexistent",
    cwd = vim.uv.cwd(),
    env = {},
    home = home,
    uid = uid,
    config = cfg_view(),
    assume_claude_dir = false,
  })
  local ro, masks = {}, {}
  for _, r in ipairs(p.readonly) do
    ro[#ro + 1] = r.path
  end
  for _, m in ipairs(p.masks) do
    masks[#masks + 1] = m.path
  end
  return ro, masks
end

-- ------------------------------------------------------------------- status

--- How the agent would run here:
---   { mode = "bwrap", ready = "ok"|"pending" }
---   { mode = "unsandboxed", via = "sandbox=false"|"allow_unsandboxed", reason, hint? }
---   { mode = "refused", reason, hint? }
--- Never blocks: the user-namespace probe runs asynchronously (the first call starts it, `ready`
--- is "pending" until it finished). A failed probe counts as no backend (fail closed).
function M.status()
  probe.net = M.net_mode() == "filtered"
  if flag("sandbox") == false then
    return { mode = "unsandboxed", via = "sandbox=false", reason = "sandbox = false" }
  end
  local linux = vim.fn.has("linux") == 1
  local reason, hint
  if linux and vim.fn.executable("bwrap") == 1 then
    local c = probe.cached()
    if c and c.ok then
      return { mode = "bwrap", ready = "ok" }
    elseif not c then
      probe.run(function() end)
      return { mode = "bwrap", ready = "pending" }
    end
    reason, hint = c.reason, c.hint
  else
    reason = linux and "bwrap not found (install bubblewrap)"
      or ("no sandbox backend on " .. (vim.uv.os_uname().sysname or "this OS") .. ": bubblewrap exists only on Linux")
  end
  if flag("allow_unsandboxed") == true then
    return { mode = "unsandboxed", via = "allow_unsandboxed", reason = reason, hint = hint }
  end
  return { mode = "refused", reason = reason, hint = hint }
end

--- Like status(), but waits for the readiness probe (one short blocking run, cached).
function M.status_blocking()
  local st = M.status()
  if st.mode == "bwrap" and st.ready == "pending" then
    probe.run_sync()
    st = M.status()
  end
  return st
end

--- Probe now (async), then call cb(status). `force` re-runs a cached verdict.
function M.check(cb, force)
  probe.net = M.net_mode() == "filtered"
  if flag("sandbox") == false or vim.fn.has("linux") ~= 1 or vim.fn.executable("bwrap") ~= 1 then
    return cb(M.status())
  end
  probe.run(function()
    cb(M.status())
  end, force)
end

-- --------------------------------------------------------------------- plan

--- Where the proxy's socket directory of a launch goes: next to Neovim's other temporary files, unless
--- that is too deep for a unix socket (net.lua refuses a path over 100 bytes; a long $TMPDIR stopped every
--- agent with a filtered network). Then a name nobody can guess, directly in /tmp.
local function net_dir()
  local dir = vim.fn.tempname() .. ".net"
  if #(dir .. "/proxy.sock") <= 100 then
    return dir
  end
  local random = vim.uv.random(12):gsub(".", function(c)
    return ("%02x"):format(c:byte())
  end)
  return "/tmp/xyno-" .. random .. ".net"
end

-- Every plan gets its own names: what a launch creates (the empty file that hidden files are bound
-- to, the private copies, the socket directory) belongs to that launch and is removed with it.
local function aux_paths()
  return {
    empty = vim.fn.tempname() .. ".empty",
    claude_json = vim.fn.tempname() .. ".claude.json",
    claude_settings = vim.fn.tempname() .. ".claude-settings.json",
    net_dir = net_dir(),
    git_dir = vim.fn.tempname() .. ".git",
    -- without this machine's system call table there is nothing to supervise
    guard_dir = require("xyno_sandbox.fsguard").supported and (vim.fn.tempname() .. ".guard") or nil,
  }
end

--- The plan for running `cmd` here: the structured policy the launcher and the preview share.
--- @param cmd string[]
--- @param project string
--- @param tmp_dir string
--- @param opts? { exceptions?: table[], aux?: table, cwd?: string, env?: table<string,string> }  exceptions:
---   extra approvals (this launch only); env: variables set or overridden on top of Neovim's own
---   environment (a false value removes one)
--- @return table? plan, string? reason  (a refused status gives nil, reason)
function M.plan(cmd, project, tmp_dir, opts)
  opts = opts or {}
  local st = M.status()
  if st.mode == "refused" then
    return nil, st.reason
  elseif st.mode == "unsandboxed" then
    return {
      version = 1,
      mode = "unsandboxed",
      via = st.via,
      reason = st.reason,
      project = project,
      tmp_dir = tmp_dir,
      agent = { cmd = cmd, skip_permissions = plan_mod.skip_flag(cmd) ~= nil, flag = plan_mod.skip_flag(cmd) },
      exceptions = {},
      rejected = {},
      notes = {},
      writable = {},
      hidden = {},
      readonly = {},
      masks = {},
      guard_files = {},
      env_strip = {},
      env_kept = {},
      git_locked = {},
      network = "open",
    }
  end
  -- what was approved for the project, and for the one it stands for (opts.identity)
  local excs = {}
  local keys = { project }
  if opts.identity and opts.identity ~= project then
    keys[2] = opts.identity
  end
  for _, key in ipairs(keys) do
    for _, a in ipairs(store.approvals(key)) do
      excs[#excs + 1] = { kind = a.kind, value = a.value, scope = "project", id = a.id }
    end
  end
  for _, e in ipairs(opts.exceptions or {}) do
    excs[#excs + 1] = e
  end
  local env = vim.fn.environ()
  for k, v in pairs(opts.env or {}) do
    env[k] = v or nil
  end
  return plan_mod.build({
    cmd = cmd,
    project = project,
    tmp_dir = tmp_dir,
    cwd = opts.cwd or vim.uv.cwd(),
    env = env,
    bwrap = probe.bwrap_path(),
    env_bin = (vim.fn.exepath("env") ~= "" and vim.fn.fnamemodify(vim.fn.exepath("env"), ":p") or nil),
    home = home,
    passwd_home = pwd and pwd.homedir,
    uid = uid,
    config = cfg_view(),
    aux = opts.aux or aux_paths(),
    exceptions = excs,
    nvim = vim.v.progpath,
    state_dir = store.dir(),
    now = os.time(),
    supervisor_supported = require("xyno_sandbox.fsguard").supported,
    bridge = opts.bridge,
    identity = opts.identity,
  })
end

-- The process that keeps a sandbox from outliving its launcher and this Neovim (see its head). It runs
-- OUTSIDE the sandbox, and the file it comes from may be in a project an agent can write (the plugin's
-- own checkout): it is read once, when the plugin is loaded, and what runs is that text, from a memory
-- file of this Neovim that nothing can change.
local function source(name)
  local dir = vim.fn.fnamemodify(debug.getinfo(1, "S").source:sub(2), ":p:h")
  local f = io.open(dir .. "/" .. name, "rb")
  local text = f and f:read("*a")
  if f then
    f:close()
  end
  return text
end
local GUARD_SOURCE = source("fsguard.lua") -- (also what is copied into a sandbox)
local LIFELINE_SOURCE = (function()
  local text = source("lifeline.lua")
  -- the supervisor's code (with its rules and the git config sanitizer) travels with the lifeline's, in
  -- the same sealed memory file
  local parts = {}
  for _, m in ipairs({ { "XYNO_RULES", "rules.lua" }, { "XYNO_SANITIZE", "sanitize.lua" } }) do
    local code = source(m[2])
    parts[#parts + 1] = code and (m[1] .. " = (function() " .. code .. "\nend)()\n")
  end
  return text
    and GUARD_SOURCE
    and #parts == 2
    and (table.concat(parts) .. "XYNO_FSGUARD = (function() " .. GUARD_SOURCE .. "\nend)()\n" .. text)
end)()

local sealed_files = {} -- content hash -> /proc/<this Neovim>/fd/<n>
--- The path of a sealed memory file that holds `text` (made at the first use). nil, why.
local function sealed(text)
  local key = vim.fn.sha256(text)
  if sealed_files[key] then
    return sealed_files[key]
  end
  local ffi = require("ffi")
  -- (under names of our own: another plugin may have declared these already)
  pcall(
    ffi.cdef,
    [[
    int xyno_memfd_create(const char *name, unsigned int flags) __asm__("memfd_create");
    int xyno_fcntl(int fd, int cmd, ...) __asm__("fcntl");
    long xyno_write(int fd, const char *buf, size_t n) __asm__("write");
    int xyno_close(int fd) __asm__("close");
  ]]
  )
  local C = ffi.C
  local fd = C.xyno_memfd_create("xyno-lifeline", 3) -- MFD_CLOEXEC | MFD_ALLOW_SEALING
  if fd < 0 then
    return nil, "memfd_create failed (errno " .. ffi.errno() .. ")"
  end
  local at = 0
  while at < #text do
    local rest = text:sub(at + 1)
    local n = tonumber(C.xyno_write(fd, rest, #rest))
    if n <= 0 then
      C.xyno_close(fd)
      return nil, "the memory file of the lifeline could not be written"
    end
    at = at + n
  end
  -- F_ADD_SEALS: no more seals, no shrinking, growing or writing
  if C.xyno_fcntl(fd, 1033, ffi.new("int", 15)) ~= 0 then
    C.xyno_close(fd)
    return nil, "the memory file of the lifeline could not be sealed"
  end
  sealed_files[key] = ("/proc/%d/fd/%d"):format(vim.uv.os_getpid(), fd)
  return sealed_files[key]
end

--- The path of the sealed memory file that holds the lifeline. nil, why.
local function lifeline_path()
  if not LIFELINE_SOURCE then
    return nil, "lifeline.lua could not be read when the plugin was loaded"
  end
  return sealed(LIFELINE_SOURCE)
end

local owner_start -- this Neovim's start time: with the pid, it names this process and no later one
local function owner()
  if not owner_start then
    local f = io.open("/proc/self/stat", "rb")
    local rest = f and f:read("*a"):match("^.*%) (.*)$")
    if f then
      f:close()
    end
    owner_start = rest and vim.split(rest, " ", { plain = true })[20]
  end
  return tostring(vim.uv.os_getpid()), owner_start or "0"
end

-- What the lifeline's Neovim runs with --cmd, before the rest of its start-up (`-l /dev/null` after it
-- makes the following words the script's arguments). The text is taken from the owning Neovim's memory
-- file, and used only if that Neovim is still there once it was read: a reused pid cannot then have
-- answered for it.
local LOADER = table.concat({
  -- (what is opened here is closed here: a descriptor left open would reach the agent)
  'local function read(p) local f = io.open(p, "rb"); if not f then return nil end',
  'local t = f:read("*a"); f:close(); return t end',
  'local text = read("%s"); local now = (read("/proc/" .. arg[1] .. "/stat") or ""):match("^.*%%) (.*)$")',
  "if not (text and now and vim.split(now, ' ')[20] == arg[2]) then",
  'io.stderr:write("xyno-sandbox: the Neovim that built this sandbox is gone, nothing was started\\n")',
  "os.exit(125) end",
  'local _, why = pcall(function() return assert(load(text, "@lifeline.lua"))() end)',
  'io.stderr:write("xyno-sandbox: lifeline.lua: " .. tostring(why) .. "\\n"); os.exit(125)',
}, " ")

-- The job is a few lines of perl, with the lifeline below it. Neovim, which runs the lifeline,
-- installs signal handlers of its own while it starts and acts on them before the first line of any
-- script: a job signalled right then ended with status 1. perl has the default actions until this
-- blocks the signals (one that comes before ends the job by itself, and nothing was started yet), and
-- from then on none can be lost: it is read only inside sigsuspend. It passes a stop on (as TERM),
-- waits for the lifeline to have taken the sandbox down and ends as the lifeline did, or by the signal
-- it got. A shell cannot do this: bash ignores SIGQUIT until a trap names it, and a TERM sent to its
-- not-yet-exec'd child is swallowed. -t ignores PERL5LIB and PERL5OPT (they could name a directory an
-- agent writes), -X silences the taint warnings it adds. "@ARGV" is the lifeline's command; its
-- argument "@xyno-front-pid@" is replaced by this process's pid.
M.FRONT_PERL = [[use POSIX ();
my @stop = (POSIX::SIGHUP(), POSIX::SIGINT(), POSIX::SIGQUIT(), POSIX::SIGTERM());
my $held = POSIX::SigSet->new(@stop, POSIX::SIGCHLD());
my $none = POSIX::SigSet->new();
POSIX::sigprocmask(POSIX::SIG_BLOCK(), $held) or exit 125;
my $got;
for my $n (@stop, POSIX::SIGCHLD()) {
  my $action = POSIX::SigAction->new(sub { $got = $n if !$got && $n != POSIX::SIGCHLD() }, $none, 0);
  $action->safe(1);
  POSIX::sigaction($n, $action) or exit 125;
}
for (@ARGV) { if ($_ eq "\@xyno-front-pid\@") { $_ = $$; last } }
my $pid = fork();
exit 125 unless defined $pid;
if (!$pid) {
  POSIX::sigaction($_, POSIX::SigAction->new("DEFAULT", $none, 0)) for @stop, POSIX::SIGCHLD();
  POSIX::sigprocmask(POSIX::SIG_SETMASK(), $none);
  exec { $ARGV[0] } @ARGV;
  exit 127;
}
my $told;
until (waitpid($pid, POSIX::WNOHANG()) == $pid) {
  if ($got && !$told) { kill "TERM", $pid; $told = 1 }
  POSIX::sigsuspend($none);
}
my $status = $?;
my $by = $got || ($status & 127);
if ($by) {
  POSIX::sigaction($by, POSIX::SigAction->new("DEFAULT", $none, 0));
  POSIX::sigprocmask(POSIX::SIG_SETMASK(), $none);
  kill $by, $$;
  exit 128 + $by;
}
exit $status >> 8;]]

-- perl from the directories a sandboxed agent can never write, not whatever $PATH names first.
-- (A field so that a spec can take it away.) Without one the job is the lifeline itself, as before:
-- a signal that Neovim acts on before the script then ends it with status 1, nothing started.
M.front_perl = vim.iter({ "/usr/bin/perl", "/bin/perl", "/run/current-system/sw/bin/perl" }):find(function(p)
  return vim.fn.executable(p) == 1
end)

--- The command line of a plan: `env -i` with the passed variables, then the job's front, the lifeline
--- and bwrap. The lifeline ties the sandbox to whoever runs the command AND to this Neovim; the same
--- plan gives the same list within one Neovim.
function M.argv(plan)
  local a = plan_mod.argv(plan, true)
  local at = 3 + #plan.env_pass -- env, -i, the variables; here bwrap starts
  local pid, start = owner()
  local keep = M.front_perl and { M.front_perl, "-t", "-X", "-e", M.FRONT_PERL, "--" } or {}
  vim.list_extend(keep, { vim.v.progpath, "-u", "NONE", "-i", "NONE", "--headless" })
  vim.list_extend(keep, { "--cmd", "lua " .. LOADER:format(assert(lifeline_path())) })
  -- what the supervisor guards. The rules by path can be long (too long for an argument): they are in a
  -- memory file nothing can change.
  local guard = "-"
  local s = plan.supervisor
  if s then
    guard = vim.json.encode({
      project = plan.project,
      names = s.names and plan_mod.GUARDED_NAMES or nil,
      rules_file = s.rules and assert(sealed(vim.json.encode(s.rules))) or nil,
      empty_file = s.empty_file,
      empty_dir = s.empty_dir,
    })
  end
  vim.list_extend(keep, { "-l", "/dev/null", pid, start, "@xyno-front-pid@", guard, "--" })
  for i, v in ipairs(keep) do
    table.insert(a, at + i - 1, v)
  end
  return a
end

--- The plan of `project` without any exception: what an exception would be measured against (is
--- the path hidden at all, does a later read-only mount cover it).
function M.baseline(project)
  return plan_mod.build({
    project = project,
    tmp_dir = "/nonexistent-xyno-baseline",
    cwd = project,
    env = vim.fn.environ(),
    home = home,
    uid = uid,
    passwd_home = pwd and pwd.homedir,
    config = cfg_view(),
    cmd = { "agent" },
    assume_claude_dir = false,
    state_dir = store.dir(),
  })
end

--- Validation context of exception decisions (see xyno_sandbox.exceptions).
function M.exception_context(project, kind)
  return {
    home = home,
    state_dir = store.dir(),
    probes = plan_mod.real_probes(),
    baseline = (kind == "unhide" or kind == "writable") and M.baseline(project) or nil,
    expert = cfg_view().expert_exceptions,
    scrub = (M.config.policy or {}).scrub,
    file_login = exists(home .. "/.claude/.credentials.json"),
  }
end

-- ---------------------------------------------------------------- exceptions

--- Record the operator's decision on one exception (see xyno_sandbox.exceptions). Returns the
--- exception to pass as `opts.exceptions` for a "once" approval, or nil when refused.
function M.approve(project, kind, value, scope)
  return require("xyno_sandbox.exceptions").decide(project, "approved", { kind = kind, value = value }, scope)
end

function M.refuse(project, kind, value)
  return require("xyno_sandbox.exceptions").decide(project, "refused", { kind = kind, value = value })
end

--- Remembered approvals of `project`, or of every project when nil.
function M.approvals(project)
  return require("xyno_sandbox.exceptions").list(project)
end

function M.revoke(project, id)
  return require("xyno_sandbox.exceptions").revoke(project, id)
end

-- ------------------------------------------------------------------- handles

local live = {} -- id -> handle
local next_id = 0

--- Number of sandboxes started through wrap() that were not released yet.
function M.running()
  local n = 0
  for _ in pairs(live) do
    n = n + 1
  end
  return n
end

local function is_empty_leftover(path, kind)
  local st = vim.uv.fs_lstat(path)
  if not st then
    return false
  end
  if kind == "dir" then
    return st.type == "directory" and #vim.fn.readdir(path) == 0
  end
  -- bwrap creates the mount point as an empty read-only (0444) file
  return st.type == "file" and st.size == 0 and bit.band(st.mode, tonumber("222", 8)) == 0
end

--- When the run ends (and no other sandbox of the project is running): compare the project tree with
--- the launch snapshot. A NEW name that acts outside the sandbox is quarantined and removed, the
--- project is marked dirty; edited build/CI files are summarised.
local function sweep(h)
  if not h.snapshot then
    return
  end
  local ok, err = pcall(function()
    local res = guard.compare(h.snapshot, guard.snapshot(h.plan.project))
    h.planted, h.modified, h.review, h.moved, h.incomplete, h.tampered =
      res.planted, res.modified, res.review, res.moved, res.incomplete, res.tampered
    -- the empty placeholders bwrap mounted over an absent name stay behind when the directory holding them was RENAMED
    -- (mv sub sub_old): an empty read-only file or an empty directory, not something the agent created
    -- git write mode: a new top-level name in a git directory that git itself never writes
    if h.plan.git_audit and #h.plan.git_audit > 0 then
      for _, p in ipairs(guard.git_audit(h.git_before, h.plan.git_audit)) do
        res.planted[#res.planted + 1] = p
      end
    end
    local planted = {}
    for _, p in ipairs(res.planted) do
      local st = vim.uv.fs_lstat(p)
      -- (an empty leftover that cannot be removed, a parent made 555, is handled like a planted name: the quarantine opens
      -- the parent up)
      if st and st.type == "directory" and is_empty_leftover(p, "dir") and vim.uv.fs_rmdir(p) then
        -- removed
      elseif st and st.type == "file" and is_empty_leftover(p, "file") and vim.uv.fs_unlink(p) then
        -- removed
      else
        planted[#planted + 1] = p
      end
    end
    res.planted, h.planted = planted, planted
    local q, failed = nil, {}
    if #res.planted > 0 then
      q = guard.quarantine(h.plan.project, res.planted)
      for _, m in ipairs(q.moved) do
        if not m.ok then
          failed[#failed + 1] = m.path
        end
      end
      h.quarantine = q.dir
    end
    if #res.planted > 0 or #res.incomplete > 0 or #res.tampered > 0 then
      guard.mark_dirty(h.plan.project, {
        planted = res.planted,
        quarantine = q and q.dir,
        failed = failed,
        modified = res.modified,
        tampered = res.tampered,
        incomplete = res.incomplete,
      })
    end
    if #res.planted > 0 then
      local shown = vim.list_slice(res.planted, 1, 5)
      vim.notify(
        (
          "xyno-sandbox: the agent created %d file%s that act%s outside the sandbox: %s%s. %s moved to %s and removed from the project;"
          .. " the next launch for this project is refused until you review them (:XynoSandboxReview, then :XynoSandboxReview clear).%s"
        ):format(
          #res.planted,
          #res.planted == 1 and "" or "s",
          #res.planted == 1 and "s" or "",
          table.concat(shown, ", "),
          #res.planted > 5 and ", ..." or "",
          #res.planted == 1 and "It was" or "They were",
          q.dir,
          #failed > 0 and (" COULD NOT REMOVE: " .. table.concat(failed, ", ")) or ""
        ),
        vim.log.levels.ERROR
      )
    end
    if #res.incomplete > 0 then
      vim.notify(
        (
          "xyno-sandbox: the end-of-run check of the project tree could NOT be completed (%s), so a file that acts outside the sandbox"
          .. " (.envrc, .cargo/config.toml...) may have been created where it did not look. The next launch for this project is refused until you"
          .. " looked (:XynoSandboxReview, then :XynoSandboxReview clear)."
        ):format(table.concat(res.incomplete, "; ")),
        vim.log.levels.ERROR
      )
    end
    if #res.partial > 0 then
      vim.notify(
        ("xyno-sandbox: the check of the project tree was already partial at launch (%s): names planted beyond that are not compared"):format(
          table.concat(res.partial, "; ")
        ),
        vim.log.levels.INFO
      )
    end
    if res.info and #res.info > 0 then
      vim.notify("xyno-sandbox: " .. table.concat(res.info, "; "), vim.log.levels.INFO)
    end
    local lines, loud = guard.report(res)
    for i, line in ipairs(lines) do
      vim.notify("xyno-sandbox: " .. line, loud[i] and vim.log.levels.ERROR or vim.log.levels.WARN)
    end
  end)
  if not ok then
    vim.notify("xyno-sandbox: the end-of-run check of the project tree failed: " .. tostring(err), vim.log.levels.WARN)
  end
end

--- The folder-trust answers of the run, from the agent's private copy of its config, kept in this
--- plugin's own state (never written to the real ~/.claude.json: an agent writes the copy, and trust there
--- would let a project's hooks run OUTSIDE the sandbox).
local function keep_trust(plan)
  local c = plan.claude_json
  local f = c and io.open(c.copy, "rb")
  if not f then
    return
  end
  local ok, data = pcall(vim.json.decode, f:read("*a"))
  f:close()
  local projects = ok and type(data) == "table" and type(data.projects) == "table" and data.projects
  if not projects then
    return
  end
  local agent_config = require("xyno_sandbox.agent_config")
  local function answered(dir)
    return agent_config.trust_of(projects[vim.uv.fs_realpath(dir) or dir]) or agent_config.trust_of(projects[dir])
  end
  -- a worktree's answers are the project's (claude records them under either of the two)
  local owner = c.identity or plan.project
  local found = answered(plan.project)
  if c.identity then
    found = vim.tbl_extend("force", answered(c.identity) or {}, found or {})
    found = next(found) and found or nil
  end
  if found and store.set_trust(owner, found) then
    store.log({
      project = owner,
      kind = "trust",
      value = table.concat(vim.fn.sort(vim.tbl_keys(found)), ","),
      decision = "recorded",
      scope = "project",
    })
  end
end

local function release(h)
  if h.released then
    return
  end
  h.released = true
  pcall(keep_trust, h.plan)
  live[h.id] = nil
  if h.proxy then
    pcall(h.proxy.close)
  end
  if h.bridge then
    pcall(h.bridge.close)
  end
  if h.net_dir then
    vim.fn.delete(h.net_dir, "rf")
  end
  for _, f in ipairs(h.temp) do
    if vim.uv.fs_stat(f) and vim.uv.fs_stat(f).type == "directory" then
      vim.fn.delete(f, "rf")
    else
      vim.uv.fs_unlink(f)
    end
  end
  local others = false
  pcall(function()
    others = store.live_others(h.plan.project, h.reg)
  end)
  pcall(store.live_remove, h.reg)
  if others then
    return -- another sandbox of this project still mounts the placeholders: removing them would unmount
  end
  local items = {}
  for _, m in ipairs(h.plan.masks) do
    if m.cleanup then
      items[#items + 1] = { m.path, "dir" }
    end
  end
  for _, g in ipairs(h.plan.guard_files) do
    if g.cleanup then
      items[#items + 1] = { g.path, "file" }
    end
  end
  for _, g in ipairs(h.plan.git_pins or {}) do
    items[#items + 1] = { g.src, "file" } -- the empty mount point bwrap made for the pinned commondir
  end
  table.sort(items, function(a, b)
    return #a[1] > #b[1] -- children first
  end)
  for _, it in ipairs(items) do
    if is_empty_leftover(it[1], it[2]) then
      if it[2] == "dir" then
        vim.uv.fs_rmdir(it[1])
      else
        vim.uv.fs_unlink(it[1])
      end
    end
  end
  sweep(h)
end

--- Remove the empty placeholders that a sandbox of a Neovim that has since died left in a project
--- (it could not release them), unless another live sandbox of that project still mounts them.
--- Only empty files and empty directories recorded by wrap() are touched. Returns how many.
function M.reap_orphans()
  local n = 0
  local list = store.live_orphans()
  table.sort(list, function(a, b)
    return #a[1] > #b[1]
  end)
  for _, it in ipairs(list) do
    if it[2] == "temp" then
      -- only what wrap() itself creates: <nvim tmpdir>/<n>.claude.json | .net | .git, never a symlink
      local st = vim.uv.fs_lstat(it[1])
      local name = vim.fs.basename(it[1])
      if
        st
        and st.type ~= "link"
        and (
          name:match("%.claude%.json$")
          or name:match("%.net$")
          or name:match("%.git$")
          or name:match("%.guard$")
          or (name:match("%.empty$") and st.size == 0)
        )
      then
        n = n + (vim.fn.delete(it[1], "rf") == 0 and 1 or 0)
      end
    elseif is_empty_leftover(it[1], it[2]) and not store.live_others(it[3], nil) then
      if it[2] == "dir" then
        n = n + (vim.uv.fs_rmdir(it[1]) and 1 or 0)
      else
        n = n + (vim.uv.fs_unlink(it[1]) and 1 or 0)
      end
    end
  end
  return n
end

--- The review mark of a project (see xyno_sandbox.guard): nil, or the record of the run that planted files.
function M.dirty(project)
  return guard.dirty(project)
end

--- Clear the review mark so that the next launch is allowed again.
function M.clear_dirty(project)
  return guard.clear_dirty(project)
end

--- Release every live sandbox (temp files, empty leftovers). Runs at VimLeavePre.
function M.cleanup()
  local all = {}
  for _, h in pairs(live) do
    all[#all + 1] = h
  end
  for _, h in ipairs(all) do
    h.release()
  end
end

local function stale(plan)
  for _, m in ipairs(plan.masks) do
    if m.cleanup and exists(m.path) then
      return true
    end
  end
  for _, g in ipairs(plan.guard_files) do
    if exists(g.path) then
      return true
    end
  end
  for _, g in ipairs(plan.git_pins or {}) do
    if exists(g.src) then
      return true
    end
  end
  return false
end

--- The agent's user config without the other projects: ~/.claude.json keeps a record per project
--- directory (trusted-folder state, MCP servers with their arguments, recent prompts). The copy the
--- sandbox gets holds the current project's entry only. A file that does not parse is not shared at
--- all (the agent then starts from a fresh config). The copy is private (0600).
--- @return boolean
function M.write_scrubbed_claude_json(src, dest, project, identity, approved)
  local f = io.open(src, "rb")
  local raw = f and f:read("*a")
  if f then
    f:close()
  end
  local trust = store.trust(identity or project)
  -- no config yet, and something to give the agent all the same
  local ok, data = pcall(vim.json.decode, raw or ((approved or trust) and "{}" or ""))
  if not ok or type(data) ~= "table" or vim.islist(data) and #data > 0 then
    return false -- (a list, a number, null: not a config; the agent starts from a fresh one)
  end
  local agent_config = require("xyno_sandbox.agent_config")
  local mcp = approved
    and function(servers)
      return agent_config.servers(servers, approved, function(name, value)
        return #plan_mod.scrub_names({ [name] = value }, false, (M.config.policy or {}).scrub) > 0
          or #require("xyno_sandbox.scan").text(value) > 0
      end)
    end
  -- the record of the project the directory stands for too: its trust answer holds for its worktrees
  local keys = { project, vim.uv.fs_realpath(project) }
  if identity then
    keys[#keys + 1], keys[#keys + 2] = identity, vim.uv.fs_realpath(identity)
  end
  data = require("xyno_sandbox.sanitize").claude_json(data, keys, mcp)
  -- what was answered in an earlier sandbox run of this project (folder trust); in a worktree, under
  -- both spellings: claude keys its record by the repository's main directory
  if trust then
    if type(data.projects) ~= "table" or next(data.projects) == nil then
      data.projects = {}
    end
    local targets = { vim.uv.fs_realpath(project) or project }
    if identity then
      targets[#targets + 1] = vim.uv.fs_realpath(identity) or identity
    end
    for _, key in ipairs(targets) do
      local entry = type(data.projects[key]) == "table" and data.projects[key] or {}
      for k, v in pairs(trust) do
        if entry[k] == nil or entry[k] == false or (type(entry[k]) == "table" and next(entry[k]) == nil) then
          entry[k] = vim.deepcopy(v)
        end
      end
      data.projects[key] = entry
    end
  end
  local out = assert(vim.uv.fs_open(dest, "w", tonumber("600", 8)))
  vim.uv.fs_write(out, vim.json.encode(data))
  vim.uv.fs_close(out)
  vim.uv.fs_chmod(dest, tonumber("600", 8))
  return true
end

local function prepare(plan)
  for _, d in ipairs(plan.needs.mkdir) do
    vim.fn.mkdir(d, "p")
  end
  local temp = {}
  if plan.empty_file and not exists(plan.empty_file) then
    vim.fn.writefile({}, plan.empty_file)
    temp[#temp + 1] = plan.empty_file
  end
  if plan.claude_json then
    -- a private COPY: it works, but nothing the sandbox writes reaches the real file
    local c = plan.claude_json
    local ok = M.write_scrubbed_claude_json(c.src, c.copy, c.project, c.identity, c.approved)
    if ok then
      temp[#temp + 1] = c.copy
    else
      plan.claude_json = nil
    end
  end
  local settings = plan.claude and plan.claude.config and plan.claude.config.settings
  if settings then
    local out = assert(vim.uv.fs_open(settings.copy, "w", tonumber("600", 8)))
    vim.uv.fs_write(out, vim.json.encode(settings.data))
    vim.uv.fs_close(out)
    temp[#temp + 1] = settings.copy
  end
  if plan.needs.git_dir then
    vim.fn.mkdir(plan.needs.git_dir, "p", tonumber("700", 8))
    temp[#temp + 1] = plan.needs.git_dir
    for _, g in ipairs(plan.needs.git_configs) do
      local f = io.open(g.src, "rb")
      local text = f and f:read("*a")
      if f then
        f:close()
      end
      -- an unreadable config becomes an empty one: never the original
      local clean = text and require("xyno_sandbox.sanitize").git_config(text)
        or "# xyno-sandbox: this git config could not be read\n"
      local out = assert(io.open(g.copy, "wb"))
      out:write(clean)
      out:close()
      vim.uv.fs_chmod(g.copy, tonumber("600", 8))
    end
  end
  if plan.supervisor then
    local s = plan.supervisor
    vim.fn.mkdir(s.dir, "p", tonumber("700", 8))
    temp[#temp + 1] = s.dir
    local out = assert(io.open(s.script, "wb"))
    out:write(GUARD_SOURCE)
    out:close()
    -- what a secret or locked path shows once its mount is gone
    vim.fn.writefile({}, s.empty_file)
    vim.fn.mkdir(s.empty_dir, "p", tonumber("700", 8))
  end
  for _, g in ipairs(plan.needs.git_pins or {}) do
    local out = assert(io.open(g.copy, "wb"))
    out:write(g.text)
    out:close()
    vim.uv.fs_chmod(g.copy, tonumber("600", 8))
  end
  return temp
end

local relay_source

--- Start the filtering proxy of a filtered plan: the socket directory (0700, read-only inside the
--- sandbox), the relay script next to it, the listener. Returns the handle fields or nil, reason.
--- Nothing is left behind on failure.
local function start_net(plan, project)
  local n = plan.net
  local function fail(why)
    pcall(vim.fn.delete, n.dir, "rf")
    return nil,
      "network egress cannot be enforced ("
        .. why
        .. "); the agent is not started. "
        .. 'Set network = "open" in setup() to run it with an open network.'
  end
  if vim.fn.executable(n.nvim) ~= 1 then
    return fail(n.nvim .. " is not executable, the in-sandbox relay needs it")
  end
  vim.fn.delete(n.dir, "rf")
  if vim.fn.mkdir(n.dir, "p", tonumber("700", 8)) ~= 1 then
    return fail("cannot create " .. n.dir)
  end
  if not relay_source then
    local src = debug.getinfo(1, "S").source:sub(2):gsub("init%.lua$", "relay.lua")
    local f = io.open(src, "rb")
    relay_source = f and f:read("*a")
    if f then
      f:close()
    end
  end
  if not relay_source then
    return fail("relay.lua not found")
  end
  local f = io.open(n.relay, "wb")
  if not f then
    return fail("cannot write " .. n.relay)
  end
  f:write(relay_source)
  f:close()
  local hosts = {}
  for _, h in ipairs(n.hosts) do
    hosts[#hosts + 1] = h.host
  end
  local warned = {}
  local ok, proxy, err = pcall(require("xyno_sandbox.net").start, {
    sock = n.sock,
    hosts = hosts,
    on_decision = function(d)
      if d.allowed or warned[d.host] then
        return
      end
      warned[d.host] = true
      vim.schedule(function()
        pcall(store.log, {
          project = project,
          kind = "host",
          value = d.host .. ":" .. tostring(d.port),
          decision = "blocked",
          scope = "launch",
          reason = d.reason,
        })
        vim.notify(
          ("xyno-sandbox: blocked network access to %s:%s (%s). Allow it with e in :XynoSandboxPolicy."):format(
            d.host,
            tostring(d.port),
            d.reason
          ),
          vim.log.levels.WARN
        )
      end)
    end,
  })
  if not ok then
    return fail(tostring(proxy))
  end
  if not proxy then
    return fail(tostring(err))
  end
  local bridge
  if n.bridge then
    local why
    bridge, why = require("xyno_sandbox.net").forward(n.bridge.sock, n.bridge.port)
    local list = bridge and io.open(n.dir .. "/bridges", "wb")
    if not list then
      proxy.close()
      if bridge then
        bridge.close()
      end
      return fail("the IDE bridge could not be set up: " .. tostring(why or "cannot write its port list"))
    end
    list:write(("%d\t%s\n"):format(n.bridge.port, n.bridge.sock))
    list:close()
  end
  return { proxy = proxy, net_dir = n.dir, bridge = bridge }
end

--- @param cmd string[] command to wrap
--- @param project string project root (writable)
--- @param tmp_dir string scratch dir of the agent (writable)
--- @param opts? { plan?: table, exceptions?: table[], env?: table, cwd?: string, bridge?: table }
---   plan: a plan from M.plan() (the one the operator saw; rebuilt when the files it assumed absent
---   appeared meanwhile); bridge: { port, lock? } of an IDE server of this editor (plan.validate_bridge)
--- @return string[]? wrapped command (the same table when explicitly unsandboxed); nil when refused
--- @return string? reason
--- @return table? handle  { plan, release() }: call release() when the process ended (removes the
---   private copy of the agent config and the empty placeholders the guards left in the project)
function M.wrap(cmd, project, tmp_dir, opts)
  assert(type(tmp_dir) == "string" and tmp_dir ~= "", "xyno_sandbox.wrap: tmp_dir is required")
  opts = opts or {}
  pcall(M.reap_orphans)
  local st = M.status_blocking()
  if st.mode == "refused" then
    return nil, st.reason .. (st.hint and (" (" .. st.hint .. ")") or "")
  elseif st.mode == "unsandboxed" then
    return cmd
  end
  local dirty = guard.dirty(project)
  if dirty then
    return nil, guard.dirty_reason(dirty)
  end
  local plan = opts.plan
  local excs = opts.exceptions
  if plan and (plan.mode ~= "bwrap" or plan.project ~= project or stale(plan)) then
    -- keep what the operator approved for this launch when the plan has to be rebuilt
    excs = vim.list_extend(
      vim.deepcopy(excs or {}),
      vim.tbl_filter(function(e)
        return e.scope == "once"
      end, plan.exceptions or {})
    )
    plan = nil
  end
  plan = plan
    or M.plan(
      cmd,
      project,
      tmp_dir,
      { exceptions = excs, env = opts.env, cwd = opts.cwd, bridge = opts.bridge, identity = opts.identity }
    )
  if plan.blocked then
    return nil, plan.blocked
  end
  -- without its lifeline a sandbox could outlive its launcher: refuse rather than start one
  local lifeline, broken = lifeline_path()
  if vim.fn.executable(vim.v.progpath) ~= 1 or not lifeline then
    return nil, "the sandbox cannot be tied to this Neovim (" .. (broken or vim.v.progpath) .. ")"
  end
  local netf
  if plan.net then
    local why
    netf, why = start_net(plan, project)
    if not netf then
      return nil, why
    end
  end
  local temp = prepare(plan)
  next_id = next_id + 1
  local h = { id = next_id, plan = plan, temp = temp, snapshot = guard.snapshot(project) }
  h.git_before = guard.git_top(plan.git_audit)
  if netf then
    h.proxy, h.net_dir, h.bridge = netf.proxy, netf.net_dir, netf.bridge
  end
  local items = {}
  for _, m in ipairs(plan.masks) do
    if m.cleanup then
      items[#items + 1] = { m.path, "dir" }
    end
  end
  for _, g in ipairs(plan.guard_files) do
    if g.cleanup then
      items[#items + 1] = { g.path, "file" }
    end
  end
  for _, g in ipairs(plan.git_pins or {}) do
    items[#items + 1] = { g.src, "file" }
  end
  -- private copies and the socket directory: a next launch removes them when this nvim dies without
  -- running VimLeavePre (kill -9 leaves nvim's own tmpdir behind)
  for _, f in ipairs(temp) do
    items[#items + 1] = { f, "temp" }
  end
  if h.net_dir then
    items[#items + 1] = { h.net_dir, "temp" }
  end
  -- Neovim's own temporary directory (/tmp/nvim.<user>/<id>) holds all of these; a killed Neovim
  -- leaves it behind, empty once the files above are gone, and the next launch removes it too
  if #temp > 0 or h.net_dir then
    local d = vim.fs.dirname(temp[1] or h.net_dir)
    if d and vim.fs.basename(vim.fs.dirname(d) or ""):match("^nvim%.") then
      items[#items + 1] = { d, "dir" }
    end
  end
  h.reg = store.live_add(project, tostring(next_id) .. "-" .. tostring(vim.uv.hrtime()), items)
  h.release = function()
    release(h)
  end
  h.blocked = function()
    return h.proxy and vim.tbl_filter(function(d)
      return not d.allowed
    end, h.proxy.decisions) or {}
  end
  live[h.id] = h
  return M.argv(plan), nil, h
end

-- --------------------------------------------------------------- read view

local function under(p, dir)
  return dir == "/" or p == dir or p:sub(1, #dir + 1) == dir .. "/"
end

--- The real path of an absolute `path` whose last components may not exist yet. nil: it cannot be
--- told where it would lead (relative, "..", a dangling link).
local function real_path(path)
  if type(path) ~= "string" or path:sub(1, 1) ~= "/" or path:find("%z") then
    return nil
  end
  local real = vim.uv.fs_realpath(path)
  if real then
    return real
  end
  local tail = {}
  local at = path:gsub("/+$", "")
  while true do
    local dir, name = at:match("^(.*)/([^/]+)$")
    if not name or name == "." or name == ".." or vim.uv.fs_lstat(at) then
      return nil
    end
    table.insert(tail, 1, name)
    at = dir
    local base = vim.uv.fs_realpath(at == "" and "/" or at)
    if base then
      return (base == "/" and "" or base) .. "/" .. table.concat(tail, "/")
    end
  end
end

local bridge_rules = setmetatable({}, { __mode = "k" }) -- plan -> its rules, resolved

--- Is `real` a secret by the rules the supervisor applies during the run? (A file a program created
--- after the launch has no mount. What the agent made itself cannot be told apart here: refused too.)
local function secret_by_name(plan, real)
  local spec = plan.supervisor and plan.supervisor.rules
  if not spec then
    return false
  end
  local r = bridge_rules[plan]
  if not r then
    local rules = require("xyno_sandbox.rules")
    r = rules.new(rules.canonical(spec, vim.uv.fs_realpath))
    bridge_rules[plan] = r
  end
  local st = vim.uv.fs_stat(real)
  return r.secret(real, st ~= nil and st.type == "directory", st and st.ctime.sec) ~= nil
end

--- What the sandbox of `plan` gets when it opens `path` itself: the real path and "rw" or "ro"; nil
--- when it cannot read the file (hidden, not mounted, another view). Computed from the very mounts of
--- the command line, in the order bwrap applies them. An editor integration that shows files to the
--- agent asks this, so it shows nothing the agent could not read on its own.
--- /proc, /sys and /dev are always refused: there they would be the EDITOR's own.
function M.sees(plan, path)
  if not plan or plan.mode ~= "bwrap" then
    return nil
  end
  local real = real_path(path)
  if not real or under(real, "/proc") or under(real, "/sys") or under(real, "/dev") then
    return nil
  end
  local state = "ro"
  for _, op in ipairs(plan_mod.ops(plan)) do
    for _, o in ipairs(plan_mod.split_options(op.args)) do
      local flag_, a, b = o[1], o[2], o[3]
      if flag_ == "--ro-bind" or flag_ == "--bind" then
        if under(real, vim.uv.fs_realpath(b) or b) then
          state = a == b and (flag_ == "--bind" and "rw" or "ro") or nil
        end
      elseif flag_ == "--tmpfs" or flag_ == "--dev" or flag_ == "--proc" then
        if under(real, vim.uv.fs_realpath(a) or a) then
          state = nil
        end
      end
    end
  end
  if not state or secret_by_name(plan, real) then
    return nil
  end
  return real, state
end

local O_RDONLY, O_WRONLY, O_CREAT, O_NONBLOCK, O_CLOEXEC = 0, 1, 0x40, 0x800, 0x80000
local RESOLVE_NO_MAGICLINKS, RESOLVE_NO_SYMLINKS = 0x02, 0x04
local SYS_OPENAT2 = 437 -- the same number on every architecture
local VISIBLE_MAX = 32 * 1024 * 1024

--- open() of a path that must not pass through ANY symlink, also one put there after it was checked.
local function open_real(path, flags, mode)
  local ffi = require("ffi")
  pcall(ffi.cdef, "long syscall(long number, ...);")
  pcall(ffi.cdef, "typedef struct { uint64_t flags, mode, resolve; } xyno_open_how;")
  local how = ffi.new("xyno_open_how")
  how.flags, how.mode, how.resolve = flags + O_CLOEXEC, mode or 0, RESOLVE_NO_SYMLINKS + RESOLVE_NO_MAGICLINKS
  local fd = tonumber(ffi.C.syscall(SYS_OPENAT2, ffi.new("long", -100), path, how, ffi.new("size_t", ffi.sizeof(how))))
  if fd < 0 then
    return nil, "cannot open " .. path .. " (errno " .. ffi.errno() .. ")"
  end
  local st = vim.uv.fs_fstat(fd)
  if not st or st.type ~= "file" then
    vim.uv.fs_close(fd)
    return nil, path .. " is not a regular file"
  end
  return fd, st
end

--- The bytes of `path` as the sandbox of `plan` would read them itself, or nil, why.
function M.read_visible(plan, path)
  local real = M.sees(plan, path)
  if not real then
    return nil, "not visible to the sandbox: " .. tostring(path)
  end
  local fd, st = open_real(real, O_RDONLY + O_NONBLOCK)
  if not fd then
    return nil, st
  end
  if st.size > VISIBLE_MAX then
    vim.uv.fs_close(fd)
    return nil, real .. " is too large"
  end
  local data = st.size > 0 and vim.uv.fs_read(fd, st.size, 0) or ""
  vim.uv.fs_close(fd)
  return data, real
end

--- Write `data` to `path` when the sandbox of `plan` could write it itself. true, or false, why.
function M.write_visible(plan, path, data)
  local real, mode = M.sees(plan, path)
  if not real or mode ~= "rw" then
    return false, "not writable inside the sandbox: " .. tostring(path)
  end
  local fd, why = open_real(real, O_WRONLY + O_CREAT + O_NONBLOCK, tonumber("644", 8))
  if not fd then
    return false, why
  end
  local ok = vim.uv.fs_ftruncate(fd, 0)
  local at = 0
  while ok and at < #data do
    local n = vim.uv.fs_write(fd, data:sub(at + 1), at)
    ok = n and n > 0
    at = at + (n or 0)
  end
  vim.uv.fs_close(fd)
  if not ok then
    return false, "could not write " .. real
  end
  return true
end

-- ------------------------------------------------------------- statusline

--- One short word for a statusline (lualine: `lualine_x = { require("xyno_sandbox").statusline }`).
--- Never blocks, never errors.
function M.statusline()
  local ok, st = pcall(M.status)
  if not ok then
    return "sandbox: ?"
  end
  local n = M.running()
  local runs = n > 0 and (" x" .. n) or ""
  if st.mode == "bwrap" then
    if st.ready == "pending" then
      return "sandbox: checking"
    end
    return "sandbox: on" .. runs
  elseif st.mode == "unsandboxed" then
    return "sandbox: OFF" .. runs
  end
  return "sandbox: refused"
end

--- Highlight group matching statusline(): DiagnosticOk / DiagnosticWarn / DiagnosticError.
function M.statusline_hl()
  local ok, st = pcall(M.status)
  if not ok or st.mode == "refused" then
    return "DiagnosticError"
  elseif st.mode == "unsandboxed" then
    return "DiagnosticWarn"
  end
  return st.ready == "pending" and "DiagnosticHint" or "DiagnosticOk"
end

-- ------------------------------------------------------------------- setup

--- Merge options and register the commands / keymaps. Invalid options raise an error and change
--- nothing.
--- @param opts? table see M.config and validate_opts()
function M.setup(opts)
  opts = opts or {}
  local errs = M.validate_opts(opts)
  if #errs > 0 then
    error("xyno_sandbox.setup: " .. table.concat(errs, "; "), 2)
  end
  local merged = vim.tbl_extend("force", M.config, opts)
  if opts.policy then
    merged.policy = vim.deepcopy(opts.policy)
  end
  M.config = merged
  require("xyno_sandbox.run").register(M.config)
  if not M._autocmd then
    M._autocmd = vim.api.nvim_create_autocmd("VimLeavePre", {
      group = vim.api.nvim_create_augroup("xyno_sandbox", { clear = true }),
      callback = function()
        pcall(M.cleanup)
      end,
    })
  end
end

--- The launch-time policy preview and confirm (see xyno_sandbox.run.confirm).
function M.confirm(cmd, project, tmp_dir, cb, opts)
  return require("xyno_sandbox.run").confirm(cmd, project, tmp_dir, cb, opts)
end

--- Run `cmd` wrapped in a terminal split (see xyno_sandbox.run).
function M.run(cmd, opts)
  return require("xyno_sandbox.run").run(cmd, opts)
end

-- Everything that runs in this Neovim is loaded now: a module read later, after an agent has run,
-- could come from a checkout that agent rewrote.
for _, name in ipairs({ "exceptions", "fsguard", "net", "run", "sanitize", "scan", "ui" }) do
  require("xyno_sandbox." .. name)
end

return M
