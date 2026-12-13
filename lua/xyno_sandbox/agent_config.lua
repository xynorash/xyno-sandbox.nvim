-- The user's own Claude configuration inside the sandbox (setup `claude_config = true`, allowlist
-- view): copies the agent can read, never a token. What would RUN by itself (hooks, a status line, MCP
-- servers, plugins that ship either) is left out until the operator approves it in the policy preview;
-- the approval names that exact definition, so a changed one is asked again.
local M = {}

--- Shown read-only below ~/.claude, when there. Of plugins/ only the installed code and the two indexes:
--- plugins/data and the rest is state that plugins keep, which can hold what was said in other projects.
--- hooks/ only once a hook was approved (M.HOOK_SCRIPTS).
M.SHARED = {
  "CLAUDE.md",
  "commands",
  "agents",
  "skills",
  "output-styles",
  "rules",
  "plugins/cache",
  "plugins/marketplaces",
  "plugins/installed_plugins.json",
  "plugins/known_marketplaces.json",
}
M.HOOK_SCRIPTS = "hooks"

-- settings.json keys that are dropped whatever is approved: programs that PRODUCE credentials, and the
-- switch that would approve every project MCP server without a question.
local DROPPED = {
  "apiKeyHelper",
  "awsAuthRefresh",
  "awsCredentialExport",
  "gcpAuthRefresh",
  "otelHeadersHelper",
  "proxyAuthHelper",
  "enableAllProjectMcpServers",
}
-- settings.json keys that name a command run by itself: hooks in all but the name.
local COMMANDS = { "statusLine", "fileSuggestion" }

--- Is this variable of a config's `env` one the agent may have? (Not one the environment scrub drops, not
--- a URL with a password.)
local function passable(name, value, is_secret)
  value = tostring(value)
  return not is_secret(name, value) and require("xyno_sandbox.sanitize").strip_userinfo(value) == value
end

--- A JSON text that is the same for the same value (object keys sorted).
function M.canonical(v)
  if type(v) ~= "table" then
    local ok, s = pcall(vim.json.encode, v)
    return ok and s or "null"
  end
  local out = {}
  if vim.islist(v) and next(v) ~= nil then
    for _, x in ipairs(v) do
      out[#out + 1] = M.canonical(x)
    end
    return "[" .. table.concat(out, ",") .. "]"
  end
  local keys = vim.tbl_keys(v)
  table.sort(keys, function(a, b)
    return tostring(a) < tostring(b)
  end)
  for _, k in ipairs(keys) do
    out[#out + 1] = M.canonical(tostring(k)) .. ":" .. M.canonical(v[k])
  end
  return "{" .. table.concat(out, ",") .. "}"
end

local function short_hash(v)
  return vim.fn.sha256(M.canonical(v)):sub(1, 12)
end

local function strings(v)
  return type(v) == "string" and v or nil
end

local function one_line(s, max)
  s = tostring(s):gsub("%s+", " ")
  s = require("xyno_sandbox.sanitize").strip_userinfo(s)
  if #require("xyno_sandbox.scan").text(s) > 0 then
    return "(contains a token, not shown)"
  end
  max = max or 100
  return #s > max and (s:sub(1, max) .. "...") or s
end

local function sorted(t)
  local keys = vim.tbl_keys(type(t) == "table" and t or {})
  table.sort(keys, function(a, b)
    return tostring(a) < tostring(b)
  end)
  return keys
end

--- Every hook of a settings table: { { id, label, event, matcher, hook }, ... } in a fixed order.
local function hooks_of(settings)
  local out = {}
  for _, event in ipairs(sorted(settings.hooks)) do
    local groups = settings.hooks[event]
    for _, group in ipairs(type(groups) == "table" and groups or {}) do
      local matcher = type(group) == "table" and strings(group.matcher) or ""
      for _, hook in ipairs(type(group) == "table" and type(group.hooks) == "table" and group.hooks or {}) do
        local what = type(hook) == "table" and (hook.command or hook.url or hook.prompt or hook.type) or hook
        out[#out + 1] = {
          kind = "hook",
          id = ("%s:%s"):format(event, short_hash({ event, matcher, hook })),
          label = ("%s%s: %s"):format(event, matcher ~= "" and (" (" .. matcher .. ")") or "", one_line(what)),
          event = event,
          matcher = matcher,
          hook = hook,
        }
      end
    end
  end
  for _, key in ipairs(COMMANDS) do
    local v = settings[key]
    if type(v) == "table" then
      out[#out + 1] = {
        kind = "hook",
        id = ("%s:%s"):format(key, short_hash(v)),
        label = ("%s: %s"):format(key, one_line(v.command or v.type or "?")),
        setting = key,
      }
    end
  end
  return out
end

--- A command line's arguments with the value of a flag that names a secret taken out.
local SECRET_FLAG =
  { "token", "secret", "password", "passwd", "apikey", "api-key", "api_key", "authorization", "bearer", "credential" }
function M.redact(args)
  local out, blank = {}, false
  for _, a in ipairs(type(args) == "table" and args or {}) do
    a = tostring(a)
    local flag, value = a:match("^(%-%-?[%w_%-]+)(=?.*)$")
    local named = false
    for _, word in ipairs(SECRET_FLAG) do
      named = named or (flag ~= nil and flag:lower():find(word, 1, true) ~= nil)
    end
    if blank and not a:match("^%-") then
      out[#out + 1] = ""
    elseif named and value ~= "" then
      out[#out + 1] = flag .. "="
    else
      out[#out + 1] = a
    end
    blank = named and value == ""
  end
  return out
end

--- The names of the environment variables of an MCP server that look like secrets.
local function secret_env(env, is_secret)
  local out = {}
  for _, name in ipairs(sorted(env)) do
    if not passable(name, env[name], is_secret) then
      out[#out + 1] = name
    end
  end
  return out
end

--- MCP servers of the user's config: `servers` (user scope) and each project entry's own.
local function mcp_items(claude_json, project_keys, is_secret)
  local out, seen = {}, {}
  local function add(servers)
    for _, name in ipairs(sorted(servers)) do
      local s = servers[name]
      if type(s) == "table" then
        local id = ("%s:%s"):format(name, short_hash(s))
        if not seen[id] then
          seen[id] = true
          local runs = s.url
          if not runs then
            local words = { tostring(s.command or "?") }
            vim.list_extend(words, M.redact(s.args))
            runs = table.concat(words, " ")
          end
          local withheld = secret_env(s.env, is_secret)
          if type(s.headers) == "table" and next(s.headers) then
            withheld[#withheld + 1] = "request headers"
          end
          out[#out + 1] = {
            kind = "mcp",
            id = id,
            label = ("MCP server %s: %s%s"):format(
              name,
              one_line(runs),
              #withheld > 0 and (" (never passed in: " .. table.concat(withheld, ", ") .. ")") or ""
            ),
          }
        end
      end
    end
  end
  if type(claude_json) == "table" then
    add(claude_json.mcpServers)
    for _, key in ipairs(project_keys) do
      local entry = type(claude_json.projects) == "table" and claude_json.projects[key]
      if type(entry) == "table" then
        add(entry.mcpServers)
      end
    end
  end
  return out
end

--- What an installed plugin runs by itself: "hooks", "MCP servers", "language servers".
local function plugin_runs(path, read, exists)
  local runs = {}
  local manifest = read(path .. "/.claude-plugin/plugin.json") or read(path .. "/plugin.json")
  local ok, m = pcall(vim.json.decode, manifest or "{}")
  m = ok and type(m) == "table" and m or {}
  if m.hooks ~= nil or exists(path .. "/hooks/hooks.json") then
    runs[#runs + 1] = "hooks"
  end
  if m.mcpServers ~= nil or exists(path .. "/.mcp.json") then
    runs[#runs + 1] = "MCP servers"
  end
  if m.lspServers ~= nil or exists(path .. "/.lsp.json") then
    runs[#runs + 1] = "language servers"
  end
  return runs
end

--- The enabled plugins that run something by themselves.
local function plugin_items(settings, installed, read, exists)
  local out, found = {}, {}
  local list = type(installed) == "table" and type(installed.plugins) == "table" and installed.plugins or {}
  for _, name in ipairs(sorted(settings.enabledPlugins)) do
    if settings.enabledPlugins[name] ~= false then
      local installs = type(list[name]) == "table" and list[name] or {}
      local runs, versions, known = {}, {}, false
      for _, i in ipairs(installs) do
        if type(i) == "table" and type(i.installPath) == "string" then
          known = true
          versions[#versions + 1] = tostring(i.gitCommitSha or i.version or i.installPath)
          for _, r in ipairs(plugin_runs(i.installPath, read, exists)) do
            runs[r] = true
          end
        end
      end
      local what = sorted(runs)
      -- an enabled plugin whose files cannot be looked at may run anything
      if #what > 0 or not known then
        table.sort(versions)
        local id = ("%s:%s"):format(name, short_hash({ name, versions }))
        out[#out + 1] = {
          kind = "plugin",
          id = id,
          name = name,
          label = ("plugin %s: ships %s"):format(name, known and table.concat(what, ", ") or "unknown files"),
        }
        found[name] = id
      end
    end
  end
  return out, found
end

--- Everything that needs a decision.
--- @param o { settings: table, claude_json: table, installed: table, project_keys: string[],
---   read: fun(path: string): string?, exists: fun(path: string): boolean,
---   is_secret: fun(name: string, value: string): boolean }
--- @return { kind: string, id: string, label: string }[] items
function M.items(o)
  local out = hooks_of(o.settings or {})
  vim.list_extend(out, mcp_items(o.claude_json, o.project_keys, o.is_secret))
  vim.list_extend(out, (plugin_items(o.settings or {}, o.installed, o.read, o.exists)))
  return out
end

local function approved_item(approved, kind, id)
  return approved[kind .. " " .. id] == true
end

--- The settings.json the sandbox gets: no credential helper, no secret in `env` or anywhere else, only
--- the approved hooks, commands and plugins.
--- @param approved table<string, boolean>  "kind id" -> true
function M.settings(settings, items, approved, is_secret)
  local sanitize = require("xyno_sandbox.sanitize")
  local data = vim.deepcopy(settings or {})
  for _, k in ipairs(DROPPED) do
    data[k] = nil
  end
  local env = type(data.env) == "table" and data.env or nil
  data.env = nil
  local keep_hooks, keep_commands, plugins = {}, {}, {}
  for _, it in ipairs(items) do
    local yes = approved_item(approved, it.kind, it.id)
    if it.kind == "plugin" then
      plugins[it.name] = yes
    elseif it.kind == "hook" and yes then
      if it.setting then
        keep_commands[it.setting] = data[it.setting]
      else
        keep_hooks[#keep_hooks + 1] = it
      end
    end
  end
  data.hooks = nil
  for _, k in ipairs(COMMANDS) do
    data[k] = nil
  end
  data = sanitize.scrub(data)
  for name, yes in pairs(plugins) do
    data.enabledPlugins = data.enabledPlugins or {}
    data.enabledPlugins[name] = yes
  end
  for k, v in pairs(keep_commands) do
    data[k] = sanitize.scrub(v)
  end
  if #keep_hooks > 0 then
    local hooks = {}
    for _, it in ipairs(keep_hooks) do
      local groups = hooks[it.event] or {}
      hooks[it.event] = groups
      local group
      for _, g in ipairs(groups) do
        if (g.matcher or "") == it.matcher then
          group = g
        end
      end
      if not group then
        group = { matcher = it.matcher ~= "" and it.matcher or nil, hooks = {} }
        groups[#groups + 1] = group
      end
      group.hooks[#group.hooks + 1] = sanitize.scrub(it.hook)
    end
    data.hooks = hooks
  end
  if env then
    local kept = {}
    for name, value in pairs(env) do
      if passable(name, value, is_secret) then
        kept[name] = value
      end
    end
    data.env = next(kept) and kept or nil
  end
  return next(data) and data or vim.empty_dict()
end

--- The MCP servers of a config the sandbox gets: the approved ones, without a secret.
function M.servers(servers, approved, is_secret)
  if type(servers) ~= "table" then
    return nil
  end
  local out = {}
  for name, s in pairs(servers) do
    if type(s) == "table" and approved_item(approved, "mcp", ("%s:%s"):format(name, short_hash(s))) then
      local copy =
        require("xyno_sandbox.sanitize").scrub(vim.tbl_extend("force", s, { env = vim.NIL, headers = vim.NIL }))
      copy.env, copy.headers, copy.headersHelper, copy.oauth, copy.apiKeyHelper = nil, nil, nil, nil, nil
      if type(s.args) == "table" then
        copy.args = require("xyno_sandbox.sanitize").scrub(M.redact(s.args))
      end
      local env = {}
      for k, v in pairs(type(s.env) == "table" and s.env or {}) do
        if passable(k, v, is_secret) then
          env[k] = v
        end
      end
      copy.env = next(env) and env or nil
      out[name] = copy
    end
  end
  return next(out) and out or vim.empty_dict()
end

--- What of a project's entry in ~/.claude.json is kept from one sandbox run to the next: the answer to
--- the folder-trust question and to the questions that come with it.
M.TRUST_KEYS = {
  "hasTrustDialogAccepted",
  "hasClaudeMdExternalIncludesApproved",
  "enabledMcpjsonServers",
  "disabledMcpjsonServers",
}

--- The kept answers in `entry`, or nil.
function M.trust_of(entry)
  if type(entry) ~= "table" then
    return nil
  end
  local out = {}
  for _, k in ipairs(M.TRUST_KEYS) do
    local v = entry[k]
    if v == true then
      out[k] = true
    elseif type(v) == "table" and vim.islist(v) and #v > 0 then
      local names = {}
      for _, n in ipairs(v) do
        if type(n) == "string" and #n < 200 and #names < 100 then
          names[#names + 1] = n
        end
      end
      out[k] = names
    end
  end
  return next(out) and out or nil
end

return M
