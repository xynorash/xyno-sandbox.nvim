-- What is secret and what is locked, BY PATH. The plan hides and locks with mounts what exists at
-- launch; a mount is a property of the directory entry it was made on, so a program outside the
-- sandbox that renames a new file over it (an atomic save) or removes it takes the mount with it.
-- These rules say the same things without a mount, and the supervisor (fsguard.lua) applies them to
-- the object every open has actually reached. Pure: no filesystem. It runs in the launching Neovim
-- (the name matcher) and, as text, inside the supervisor's process.
local M = {}

-- ------------------------------------------------------------------- names

--- Lua pattern of a glob (`*` = any characters), anchored.
local function glob_pattern(g)
  return "^" .. g:gsub("[%^%$%(%)%%%.%[%]%+%-%?]", "%%%0"):gsub("%*", ".*") .. "$"
end
M.glob_pattern = glob_pattern

--- The names editors give the copies they make of a file while saving it: `name~` (Vim, Neovim,
--- Emacs, JetBrains), `name___jb_tmp___` / `___jb_old___` (JetBrains safe write), `.name.swp` (swap
--- files kept next to the file), `#name#` (Emacs autosave). nil when `n` is none of these.
local function backed_up(n)
  return n:match("^(.+)~$")
    or n:match("^(.+)___jb_tmp___$")
    or n:match("^(.+)___jb_old___$")
    or n:match("^%.(.+)%.sw%a$")
    or n:match("^#(.+)#$")
end
M.backed_up = backed_up

--- A matcher for base names: `globs` (`*` = any characters) minus `except`, case-insensitive, public keys
--- (`*.pub`) never. Built once per list: exact names are a set
--- lookup, `prefix*` and `*suffix` are bucketed by their first / last character, only the rest runs a Lua
--- pattern. A walk over a directory of 100000 files compiled every glob again for every file (18 s); this
--- is a few hundred milliseconds.
--- @return fun(name: string): boolean
function M.secret_matcher(globs, except)
  local exact, ex_set, prefix, suffix, mixed = {}, {}, {}, {}, {}
  for _, e in ipairs(except or {}) do
    ex_set[e:lower()] = true
  end
  for _, g in ipairs(globs) do
    local l = g:lower()
    local stars = select(2, l:gsub("%*", ""))
    if stars == 0 then
      exact[l] = true
    elseif stars == 1 and l:sub(-1) == "*" and #l > 1 then
      local pre = l:sub(1, -2)
      local c = pre:sub(1, 1)
      prefix[c] = prefix[c] or {}
      table.insert(prefix[c], pre)
    elseif stars == 1 and l:sub(1, 1) == "*" and #l > 1 then
      local suf = l:sub(2)
      local c = suf:sub(-1)
      suffix[c] = suffix[c] or {}
      table.insert(suffix[c], suf)
    else
      mixed[#mixed + 1] = glob_pattern(l)
    end
  end
  local function match(n)
    if n:sub(-4) == ".pub" or ex_set[n] then
      return false
    end
    if exact[n] then
      return true
    end
    local list = prefix[n:sub(1, 1)]
    if list then
      for _, pre in ipairs(list) do
        if n:sub(1, #pre) == pre then
          return true
        end
      end
    end
    list = suffix[n:sub(-1)]
    if list then
      for _, suf in ipairs(list) do
        if #n >= #suf and n:sub(-#suf) == suf then
          return true
        end
      end
    end
    for _, pat in ipairs(mixed) do
      if n:match(pat) then
        return true
      end
    end
    return false
  end
  return function(name)
    return match(name:lower())
  end
end

--- Is `name` a secret by `match`, or an editor's copy of one?
function M.secret_or_copy(match, name)
  if match(name) then
    return true
  end
  local of = backed_up(name:lower())
  return of ~= nil and match(of)
end

-- ------------------------------------------------------------------- paths

local function set_of(list)
  local s = {}
  for _, v in ipairs(list or {}) do
    s[v] = true
  end
  return s
end

--- The shortest of `path` and its ancestors that is in `set`, or nil.
local function covered(set, path)
  local at = 1
  while true do
    local slash = path:find("/", at + 1, true)
    if not slash then
      return set[path] and path or nil
    end
    local p = path:sub(1, slash - 1)
    if set[p] then
      return p
    end
    at = slash
  end
end
M.covered = covered

local function below(path, root)
  if root == "/" then
    return path:sub(2)
  end
  return path:sub(1, #root + 1) == root .. "/" and path:sub(#root + 2) or nil
end

local function suffixes(list)
  local paths, last = {}, {}
  for _, sfx in ipairs(list or {}) do
    paths[#paths + 1] = "/" .. sfx:lower()
    last[sfx:lower():match("([^/]+)$")] = true
  end
  return paths, last
end

--- One tree whose secrets are told by name (the project, or a tree shown from $HOME), looked at as far
--- as the plan's walk goes: the entries of the directories down to `depth`, not inside `skip`.
local function name_rule(spec)
  if not spec then
    return nil
  end
  local match = M.secret_matcher(spec.globs or {}, spec.except or {})
  local dirs, skip, allow = set_of(spec.dirs), set_of(spec.skip), set_of(spec.allow)
  local paths, last = suffixes(spec.paths)
  --- The path below `root` that makes `rel` (of the object at `path`) a secret, or nil.
  return function(root, path, rel, is_dir)
    local at, level, start = 0, 0, 1
    while at do
      at = rel:find("/", start, true)
      local name = at and rel:sub(start, at - 1) or rel:sub(start)
      level = level + 1
      if level > spec.depth + 1 then
        return nil
      end
      if at or is_dir then
        if dirs[name] then
          local hit = at and rel:sub(1, at - 1) or rel
          return not allow[hit] and (root .. "/" .. hit) or nil
        elseif skip[name] or not at then
          return nil
        end
      else
        local hit = M.secret_or_copy(match, name)
        if not hit then
          local of = backed_up(name:lower()) or name:lower()
          if last[of] then
            local full = path:lower():sub(1, #path - #name) .. of
            for _, sfx in ipairs(paths) do
              if full:sub(-#sfx) == sfx then
                hit = true
                break
              end
            end
          end
        end
        return hit and not allow[rel] and path or nil
      end
      start = at + 1
    end
  end
end

--- The plan says paths as it had them; what the kernel says of an object has no link in it. The
--- directories on the way are resolved (`realpath`, in the view the rules are applied in), the last name
--- is kept: a rule about a link is about the link. The project and the trees are directories: resolved
--- whole. Returns a resolved copy.
function M.canonical(rules, realpath)
  local function whole(p)
    return realpath(p) or p
  end
  local seen = {}
  local function entry(p)
    local dir, name = p:match("^(.*)/([^/]+)$")
    if not dir or dir == "" then
      return p
    end
    if not seen[dir] then
      seen[dir] = realpath(dir) or entry(dir)
    end
    return (seen[dir] == "/" and "" or seen[dir]) .. "/" .. name
  end
  local function each(list, f)
    local out = {}
    for i, v in ipairs(list or {}) do
      out[i] = f(v)
    end
    return out
  end
  local out = {}
  for k, v in pairs(rules) do
    out[k] = v
  end
  out.project = whole(rules.project)
  out.trees = each(rules.trees, whole)
  for _, key in ipairs({ "hidden", "shown", "locked", "configs" }) do
    out[key] = each(rules[key], entry)
  end
  out.globs = each(rules.globs, function(g)
    return { dir = whole(g.dir), pattern = g.pattern }
  end)
  return out
end

--- The rules of one sandbox. `cfg` is plain data (plan.lua, plan.guard_rules):
---   project, secrets = { globs, except, dirs, paths, allow, skip, depth } | nil,
---   trees = { root, ... }, tree = { globs, except, dirs, paths, skip, depth } | nil,
---   hidden = { path, ... }, globs = { { dir, pattern }, ... }, shown = { path, ... },
---   locked = { path, ... }, configs = { path, ... }
function M.new(cfg)
  local project = cfg.project
  local hidden, shown = set_of(cfg.hidden), set_of(cfg.shown)
  local locked, configs = set_of(cfg.locked), set_of(cfg.configs)
  -- where the host keeps (or kept) a secret: what was hidden at the launch, and what was seen since
  local held = set_of(cfg.hidden)
  local project_rule, tree_rule = name_rule(cfg.secrets), name_rule(cfg.tree)
  local globs = {}
  for _, g in ipairs(cfg.globs or {}) do
    globs[#globs + 1] = { dir = g.dir, pattern = glob_pattern(g.pattern) }
  end
  local R = {}

  --- Is the object at `path` (a canonical path of the sandbox) a secret? The path of what makes it one
  --- (itself, or a directory above it), or nil. `ctime` (seconds) is when the object last changed: by
  --- NAME a tree shown from $HOME only holds what was made or changed since the launch, everything older
  --- in it was looked at then (and the walk of a large tree has a budget: what it did not reach must not
  --- disappear from a toolchain in the middle of a run).
  --- A listed path (a credential in $HOME, a file the plan hid): itself, below it, or by a glob.
  local function listed(path)
    local hit = covered(hidden, path)
    if hit then
      return hit
    end
    for _, g in ipairs(globs) do
      local rel = below(path, g.dir)
      local name = rel and rel:match("^[^/]+")
      if name and name:match(g.pattern) then
        local found = g.dir .. "/" .. name
        if not shown[found] then
          return found
        end
      end
    end
  end

  function R.secret(path, is_dir, ctime)
    if covered(shown, path) then
      return nil
    end
    local hit = listed(path)
    if hit then
      return hit
    end
    -- the copy an editor makes of a listed file while saving it (`~/.netrc~`) holds what the file held
    local dir, name = path:match("^(.*)/([^/]+)$")
    local of = name and backed_up(name)
    if of and not is_dir and listed(dir .. "/" .. of) then
      return path
    end
    if project_rule then
      local rel = below(path, project)
      local found = rel and project_rule(project, path, rel, is_dir)
      if found then
        return found
      end
    end
    local older = cfg.since and ctime and ctime < cfg.since - 1
    if tree_rule and not older and not (project and (path == project or below(path, project))) then
      for _, root in ipairs(cfg.trees or {}) do
        local rel = below(path, root)
        local found = rel and tree_rule(root, path, rel, is_dir)
        if found then
          return found
        end
      end
    end
    return nil
  end

  --- A secret of the host was seen at `path` during the run.
  function R.hold(path)
    held[path] = true
  end

  --- Is `path`, or a directory above it, a place the host keeps (or kept) a secret? Nothing of the
  --- agent's may be made there while the host's file is away: what the agent makes stays readable to it,
  --- so a secret the host then writes into that file would be handed over.
  function R.held(path)
    return covered(held, path) ~= nil and not covered(shown, path)
  end

  --- The locked path that `path` is or lies below, or nil.
  function R.locked(path)
    return covered(locked, path)
  end

  --- Is `path` a git config of which only a copy without credentials may be read?
  function R.config(path)
    return configs[path] == true
  end

  --- Can something below the directory `path` be a secret by these rules? (A rename of a directory
  --- looks at what it moves only then.)
  function R.matters(path)
    if covered(shown, path) then
      return false
    end
    for _, set in ipairs({ hidden, locked, held }) do
      for p in pairs(set) do
        if p == path or below(p, path) then
          return true
        end
      end
    end
    for _, g in ipairs(globs) do
      if path == g.dir or below(g.dir, path) then
        return true
      end
    end
    local function named(spec, root)
      if not spec then
        return false
      end
      if below(root, path) or path == root then
        return true
      end
      local rel = below(path, root)
      if not rel then
        return false
      end
      local skip, level = set_of(spec.skip), 0
      for name in rel:gmatch("[^/]+") do
        level = level + 1
        if level > spec.depth or skip[name] then
          return false
        end
      end
      return true
    end
    if named(cfg.secrets, project) then
      return true
    end
    for _, root in ipairs(cfg.trees or {}) do
      if named(cfg.tree, root) then
        return true
      end
    end
    return false
  end

  --- A directory was renamed (by the agent): what was listed below it is now below its new path.
  function R.moved(from, to)
    for _, set in ipairs({ hidden, locked, held, configs, shown }) do
      local add = {}
      for p in pairs(set) do
        local rel = below(p, from)
        if rel then
          add[#add + 1] = to .. "/" .. rel
        elseif p == from then
          add[#add + 1] = to
        end
      end
      for _, p in ipairs(add) do
        set[p] = true
      end
    end
  end

  return R
end

return M
