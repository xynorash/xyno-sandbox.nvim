-- Runs INSIDE the sandbox (`nvim -l relay.lua SOCK PORT READY`): listens on 127.0.0.1:PORT of the
-- sandbox's private loopback and pipes every connection into the unix socket SOCK of the
-- filtering proxy outside. It decides nothing. It is copied next to the socket at launch, so it
-- must not require any plugin module. READY is created once the listener is up.
--
-- It must never outlive its sandbox: it exits on SIGTERM / SIGINT / SIGHUP (an nvim running a -l
-- script ignores them otherwise: its own signal handling needs the main loop, which is not
-- running), when its parent process is gone (the agent it was started next to exited, or the
-- sandbox died: the parent changes), and when the proxy's socket no longer exists (the launcher
-- removes the socket directory on release).
local uv = vim.uv
-- The relay is not under the supervisor's filter, and the agent is its parent: it must not be traced or
-- its memory opened, or it would be a way out of that filter. Not dumpable: the agent has no capability
-- in this user namespace, so the kernel refuses (PR_SET_DUMPABLE = 4). Said before READY, which is
-- before anything of the agent runs.
pcall(function()
  local ffi = require("ffi")
  ffi.cdef("int prctl(int option, ...);")
  local zero = ffi.new("unsigned long", 0)
  ffi.C.prctl(4, zero, zero, zero, zero)
end)
-- nvim starts an RPC server of its own (a unix socket $XDG_RUNTIME_DIR/nvim.<pid>.0): the relay needs
-- none, and nothing inside the sandbox should be able to connect to it
pcall(function()
  for _, addr in ipairs(vim.fn.serverlist()) do
    vim.fn.serverstop(addr)
  end
end)
local sock, port, ready = arg[1], tonumber(arg[2]), arg[3]
if not sock or not port or not ready then
  io.stderr:write("usage: relay.lua SOCK PORT READY\n")
  os.exit(2)
end

-- Leaving from inside a libuv callback: os.exit() there does not end the process on Neovim 0.13 (the
-- script keeps running its loop), so the callback stops the loop and the script exits after uv.run().
local function quit()
  uv.stop()
end

local function safe_close(h)
  if h and not h:is_closing() then
    h:close()
  end
end

local function pump(a, b, done, abort)
  local function on_read(err, chunk)
    if err then
      return abort()
    end
    if not chunk then
      a:read_stop()
      return b:shutdown(done)
    end
    a:read_stop()
    b:write(chunk, function(werr)
      if werr then
        return abort()
      end
      if not a:is_closing() then
        a:read_start(on_read)
      end
    end)
  end
  a:read_start(on_read)
end

-- 127.0.0.1:`at` of the sandbox's loopback, piped into the unix socket `to` outside
local function serve(at, to)
  local server = uv.new_tcp()
  local ok, err = server:bind("127.0.0.1", at)
  if not ok then
    io.stderr:write("relay: cannot bind 127.0.0.1:" .. at .. ": " .. tostring(err) .. "\n")
    os.exit(1)
  end
  local lok, lerr = server:listen(128, function(e)
    if e then
      return
    end
    local client = uv.new_tcp()
    server:accept(client)
    local up = uv.new_pipe(false)
    up:connect(to, function(cerr)
      if cerr then
        safe_close(up)
        return safe_close(client)
      end
      local n = 0
      local function close_all()
        safe_close(up)
        safe_close(client)
      end
      local function done()
        n = n + 1
        if n == 2 then
          close_all()
        end
      end
      pump(client, up, done, close_all)
      pump(up, client, done, close_all)
    end)
  end)
  if not lok then
    io.stderr:write("relay: cannot listen: " .. tostring(lerr) .. "\n")
    os.exit(1)
  end
end
serve(port, sock)
-- the IDE bridge of the launcher, when it asked for one: "PORT\tSOCKET" lines next to the proxy's socket
local bridges = io.open((sock:match("^(.*/)") or "./") .. "bridges", "r")
if bridges then
  for line in bridges:lines() do
    local at, to = line:match("^(%d+)\t(/.+)$")
    if at then
      serve(tonumber(at), to)
    end
  end
  bridges:close()
end
-- lifetime
local signals = {}
for _, name in ipairs({ "sigterm", "sigint", "sighup" }) do
  local sig = uv.new_signal()
  sig:start(name, quit)
  signals[#signals + 1] = sig
end
local parent = uv.os_getppid()
local watch = uv.new_timer()
watch:start(500, 500, function()
  if uv.os_getppid() ~= parent or not uv.fs_stat(sock) then
    quit()
  end
end)

-- Heartbeat. The host-side proxy lives in the nvim that launched the sandbox. When that nvim dies
-- (kill -9, a crash) its listener is gone but the socket file stays: connecting to it is refused.
-- Ending the sandbox with its Neovim is the job of the lifeline outside (lifeline.lua); this is the
-- second line for a sandbox that lost its proxy some other way: after two refused probes in a row
-- (a missing file is an ordinary release and was handled above) the relay kills its parent, the
-- agent, which ends the sandbox's init and with it the pid namespace.
local refused = 0
local beat = uv.new_timer()
beat:start(1000, 1000, function()
  local probe = uv.new_pipe(false)
  probe:connect(sock, function(cerr)
    safe_close(probe)
    if cerr and tostring(cerr):find("ECONNREFUSED", 1, true) then
      refused = refused + 1
      if refused >= 2 then
        pcall(uv.kill, parent, 9)
        quit()
      end
    else
      refused = 0
    end
  end)
end)

local f = io.open(ready, "w")
if not f then
  io.stderr:write("relay: cannot write " .. ready .. "\n")
  os.exit(1)
end
f:write("ok\n")
f:close()
uv.run() -- until quit()
os.exit(0)
