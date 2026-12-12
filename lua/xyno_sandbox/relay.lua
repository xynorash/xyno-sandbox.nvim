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

local server = uv.new_tcp()
local ok, err = server:bind("127.0.0.1", port)
if not ok then
  io.stderr:write("relay: cannot bind 127.0.0.1:" .. port .. ": " .. tostring(err) .. "\n")
  os.exit(1)
end
local lok, lerr = server:listen(128, function(e)
  if e then
    return
  end
  local client = uv.new_tcp()
  server:accept(client)
  local up = uv.new_pipe(false)
  up:connect(sock, function(cerr)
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
-- lifetime
-- Neovim 0.13: os.exit() inside a libuv callback of an `nvim -l` script no longer ends the process, so the
-- callbacks stop the loop and the script exits after uv.run() (the same on 0.12).
local function quit()
  uv.stop()
end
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
-- bwrap's --die-with-parent is meant to take the sandbox along, but it did not always do so on
-- the hosted ubuntu runner (kernel 7.0-azure, bubblewrap 0.11.1: both bwrap processes stayed asleep
-- after their parent died), so the relay does not rely on it: after two refused probes in a row
-- (a missing file is an ordinary release and was handled above) it kills its parent, the agent,
-- which ends the sandbox's init and with it the pid namespace.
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
uv.run()
os.exit(0)
