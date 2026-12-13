"""A stand-in for the claude CLI (tests/claude_config_spec.lua). No API, no network.

It looks at its configuration the way claude finds it ($HOME/.claude, $HOME/.claude.json), runs the
SessionStart hooks of the settings it got, answers the folder-trust question when not answered yet, and
prints what it saw as JSON. argv[1]: the project directory."""

import json
import os
import subprocess
import sys

home = os.environ["HOME"]
dot = os.path.join(home, ".claude")
project = sys.argv[1]
seen = {"files": {}, "leaks": [], "hooks_ran": [], "writable": []}


def text(path):
    try:
        with open(path, "rb") as f:
            return f.read().decode("utf-8", "replace")
    except OSError:
        return None


# everything the agent can read of its configuration
for base, dirs, files in os.walk(dot, followlinks=True):
    for name in files:
        path = os.path.join(base, name)
        body = text(path)
        rel = os.path.relpath(path, dot)
        seen["files"][rel] = body
for rel, body in list(seen["files"].items()) + [(".claude.json", text(os.path.join(home, ".claude.json")))]:
    if body and "TOPSECRET" in body:
        seen["leaks"].append(rel)

for rel in ("CLAUDE.md", "settings.json", "commands/review.md", "skills/fmt/SKILL.md"):
    try:
        with open(os.path.join(dot, rel), "r+") as f:  # change what is there, never make it
            f.seek(0, os.SEEK_END)
            f.write("changed by the agent")
        seen["writable"].append(rel)
    except OSError:
        pass

settings = json.loads(text(os.path.join(dot, "settings.json")) or "{}")
for group in settings.get("hooks", {}).get("SessionStart", []):
    for hook in group["hooks"]:
        r = subprocess.run(hook["command"], shell=True, capture_output=True, text=True)
        seen["hooks_ran"].append(r.stdout.strip())

config_path = os.path.join(home, ".claude.json")
config = json.loads(text(config_path) or "{}")
entry = config.setdefault("projects", {}).setdefault(project, {})
seen["settings"] = settings
seen["mcp"] = config.get("mcpServers", {})
seen["local_mcp"] = entry.get("mcpServers", {})
seen["trusted_at_start"] = entry.get("hasTrustDialogAccepted", False)
seen["config"] = {k: v for k, v in config.items() if k not in ("projects", "mcpServers")}

if not seen["trusted_at_start"]:
    # "Do you trust the files in this folder?" yes
    entry["hasTrustDialogAccepted"] = True
    entry["enabledMcpjsonServers"] = ["project-server"]
    with open(config_path, "w") as f:
        json.dump(config, f)

print(json.dumps(seen))
