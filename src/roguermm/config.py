"""The allowlist: the remote-access tools (and, optionally, the exact instances) your organisation approved.

    # allowlist.yml
    tools:
      - id: teamviewer                     # catalog or KB id, or the tool's name (roguermm catalog search <text>)
      - id: screenconnect
        instances: [b4c1d2e3f4a5b6c7]      # optional: only these instance IDs are yours (ScreenConnect thumbprint)

Without an allowlist RogueRMM cannot say a tool is unauthorized; it reports "authorization unknown" and judges on
behaviour (hidden installs, lures, daisy chains...). Phase 2 adds controller identities (relay hosts, tenants).
"""

from __future__ import annotations

from dataclasses import dataclass, field

import yaml


class ConfigError(ValueError):
    pass


@dataclass
class AllowEntry:
    tool: str                                  # lower-case id or name
    instances: set[str] = field(default_factory=set)


@dataclass
class Allowlist:
    entries: list[AllowEntry]

    def check(self, tool_id: str, tool_name: str, instance_id: str | None) -> tuple[bool, str]:
        for e in self.entries:
            if e.tool in (tool_id.lower(), tool_name.lower()):
                if not e.instances:
                    return True, f"{tool_name} is allowlisted"
                if instance_id and instance_id.lower() in e.instances:
                    return True, f"{tool_name} instance {instance_id} is allowlisted"
                return False, f"{tool_name} is allowlisted, but only instances {', '.join(sorted(e.instances))}"
        return False, f"{tool_name} is not on the allowlist"


def load_allowlist(path: str) -> Allowlist:
    try:
        with open(path, encoding="utf-8") as fh:
            raw = yaml.safe_load(fh) or {}
    except OSError as exc:
        raise ConfigError(f"allowlist {path}: {exc}") from exc
    except yaml.YAMLError as exc:
        raise ConfigError(f"allowlist {path}: not valid YAML ({exc})") from exc
    tools = raw.get("tools") if isinstance(raw, dict) else None
    if not isinstance(tools, list):
        raise ConfigError(f"allowlist {path}: expected a 'tools:' list")
    entries = []
    for i, t in enumerate(tools):
        if isinstance(t, str):
            t = {"id": t}
        if not isinstance(t, dict) or not t.get("id"):
            raise ConfigError(f"allowlist {path}: entry {i + 1} needs an 'id'")
        entries.append(AllowEntry(tool=str(t["id"]).lower(),
                                  instances={str(x).lower() for x in (t.get("instances") or [])}))
    return Allowlist(entries)
