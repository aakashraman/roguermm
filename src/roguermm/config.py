"""The allowlist: the remote-access tools, instances and controllers your organisation approved.

    # allowlist.yml
    tools:
      - id: teamviewer                     # catalog or KB id, or the tool's name (roguermm catalog search <text>)
      - id: screenconnect
        instances: [b4c1d2e3f4a5b6c7]      # optional: only these instance IDs (ScreenConnect thumbprint)
        controllers: [support.mymsp.com]   # optional: only these relays / servers / tenants control it

A tool listed with no instances and no controllers is approved wherever it points. With instances or controllers,
the tool must match at least one of each list that is given: this is how a legitimate product run by someone else
(a rogue ScreenConnect cloud trial next to your MSP's ScreenConnect) is caught.

Without an allowlist RogueRMM cannot say a tool is unauthorized; it reports "authorization unknown" and judges on
behaviour (hidden installs, lures, daisy chains...).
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
    controllers: set[str] = field(default_factory=set)


@dataclass
class Allowlist:
    entries: list[AllowEntry]

    def check(self, tool_id: str, tool_name: str, instance_id: str | None,
              controllers: list[str] | None = None) -> tuple[bool, str]:
        controllers = [c.lower() for c in (controllers or [])]
        for e in self.entries:
            if e.tool not in (tool_id.lower(), tool_name.lower()):
                continue
            if e.instances and not (instance_id and instance_id.lower() in e.instances):
                return False, (f"{tool_name} is allowlisted, but only instances {', '.join(sorted(e.instances))}"
                               f" (this one: {instance_id or 'unknown'})")
            if e.controllers:
                if not controllers:
                    return False, (f"{tool_name} is allowlisted only for controllers "
                                   f"{', '.join(sorted(e.controllers))}; this one's controller is unknown")
                if not any(c in e.controllers for c in controllers):
                    return False, (f"{tool_name} is allowlisted only for controllers "
                                   f"{', '.join(sorted(e.controllers))}; this one uses {', '.join(controllers)}")
            what = f"{tool_name}" + (f" instance {instance_id}" if e.instances else "") + \
                   (f" via {', '.join(controllers)}" if e.controllers else "")
            return True, f"{what} is allowlisted"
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
                                  instances={str(x).lower() for x in (t.get("instances") or [])},
                                  controllers={str(x).lower() for x in (t.get("controllers") or [])}))
    return Allowlist(entries)
