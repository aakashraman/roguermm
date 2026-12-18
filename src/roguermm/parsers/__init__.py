"""Dedicated tool parsers (the "Full" analysis depth). Each reads one tool's own artifacts and returns a ToolDetail:
who controls it, sessions, commands, transfers, settings and extra persistence.

    PARSERS = {tool id: function(evidence, instance) -> ToolDetail}

Tools without a parser still get the generic engine (detection, hunts, story, ATT&CK, playbook, log miner).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from ..model import SourceRef


@dataclass
class Controller:
    kind: str                       # relay | server | tenant | account | remote-id
    value: str
    port: int | None = None
    hosting: str | None = None      # cloud | self-hosted | None
    extra: dict = field(default_factory=dict)
    source: SourceRef | None = None


@dataclass
class Session:
    start: datetime | None
    end: datetime | None
    operator: str | None
    remote: str | None = None       # remote ID / IP when the tool logs it
    source: SourceRef | None = None
    auth: str | None = None         # how the session was accepted (AnyDesk: User / Passwd / Token)
    direction: str = "incoming"

    @property
    def minutes(self) -> int | None:
        if self.start and self.end:
            return max(0, int((self.end - self.start).total_seconds() // 60))
        return None


@dataclass
class Command:
    ts: datetime | None
    text: str | None                # None when only the length was logged
    via: str                        # e.g. "run script", "event 200"
    length: int | None = None
    source: SourceRef | None = None
    kind: str = "operator"          # operator: typed through the tool; config: a local command that set the tool up


@dataclass
class Transfer:
    ts: datetime | None
    action: str                     # Transfer, Run, RunElevated, pushed file...
    files: list[str]
    direction: str                  # to_endpoint | from_endpoint | unknown
    source: SourceRef | None = None


@dataclass
class Deployment:
    """One push from a deployment console (PDQ Deploy Database.db): what, by whom, to which hosts."""
    started: datetime | None
    finished: datetime | None
    package: str
    operator: str | None                 # the console user who started it
    console: str | None                  # the console host
    targets: list[str] = field(default_factory=list)
    statuses: dict[str, str] = field(default_factory=dict)        # target -> status
    command: str | None = None           # the package's command, when the console's audit log has it
    source: SourceRef | None = None


@dataclass
class ToolDetail:
    controllers: list[Controller] = field(default_factory=list)
    sessions: list[Session] = field(default_factory=list)
    commands: list[Command] = field(default_factory=list)
    transfers: list[Transfer] = field(default_factory=list)
    settings: dict[str, str] = field(default_factory=dict)        # notable config values
    settings_source: dict[str, SourceRef] = field(default_factory=dict)   # where a setting was read, when known
    persistence: list[tuple[str, SourceRef]] = field(default_factory=list)   # extra persistence spots
    versions: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    deployments: list[Deployment] = field(default_factory=list)   # pushes made FROM this host (deployment console)


def parsers() -> dict:
    """The dedicated parsers: the top 10 most abused RMMs plus the SANS poster tools (docs/DESIGN.md section 11)."""
    from . import anydesk, atera, logmein, pdq, screenconnect, splashtop, teamviewer, top10
    return {"screenconnect": screenconnect.parse, "anydesk": anydesk.parse, "teamviewer": teamviewer.parse,
            "logmein": logmein.parse, "atera": atera.parse, "splashtop": splashtop.parse,
            "simplehelp": top10.simplehelp, "netsupport": top10.netsupport, "rustdesk": top10.rustdesk,
            "meshagent": top10.meshagent, "action1": top10.action1, "pdq_deploy": pdq.parse}
