"""Fleet hunt queries: turn one host's findings into searches for the rest of the estate.

Two questions, each as Microsoft Defender XDR / Sentinel KQL and Splunk SPL (Sysmon + Windows Security / System):

  same controller  the servers, relays and IPs this host's RMM tools report to (who else talks to them?)
  same tool        the tools' executables, hashes, service names and vendor domains (where else is it installed?)

Queries are text only: RogueRMM never runs them. Values come from the evidence, so they are quoted for each
language (KQL verbatim strings, SPL escaped strings), never pasted raw.
"""

from __future__ import annotations

import ntpath
import re

from ..util import normalise_win_path

MAX_VALUES = 25
LOOKBACK = "30d"


def _kq(v: str) -> str:
    """KQL verbatim string: @"..." with embedded quotes doubled."""
    return '@"' + v.replace('"', '""') + '"'


def _sq(v: str) -> str:
    """SPL string: backslashes and quotes escaped."""
    return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _uniq(values, limit=MAX_VALUES) -> list[str]:
    out, seen = [], set()
    for v in values:
        v = (v or "").strip()
        if v and v.lower() not in seen:
            seen.add(v.lower())
            out.append(v)
    return out[:limit]


def _ip(v: str) -> bool:
    return bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}|[0-9a-f:]+:[0-9a-f:]*", v, re.I))


def collect(instances) -> dict[str, list[str]]:
    """The values worth hunting for, by kind."""
    hosts, ips, exes, sha1, services, domains, tools = [], [], [], [], [], [], []
    for i in instances:
        if i.authorized is True:                      # allowlisted: not something to hunt for
            continue
        tools.append(i.name)
        d = i.detail
        for c in (d.controllers if d else []):
            if c.kind in ("relay", "server"):
                (ips if _ip(c.value) else hosts).append(c.value)
            elif c.kind in ("relay-ip", "remote-ip"):
                ips.append(c.value)
        for p in i.exe_paths:
            exes.append(ntpath.basename(normalise_win_path(p) or p))
        exes += sorted(i.tool.exe_names)[:8]          # the tool's usual names, in case it is installed normally
        sha1 += i.sha1s
        services += [s.name for s in i.services]
        domains += [x.lstrip("*.") for x in i.tool.domains if x and "*" not in x.lstrip("*.")]
    return {"tools": _uniq(tools), "hosts": _uniq(hosts), "ips": _uniq(ips),
            "exes": _uniq(e.lower() for e in exes if e.lower().endswith((".exe", ".scr", ".msi"))),
            "sha1": _uniq(s.lower() for s in sha1), "services": _uniq(services), "domains": _uniq(domains)}


def build_fleet_hunts(instances) -> list[dict]:
    v = collect(instances)
    out = []
    if v["hosts"] or v["ips"]:
        kql = [f"DeviceNetworkEvents\n| where Timestamp > ago({LOOKBACK})"]
        cond = []
        if v["hosts"]:
            cond.append("RemoteUrl has_any (" + ", ".join(_kq(h) for h in v["hosts"]) + ")")
        if v["ips"]:
            cond.append("RemoteIP in (" + ", ".join(_kq(x) for x in v["ips"]) + ")")
        kql.append("| where " + " or ".join(cond))
        kql.append("| summarize Connections=count(), FirstSeen=min(Timestamp), LastSeen=max(Timestamp)\n"
                   "    by DeviceName, InitiatingProcessFileName, InitiatingProcessFolderPath, RemoteUrl, RemoteIP, RemotePort")
        spl = []
        if v["hosts"]:
            spl.append("(EventCode=22 QueryName IN (" + ", ".join(_sq(h) for h in v["hosts"]) + "))")
            spl.append("(EventCode=3 DestinationHostname IN (" + ", ".join(_sq(h) for h in v["hosts"]) + "))")
        if v["ips"]:
            spl.append("(EventCode=3 DestinationIp IN (" + ", ".join(_sq(x) for x in v["ips"]) + "))")
        out.append({
            "id": "controller", "title": "Other hosts talking to the same controller",
            "why": "These servers / relays control the RMM tools on this host. Any other device that reaches them is "
                   "very likely under the same operator's control.",
            "values": v["hosts"] + v["ips"],
            "kql": "\n".join(kql),
            "spl": "index=* source=\"*Sysmon*\" (" + " OR ".join(spl) + ")\n"
                   "| stats count min(_time) as first max(_time) as last by host, Image, QueryName, "
                   "DestinationHostname, DestinationIp, DestinationPort"})
    if v["exes"] or v["sha1"]:
        cond = []
        if v["exes"]:
            cond.append("FileName in~ (" + ", ".join(_kq(e) for e in v["exes"]) + ")")
        if v["sha1"]:
            cond.append("SHA1 in~ (" + ", ".join(_kq(s) for s in v["sha1"]) + ")")
        spl = []
        if v["exes"]:
            names = ", ".join(_sq("*\\" + e) for e in v["exes"])
            spl.append(f"Image IN ({names})")
            spl.append(f"NewProcessName IN ({names})")
        if v["sha1"]:
            spl.append("Hashes IN (" + ", ".join(_sq(f"*SHA1={s.upper()}*") for s in v["sha1"]) + ")")
        out.append({
            "id": "process", "title": "Other hosts running the same tools",
            "why": "Executables and hashes of the RMM tools found here (plus each tool's usual file names): where "
                   "else is it installed or run?",
            "values": v["exes"] + v["sha1"],
            "kql": f"DeviceProcessEvents\n| where Timestamp > ago({LOOKBACK})\n| where " + " or ".join(cond) + "\n"
                   "| summarize Runs=count(), FirstSeen=min(Timestamp), LastSeen=max(Timestamp)\n"
                   "    by DeviceName, FileName, FolderPath, SHA1, InitiatingProcessFileName",
            "spl": "index=* (EventCode=1 OR EventCode=4688) (" + " OR ".join(spl) + ")\n"
                   "| stats count min(_time) as first max(_time) as last by host, Image, NewProcessName, ParentImage"})
    if v["services"]:
        out.append({
            "id": "service", "title": "Other hosts with the same service",
            "why": "Service names the RMM tools installed here (7045 / 4697). Renamed services (MeshAgent as a "
                   "Windows-looking name) are the strongest match.",
            "values": v["services"],
            "kql": f"DeviceEvents\n| where Timestamp > ago({LOOKBACK})\n| where ActionType == \"ServiceInstalled\"\n"
                   "| extend ServiceName = tostring(parse_json(AdditionalFields).ServiceName)\n"
                   "| where ServiceName in~ (" + ", ".join(_kq(s) for s in v["services"]) + ")\n"
                   "| project Timestamp, DeviceName, ServiceName, InitiatingProcessFileName, AdditionalFields",
            "spl": "index=* ((EventCode=7045 ServiceName IN (" + ", ".join(_sq(s) for s in v["services"]) + ")) OR "
                   "(EventCode=4697 ServiceName IN (" + ", ".join(_sq(s) for s in v["services"]) + ")))\n"
                   "| stats count min(_time) as first max(_time) as last by host, ServiceName, ImagePath, "
                   "ServiceFileName"})
    vendor = [d for d in v["domains"] if d.lower() not in {h.lower() for h in v["hosts"]}]
    if vendor:
        out.append({
            "id": "vendor", "title": "Other hosts reaching the same RMM vendors",
            "why": "The vendor cloud domains of the tools found here. Expect your own MSP's traffic: compare the hits "
                   "with the allowlist.",
            "values": vendor,
            "kql": f"DeviceNetworkEvents\n| where Timestamp > ago({LOOKBACK})\n| where RemoteUrl has_any ("
                   + ", ".join(_kq(d) for d in vendor) + ")\n"
                   "| summarize Connections=count(), LastSeen=max(Timestamp) by DeviceName, RemoteUrl, "
                   "InitiatingProcessFileName",
            "spl": "index=* source=\"*Sysmon*\" EventCode=22 QueryName IN ("
                   + ", ".join(_sq("*" + d) for d in vendor) + ")\n"
                   "| stats count max(_time) as last by host, QueryName, Image"})
    return out


def render_markdown(hunts: list[dict], host: str | None) -> str:
    lines = [f"# Fleet Hunts{f' from {host}' if host else ''}", "",
             f"Queries built from this host's evidence (last {LOOKBACK}). RogueRMM does not run them: paste them into "
             "Microsoft Defender XDR / Sentinel (KQL) or Splunk (SPL) and adjust index and time range.", ""]
    if not hunts:
        lines.append("Nothing to hunt for: no RMM tool outside the allowlist.")
    for h in hunts:
        lines += [f"## {h['title']}", "", h["why"], "", "Values: " + ", ".join(f"`{x}`" for x in h["values"]), "",
                  "KQL (Defender XDR / Sentinel)", "", "```kql", h["kql"], "```", "",
                  "SPL (Splunk, Sysmon / Windows logs)", "", "```spl", h["spl"], "```", ""]
    return "\n".join(lines)
