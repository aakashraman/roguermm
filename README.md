# RogueRMM

**RogueRMM: Threat Hunting & Incident Response for Abused RMM Tools**

Point RogueRMM at a Windows host's evidence: a mounted image, a KAPE or Velociraptor triage folder, or loose hives
and event logs. It finds every remote monitoring and management (RMM) tool on the host and names who controls it.
It rebuilds what was done through it, maps the evidence to MITRE ATT&CK, and writes a Preserve, Contain, Eradicate
and Recover playbook for the responder.

It is read-only: RogueRMM never changes the host it analyses.

> **Status: phase 0 (foundation).** It loads the evidence and reports host identity and coverage. RMM detection,
> the attack story, ATT&CK mapping and the playbook arrive in phase 1. Design: [docs/DESIGN.md](docs/DESIGN.md).
> Artifact research: [docs/RMM-ARTIFACTS.md](docs/RMM-ARTIFACTS.md).

## Install (development)

```powershell
cd C:\Tools\roguermm
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
python scripts\fetch_test_samples.py
pytest -q
```

## Use

```powershell
roguermm triage --root E:\                           # mounted image
roguermm triage --root C:\Cases\HOST01\kape          # KAPE / Velociraptor folder
roguermm triage --root C:\Cases\HOST01 --out C:\Cases\HOST01\roguermm
roguermm triage --root C:\Cases\HOST01 --json        # report JSON on stdout
roguermm kb list                                     # curated RMM knowledge base
roguermm attack T1219.002 T1562.001                  # look up and validate ATT&CK IDs (pinned 20.1)
```

Each run writes `report.html`, `report.md` and `report.json` into the output folder.

## Licence

MIT. Reference data: MITRE ATT&CK (© The MITRE Corporation, used under its terms of use). LOLRMM (Apache-2.0)
and KapeFiles (MIT) are cited as sources in `docs/RMM-ARTIFACTS.md`.
