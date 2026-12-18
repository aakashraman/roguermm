# Knowledge base: one YAML file per RMM

`src/roguermm/kb/rmm/<id>.yml` describes one RMM tool: how to find it, which artifacts matter, what it can do
(ATT&CK), and how to evict it. Curated entries are the **Full** analysis depth. From phase 1, the LOLRMM catalog
covers every other tool, and a curated entry overrides and extends the LOLRMM entry it names in `lolrmm`.

`roguermm kb validate` and the unit tests check every file against this schema. A revoked ATT&CK ID, a regex that
does not compile, or an unknown artifact status fails the build.

## Fields

| Field | Required | Meaning |
|---|---|---|
| `id` | yes | lowercase `a-z0-9_`, unique; the file name |
| `name` | yes | display name |
| `aliases` | no | other names (old product names, rebrands) |
| `vendor` | no | vendor |
| `lolrmm` | no | the LOLRMM `Name` this entry overrides (phase 1 merge) |
| `attack_software` | no | ATT&CK software ID, e.g. `S0591` |
| `depth` | yes | `full`, `standard` or `generic` |
| `detect` | yes | how the tool is recognised (below) |
| `artifacts` | no | forensic artifacts (below) |
| `capabilities` | no | what the tool can do, as ATT&CK techniques with what to look for |
| `remediation` | no | playbook steps per stage: `preserve`, `contain`, `eradicate`, `recover` |

### `detect`

All regexes are Python `re`, case-insensitive. At least one of `service_names`, `image_paths`, `executables` or
`uninstall_names` is required.

| Key | Type | Matched against |
|---|---|---|
| `service_names` | regex list | service key names (capture group 1 = instance ID, if the tool has one) |
| `image_paths` | regex list | service ImagePath, Run commands, any recorded executable path |
| `executables` | file names | Prefetch, Amcache, BAM, 4688/Sysmon image names, files on disk |
| `uninstall_names` | regex list | Uninstall DisplayName |
| `paths` | path globs | install folders (`*` wildcard, `%VAR%` allowed) |
| `event_providers` | regex list | event log provider names |
| `domains` | globs | DNS / Sysmon 22 / proxy / SRUM network destinations |
| `artifact_names` | file-name globs | config files that identify the tool in any folder (`*.msh`, `client32.ini`): catches renamed binaries |
| `products` | regexes | PE Product / description names (Amcache, Sysmon 1 `Product`), built into the file: catches renamed binaries (`^MeshCentral\b.*Agent`) |

### `artifacts[]`

| Key | Meaning |
|---|---|
| `id` | unique within the file |
| `kind` | `registry`, `file`, `evtx`, `network` or `process` |
| `path` | where it is (placeholders like `<id>`, `<user>`, `<version>` allowed) |
| `what` | what it proves, in one line |
| `status` | `verified` (primary source), `unverified` (needs a lab test) or `lab` (confirmed in our lab) |

**Rule:** a parser may only *rely* on `verified` or `lab` artifacts. It reads `unverified` ones opportunistically
and labels them "unconfirmed format" in the report.

### `capabilities[]`

| Key | Meaning |
|---|---|
| `technique` | current ATT&CK ID (validated against the pinned version) |
| `what` | the capability in plain words |
| `look_for` | the artifacts that would show it was used: the report's "look for" hints |

### `remediation`

Lists of plain steps. Placeholders such as `<service name>`, `<service exe>`, `<relay host>` and `<id>` are filled
from the evidence when the report is built (phase 1). Steps are suggestions; RogueRMM never runs them.

## Example

See `src/roguermm/kb/rmm/screenconnect.yml`. Sources for every artifact are in `docs/RMM-ARTIFACTS.md`.
