# IntelPulse 3.0: from alert triage to a SIEM

Status: approved for build (the owner gave a free hand on scope, additions and removals).
Written 2026-12-29 against v2.1.0 (`f301477`).

## 1. Why

IntelPulse 2 answers "is this indicator bad?". It needs a SIEM in front of it to say which indicators
to ask about. 3.0 is that SIEM: logs go in, are normalised, searched and run through detections; what
fires becomes an alert; an alert becomes a case, scored by the intelligence engine that already exists.

## 2. What the audit found

| # | Finding | What 3.0 does |
| --- | --- | --- |
| 1 | **Every second worker task fails on Postgres.** `asyncio.run` gives each Celery task a new event loop while the asyncpg pool belongs to the last one. The retention sweep and the feed refreshes fail half the time; `/healthz` stays green because the heartbeat succeeds every other minute. Reproduced on Postgres 16. | One loop per worker process; CI checks consecutive tasks on the real kit |
| 2 | **The demo's numbers are typed, not counted.** The overview says 127 open findings above a severity bar that adds up to 40, and the same dashboard repeats under Triage queue. | Delete the typed tables. The demo runs the real engine on a synthetic day of logs |
| 3 | **ATT&CK is out of date.** MITRE replaced Defense Evasion with Stealth and Defense Impairment in 2026; two hand-kept technique tables (Python and JavaScript) still use the old one. | One generated table from Enterprise 20.2, used by both |
| 4 | Each console view exists twice, once for the demo and once for a server. | Each view is written once over one data interface with two sources |
| 5 | Triage history, Triage queue and SOC tickets are the same list with different filters; Attack surface, Attack narratives and Intelligence sources each show one table. | Merge into Cases, Entities, Detections (coverage) and Sources |
| 6 | The console is a card inside a marketing page: 1,180 px wide, under the site's nav, on a tool people use all day. | A full-window app shell |
| 7 | `bulk_triage` (a task nothing calls, fixed to workspace 1), `virustotal_api_key` (read by nothing), and the 1.x `API_TOKEN`, announced for removal in 3.0. | Delete |
| 8 | Cases have no notes, no timeline, and nobody is told when one opens. | Notes, a timeline and notifications |

## 3. Principles

1. **One event model, one query language, one detection format.** Search, detection rules, exceptions
   and saved searches all compile to the same expression tree.
2. **Content is data.** Parsers, rules and ATT&CK are files, not code. Python (the server) and
   JavaScript (the demo, in the browser) each have a small interpreter for them. Differential tests
   run the same logs and the same queries through both and allow no different answer.
3. **Every number on screen is counted from events**, and says over which window.
4. **Every view once.** `window.IntelPulseSiem` has one set of methods; the demo's source is the
   in-browser engine and a server's is the API. Same shapes, same panes.
5. **Every rule is proven** by raw log lines it must catch and lines it must not.

## 4. The pipeline

```
collect            normalise            detect                 investigate            respond
HTTP events   ┐                     event rules (Sigma)  ┐
Splunk HEC    │   parsers (data) →  correlation rules    ├→  alert → entity risk →  case → ticket,
syslog        ├→  one flat event    threat-intel match   │   search, pivots         notification,
file / paste  ┘   + the raw line    silent sources       ┘   ATT&CK coverage        report, STIX
```

### 4.1 The event

A flat map of ECS names to **strings**, plus the raw line. Columns: `id`, `workspace_id`, `t` (epoch
milliseconds), `received`, `dataset`, `category`, `action`, `outcome`, `host`, `user`, `src_ip`,
`dst_ip` (lower-cased copies, indexed), `fields` (JSON), `message` (the raw line, at most 8 KB),
`rules` (ids that matched). Strings only, so SQLite, Postgres, Python and JavaScript compare alike.

Events are stored in the clear, unlike a case's input: a SIEM has to search them. The privacy page
says so; retention is per workspace (30 days unless set, 1 to 365) and one press deletes them all.

### 4.2 Parsers

`content/parsers.yml`: a list tried in order. A `line` parser is a guard and regular expressions
whose named groups are field names (`user__name` is `user.name`); a `json` parser is a guard, a map
from field to source paths, and a case table on the event code. CEF, LEEF, key=value and the syslog
headers (RFC 3164, RFC 5424) are readers in code. Formats: OpenSSH, sudo/su/PAM/useradd/cron, UFW and
iptables, nginx/Apache access logs, Windows Security, Sysmon, PowerShell, AWS CloudTrail, Okta,
Microsoft Entra ID, Suricata, Zeek, Kubernetes audit, Cisco ASA, FortiGate, CEF, LEEF, ECS JSON, and
generic key=value and syslog. Nothing is dropped: a line no parser knows is kept as `generic`.

### 4.3 The query language

```
source.ip:203.0.113.0/24 and event.outcome:failure
user:(alice or bob) and not host:dc-*
process.command_line:*-enc* | top 10 host.name
http.response.status_code >= 500 | stats count by host.name, url.path
```

`and or not ( )`, `field:value`, wildcards, `field:(a or b)`, comparisons, CIDR, `/regex/`, quoted
phrases, free text over the raw line, and one pipe: `stats count|dc(field) by …`, `top N field`,
`rare N field`. Short names (`ip`, `src`, `dst`, `user`, `host`, `cmd`, `proc`, `status`…) reach the
fields analysts mean. Parsed to a tree, then evaluated in memory or compiled to SQL with bound values
only. Regular expressions run with a time limit.

### 4.4 Detections

Sigma YAML, so community rules load too: field modifiers, `condition` expressions, and Sigma
correlations (`event_count`, `value_count`, `temporal`, `temporal_ordered`). `intelpulse:` adds what
Sigma has no word for: what to group an alert by, how long to fold repeats into it, and what to do
about it. A built-in pack, tuned per workspace (off, level, exceptions written as queries), and custom
rules made from a search or pasted as Sigma.

Detection runs as events arrive. An event rule is evaluated on each event; a correlation rule asks,
for each event that matches its base rule, how many matches its group had in the window ending at that
event. Both answers depend only on the events, not on how they were batched.

### 4.5 Alerts and risk

One alert per rule and group. A repeat inside the fold window raises its count instead of making
another. Status `open → acknowledged → closed` with a verdict, an assignee, the events behind it, and
one press to open a case, which goes through the existing alert intake: indicators extracted, enriched,
scored, ticket written.

An entity's risk is `100 × (1 − Π(1 − pᵢ))` over the distinct rules that named it in the last seven
days, where `pᵢ` is the rule's level (critical .8, high .5, medium .25, low .1, informational .02)
halved every 48 hours. Several weak signals add up, one noisy rule does not, and the arithmetic is
shown, as it is for an indicator.

## 5. The console

A full-window shell: a rail, a top bar (search from anywhere, time range, live state), the pane.

| Group | Pane | Replaces |
| --- | --- | --- |
| | Overview | Overview |
| Detect | Alerts, Search, Detections (rules, ATT&CK coverage, edit) | Attack narratives |
| Investigate | Cases, Entities, Campaigns | Triage queue, Triage history, SOC tickets, Attack surface, Campaign graph |
| Intelligence | Workbench, Indicators, Sources | Workbench, All indicators, Intelligence sources |
| Collect | Log sources | (new) |
| Workspace | Settings, Team, API tokens, Audit, Profile, Server | the same |

Old addresses forward. `Ctrl K` opens a command palette. The look stays: Outfit, JetBrains Mono for
machine data, ink and paper, one flame. Tables get denser, corners smaller inside panes.

The demo is the product: a synthetic company's last 24 hours, generated as raw logs, parsed and run
through the detections in the visitor's browser, then kept live. Attack scenarios can be launched and
watched being caught.

## 6. Limits and safety

- Bodies: 5 MB a batch (gzip accepted, and bounded after it is opened), 10,000 events, 8 KB a line,
  200 fields an event, 2 KB a value. Beyond a limit is truncated and counted, never silently lost.
- A daily event budget for each workspace, set by the owner.
- Every query carries the workspace, a time range, a row limit and a statement timeout.
- Log text is hostile: escaped wherever it is drawn, never a link, never a formula in a CSV export.
- Notification addresses go through the egress guard the ticket sinks use.
- `ingest` tokens can send events and nothing else.

## 7. Order of work

1. Foundations: the worker's loop, ATT&CK 20.2, dependencies, dead code.
2. The engine in Python: events, parsers, queries, Sigma, the rule pack.
3. Storage and the API: ingest, HEC, syslog, search, alerts, risk, retention.
4. The engine in JavaScript, the synthetic day, differential tests.
5. The console: shell and panes, over both sources.
6. Cases: notes, timeline, notifications, STIX.
7. The site, the docs, the deploy kit.
8. Hard testing: fuzzing, load, three browser engines, phones, accessibility, a security review.
