<p align="center">
  <a href="https://vinitrami-soc.github.io/intelpulse/web/">
    <img src="docs/readme/hero.png" width="100%" alt="IntelPulse 3.0. The SIEM that shows its working. Send it your logs. It finds the attack in them, puts the pieces in order, and shows the line, the rule and the arithmetic behind everything it says. Below the words, the console's overview: open alerts, events, the time to pick an alert up, log sources, a chart of new alerts by severity, and the hosts and people most at risk.">
  </a>
</p>

<p align="center">
  <b>IntelPulse is a small, self-hosted SIEM. It reads your logs, runs 66 detections over them as they arrive,<br>
  and explains every alert down to the line that caused it.</b><br>
  Free, open source, and running in your browser right now if you want to see it first.
</p>

<p align="center">
  <a href="https://github.com/vinitrami-Soc/intelpulse/actions/workflows/intelpulse.yml"><img alt="CI" src="https://github.com/vinitrami-Soc/intelpulse/actions/workflows/intelpulse.yml/badge.svg"></a>
  <a href="CHANGELOG.md"><img alt="Version" src="https://img.shields.io/github/v/tag/vinitrami-Soc/intelpulse?label=version&color=fe5729"></a>
  <a href="LICENSE"><img alt="MIT licence" src="https://img.shields.io/badge/license-MIT-green"></a>
  <img alt="Python 3.13" src="https://img.shields.io/badge/python-3.13-3776ab">
  <img alt="FastAPI" src="https://img.shields.io/badge/API-FastAPI-009688">
  <img alt="Mapped to MITRE ATT&CK" src="https://img.shields.io/badge/mapped%20to-MITRE%20ATT%26CK-c00">
  <a href="docs/DEPLOY.md"><img alt="Docker ready" src="https://img.shields.io/badge/docker-ready-2496ed"></a>
</p>

<p align="center">
  <a href="https://vinitrami-soc.github.io/intelpulse/web/#/console/dashboard"><b>Open the live demo</b></a> ·
  <a href="#get-started">Get started</a> ·
  <a href="docs/SIEM.md">The SIEM guide</a> ·
  <a href="docs/DEPLOY.md">Deploy your own</a> ·
  <a href="docs/API.md">API</a> ·
  <a href="docs/SCORING.md">Scoring model</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

<br>

<h2 align="center">Watch it catch something.</h2>

<p align="center">
  An address scans a web server, guesses a password over SSH, and settles in. On the left is what the machines<br>
  wrote. On the right is what IntelPulse made of it, line by line.
</p>

<p align="center">
  <a href="https://vinitrami-soc.github.io/intelpulse/web/"><img src="docs/readme/caught.gif" width="100%" alt="A recording of the front page. Raw firewall and SSH log lines scroll on the left, the ones that matter marked in red. On the right the alerts arrive in order: port scan, many failed sign-ins, password guessed after many failures, password file read, a download piped into a shell, a scheduled job, an SSH key added, command history wiped. The attacker's address reaches a risk of 89 out of 100, and the stages of the attack light up along the bottom."></a>
</p>

<p align="center">
  This is a recording of the front page, where the product's own engine runs in your browser. In the
  <a href="https://vinitrami-soc.github.io/intelpulse/web/#/console/dashboard">demo console</a>,<br>
  <b>Launch an attack</b> plays any of five against a made-up company while you watch.
</p>

<br>

<p align="center">
  <img src="docs/readme/how.png" width="100%" alt="How it works, in four steps. 1, Read: 21 kinds of log, by syslog, HTTP or the way Splunk's senders already do, into one set of field names. 2, Detect: 66 detections in Sigma, on each event as it arrives; community rules load too. 3, Reckon: alerts line up as one story, and every host, person and address gets a risk, with the sum. 4, Decide: a case with notes and a timeline, then a report, a ticket for Jira or ServiceNow, or STIX. The formats: Windows and Sysmon, Linux, AWS CloudTrail, Okta, Microsoft Entra ID, Kubernetes, nginx and Apache, Suricata, Zeek, Cisco ASA, FortiGate, CEF and LEEF, and any JSON.">
</p>

<br>

<p align="center">
  <img src="docs/readme/work.png" width="100%" alt="It shows its work. A risk opens to the alerts that made it, an alert to the lines that made it, a line to the bytes that arrived. Risk is 100 times one minus the product of one minus p. In front of a host at risk 99, with the nine alerts behind that number, a search counts failed sign-ins by address.">
</p>

<p align="center">
  Several weak signals about one host add up, and one noisy rule does not. The sum is printed under every number.<br>
  An address on a block list is scored the same way: what each source said, what it weighs, and
  <a href="docs/SCORING.md">the arithmetic</a>.
</p>

<br>

<p align="center">
  <img src="docs/readme/soc.png" width="100%" alt="From the first line to a closed case. What to do, what else happened, who has it, and what came of it. Workspaces keep each team's work to itself. Alerts by keyboard; notes and a timeline; Slack, Teams, Discord and email; Jira and ServiceNow; STIX 2.1; workspaces and roles. In front, a case with its notes; behind it, the alert queue and the ATT&CK coverage.">
</p>

<br>

<p align="center">
  <img src="docs/readme/private.png" width="100%" alt="Privacy: private by design. Logs say who did what, all day; they stay on your server, and only as long as you say. Day 0: what a case was made from, and its notes, are sealed with AES-256-GCM, bound to the case; log events stay readable, because they are searched. Day 30, by default: events and evidence are deleted; alerts, verdicts and notes stay; the days are set per workspace, 1 to 365. Three more cards: a hash-chained audit log, nothing loaded from anyone else, and keys shown only by their last four characters.">
</p>

<p align="center">
  What leaves the server is a single indicator, sent only to the intelligence sources a workspace turned on, and the<br>
  messages you asked for. The <a href="https://vinitrami-soc.github.io/intelpulse/web/privacy.html">privacy page</a> lists all of it, and
  <a href="docs/SECURITY.md">SECURITY.md</a> names the test behind every control.
</p>

<br>

<p align="center">
  <img src="docs/readme/numbers.png" width="100%" alt="By the numbers: measured, not claimed. 66 detections, each proven by raw logs it must catch and logs it must not. 73 ATT&CK techniques, from Enterprise 20.2. 3,460 of SigmaHQ's 3,807 community rules load as they are; of the 470 attacks SigmaHQ recorded for those rules, they catch 465. More than 1,800 automated checks on every pull request.">
</p>

<br>

<p align="center">
  <img src="docs/readme/more.png" width="100%" alt="One more thing: your own server, one command. A terminal runs ./deploy/setup.sh: it asks for the address people will open and a Cloudflare Tunnel token, writes deploy/.env readable by you alone, builds and starts IntelPulse, reports the database, the app and the tunnel healthy, and prints the setup address and a one-time code for the owner's account. Below: Postgres and Redis with the worker and beat in read-only containers; no open port, reached through a Cloudflare Tunnel; backups and updates, one script each, and a smoke test.">
</p>

<br>

## Get started

| | Try it | Run it on your machine | Run it for a team |
| --- | --- | --- | --- |
| **What** | The demo, in your browser, on synthetic data | Everything, with Docker | Postgres, Redis and a Cloudflare Tunnel, no open port |
| **How** | [Open the console](https://vinitrami-soc.github.io/intelpulse/web/#/console/dashboard) and launch an attack | `make keys && docker compose up --build` | `./deploy/setup.sh` ([DEPLOY.md](docs/DEPLOY.md)) |
| **Needs** | Nothing | Docker | A Linux machine with Docker (Oracle Cloud's Always Free Ampere machine is enough), and a domain on Cloudflare |

### On your machine

```bash
git clone https://github.com/vinitrami-Soc/intelpulse && cd intelpulse
make keys                   # once: the key that seals evidence and secrets
docker compose up --build
# Console  → http://localhost:8000   (the pages and the API on one origin)
# API docs → http://localhost:8000/docs
```

Then `docker compose exec api python -m app.cli setup-code` prints the one-time code that makes the owner's
account at `http://localhost:8000/#/setup`. The first screen offers sample data, or send something real.
Make a token with the scope `ingest` under **API tokens**, and:

```bash
sudo cat /var/log/auth.log | curl -H "Authorization: Bearer $TOKEN" --data-binary @- http://localhost:8000/api/events
```

You do not need any API keys to start. An intelligence source without one reports `skipped`, never "clean".

### For a team

```bash
git clone https://github.com/vinitrami-Soc/intelpulse && cd intelpulse
./deploy/setup.sh           # asks for the address and the tunnel token, starts everything
```

`setup.sh` writes the secrets, builds, starts Postgres, Redis, the app, its worker and beat, and the tunnel,
and prints the owner's setup code. `backup.sh`, `restore.sh` and `update.sh` do the rest. Step by step in
[DEPLOY.md](docs/DEPLOY.md), from an Oracle Cloud machine and a Cloudflare Tunnel to deploys from GitHub on
every release. Running it afterwards is in [SERVER.md](docs/SERVER.md).

### Without Docker

```bash
make install                 # venv + dependencies
make keys                    # once: ENCRYPTION_KEY in .env
make test                    # the backend's tests, no network required
make dev                     # http://localhost:8000, the console and /docs
make feeds                   # optional: import the real offline datasets (needs internet)
```

<br>

## What is in it

| | |
| :--- | :--- |
| **Log intake** | `POST /api/events`, Splunk's HTTP Event Collector at its own addresses (so Vector, Fluent Bit, OpenTelemetry, Docker and Cribl work as they are), syslog on UDP and TCP, and paste or upload. 21 formats are recognised without being told. |
| **Search** | A query language over every event: fields, networks, wildcards, regular expressions, `stats`, `top` and `rare`, with a histogram and the common values beside the results. |
| **Detections** | 66 built in, written in [Sigma](https://sigmahq.io) and mapped to ATT&CK. Paste community rules, write your own, try either on the last day of logs, and tune them with exceptions. A log source that goes quiet is an alert too. |
| **Alerts and risk** | Repeats fold into one alert. Each comes with what to do and what else happened. Hosts, people and addresses carry a risk with its sum. |
| **Cases** | Assignee, notes, timeline, related alerts. Reports in Markdown, issues in Jira and ServiceNow, STIX 2.1. |
| **Threat intelligence** | Eight sources asked at once about every address, domain, URL and hash: AbuseIPDB, AlienVault OTX, GreyNoise, ThreatFox, URLhaus, Feodo Tracker, FireHOL and GeoLite2, plus CISA KEV and NVD for CVEs. The offline ones keep working without internet. |
| **Messages** | Slack, Teams, Discord, a signed webhook or email, from the level you pick. |
| **Workspaces** | A team or one person each. Admins and analysts, invitations, scoped API tokens, and an audit log that proves it was not edited. |

It suits one server and a small organisation. It is not a data lake, it has no agents of its own, and it never
blocks or changes anything: it reads, and a person decides.

<details>
<summary><b>Architecture</b></summary>
<br>

```
  logs ─ HTTP, Splunk HEC, syslog ─┐        ┌─ Console (static HTML/CSS/JS, no framework)
                                   │        │  demo: the same engine, in the page
                 ┌─────────────────▼────────▼───────────────────┐
                 │  FastAPI   /api/events  /api/search           │
                 │            /api/alerts  /api/cases  /api/…    │
                 │  siem/: parsers, query, Sigma, detect         │
                 │  enrichment/ · scoring.py · services/         │
                 │  platform/: accounts, sessions, tokens,       │
                 │  AES-256-GCM, audit chain, budgets            │
                 └───┬──────────────┬─────────────┬─────────────┘
              ┌──────▼─────┐ ┌──────▼──────┐ ┌────▼─────────────┐
              │ Redis      │ │ PostgreSQL  │ │ Celery + beat    │
              │ quota cache│ │ events,     │ │ feeds, retention,│
              └────────────┘ │ alerts,     │ │ quiet sources,   │
                             │ cases, feeds│ │ messages         │
                             └─────────────┘ └──────────────────┘
```

**Stack:** Python 3.13 · FastAPI · httpx (async) · SQLAlchemy 2.0 (async) and Alembic · PostgreSQL/SQLite ·
Redis · Celery + beat · argon2id · AES-256-GCM · a vanilla JS console with no build step and no
dependencies · Docker Compose · Cloudflare Tunnel.

Log formats, detections and ATT&CK are data files. The server reads them in Python and the demo in
JavaScript, and the tests put the same logs through both and accept no difference. The console's design, and
why: [docs/DESIGN.md](docs/DESIGN.md). The design of 3.0:
[the v3 spec](docs/superpowers/specs/2026-12-29-intelpulse-v3-siem-design.md).

</details>

<details>
<summary><b>The API in one table</b></summary>
<br>

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/api/events`, `/services/collector/event` | Send logs, as they are or the way Splunk's senders do |
| `GET` | `/api/search?q=` | Events, a histogram and the common values, or a table from `stats` |
| `GET`/`PATCH` | `/api/alerts`, `/api/alerts/{id}` | The queue; acknowledge, assign, close with a verdict |
| `GET`/`POST`/`PATCH` | `/api/rules` | Detections: list, try, add, tune |
| `GET` | `/api/entities`, `/api/entity` | Who and what is at risk, and the sum |
| `GET`/`PATCH` | `/api/cases`, `/api/cases/{id}` | Cases, notes, reports, STIX |
| `POST` | `/api/triage`, `/api/alerts` | Look indicators up and score them; take an alert from another tool |
| `GET` | `/healthz`, `/api/scoring/model` | For monitors; the exact weights |

Scripts use API tokens (`read`, `triage` or `ingest`) made by an admin; the console uses its session. Full
reference with examples: [docs/API.md](docs/API.md).

</details>

<br>

## Tested, on every change

```bash
make test        # the backend: parsers, queries in memory and in SQL, every detection against raw logs,
                 # accounts and workspaces, sealing, retention, the security reviews' regressions
make test-web    # the browser's engine against the server's answers; design and asset guards
make test-ui     # Chromium: the console, the front page, phones and tablets, hostile input
make test-server # Chromium against a new server: setup, sign-in, logs in, alerts, cases, sign-out
make lint        # ruff
make audit       # pip-audit against the pinned requirements
```

More than 1,800 checks, all on every pull request and with the same commands. CI also builds the image, runs
`setup.sh` on Postgres, runs the smoke test, and backs up and restores. CodeQL scans Python, JavaScript and
the workflows, and `pip-audit` runs weekly on its own schedule, so a new advisory never turns an unrelated
pull request red. The tests need no network, no API keys and no Redis.

## Security, and honesty

Every data route needs a signed-in session (with its CSRF token on writes) or a scoped API token, and a
workspace sees only its own data. Outbound requests go to a fixed list of intelligence hosts, and to the
tracker and channels an admin set, over HTTPS with the address checked at every hop. Text from a log is
somebody else's text, and possibly an attacker's: it is escaped wherever it is drawn, never becomes a link,
and cannot start a formula in an export. Three rounds of review found 32 issues, each fixed and recorded:
[September](docs/SECURITY-AUDIT.md), [November](docs/SECURITY-REVIEW.md) and
[December](docs/SECURITY-REVIEW-3.0.md). Every control and the test behind it is in
[docs/SECURITY.md](docs/SECURITY.md).

A source that failed says `skipped` or `error`, never "clean". The coverage map says a gap is a gap. The advice on
an alert is defensive only: block, hunt, isolate, revoke, patch. Please report a vulnerability privately, as
[SECURITY.md](SECURITY.md) describes.

## What's next

- [x] Accounts, workspaces and roles, sealed evidence with retention, an audit chain, and a deploy kit (2.0)
- [x] Log intake, search, detections, risk, notes, notifications and STIX 2.1 (3.0)
- [ ] More intelligence: MalwareBazaar, VirusTotal, Shodan InternetDB, EPSS, RDAP, urlscan.io
- [ ] An External Dynamic List for firewalls, MISP export, and the handoff from [PhishHawk](https://github.com/vinitrami-Soc/phishhawk)
- [ ] Single sign-on (OIDC)
- [ ] Prometheus metrics, and a shared rate limiter for more than one replica

## Contributing

A detection that missed something, or cried wolf, is the most useful report there is. New formats, rules and
fixes are welcome too: see [CONTRIBUTING.md](CONTRIBUTING.md). Changes are recorded in
[CHANGELOG.md](CHANGELOG.md).

<br>

<p align="center">
  Built by <a href="https://vinitrami-soc.github.io/">Vinit Rami</a>: offensive-security background, defensive engineering focus.<br>
  Also by the same hands: <a href="https://github.com/vinitrami-Soc/phishhawk">PhishHawk</a>, phishing email triage for SOC teams.<br>
  <sub>MIT licence, see <a href="LICENSE">LICENSE</a>. Every screenshot is of synthetic data: RFC 5737 addresses, RFC 2606 names, made-up people.</sub>
</p>
