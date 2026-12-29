# The SIEM

How a line of log becomes an alert, an alert becomes a case, and where to change what happens on the way.
The requests are in [API.md](API.md#sending-events); running a server is in [SERVER.md](SERVER.md).

![An alert: what happened, what to do, and what else happened around it](screenshots/alert.png)

## Sending logs

Make a token under **API tokens** with the scope `ingest`. It can send events and read nothing. Then use
whichever of these your sender already speaks:

| Sender | How |
| --- | --- |
| A script, a file, `curl` | `POST /api/events` with lines or JSON, gzip accepted |
| Vector, Fluent Bit, OpenTelemetry Collector, Docker, Cribl | their Splunk HEC output, with the server's address and the token |
| Firewalls, routers, rsyslog | syslog on UDP or TCP 5514, through the `syslog` service of the deploy kit |
| A person | **Log sources** in the console: paste lines, or choose a file |

You do not say what the format is. 21 are recognised: OpenSSH, sudo, PAM and su, account changes, cron,
the Linux audit log, UFW and iptables, nginx and Apache, Cisco ASA, FortiGate, CEF, LEEF, Windows
(Security, Sysmon and PowerShell), AWS CloudTrail, Okta, Microsoft Entra ID (sign-ins and audit), Suricata,
Zeek, Kubernetes audit, and any JSON that already uses ECS names. A line that fits none of them is kept as
`generic`, with its syslog header and its `key=value` pairs read. It can still be searched.

**Log sources** shows who sends what, how much, and when each was last heard. A source that has sent
nothing for a day raises an alert, since nothing else can notice what no longer arrives.

### The syslog service

```bash
# deploy/.env: SYSLOG_TOKEN is an ingest token; SYSLOG_BIND the inner address to listen on
docker compose -f deploy/compose.yml --profile syslog up -d
```

Syslog has no password and no encryption. It listens on `127.0.0.1` until `SYSLOG_BIND` names an address,
which should be one on your own network and never a public one.

## An event

A flat map of names to text, the time, and the line as it arrived. The names are
[ECS](https://www.elastic.co/docs/reference/ecs) where ECS has one, so `source.ip` means the same thing in
an SSH log and in CloudTrail. What a source says beyond that keeps a name of its own
(`aws.userIdentity.type`, `winlog.TargetUserName`).

A line is kept to 8 KB and an event to 200 fields; the rest is cut, and an event that lost fields says so in
`event.truncated`. Events are deleted after the workspace's retention days (30 unless an admin sets 1 to 365).

## Searching

```
outcome:failure src:203.0.113.0/24
user:(alice or bob) and not host:dc-*
cmd:*-enc* "failed password" status>=500
category:authentication outcome:failure | stats count, dc(user) by src
| rare 10 process.name
```

Terms side by side mean `and`. `field:value` ignores case, `*` and `?` are wildcards, an address can be a
network, `/…/` is a regular expression, and words without a field are looked for in the raw line. A query
that ends in `stats`, `top` or `rare` answers with a table. The short names (`src`, `user`, `cmd`) and the
rest of the grammar are in [API.md](API.md#searching).

![A search that counts failed sign-ins by address](screenshots/search.png)

Open an event and each of its values has a button to search only for it, and one to leave it out. **Save** keeps a search
for the workspace, and **Make it a detection** turns it into a rule.

## Detections

66 detections are built in, covering 73 ATT&CK techniques (Enterprise 20.2). Each is proven in the test
suite by raw log lines it must catch and lines it must not. They live in
[`backend/app/siem/content/rules`](../backend/app/siem/content/rules), in
[Sigma](https://sigmahq.io), the format the industry shares rules in. 50 of them look at one event; the
other 16 look at several, such as a sign-in that works after ten that failed.

### Your own

**Detections**, **New detection** takes a query with a title and a level, or a Sigma rule pasted whole.
**Try it** runs the rule over the hours the console is showing, before you save it.

```yaml
title: Backup account used at a desk
description: svc_backup signs in from the backup server and from nowhere else.
level: high
tags: [attack.t1078]
logsource: {category: authentication}
detection:
  selection:
    event.action: logon
    event.outcome: success
    user.name: svc_backup
  filter:
    source.ip|cidr: 10.20.4.0/24
  condition: selection and not filter
intelpulse:
  group_by: [user.name, source.ip]
  fold: 1h
  respond:
    - Call whoever looks after the backups before you disable the account.
```

`intelpulse:` is optional and says what Sigma has no word for: what one alert is about, how long repeats
join it, and what to do. Sigma's correlations work too (`event_count`, `value_count`, `value_sum`,
`temporal`, `temporal_ordered`).

Community rules can be pasted as they are. Of the 3,807 in SigmaHQ's repository, 3,460 load, and those
catch 465 of the 470 attacks SigmaHQ recorded for them; `scripts/sigma_check.py` runs the comparison. A
rule that needs something the engine does not have is refused with the reason. It is never loaded meaning
something else.

### Tuning

Open a rule to switch it off, change its level, or add an exception. An exception is a query with a note
(`host:scanner-01`, "our own scanner"), and an event it matches does not count for that rule. Tuning belongs
to the workspace and is in its audit log.

**ATT&CK coverage** draws the techniques that have a rule, and which of them fired this week. An empty
column is a gap in what you would notice, not a sign that nothing happened.

## Alerts

One alert is one rule and one group: *password guessed after many failures*, for `203.0.113.10` on
`web-01`. Repeats inside the fold window raise its count. An alert is open, then acknowledged, then closed
with a verdict (true positive, benign or false positive), and can be given to someone. `J` and `K` move
through the list.

Beside the events and the advice, an alert lists **what else happened** to the same host, person or address
within a day. That is usually where a single line turns out to be the third step of something.

### Risk

Every host, person and address that an alert names has a risk from 0 to 100:

```
risk = 100 × (1 − Π(1 − p))
```

There is one *p* for each different rule that named it in the last seven days: 0.8 for a critical rule, 0.5
high, 0.25 medium, 0.1 low, 0.02 informational, each halved every 48 hours. Three medium rules in one
afternoon make 58, which is more than one high rule. The same rule firing three hundred times still counts
once. Alerts closed as benign or false do not count. **Entities** shows the sum for each one.

![A host at 99, and the nine alerts that make it so](screenshots/entity.png)

## Cases

**Open a case** on an alert looks its indicators up in the workspace's intelligence sources, scores them
([SCORING.md](SCORING.md)) and writes the report. The case is as urgent as its worst indicator or the alert
that opened it, whichever is higher, so an attack with nothing to look up is not filed as informational.

A case has an assignee, notes, and a timeline of everything done to it. Later alerts can be added to it, and
closing it closes them. The case leaves as a Markdown report, a STIX 2.1 bundle, or an issue in Jira or
ServiceNow.

![A case with its notes and timeline](screenshots/case.png)

### Telling people

**Settings**, **Telling people** sends new alerts from a level you choose, and new cases, to Slack, Teams,
Discord, a webhook of your own or email. Everything one batch of logs raised is one message. A channel gets
at most 30 an hour. What cannot be delivered is tried again for about an hour, and the channel shows the
error. A webhook can carry a signature ([API.md](API.md#telling-people)).

## Limits

| | |
| --- | --- |
| One request | 5 MB as sent, 25 MB unpacked, 10,000 events |
| One workspace, a day | 1,000,000 events, unless the owner changes it in **Server** |
| One query | 4,000 characters; a regular expression gets 50 ms an event |
| One rule | 64 KB of Sigma; a correlation looks back at most 7 days |

### How fast

Measured on Postgres 16 with 4 cores and one server process, with 1.5 million events in the last day (1.5 GB
with indexes):

| | |
| --- | --- |
| Taking logs in, a third of them failed sign-ins and blocked connections | 1,700 events a second |
| The overview | 0.4 s |
| A search by user, network or words, 24 hours | 0.3 to 0.4 s |
| A word that is nowhere, 7 days | 0.2 s |
| `stats count, dc(user) by src` over 430,000 matches | 0.6 s |

`scripts/load.py` asks the same of your own server.

This is one server with Postgres, and it is meant for a small organisation. If you need several
collectors, cold storage or a year of logs online, you need a different product.

## How it is built

```
collect              read                    detect                  investigate         respond
/api/events    ┐                       event rules          ┐
Splunk HEC     ├─▶ parsers.yml ─▶ event ─▶ correlations     ├─▶ alert ─▶ risk ─▶ case ─▶ report, ticket,
syslog         │   + the raw line      block lists, feeds   │   search, coverage          STIX, message
paste, upload  ┘                       a source gone quiet  ┘
```

| Part | Where |
| --- | --- |
| Formats | `backend/app/siem/content/parsers.yml`, read by `parse.py` |
| Rules | `backend/app/siem/content/rules/*.yml`, compiled by `sigma.py` |
| The query language | `query.py` in memory, `sql.py` in the database |
| When matches become an alert | `detect.py` |
| ATT&CK | `content/attack.json`, generated from MITRE's release by `scripts/build_attack.py` |
| Storage, risk, sources | `backend/app/services/logs.py`, `detections.py`, `search.py` |

Formats, rules and techniques are data. The server reads them in Python and the demo reads the same files
in JavaScript (`web/assets/siem-engine.js`), and the tests put the same logs and queries through both and
accept no difference. After changing any of them, run `make content`.
