# Security review, December 2026 (IntelPulse 3.0)

What 3.0 added to the scope of the [November review](SECURITY-REVIEW.md): taking logs in (HTTP, Splunk's
protocol, syslog), the query language and Sigma rules people write, alerts, notes, and messages to chat
channels and webhooks. As before, each finding was reproduced on the code as it stood, fixed, and pinned by
a test that fails without the fix.

## Summary

Nine findings, all fixed. D5 needed only reach of the syslog port; each of the others needed an account. Five were in
2.0 and 2.1 too.

| # | Finding | Severity | Since | Top 10:2025 |
| --- | --- | --- | --- | --- |
| D1 | An admin's own password could be set without the current one | Medium | 2.0 | A07 |
| D2 | An answer was sent before its transaction was saved | Medium | 2.0 | A10 |
| D3 | Trying a rule with a slow regular expression stopped the whole server | Medium | unreleased | A06 |
| D4 | One workspace's slow rule held up every workspace's logs | Medium | unreleased | A06 |
| D5 | Long syslog lines made the receiver stop for good | Medium | unreleased | A10 |
| D6 | The egress guard did not see an IPv4 address written inside an IPv6 one | Low | 2.0 | A01 |
| D7 | The answer of an address an admin typed was read without a limit | Low | 2.0 | A06 |
| D8 | A channel's error named the inside address a host resolves to | Low | unreleased | A02 |
| D9 | Values no column can hold were a `500` | Low | 2.0 | A10 |

## Findings

**D1.** The profile asks for the current password. `PATCH /api/users/{id}`, where an admin sets a member's,
accepted the caller's own id, so eight hours of a stolen admin session could be made permanent. The console
never offered it. It is refused now, with a pointer to the profile. Found by the API fuzzer, which signed
itself out.

**D2.** FastAPI ends a dependency with `yield` after the answer has been sent. The database session was one, so
a commit that failed had already been answered `200`, and a feed's refresh, which runs in the background of its
request, held the audit log's newest row locked for as long as it took. Routes take the session as `DB`, which
commits when the route returns.

**D3 and D4.** A pattern such as `(a|a)+$` takes its whole time limit, 50 ms, on every event. Trying a rule ran
over up to 20,000 events on the thread that answers requests, and any member may try a rule. Taking logs in ran
elsewhere, but Python runs one thread at a time and the matcher did not let go. Trying now has a thread of its
own and the search's time limit; the matcher lets other threads run; and a pattern gets one second of a batch,
after which it is left out of the rest and the log says so. Ten thousand events with such a pattern take 1 s
where they would have taken 8 minutes.

**D5.** The receiver sent up to 1,000 lines in one request. A thousand lines of 16 KB are more than the server
takes, and a request refused for its size was kept and sent again, for ever, with every later line behind it.
Anyone who can send a datagram to the port could do that. Requests and the waiting queue are bounded in bytes
now, and a request that is refused for its size is halved.

**D6.** `::ffff:127.0.0.1` is an IPv6 address and not in the IPv6 ranges the guard blocks, and the system
connects to `127.0.0.1`. A webhook's host with such an address could reach the inside. TLS still has to verify
the host's name, which an inside service will not have a certificate for, so what it gave was whether a port
answers. Mapped, compatible, NAT64, 6to4 and Teredo addresses are opened and the inner one is checked.

**D7.** A tracker's or a webhook's address may answer with anything, of any length. At most 1 MB is read, less
when it is compressed, and nothing of a webhook's answer but its status.

**D8.** Testing a channel answered "resolved to non-routable address 10.0.0.5", which lets an admin of one
workspace read the inside DNS of the server's network. The reason goes to the server's log.

**D9.** A number wider than its column, a zero byte in text, a `null` status. Every route is now sent such values,
made from the OpenAPI document, on SQLite and Postgres (`tests/test_api_fuzz.py`).

## What was checked and holds

- **Workspaces.** Every SIEM route reads its rows through the caller's workspace; another's event, alert, rule,
  search, note or channel is a `404`. `tests/test_platform_isolation.py` asks for each with someone else's id.
- **An `ingest` token** can send and read nothing: not its own events, not the list of sources.
- **Queries** are parsed to a tree and compiled with bound values. The workspace and the time range are added
  outside the query's text. Sigma is read with a safe loader that refuses aliases.
- **Text from logs** in the console, reports, exports, tickets and messages:
  `web/tests/siem.spec.mjs` and `security.spec.mjs` paste hostile lines and look for elements, requests and
  formulas; `tests/test_notify.py` for mentions and links.
- **Notes and channel addresses** are sealed, bound to their row, and follow a key rotation.

## Residual risk

- **A sender can bury an attack.** Whoever holds an `ingest` token, or can reach the syslog port, can send lines
  that raise thousands of alerts. Repeats fold and a channel hears at most 30 an hour, but the queue fills. Give
  each sender its own token, so that one can be revoked, and keep syslog on an inner network.
- **Events are readable in the database.** They are searched, so they are not sealed. Encrypt the disk.
- **On SQLite a search has no time limit.** The deploy kit uses Postgres, which has.
- **An admin can make the server connect to any public host over HTTPS**, by adding a webhook or a tracker. It
  learns whether the host answered, and nothing of what it said.
- What the November review [left open](SECURITY-REVIEW.md#residual-risk) still stands.

## Method

1. Read every router, service and module 3.0 added, asking who may call it, what an attacker controls, and what
   it costs.
2. Sent about 50,000 requests made from the OpenAPI document to an owner's session, on SQLite and Postgres.
3. Loaded 1.5 million events and watched what one slow request does to the others.
4. Read CodeQL's results on every pull request, and `pip-audit` on the pinned requirements.
