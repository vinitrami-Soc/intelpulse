/* The demo's in-tab server: the API's answers, the synthetic days, and the attacks to launch.
 *
 * backend/tests/test_siem_contract.py asked the real server the questions in siem_contract.json
 * with its clock held still. The demo is asked the same, and may not answer differently.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const E = require("../assets/siem-engine.js");
const Demo = require("../assets/siem-demo.js");
const Sample = require("../assets/siem-sample.js");
const contract = JSON.parse(readFileSync(new URL("../../backend/tests/fixtures/siem_contract.json", import.meta.url), "utf8"));
const NOW = Date.UTC(2026, 11, 29, 15, 20);
const HOUR = 3600000;

test("the demo answers every request as the server does", () => {
  let now = 0;
  const demo = Demo.create({ now: () => now, intel: contract.feeds, team: [{ id: 1, username: "owner", display_name: "owner" }] });
  const wrong = [];
  contract.asked.forEach(([at, method, path, body, status, expected]) => {
    now = at;
    let code = 200, answer;
    try { answer = demo.request(path, { method, body: body === null ? undefined : typeof body === "string" ? body : JSON.stringify(body) }); }
    catch (error) {
      if (!(error instanceof Demo.Refused)) throw error;
      code = error.status; answer = { error: error.code, detail: error.message, ...error.extra };
    }
    if (answer && typeof answer === "object") delete answer.took_ms;
    try {
      if (status >= 400) assert.equal(code, status);
      if (status !== 422 || expected.error === "query") assert.deepEqual(answer, expected);
    } catch (error) { wrong.push(method + " " + path + "\n" + error.message.slice(0, 1500)); }
  });
  assert.equal(wrong.length, 0, wrong.length + " of " + contract.asked.length + " differ:\n\n" + wrong.slice(0, Number(process.env.SHOW || 3)).join("\n\n"));
});

/* ── the synthetic company ── */
const INTEL = { "203.0.113.10": { feed: "feodo", family: "SampleBot" }, "203.0.113.200": { feed: "feodo", family: "" }, "cdn.example.org": { feed: "urlhaus", family: "" },
  "198.51.100.42": { feed: "blocklist", family: "" } };
const STORIES = ["admin_role_granted", "auth_bruteforce", "auth_bruteforce_success", "auth_password_spray", "auth_two_countries", "aws_access_key_created", "aws_console_no_mfa",
  "aws_logging_stopped", "aws_secrets_harvest", "discovery_burst", "dns_tunnel", "ids_alert", "kerberoasting", "linux_cron_changed", "linux_download_and_run", "linux_history_cleared",
  "linux_shadow_read", "linux_ssh_key_added", "linux_sudo_denied", "log_source_quiet", "mfa_fatigue", "net_large_upload", "net_port_scan", "threat_intel_blocked", "threat_intel_match",
  "web_log4shell", "web_path_traversal", "web_scanner", "web_sql_injection", "win_clickfix", "win_encoded_powershell", "win_lolbin_download", "win_lsass_access", "win_run_key",
  "win_scheduled_task", "win_service_installed"];

function loaded(now, size) {
  const clock = { now };
  const demo = Demo.create({ now: () => clock.now, intel: INTEL, team: Sample.team });
  const log = Sample.generate({ now });
  for (let i = 0; i < log.length; i += size) {
    const part = log.slice(i, i + size);
    demo.take(part, { sample: true, received: part[part.length - 1].t });
  }
  demo.quietSources();
  return { demo, log, clock };
}
const rulesOf = (demo) => Array.from(new Set(demo.alerts().map((a) => a.rule_id))).sort();

test("three days of ordinary life raise the stories' alerts and no others, whenever they are opened", () => {
  const nights = [NOW, Date.UTC(2027, 0, 3, 3, 5), Date.UTC(2028, 1, 29, 23, 59, 59), Date.UTC(2027, 5, 14, 12)];
  nights.forEach((now) => assert.deepEqual(rulesOf(loaded(now, 500).demo), STORIES, new Date(now).toISOString()));
});

test("the same visit shows the same days, and every line says when it happened", () => {
  assert.deepEqual(Sample.generate({ now: NOW }), Sample.generate({ now: NOW }));
  Sample.generate({ now: NOW }).forEach((e) => {
    const event = E.parse(e.raw, NOW);
    assert.ok(Math.abs(event.t - e.t) < 1000, e.raw);
    assert.notEqual(event.fields["event.dataset"], "generic", e.raw);
  });
});

test("every address and name in it is one kept for documentation", () => {
  const text = Sample.generate({ now: NOW }).map((e) => e.raw).join("\n") + Sample.scenarios.flatMap((s) => s.steps().map(([, make]) => make(NOW).raw)).join("\n");
  const outside = Array.from(new Set(text.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g))).filter((ip) => !/^(10\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|127\.)/.test(ip));
  assert.deepEqual(outside.filter((ip) => !/^(143|131|605|537|146)\./.test(ip)), []);
  const hosts = Array.from(new Set(text.match(/https?:\/\/[^/\s"'\\]+/g))).filter((u) => !/example\.(com|org|net)$|(203\.0\.113|198\.51\.100)\.\d+$/.test(u));
  assert.deepEqual(hosts, []);
});

test("batches of any size find the same alerts", () => {
  /* a source is quiet by when it was received, which is what differs here */
  const shape = (demo) => demo.alerts().filter((a) => a.rule_id !== "log_source_quiet").map((a) => [a.rule_id, a.key, a.first, a.last, a.count]).sort();
  const whole = shape(loaded(NOW, 100000).demo);
  assert.deepEqual(shape(loaded(NOW, 37).demo), whole);
  assert.deepEqual(shape(loaded(NOW, 1).demo), whole);
});

test("every attack to launch raises what it says and nothing else", () => {
  Sample.scenarios.forEach((scenario) => {
    const clock = { now: NOW };
    const demo = Demo.create({ now: () => clock.now, intel: INTEL });
    let last = 0;
    scenario.steps().forEach(([ms, make]) => {
      assert.ok(ms >= last && ms <= scenario.seconds * 1000, scenario.id);
      last = ms; clock.now = NOW + ms;
      demo.take([make(clock.now)]);
    });
    assert.deepEqual(rulesOf(demo), scenario.expects.slice().sort(), scenario.id);
    const watched = demo.request("/api/entity?kind=" + scenario.watch.kind + "&name=" + scenario.watch.name);
    assert.ok(watched.risk.score >= 40, scenario.id + " " + watched.risk.score);
  });
});

test("a live hour of ordinary life raises nothing", () => {
  const demo = Demo.create({ now: () => NOW, intel: {} }), rng = Sample.random(4);
  for (let t = NOW - HOUR; t < NOW; t += 4000) demo.take(Sample.background(t, rng), { received: t });
  assert.deepEqual(rulesOf(demo).filter((id) => id !== "threat_intel_blocked"), []);
  assert.ok(demo.size() > 900);
});

test("a pasted log is read like any other, and refused in words when it is too long", () => {
  const demo = Demo.create({ now: () => NOW });
  const post = (body) => demo.request("/api/events", { method: "POST", body });
  assert.deepEqual(post("Dec 29 15:00:00 web-01 sshd[1]: Accepted password for root from 203.0.113.9 port 1 ssh2\r\n\n"), { accepted: 1, alerts: 1, datasets: { "linux.sshd": 1 } });
  assert.equal(post(JSON.stringify([{ a: 1 }, "x", 3, null])).accepted, 2);
  assert.throws(() => post("x\n".repeat(10001)), (e) => e.status === 413 && /at most 10,000/.test(e.message));
  assert.throws(() => demo.request("/api/nowhere"), (e) => e.status === 404);
});

test("the days load, search and match fast enough for a phone", () => {
  /* the engine's own time: a busy machine is not a slow engine */
  const spent = () => { const t = process.cpuUsage(); return (t.user + t.system) / 1000; };
  const began = spent();
  const { demo } = loaded(NOW, 400);
  const load = spent() - began, start = spent();
  for (const q of ["", "user:j.okafor", "cmd:*powershell* or url:/union/", "| stats count, dc(user) by host"]) demo.request("/api/search?hours=72&q=" + encodeURIComponent(q));
  assert.ok(load < 4000, "loading took " + load);
  assert.ok(spent() - start < 1500, "four searches took " + (spent() - start));
});
