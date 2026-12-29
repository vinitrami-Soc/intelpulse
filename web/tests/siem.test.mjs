/* The browser's SIEM engine against the server's answers.
 *
 * backend/tests/fixtures/siem_parity.json holds what backend/app/siem made of every source's logs,
 * every rule's cases and a list of queries, good and bad. Each has to come out the same here.
 * PARITY=file runs another one: python scripts/build_siem_fixtures.py --fuzz 5000 7 > file
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const E = require("../assets/siem-engine.js");
const file = process.env.PARITY || new URL("../../backend/tests/fixtures/siem_parity.json", import.meta.url);
const parity = JSON.parse(readFileSync(file, "utf8"));
const rules = new E.RuleSet(E.rules);
const views = [];

function different(list, compare) {
  const wrong = [];
  list.forEach((item) => {
    try { compare(item); }
    catch (error) { wrong.push(JSON.stringify(item[0]).slice(0, 700) + "\n" + String(error.message).slice(0, 900)); }
  });
  assert.equal(wrong.length, 0, wrong.length + " of " + list.length + " differ:\n\n" + wrong.slice(0, Number(process.env.SHOW || 3)).join("\n\n"));
}

test("every record becomes the same event and matches the same rules", () => {
  different(parity.events, ([record, t, fields, matched, message]) => {
    const event = E.parse(record, parity.base);
    views.push(E.view(event));
    assert.deepEqual({ t: event.t, fields: { ...event.fields }, message: event.message }, { t, fields, message: message === null ? record : message });
    assert.deepEqual(rules.match(E.view(event)).sort(), matched);
  });
});

function sameAnswers(list, over) {
  different(list, ([text, query, short, hits]) => {
    let mine;
    try { mine = E.parseQuery(text); }
    catch (error) {
      assert.ok(error instanceof E.QueryError, error.stack);
      assert.equal(query, null, "refused here: " + error.message);
      assert.equal(error.message, short);
      if (hits !== null) assert.equal(error.at, hits);
      return;
    }
    assert.notEqual(query, null, "accepted here, refused there: " + short);
    assert.deepEqual(mine, query);
    assert.deepEqual(E.simplify(mine.where), short);
    for (const matches of [E.compileTest(mine.where), E.compileTest(short)]) {
      assert.deepEqual(over.flatMap((view, i) => (matches(view) ? [i] : [])), hits);
    }
  });
}
test("every query is read alike, finds the same events, or is refused with the same words", () => sameAnswers(parity.queries, views.slice(0, parity.over)));
test("every regular expression means the same", () => sameAnswers(parity.patterns, parity.values));

test("a value written into a query finds itself and nothing else", () => {
  const parts = ["C:\\", "\\", "\\\\srv\\", "\"", "a", " b ", "*", "?", "/", "(", "|", "and", "é", "😀", "\n", ".", "$", "^", "[", "%", ":", "::", "10.0.0.0/8", ">5"];
  const rng = (() => { let a = 7; return () => { a = (a * 48271) % 2147483647; return a / 2147483647; }; })();
  const values = ["C:\\temp\\", "C:\\Program Files\\", "and", "say \"hi\"", "a\\\"b", "/x/", "x\\"].concat(Array.from({ length: 3000 }, () =>
    Array.from({ length: 1 + Math.floor(rng() * 5) }, () => parts[Math.floor(rng() * parts.length)]).join("")));
  values.forEach((value) => {
    const test_ = E.compileTest(E.parseQuery("x:" + E.exact(value)).where);
    assert.ok(test_({ x: value }), JSON.stringify(value) + " is not found by " + E.exact(value));
    assert.ok(!test_({ x: value + "z" }) && !test_({ x: "z" + value }), E.exact(value) + " finds more than " + JSON.stringify(value));
  });
});

test("every rule and query can be written as the query that means it", () => {
  const trees = E.rules.filter((r) => r.where).map((r) => r.where).concat(parity.queries.filter((q) => q[1]).map((q) => q[2]));
  different(trees.map((t) => [t]), ([tree]) => {
    const text = E.write(tree);
    const again = E.compileTest(E.parseQuery(text).where), first = E.compileTest(tree);
    views.forEach((view) => assert.equal(again(view), first(view), text));
  });
});

test("a slash in a pattern is escaped once", () => {
  [{ f: "x", like: "/healthz*" }, { f: "x", like: "*/a/b?" }, { f: "x", re: "^/a\\/b\\\\/" }].forEach((tree) => {
    const again = E.compileTest(E.parseQuery(E.write(tree)).where), first = E.compileTest(tree);
    ["/healthz", "/healthz/x", "\\/healthz", "q/a/bc", "/a/b\\/", "/a/b/"].forEach((x) => assert.equal(again({ x }), first({ x }), E.write(tree) + " on " + x));
  });
});

test("a query that matches everything is written as one", () => {
  const views_ = [{ message: "x" }, { "user.name": "a" }, {}];
  ["*", "**", "a and *", "not *", "\"\"", "user:**", "user:*** or *"].forEach((text) => {
    const tree = E.parseQuery(text).where, again = E.parseQuery(E.write(tree)).where;
    assert.doesNotMatch(E.write(tree), /\/\//, text);
    views_.forEach((view) => assert.equal(E.compileTest(again)(view), E.compileTest(tree)(view), text));
  });
});

test("every rule makes the same alerts of the same logs", () => {
  different(parity.cases, ([timed, alerts]) => {
    const events = timed.map(([at, record]) => { const event = E.parse(record, at); return { t: event.t, view: E.view(event) }; });
    assert.deepEqual(E.run(rules, events).map((a) => ({ ...a, group: { ...a.group } })), alerts);
  });
});
