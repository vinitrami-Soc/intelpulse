/* IntelPulse browser engine.
 *
 * A faithful port of the backend's extraction, scoring and report modules so
 * that demo mode behaves exactly like the real pipeline — same regexes, same
 * weights, same authority floor, same verdict bands. Only the intelligence is
 * different: demo mode reads the bundled synthetic dataset, live mode calls the
 * FastAPI service. Keeping one formula in two places is a deliberate trade:
 * the static GitHub Pages build has to run with no backend at all.
 */
(function (root, factory) {
  /* the generated content (ATT&CK among it): a script before this one in a page, a module in Node */
  const content = root.INTELPULSE_CONTENT || (typeof require === "function" ? require("./siem-content.js") : null);
  const api = factory(content);
  root.IntelPulseEngine = api;
  if (typeof module === "object" && module.exports) module.exports = api;
})(typeof self !== "undefined" ? self : this, function (content) {
  "use strict";

  // ---------------------------------------------------------------- weights
  const WEIGHTS = {
    abuseipdb: 1.0, otx: 0.9, threatfox: 1.2, urlhaus: 1.1,
    local_blocklist: 1.0, greynoise: 0.6, geoip: 0.25
  };
  const AUTHORITY = {
    threatfox: 0.95, urlhaus: 0.95, local_blocklist: 0.9,
    abuseipdb: 0.8, otx: 0.7, greynoise: 0.5, geoip: 0.3
  };
  const THRESHOLDS = { low: 15, medium: 40, high: 70, critical: 85 };
  const GREYNOISE_BENIGN_MULTIPLIER = 0.45;

  /* MITRE ATT&CK, Enterprise: the server's own table (backend/app/siem/attack.py), generated */
  const ATTACK = content.attack;
  const TAG_TECHNIQUES = [
    ["brute", "T1110"], ["ssh", "T1110"], ["phish", "T1566"], ["ransom", "T1486"],
    ["locker", "T1486"], ["ddos", "T1498"], ["dos attack", "T1499"], ["port scan", "T1595"],
    ["scanner", "T1595"], ["web app attack", "T1190"], ["sql injection", "T1190"],
    ["exploit", "T1190"], ["proxy", "T1090"], ["tor", "T1090"], ["c2", "T1071"],
    ["botnet", "T1071"], ["cobalt", "T1071"], ["loader", "T1105"], ["stealer", "T1105"],
    ["payload", "T1105"]
  ];

  // ------------------------------------------------------------- extraction
  const URL_RE = /\bhttps?:\/\/[^\s<>"'\)\]\},]{4,2048}/gi;
  const IPV4_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
  const HASH_RE = /\b[a-f0-9]{32}\b|\b[a-f0-9]{40}\b|\b[a-f0-9]{64}\b/gi;
  /* Bounded like the backend's, for the same reason: unbounded, both were
     quadratic on "a.a.a.a…" and a long paste froze the tab. */
  const EMAIL_RE = /\b[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,253}\.[a-z]{2,24}\b/gi;
  const CVE_RE = /\bCVE-\d{4}-\d{4,7}\b/gi;
  const DOMAIN_RE = /\b(?:(?!-)[a-z0-9-]{1,63}(?<!-)\.){1,20}[a-z]{2,24}\b/gi;

  /* the server's own lists (backend/app/ioc.py, tlds.py), generated: a list typed here fell behind,
     and the demo took `j.okafor` and `index.html` for domains */
  const FILE_SUFFIXES = new Set(content.domains.files.split(" ")), TLDS = new Set(content.domains.tlds.split(" "));

  const JSON_IOC_KEYS = new Set(["ip", "ipaddress", "ip_address", "src_ip", "dst_ip", "sourceip",
    "destinationip", "src", "dst", "remoteaddress", "remoteip", "clientip", "host", "hostname",
    "domain", "url", "uri", "request_url", "referer", "hash", "sha256", "sha1", "md5", "filehash",
    "hashes", "process_hash", "sender", "from", "recipient", "to", "email", "cve"]);

  /* RFC 5737 / 3849 documentation ranges. Non-routable in reality, which is why
     the bundled demo dataset uses them — nothing here can defame a real host. */
  const DOC_RANGES = [[[192, 0, 2], 24], [[198, 51, 100], 24], [[203, 0, 113], 24]];

  function refang(text) {
    return String(text)
      .replace(/\[\s*\.\s*\]/g, ".").replace(/\(\s*\.\s*\)/g, ".").replace(/\{\s*\.\s*\}/g, ".")
      .replace(/\s+dot\s+/gi, ".").replace(/\[\s*:\s*\]/g, ":")
      .replace(/\[\s*@\s*\]/g, "@").replace(/\(\s*@\s*\)/g, "@")
      .replace(/\bhxxps/gi, "https").replace(/\bhxxp/gi, "http")
      .replace(/\[\s*(https?)\s*\]/gi, "$1");
  }

  function defang(value) {
    return String(value).replace(/http/g, "hxxp").replace(/\./g, "[.]");
  }

  function ipOctets(value) {
    const parts = value.split(".");
    if (parts.length !== 4) return null;
    const nums = parts.map(Number);
    if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    return nums;
  }

  function isDocumentationIp(nums) {
    return DOC_RANGES.some(([prefix]) =>
      prefix.every((octet, index) => octet === nums[index]));
  }

  function isPublicIp(value, options) {
    const nums = ipOctets(value);
    if (!nums) return false;
    const [a, b] = nums;
    if (options && options.allowDocumentation && isDocumentationIp(nums)) return true;
    if (a === 0 || a === 10 || a === 127 || a >= 224) return false;          // this-net, private, loopback, multicast/reserved
    if (a === 172 && b >= 16 && b <= 31) return false;                        // RFC1918
    if (a === 192 && b === 168) return false;                                 // RFC1918
    if (a === 169 && b === 254) return false;                                 // link-local
    if (a === 100 && b >= 64 && b <= 127) return false;                       // CGNAT
    if (a === 198 && (b === 18 || b === 19)) return false;                    // benchmarking
    if (isDocumentationIp(nums)) return false;                                // documentation
    return true;
  }

  const isTld = (label) => (label.startsWith("xn--") ? label.length > 4 : /^[a-z]{2}$/.test(label) || TLDS.has(label));
  /* declared: its place already says it is a host (of a URL, after an @, typed alone), so it cannot be a file */
  function isPlausibleDomain(value, declared) {
    const host = String(value).replace(/^\.+|\.+$/g, "").toLowerCase();
    if (!host.includes(".") || host.length > 253) return false;
    const tld = host.split(".").pop();
    if ((!declared && FILE_SUFFIXES.has(tld)) || !isTld(tld)) return false;
    return !/^(?:\d{1,3}\.){3}\d{1,3}$/.test(host);
  }

  function urlHost(url) {
    const match = /^https?:\/\/(?:[^/@\s]+@)?([^/:\s]+)/i.exec(url);
    return match ? match[1].toLowerCase() : null;
  }

  function classify(value, options) {
    const token = String(value).trim().replace(/[,;]+$/, "");
    if (!token) return null;
    if (new RegExp("^" + CVE_RE.source + "$", "i").test(token)) return "cve";
    if (/^https?:\/\/\S+$/i.test(token)) return "url";
    if (/^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/i.test(token)) return "hash";
    if (/^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,24}$/i.test(token)) return "email";
    if (ipOctets(token)) return isPublicIp(token, options) ? "ip" : null;
    return isPlausibleDomain(token, true) ? "domain" : null;
  }

  function walkJson(node, out) {
    if (Array.isArray(node)) { node.forEach((item) => walkJson(item, out)); return; }
    if (node && typeof node === "object") {
      Object.keys(node).forEach((key) => {
        const value = node[key];
        if (typeof value === "string" && JSON_IOC_KEYS.has(key.toLowerCase().replace(/-/g, "_"))) {
          out.push(value);
        }
        walkJson(value, out);
      });
      return;
    }
    if (typeof node === "string") out.push(node);
  }

  function contextFor(text, token) {
    const index = text.indexOf(token);
    if (index < 0) return "";
    const start = text.lastIndexOf("\n", index) + 1;
    const end = text.indexOf("\n", index);
    return text.slice(start, end === -1 ? text.length : end).trim().slice(0, 220);
  }

  function extract(text, options) {
    options = options || {};
    if (!text) return [];
    const candidates = [];
    const trimmed = String(text).trim();
    if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
      try { walkJson(JSON.parse(trimmed), candidates); }
      catch (_) { candidates.push(text); }
    } else {
      candidates.push(text);
    }

    const haystack = refang(candidates.join("\n"));
    const found = new Map();

    function add(raw, type, normalised) {
      let value = String(normalised || raw).trim().replace(/[.,;)]+$/, "");
      if (type !== "url" && type !== "cve") value = value.toLowerCase();
      if (type === "cve") value = value.toUpperCase();
      const key = type === "url" ? value : value.toLowerCase();
      if (found.has(key)) return;
      found.set(key, { value: value, type: type, original: raw, context: contextFor(haystack, raw) });
    }

    const urls = haystack.match(URL_RE) || [];
    urls.forEach((url) => {
      add(url, "url");
      const host = urlHost(url);
      if (host && ipOctets(host)) { if (isPublicIp(host, options)) add(host, "ip"); }
      else if (host && isPlausibleDomain(host, true)) add(host, "domain");
    });

    let masked = haystack;
    urls.forEach((url) => { masked = masked.split(url).join(" ".repeat(url.length)); });

    (masked.match(CVE_RE) || []).forEach((m) => add(m, "cve", m.toUpperCase()));
    (masked.match(HASH_RE) || []).forEach((m) => add(m, "hash", m.toLowerCase()));
    (masked.match(EMAIL_RE) || []).forEach((m) => {
      add(m, "email", m.toLowerCase());
      const domain = m.split("@")[1];
      if (isPlausibleDomain(domain, true)) add(domain, "domain");
    });
    (masked.match(IPV4_RE) || []).forEach((m) => { if (isPublicIp(m, options)) add(m, "ip"); });
    (masked.match(DOMAIN_RE) || []).forEach((m) => { if (isPlausibleDomain(m)) add(m, "domain"); });

    const order = { ip: 0, domain: 1, url: 2, hash: 3, email: 4, cve: 5 };
    const list = Array.from(found.values()).sort((a, b) =>
      (order[a.type] - order[b.type]) || a.value.localeCompare(b.value));
    return options.limit ? list.slice(0, options.limit) : list;
  }

  // ---------------------------------------------------------------- scoring
  function verdictFor(score) {
    if (score >= THRESHOLDS.critical) return "critical";
    if (score >= THRESHOLDS.high) return "high";
    if (score >= THRESHOLDS.medium) return "medium";
    if (score >= THRESHOLDS.low) return "low";
    return "informational";
  }

  function deriveAttackIds(sources) {
    const ids = [];
    const blob = [];
    sources.forEach((source) => {
      (source.attack_ids || []).forEach((id) => { if (!ids.includes(id)) ids.push(id); });
      (source.tags || []).forEach((tag) => blob.push(String(tag).toLowerCase()));
      (source.malware_families || []).forEach((family) => blob.push(String(family).toLowerCase()));
      ["top_categories", "threat_types"].forEach((key) => {
        const value = (source.facts || {})[key];
        if (Array.isArray(value)) value.forEach((entry) => blob.push(String(entry).toLowerCase()));
      });
    });
    const text = blob.join(" ");
    TAG_TECHNIQUES.forEach(([needle, id]) => {
      if (text.includes(needle) && !ids.includes(id)) ids.push(id);
    });
    return ids;
  }

  /* An id MITRE has revoked resolves to its replacement; each technique once, as first named. */
  function describeTechniques(ids) {
    const own = (map, key) => (Object.prototype.hasOwnProperty.call(map, key) ? map[key] : undefined);
    return Array.from(new Set(ids.map((id) => own(ATTACK.revoked, id) || id))).map((id) => {
      const entry = own(ATTACK.techniques, id) || ["Unmapped technique", []];
      const tactics = entry[1].map((n) => ATTACK.tactics[n]);
      return {
        id: id, name: entry[0], tactic: tactics[0] || "Unknown", tactics: tactics,
        url: "https://attack.mitre.org/techniques/" + id.replace(".", "/") + "/"
      };
    });
  }

  function scoreIndicator(indicator, sources, listEntry) {
    const answered = sources.filter((s) => s.status === "ok" || s.status === "clean");
    const contributions = [];
    const modifiers = [];
    let weightedSum = 0, weightTotal = 0, authorityFloor = 0;

    answered.forEach((source) => {
      (source.signals || []).forEach((signal) => {
        const weight = WEIGHTS[signal.key] !== undefined ? WEIGHTS[signal.key] : 0.5;
        if (weight <= 0) return;
        const value = Math.max(0, Math.min(1, Number(signal.value) || 0));
        const authority = AUTHORITY[signal.key] !== undefined ? AUTHORITY[signal.key] : 0.5;
        weightedSum += weight * value;
        weightTotal += weight;
        authorityFloor = Math.max(authorityFloor, value * authority);
        contributions.push({
          provider: source.provider, signal: Number(value.toFixed(3)), weight: weight,
          weighted: Number((weight * value).toFixed(3)), rationale: signal.rationale || ""
        });
      });
    });

    const weightedMean = weightTotal ? weightedSum / weightTotal : 0;
    let score = Math.max(weightedMean, authorityFloor) * 100;

    const greynoise = answered.find((s) => s.provider === "greynoise");
    if (greynoise && (greynoise.facts || {}).classification === "benign") {
      score *= GREYNOISE_BENIGN_MULTIPLIER;
      modifiers.push("GreyNoise classifies this as benign internet background noise (" +
        ((greynoise.facts || {}).actor || "known scanner") + "), score damped x" +
        GREYNOISE_BENIGN_MULTIPLIER);
    }
    if (greynoise && (greynoise.facts || {}).riot) {
      score = Math.min(score, 45);
      modifiers.push("GreyNoise RIOT: common business service, capped below High");
    }
    if (listEntry && listEntry.list_type === "allow") {
      score = 0;
      modifiers.push("analyst allowlist: " + (listEntry.reason || "no reason recorded"));
    } else if (listEntry && listEntry.list_type === "block") {
      score = Math.max(score, 90);
      modifiers.push("analyst blocklist: " + (listEntry.reason || "no reason recorded"));
    }

    const finalScore = Math.round(Math.max(0, Math.min(100, score)));
    const applicable = sources.filter((s) => s.status !== "skipped");
    const coverage = applicable.length ? answered.length / applicable.length : 0;
    const corroborating = contributions.filter((c) => c.signal >= 0.5).length;
    const agreement = finalScore >= THRESHOLDS.medium
      ? Math.min(1, corroborating / 2)
      : Math.min(1, answered.length / 3);
    let confidence = Math.min(1, 0.2 + 0.5 * coverage + 0.3 * agreement);
    if (listEntry) confidence = 1;

    const tags = [], families = [];
    answered.forEach((source) => {
      (source.tags || []).forEach((tag) => { if (!tags.includes(tag)) tags.push(tag); });
      (source.malware_families || []).forEach((f) => { if (!families.includes(f)) families.push(f); });
    });
    contributions.sort((a, b) => b.weighted - a.weighted);

    return {
      value: indicator.value,
      type: indicator.type,
      context: indicator.context || "",
      score: finalScore,
      verdict: (listEntry && listEntry.list_type === "allow") ? "allowlisted" : verdictFor(finalScore),
      confidence: Number(confidence.toFixed(2)),
      evidence: contributions,
      modifiers: modifiers,
      tags: tags.slice(0, 12),
      malware_families: families.slice(0, 8),
      attack_techniques: describeTechniques(deriveAttackIds(answered)),
      providers_queried: sources.length,
      providers_answered: answered.length,
      containment: containmentActions({
        type: indicator.type,
        verdict: (listEntry && listEntry.list_type === "allow") ? "allowlisted" : verdictFor(finalScore),
        malware_families: families
      }),
      sources: sources
    };
  }

  // -------------------------------------------------------------- reporting
  const SEVERITY_SLA = {
    critical: "P1: contain within 1 hour",
    high: "P2: contain within 4 hours",
    medium: "P3: investigate within 1 business day",
    low: "P4: monitor",
    informational: "P5: no action, record only",
    allowlisted: "closed: allowlisted by the SOC"
  };

  const CONTAINMENT = {
    ip: ["Block the address at the perimeter firewall and on egress proxies.",
         "Search SIEM/NetFlow for the last 30 days of traffic to this address and list every internal host that talked to it.",
         "If any internal host communicated with it, isolate the host and capture volatile memory before reimaging."],
    domain: ["Sinkhole or block the domain on the DNS resolver and secure web gateway.",
             "Query DNS logs for the last 30 days for resolution attempts and identify the requesting hosts.",
             "Add the domain and its known subdomains to the email gateway blocklist."],
    url: ["Block the full URL and its parent domain on the web proxy.",
          "Pull proxy logs for anyone who fetched it; treat a 200 response as a suspected download.",
          "If a user clicked it, reset their credentials and revoke active sessions and OAuth tokens."],
    hash: ["Add the hash to the EDR blocklist and trigger an estate-wide hash sweep.",
           "Quarantine any endpoint where the file is present and preserve the sample for analysis.",
           "Identify the delivery vector (email attachment, USB, download) before closing the ticket."],
    email: ["Block the sender address and its domain at the mail gateway.",
            "Run a mailbox search-and-purge for messages from this sender.",
            "Notify recipients and force password resets where credentials may have been entered."],
    cve: ["Confirm exposure with an authenticated vulnerability scan of the affected estate.",
          "Apply the vendor patch or documented mitigation within the SLA for its CVSS band.",
          "Add detection for known exploitation attempts against the affected service."]
  };
  const NO_ACTION = ["No containment action required. Record the triage result against the ticket and close.",
                     "If this indicator recurs with a higher score, re-open and re-triage."];

  function containmentActions(indicator) {
    if (["informational", "allowlisted", "low"].includes(indicator.verdict)) return NO_ACTION.slice();
    const actions = (CONTAINMENT[indicator.type] || NO_ACTION).slice();
    if ((indicator.malware_families || []).length) {
      actions.push("Hunt for the known TTPs of " + indicator.malware_families.slice(0, 3).join(", ") +
        " across endpoints and identity logs.");
    }
    if (indicator.verdict === "critical") {
      actions.push("Raise a major-incident bridge and notify the on-call incident manager.");
    }
    return actions;
  }

  function scoreBar(score) {
    const filled = Math.round(score / 10);
    return "█".repeat(filled) + "░".repeat(10 - filled);
  }

  /* Untrusted text on its way into a label or a Markdown ticket: a port of
     backend/app/text.py. A newline is what lets a title forge a section of the
     ticket, a bracket makes a link or an image, a scheme is one click away. */
  const INVISIBLE = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]/g;
  function cleanLabel(value, limit) {
    limit = limit || 200;
    const text = String(value == null ? "" : value).replace(INVISIBLE, " ").replace(/\s+/g, " ").trim();
    return text.length <= limit ? text : text.slice(0, limit - 1).replace(/\s+$/, "") + "\u2026";
  }
  function mdText(value, limit) {
    return cleanLabel(value, limit || 300)
      .replace(/\bhttp(s?):\/\//gi, (m, s) => "hxxp" + s + "://")
      .replace(/([\\`\[\]<>|])/g, "\\$1");
  }
  const code = (value) => "`" + defang(String(value)).replace(/`/g, "%60") + "`";

  /* What to do about the alert a case was opened from, and the level its ticket is filed at. Threat
     intelligence judges the indicators; the alert judged the behaviour, and one whose indicators nobody
     has seen before is no less urgent for it. Word for word with backend/app/reporting.py. */
  const ALERT_STEPS = [
    "Confirm the activity in the alert above on the hosts it names, from the sender's evidence, before closing anything.",
    "Isolate the hosts the alert names from the network and capture volatile memory before any reimage.",
    "Reset the passwords of the accounts the alert names, revoke their sessions and tokens, and review recent MFA and help-desk changes to them.",
    "Hunt for the alert's ATT&CK techniques across the estate, starting with the hosts its accounts logged on to.",
    "Raise a major-incident bridge and notify the on-call incident manager."
  ];
  const ALERT_ACTIONS = { medium: [0, 3], high: [0, 1, 2, 3], critical: [0, 1, 2, 3, 4] };
  const LEVELS_UP = ["allowlisted", "informational", "low", "medium", "high", "critical"];
  function alertActions(alert) { const level = String((alert || {}).severity); return (Object.prototype.hasOwnProperty.call(ALERT_ACTIONS, level) ? ALERT_ACTIONS[level] : []).map((n) => ALERT_STEPS[n]); }
  function ticketLevel(verdict, alert) { const sent = LEVELS_UP.indexOf(String((alert || {}).severity)); return sent > LEVELS_UP.indexOf(verdict) ? LEVELS_UP[sent] : verdict; }

  function executiveSummary(indicators, verdict, score, markdown, alert) {
    const label = markdown ? mdText : cleanLabel;
    const raised = alertActions(alert).length ? label(alert.severity, 20).toUpperCase() + " severity from " + label(alert.source, 40) + " sets the priority." : "";
    if (!indicators.length) return raised ? "The alert carried no indicator threat intelligence could look up; its " + raised : "No indicators were extracted from the supplied input.";
    const actionable = indicators.filter((i) => i.score >= THRESHOLDS.medium);
    const families = Array.from(new Set([].concat.apply([], indicators.map((i) => i.malware_families || [])))).sort();
    const count = (n, word) => n + " " + word + (n === 1 ? "" : "s");
    let lead = count(indicators.length, "indicator") + (indicators.length === 1 ? " was" : " were") +
      " checked against the configured intelligence sources, and the worst scored " + score + "/100 (" +
      verdict.toUpperCase() + ").";
    if (actionable.length) {
      const worst = actionable.reduce((a, b) => (a.score >= b.score ? a : b));
      lead += " " + count(actionable.length, "indicator") + (actionable.length === 1 ? " is" : " are") +
        " actionable, led by " + code(worst.value) +
        " (" + worst.verdict.toUpperCase() + ", " + worst.score + "/100, confidence " +
        Math.round(worst.confidence * 100) + "%).";
    } else if (raised) {
      lead += " No indicator reached the actionable threshold on its own; the alert's " + raised;
    } else {
      lead += " No indicator reached the actionable threshold; treat this as informational.";
    }
    if (families.length) lead += " Linked malware and activity: " + families.slice(0, 4).map((f) => label(f, 80)).join(", ") + ".";
    return lead;
  }

  /* The executive briefing, word for word with backend/app/reporting.py: the
     bottom line by level, the first steps (each naming its indicator), and how
     sure the case is (coverage, and the sources behind the worst finding). */
  const BOTTOM_LINE = {
    critical: "Contain now. This is a P1: contain within 1 hour.",
    high: "Contain today. This is a P2: contain within 4 hours.",
    medium: "Investigate before acting. This is a P3: investigate within 1 business day.",
    low: "Monitor. This is a P4: nothing needs containing yet.",
    informational: "No action. This is a P5: record the result and close.",
    allowlisted: "Closed. The SOC has allowlisted what this case found."
  };
  const FIRST_STEPS = 3;
  const perIndicator = (indicator, action) => (CONTAINMENT[indicator.type] || []).includes(action);
  const byScore = (indicators) => indicators.slice().sort((a, b) => b.score - a.score);

  function bottomLine(verdict) { return BOTTOM_LINE[verdict] || BOTTOM_LINE.low; }

  /* markdown: the indicator as a code span (the ticket); otherwise as plain defanged text. */
  function firstSteps(indicators, markdown, alert) {
    const steps = alertActions(alert).slice(0, 2);
    const acting = byScore(indicators).filter((i) => !["informational", "allowlisted", "low"].includes(i.verdict));
    const queues = acting.map((i) => (i.containment || []).filter((a) => perIndicator(i, a)));
    while (steps.length < FIRST_STEPS && queues.some((q) => q.length)) {
      acting.forEach((indicator, n) => {
        if (queues[n].length && steps.length < FIRST_STEPS) {
          steps.push(queues[n].shift().replace(/\.+$/, "") + ": " +
            (markdown ? code(indicator.value) : defang(String(indicator.value))) + ".");
        }
      });
    }
    return steps.length ? steps : [NO_ACTION[0]];
  }

  function howSure(indicators) {
    if (!indicators.length) return "There was nothing to look up.";
    const queried = indicators.reduce((sum, i) => sum + (i.providers_queried || 0), 0);
    const answered = indicators.reduce((sum, i) => sum + (i.providers_answered || 0), 0);
    if (!queried) return "No source was asked about these indicators.";
    const coverage = answered + " of " + queried + " source lookups answered";
    if (answered / queried < 0.5) return "Provisional. Only " + coverage + ", so run the case again when the missing sources are back.";
    const actionable = indicators.filter((i) => i.score >= THRESHOLDS.medium);
    if (!actionable.length) {
      return (answered / queried >= 0.8 ? "High" : "Moderate") + ". " + coverage + ", and none flagged an indicator at the actionable level.";
    }
    const lead = actionable.reduce((a, b) => (a.score >= b.score ? a : b));
    const flagged = (lead.evidence || []).filter((e) => e.signal >= 0.5).length;
    if (!flagged) {
      return "Moderate. " + coverage + ", and no single source flagged the lead indicator strongly: its score comes from several weaker signals.";
    }
    const level = answered / queried >= 0.8 && flagged >= 2 ? "High" : "Moderate";
    return level + ". " + coverage + ", and " + (flagged === 1 ? "1 source" : flagged + " independent sources") + " flagged the lead indicator.";
  }

  /* The containment checklist, by indicator, worst first: what is done to each indicator
     (block this address, then that one) repeats under it; a case-wide step (the bridge, a
     hunt for one family) is said once. The Markdown ticket and the printed report share it. */
  function checklist(indicators, said) {
    const seen = new Set(said || []);
    return byScore(indicators || []).filter((i) => !["informational", "allowlisted"].includes(i.verdict)).map((i) => ({
      indicator: i,
      actions: (i.containment || []).filter((action) => {
        if (seen.has(action)) return false;
        if (!perIndicator(i, action)) seen.add(action);
        return true;
      })
    }));
  }

  /* Everything the report's first page says, for the Markdown ticket and the printed report alike. */
  function briefing(result) {
    const indicators = result.indicators || [], filed = ticketLevel(result.verdict, result.alert);
    const actionable = indicators.filter((i) => i.score >= THRESHOLDS.medium).length;
    return {
      priority: SEVERITY_SLA[filed] || "P4",
      bottomLine: bottomLine(filed),
      found: executiveSummary(indicators, result.verdict, result.score, false, result.alert),
      steps: firstSteps(indicators, false, result.alert),
      sure: howSure(indicators),
      actionable: actionable,
      levels: "critical " + THRESHOLDS.critical + " and up, high " + THRESHOLDS.high + " to " + (THRESHOLDS.critical - 1) +
        ", medium " + THRESHOLDS.medium + " to " + (THRESHOLDS.high - 1) + ", low " + THRESHOLDS.low + " to " +
        (THRESHOLDS.medium - 1) + ", informational below " + THRESHOLDS.low
    };
  }

  /* What the alert said, before what threat intelligence says about it. Every field is its sender's. */
  const utc = (value) => { const t = new Date(/^\d+(\.\d+)?$/.test(String(value)) ? Number(value) * 1000 : value); return Number.isNaN(t.getTime()) ? mdText(value, 40) : t.toISOString().slice(0, 19).replace("T", " "); };
  function alertLines(alert) {
    const lines = ["## Alert from " + mdText(alert.source, 40), ""], evidence = alert.input_deleted_at ? [] : alert.evidence || [], entities = alert.entities || [], techniques = alert.attack_techniques || [];
    if (alert.input_deleted_at) lines.push("_The alert's description and evidence were deleted on " + mdText(alert.input_deleted_at, 10) + " under the retention policy._", "");
    else if (alert.description) lines.push(mdText(alert.description, 2000), "");
    lines.push("| Field | Value |", "| --- | --- |", "| Alert ID | " + mdText(alert.alert_id, 200) + " |", "| Severity (sender) | **" + mdText(alert.severity, 20).toUpperCase() + "** |");
    if (entities.length) lines.push("| Entities | " + entities.slice(0, 20).map((e) => mdText(e.kind, 20) + " " + mdText(e.name, 200)).join(", ") + " |");
    if (techniques.length) lines.push("| MITRE ATT&CK | " + techniques.slice(0, 20).map((t) => mdText(t, 20)).join(", ") + " |");
    if (alert.first_seen) lines.push("| First seen | " + utc(alert.first_seen) + " UTC |");
    if (alert.last_seen) lines.push("| Last seen | " + utc(alert.last_seen) + " UTC |");
    lines.push("");
    if (!evidence.length) return lines;
    lines.push("| Time (UTC) | What | Detail |", "| --- | --- | --- |");
    evidence.slice(0, 50).forEach((e) => lines.push("| " + (e.time ? utc(e.time) : "") + " | " + mdText(e.label, 200) + " | " + mdText(e.text, 400) + " |"));
    lines.push("");
    if (evidence.length > 50) lines.push((evidence.length - 50) + " more evidence item(s) are stored with the case.", "");
    return lines;
  }

  function toMarkdown(result, options) {
    options = options || {};
    const brief = briefing(result), alert = result.alert || null;
    const now = new Date().toISOString().slice(0, 16).replace("T", " ") + " UTC";
    const sorted = result.indicators.slice().sort((a, b) => b.score - a.score);
    const lines = [
      "# SOC Triage Report: " + mdText(result.title, 200), "",
      "> **" + brief.priority + "** · case " + result.verdict.toUpperCase() + ", " + result.score + "/100 · " +
        (result.indicators.length ? brief.actionable + " of " + result.indicators.length + " indicators actionable" : "no indicators found"),
      "",
      "| Field | Value |", "| --- | --- |",
      "| Case ID | " + code(result.case_id) + " |",
      "| Generated | " + now + " |",
      "| Analyst | " + (options.analyst ? mdText(options.analyst, 120) : "IntelPulse (automated)") + " |",
      "| Severity | **" + result.verdict.toUpperCase() + "** (" + result.score + "/100) |",
      "| Priority | " + brief.priority + " |",
      "| Indicators | " + result.indicators.length + " |",
      "| Enrichment time | " + result.duration_ms + " ms |"
    ].concat(alert ? ["| Alert | " + mdText(alert.source, 40) + ", " + mdText(alert.severity, 20).toUpperCase() + " |", ""].concat(alertLines(alert)) : [""], [
      "## 1. Executive summary", "",
      "**Bottom line:** " + brief.bottomLine, "",
      /* recomputed, escaped: a live result's summary is plain text from the API */
      "**What we found:** " + executiveSummary(result.indicators, result.verdict, result.score, true, alert), "",
      "**What to do now:**", ""
    ], firstSteps(result.indicators, true, alert).map((step, n) => (n + 1) + ". " + step), [
      "", "**How sure:** " + brief.sure,
      "", "## 2. Indicators observed", "",
      "| Indicator | Type | Score | Verdict | Confidence | Sources agreeing |",
      "| --- | --- | --- | --- | --- | --- |"
    ]);
    sorted.forEach((i) => {
      const agreeing = (i.evidence || []).filter((e) => e.signal >= 0.5).length;
      lines.push("| " + code(i.value) + " | " + mdText(i.type, 10) + " | " + i.score + "/100 `" +
        scoreBar(i.score) + "` | **" + i.verdict.toUpperCase() + "** | " +
        Math.round(i.confidence * 100) + "% | " + (i.providers_answered ? agreeing + "/" + i.providers_answered : "none answered") + " |");
    });

    lines.push("", "## 3. Evidence and attribution", "");
    sorted.forEach((i) => {
      lines.push("### " + code(i.value) + ": " + i.verdict.toUpperCase() + " (" + i.score + "/100)", "");
      const before = lines.length;
      if ((i.malware_families || []).length) lines.push("- **Malware / campaign:** " + i.malware_families.map((f) => mdText(f, 80)).join(", "));
      if ((i.attack_techniques || []).length) {
        lines.push("- **MITRE ATT&CK:** " + i.attack_techniques.slice(0, 6)
          .map((t) => mdText(t.id, 20) + " (" + mdText(t.name, 80) + ")").join(", "));
      }
      if ((i.tags || []).length) lines.push("- **Tags:** " + i.tags.slice(0, 10).map((t) => mdText(t, 60)).join(", "));
      (i.evidence || []).forEach((e) => {
        lines.push("- **" + mdText(e.provider, 40) + "** (signal " + Number(e.signal).toFixed(2) + ", weight " + Number(e.weight) + "): " + mdText(e.rationale, 400));
      });
      (i.modifiers || []).forEach((m) => lines.push("- **Modifier:** " + mdText(m, 300)));
      if (lines.length === before) lines.push("- No source reported anything about this indicator.");
      lines.push("");
    });

    lines.push("## 4. Recommended containment actions", "");
    let listed = false;
    const asked = alertActions(alert);
    if (asked.length) {
      listed = true;
      lines.push("**The alert (" + mdText(alert.severity, 20).toUpperCase() + ")**");
      asked.forEach((action) => lines.push("- [ ] " + action));
      lines.push("");
    }
    checklist(result.indicators, asked).forEach((group) => {
      const i = group.indicator;
      lines.push("**" + code(i.value) + " (" + i.verdict.toUpperCase() + ")**");
      group.actions.forEach((action) => { listed = true; lines.push("- [ ] " + action); });
      lines.push("");
    });
    if (!listed) { NO_ACTION.forEach((a) => lines.push("- [x] " + a)); lines.push(""); }

    const queried = result.indicators.reduce((sum, i) => sum + (i.providers_queried || 0), 0);
    const answered = result.indicators.reduce((sum, i) => sum + (i.providers_answered || 0), 0);
    lines.push("## 5. Notes", "",
      "- **Source coverage:** " + answered + "/" + queried + " provider lookups returned data. " +
      "Unconfigured or failing sources are listed as skipped/error in the platform UI; " +
      "a low-coverage verdict should be treated as provisional.",
      "- Indicators are defanged in this report; refang before use in tooling.",
      "- Scores are a weighted composite of the sources listed above, not a single vendor verdict.",
      "- Confidence reflects source coverage and agreement, not certainty of maliciousness.",
      "- **Levels:** " + brief.levels + ".", "");
    if (options.demo) {
      lines.push("> ⚠️ **Demo mode:** this report was produced from IntelPulse's bundled synthetic " +
        "dataset in the browser. No live vendor API was queried.", "");
    }
    lines.push("_Generated by IntelPulse · case `" + result.case_id + "`_");
    return lines.join("\n");
  }

  function toTicketJson(result, options) {
    options = options || {};
    return {
      case_id: result.case_id,
      title: result.title,
      generated_at: new Date().toISOString(),
      analyst: options.analyst || "IntelPulse (automated)",
      mode: options.demo ? "demo (synthetic dataset)" : "live",
      severity: result.verdict,
      priority: SEVERITY_SLA[ticketLevel(result.verdict, result.alert)] || "P4",
      score: result.score,
      summary: executiveSummary(result.indicators, result.verdict, result.score, false, result.alert),
      alert: result.alert,
      alert_containment: result.alert ? alertActions(result.alert) : undefined,
      indicators: result.indicators.slice().sort((a, b) => b.score - a.score).map((i) => ({
        value: i.value, defanged: defang(i.value), type: i.type, score: i.score,
        verdict: i.verdict, confidence: i.confidence, malware_families: i.malware_families,
        attack_techniques: i.attack_techniques, tags: i.tags, evidence: i.evidence,
        modifiers: i.modifiers, containment: i.containment
      }))
    };
  }

  /* A case as a STIX 2.1 bundle: backend/app/services/stix.py, line for line, down to the ids. */
  const STIX_SPACE = "3a5940bb0397584781710f36033d07b6";
  const STIX_HASH = { 32: "MD5", 40: "'SHA-1'", 64: "'SHA-256'", 128: "'SHA-512'" };
  const STIX_TYPE = { critical: "malicious-activity", high: "malicious-activity", medium: "anomalous-activity", low: "anomalous-activity" };
  async function stixId(kind, parts) {
    const name = new TextEncoder().encode([kind].concat(parts).join("|")), bytes = new Uint8Array(16 + name.length);
    bytes.set(STIX_SPACE.match(/../g).map((h) => parseInt(h, 16)));
    bytes.set(name, 16);
    const hash = new Uint8Array(await crypto.subtle.digest("SHA-1", bytes)).slice(0, 16);
    hash[6] = (hash[6] & 15) | 80; hash[8] = (hash[8] & 63) | 128;
    const hex = Array.from(hash, (b) => b.toString(16).padStart(2, "0")).join("");
    return kind + "--" + [hex.slice(0, 8), hex.slice(8, 12), hex.slice(12, 16), hex.slice(16, 20), hex.slice(20)].join("-");
  }
  function stixPattern(type, value) {
    const text = Array.from(value, (c) => (c === "\\" || c === "'" ? "\\" + c : c)).join("");
    if (type === "ip") return "[" + (value.includes(":") ? "ipv6-addr" : "ipv4-addr") + ":value = '" + text + "']";
    const kind = { domain: "domain-name", url: "url", email: "email-addr" }[type];
    if (kind) return "[" + kind + ":value = '" + text + "']";
    if (type === "hash" && STIX_HASH[value.length]) return "[file:hashes." + STIX_HASH[value.length] + " = '" + text + "']";
    return null;
  }
  /* theCase: { id, workspace_id, title, priority, verdict, max_score, created_at, indicators }; techniques: ids;
     describe: the SIEM engine's, which knows a technique's name and tactics */
  async function toStix(theCase, techniques, workspace, describe) {
    const created = new Date(theCase.created_at).toISOString(), author = await stixId("identity", [theCase.workspace_id]), objects = new Map();
    const has = (list) => (list && list.length ? list : undefined);
    const add = async (kind, key, fields) => {
      const id = await stixId(kind, [theCase.workspace_id].concat(key));
      if (!objects.has(id)) objects.set(id, Object.assign({ type: kind, spec_version: "2.1", id: id, created_by_ref: author, created: created, modified: created }, fields));
      return id;
    };
    const link = (source, relationship, target) => add("relationship", [source, relationship, target], { relationship_type: relationship, source_ref: source, target_ref: target });
    const technique = (tid) => {
      const t = describe(tid);
      return add("attack-pattern", [t.id], { name: t.name, external_references: [{ source_name: "mitre-attack", external_id: t.id, url: t.url }],
        kill_chain_phases: has(t.tactics.map((p) => ({ kill_chain_name: "mitre-attack", phase_name: p.toLowerCase().replace(/ /g, "-") }))) });
    };
    for (const tid of techniques) await technique(tid);
    for (const row of theCase.indicators) {
      const name = row.type === "cve" ? row.value.toUpperCase() : row.value;
      if (row.type === "cve") { await add("vulnerability", [name], { name: name, external_references: [{ source_name: "cve", external_id: name }] }); continue; }
      const matched = stixPattern(row.type, row.value);
      if (matched === null) continue;
      const indicator = await add("indicator", [row.type, row.value], { name: row.value, pattern: matched, pattern_type: "stix", valid_from: created,
        indicator_types: [STIX_TYPE[row.verdict] || "unknown"], confidence: Math.max(0, Math.min(100, Math.floor((row.confidence || 0) * 100 + 0.5))),
        description: "Verdict " + row.verdict + ", score " + row.score + " of 100.", labels: has(Array.from(new Set((row.tags || []).filter(Boolean).map((t) => String(t).slice(0, 60)))).sort()) });
      for (const family of Array.from(new Set((row.malware_families || []).filter(Boolean).map(String))).sort()) {
        await link(indicator, "indicates", await add("malware", [family.toLowerCase()], { name: family, is_family: true }));
      }
      for (const t of row.attack_techniques || []) if (t && t.id) await link(indicator, "indicates", await technique(String(t.id)));
    }
    const held = Array.from(objects.keys()), all = [{ type: "identity", spec_version: "2.1", id: author, created: created, modified: created, name: workspace, identity_class: "organization" }].concat(Array.from(objects.values()));
    if (held.length) {
      all.push({ type: "grouping", spec_version: "2.1", id: await stixId("grouping", [theCase.id]), created_by_ref: author, created: created, modified: created, name: theCase.title,
        description: "IntelPulse case " + theCase.id + ": priority " + theCase.priority + ", verdict " + theCase.verdict + ", score " + theCase.max_score + " of 100.", context: "suspicious-activity", object_refs: held });
    }
    return { type: "bundle", id: await stixId("bundle", [theCase.id]), objects: all };
  }

  // ------------------------------------------------------------------ graph
  const NODE_COLORS = {
    critical: "#ff4d4d", high: "#ff8c42", medium: "#ffd166",
    low: "#4cc9f0", informational: "#7d8597", allowlisted: "#3ddc97"
  };
  const IOC_KINDS = ["ip", "domain", "url", "hash", "email", "cve"];

  function buildGraph(indicators) {
    const nodes = new Map();
    const edges = [];
    const addNode = (id, label, kind, extra) => {
      if (nodes.has(id)) { Object.assign(nodes.get(id).data, extra || {}); return; }
      nodes.set(id, { data: Object.assign({ id: id, label: String(label).slice(0, 48), kind: kind }, extra || {}) });
    };
    const addEdge = (source, target, relation, confidence) => {
      const id = source + "->" + target + ":" + relation;
      if (edges.some((e) => e.data.id === id)) return;
      edges.push({ data: { id: id, source: source, target: target, label: relation.replace(/_/g, " "), confidence: confidence } });
    };

    indicators.forEach((indicator) => {
      const nodeId = "ioc:" + indicator.value;
      addNode(nodeId, indicator.value, indicator.type, {
        score: indicator.score, verdict: indicator.verdict,
        color: NODE_COLORS[indicator.verdict] || "#7d8597", root: true
      });
      (indicator.sources || []).forEach((source) => {
        if (source.status !== "ok" && source.status !== "clean") return;
        (source.relations || []).forEach((relation) => {
          const targetId = (IOC_KINDS.includes(relation.target_type) ? "ioc:" : relation.target_type + ":") + relation.target;
          addNode(targetId, relation.target, relation.target_type, {
            color: relation.confidence > 0.7 ? NODE_COLORS.medium : NODE_COLORS.informational,
            source_provider: source.provider
          });
          addEdge(nodeId, targetId, relation.relation, relation.confidence);
        });
      });
    });
    return { nodes: Array.from(nodes.values()), edges: edges };
  }

  // ------------------------------------------------------------- demo mode
  function uuid() {
    if (typeof crypto !== "undefined" && crypto.randomUUID) return crypto.randomUUID();
    return "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, (c) => {
      const r = (Math.random() * 16) | 0;
      return (c === "x" ? r : (r & 0x3) | 0x8).toString(16);
    });
  }

  const ALL_PROVIDERS = [
    { provider: "abuseipdb", label: "AbuseIPDB", types: ["ip"] },
    { provider: "otx", label: "AlienVault OTX", types: ["ip", "domain", "url", "hash"] },
    { provider: "threatfox", label: "ThreatFox (abuse.ch)", types: ["ip", "domain", "url", "hash"] },
    { provider: "urlhaus", label: "URLhaus (abuse.ch)", types: ["ip", "domain", "url", "hash"] },
    { provider: "greynoise", label: "GreyNoise", types: ["ip"] },
    { provider: "local_blocklist", label: "Local historical feeds", types: ["ip", "domain", "url", "hash"] },
    { provider: "geoip", label: "MaxMind GeoLite2 (offline)", types: ["ip"] },
    { provider: "nvd", label: "NVD (offline)", types: ["cve"] }
  ];

  /* Demo triage never invents vendor data: an indicator outside the bundled
     dataset comes back explicitly "no sample data", not a fabricated score. */
  /* ─────────────────────────────── what changed since the last triage
   * A faithful port of backend/app/services/history.py. Same band order, same
   * rules about which sources count as answering, same summary wording — so a
   * demo-mode diff reads exactly like a live one. Pinned by the parity tests
   * in web/tests/engine.test.mjs.
   */
  const BANDS = ["informational", "low", "medium", "high", "critical"];
  const ANSWERED = ["ok", "clean"];

  /* The comparable shape of one indicator, out of a scored result. A provider
     that was skipped or errored did not answer: counting it would report a
     vendor outage as an intelligence change. */
  function snapshotOf(scored) {
    if (!scored) return { score: 0, verdict: "informational", answering: [], malware_families: [], attack_ids: [] };
    const uniq = (list) => Array.from(new Set((list || []).map(String))).sort();
    const attack = (scored.attack_techniques || []).map((t) => (t && t.id ? t.id : t));
    return {
      score: Math.round(scored.score || 0),
      verdict: String(scored.verdict || "informational"),
      answering: uniq((scored.sources || [])
        .filter((s) => s && ANSWERED.indexOf(s.status) !== -1 && s.provider)
        .map((s) => s.provider)),
      malware_families: uniq(scored.malware_families),
      attack_ids: uniq(attack)
    };
  }

  function summariseDiff(d) {
    if (d.first_seen) return "First time this indicator has been triaged.";
    if (!d.changed) return "No change since the last triage.";
    const parts = [];
    if (d.verdict_changed && d.escalated) parts.push("Escalated from " + d.previous_verdict + " to " + d.verdict);
    else if (d.verdict_changed && d.de_escalated) parts.push("Dropped from " + d.previous_verdict + " to " + d.verdict);
    else if (d.verdict_changed) parts.push("Band changed from " + d.previous_verdict + " to " + d.verdict);
    else if (d.score_delta) parts.push("Score " + (d.score_delta > 0 ? "up " : "down ") + Math.abs(d.score_delta) + " to " + d.score);
    if (d.new_malware_families.length) parts.push("new malware: " + d.new_malware_families.join(", "));
    if (d.sources_added.length) parts.push("now answering: " + d.sources_added.join(", "));
    if (d.sources_removed.length) parts.push("stopped answering: " + d.sources_removed.join(", "));
    if (d.new_attack_ids.length) parts.push("new techniques: " + d.new_attack_ids.join(", "));
    return parts.join("; ") + ".";
  }

  function diffSnapshots(current, previous, meta) {
    meta = meta || {};
    const missing = (a, b) => a.filter((x) => b.indexOf(x) === -1);
    const d = {
      value: meta.value || "",
      score: current.score, verdict: current.verdict,
      first_seen: false, changed: false,
      previous_case_id: meta.previous_case_id || null,
      previous_at: meta.previous_at || null,
      previous_score: null, previous_verdict: null,
      score_delta: 0, verdict_changed: false, escalated: false, de_escalated: false,
      sources_added: [], sources_removed: [],
      new_malware_families: [], new_attack_ids: [], summary: ""
    };
    if (!previous) {
      d.first_seen = true;
      d.summary = summariseDiff(d);
      return d;
    }
    d.previous_score = previous.score;
    d.previous_verdict = previous.verdict;
    d.score_delta = current.score - previous.score;
    d.verdict_changed = current.verdict !== previous.verdict;
    if (d.verdict_changed) {
      const now = BANDS.indexOf(current.verdict), before = BANDS.indexOf(previous.verdict);
      /* A band out of storage may predate this release: it compares as changed
         without claiming a direction. */
      if (now !== -1 && before !== -1) { d.escalated = now > before; d.de_escalated = now < before; }
    }
    d.sources_added = missing(current.answering, previous.answering);
    d.sources_removed = missing(previous.answering, current.answering);
    d.new_malware_families = missing(current.malware_families, previous.malware_families);
    d.new_attack_ids = missing(current.attack_ids, previous.attack_ids);
    d.changed = Boolean(d.score_delta || d.verdict_changed || d.sources_added.length ||
      d.sources_removed.length || d.new_malware_families.length || d.new_attack_ids.length);
    d.summary = summariseDiff(d);
    return d;
  }

  function demoTriage(text, dataset, options) {
    options = options || {};
    const started = Date.now();
    const indicators = extract(text, { limit: options.limit || 100, allowDocumentation: true });
    const lists = options.lists || [];

    const scored = indicators.map((indicator) => {
      const key = indicator.type === "url" ? indicator.value : indicator.value.toLowerCase();
      const known = (dataset.intel || {})[key] || (dataset.intel || {})[indicator.value.toLowerCase()];
      const applicable = ALL_PROVIDERS.filter((p) => p.types.includes(indicator.type));
      let sources;
      if (known) {
        const byName = new Map(known.map((entry) => [entry.provider, entry]));
        sources = applicable.map((p) => byName.get(p.provider) || {
          provider: p.provider, label: p.label, status: "clean", facts: {},
          signals: [{ key: p.provider === "nvd" ? "otx" : p.provider, value: 0, rationale: "no record in the bundled sample dataset" }],
          relations: [], tags: [], malware_families: [], attack_ids: []
        });
      } else {
        sources = applicable.map((p) => ({
          provider: p.provider, label: p.label, status: "skipped",
          error: "demo mode: no sample data for this indicator; connect a live backend",
          facts: {}, signals: [], relations: [], tags: [], malware_families: [], attack_ids: []
        }));
      }
      const listEntry = lists.find((entry) => entry.value.toLowerCase() === indicator.value.toLowerCase());
      return scoreIndicator(indicator, sources, listEntry);
    });

    const score = scored.reduce((max, i) => Math.max(max, i.score), 0);
    const verdict = verdictFor(score);
    return {
      case_id: uuid(),
      title: options.title || "Demo triage",
      verdict: verdict,
      score: score,
      duration_ms: Date.now() - started,
      cache_hits: 0,
      indicator_count: scored.length,
      summary: executiveSummary(scored, verdict, score),
      indicators: scored,
      graph: buildGraph(scored),
      mode: "demo"
    };
  }

  return {
    WEIGHTS: WEIGHTS, AUTHORITY: AUTHORITY, THRESHOLDS: THRESHOLDS, ATTACK: ATTACK,
    refang: refang, defang: defang, extract: extract, classify: classify,
    isPublicIp: isPublicIp, isPlausibleDomain: isPlausibleDomain,
    scoreIndicator: scoreIndicator, verdictFor: verdictFor, deriveAttackIds: deriveAttackIds,
    containmentActions: containmentActions, executiveSummary: executiveSummary,
    toMarkdown: toMarkdown, toTicketJson: toTicketJson, toStix: toStix, stixPattern: stixPattern, buildGraph: buildGraph, briefing: briefing,
    alertActions: alertActions, ticketLevel: ticketLevel, bottomLine: bottomLine, firstSteps: firstSteps, howSure: howSure, checklist: checklist,
    demoTriage: demoTriage, scoreBar: scoreBar, SEVERITY_SLA: SEVERITY_SLA, uuid: uuid,
    BANDS: BANDS, snapshotOf: snapshotOf, diffSnapshots: diffSnapshots,
    cleanLabel: cleanLabel, mdText: mdText
  };
});
