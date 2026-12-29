/* IntelPulse SIEM engine, in the browser.
 *
 * The same engine the server runs (backend/app/siem): logs in, events out, one query language, and
 * the detections, over the same content (siem-content.js, generated from the server's files). The
 * demo has no server, so this is what makes it real: everything it shows was parsed and detected in
 * the tab. web/tests/siem.test.mjs runs the server's own fixtures through it and allows no different
 * answer.
 *
 * Sections, each named for the Python module it mirrors: query, events, parse, detect.
 */
(function (root, factory) {
  const content = root.INTELPULSE_CONTENT || (typeof require === "function" ? require("./siem-content.js") : null);
  const api = factory(content);
  root.IntelPulseSiemEngine = api;
  if (typeof module === "object" && module.exports) module.exports = api;
})(typeof self !== "undefined" ? self : this, function (content) {
  "use strict";

  const has = (object, key) => Object.prototype.hasOwnProperty.call(object, key);

  /* ═══════════════════════════════════════════════════ query ═══ */
  const MAX_QUERY = 4000, MAX_DEPTH = 40, MAX_TERMS = 400, MAX_ROWS = 1000, REGEX_INPUT = 4096;
  const ALIASES = content.aliases;
  const FIELD = /[A-Za-z_@][A-Za-z0-9_.@-]*/y;
  const SIGN = /(:)|[ \t]*(>=|<=|!=|=|>|<)/y;
  const NUMBER = /^-?[0-9]{1,15}(\.[0-9]{1,6})?$/;
  const CIDR = /^[0-9A-Fa-f:.]+\/[0-9]{1,3}$/;
  const WORD_END = new Set([" ", "\t", "\r", "\n", "(", ")", "\"", "|"]);

  class QueryError extends Error {
    constructor(message, at) { super(message); this.name = "QueryError"; this.at = at || 0; }
  }

  /* ASCII lower case only: what every engine and database agrees on */
  const fold = (text) => text.replace(/[A-Z]+/g, (part) => part.toLowerCase());
  const literal = (text) => text.replace(/([\\*?])/g, "\\$1");
  const fromWord = (word) => word.replace(/\\/g, "\\\\");
  /* The first n characters, never half of one. */
  function cut(text, n) {
    if (text.length <= n) return text;
    return /[\ud800-\udbff]/.test(text) ? Array.from(text).slice(0, n).join("") : text.slice(0, n);
  }

  function patternParts(pattern) {
    const parts = [];
    let text = "", i = 0;
    while (i < pattern.length) {
      const char = pattern[i];
      if (char === "\\" && i + 1 < pattern.length && "\\*?".includes(pattern[i + 1])) { text += pattern[i + 1]; i += 2; continue; }
      if (char === "*" || char === "?") {
        if (text) parts.push(text);
        text = "";
        if (char === "?") parts.push("");
        else if (!parts.length || parts[parts.length - 1] !== null) parts.push(null);
      } else { text += char; }
      i += 1;
    }
    if (text) parts.push(text);
    return parts;
  }

  const escapeRegex = (text) => text.replace(/[.*+?^${}()|[\]\\/-]/g, "\\$&");
  function remember(make, limit) {
    const kept = new Map();
    return (key) => {
      let made = kept.get(key);
      if (made === undefined) {
        made = make(key);
        if (kept.size >= limit) kept.clear();
        kept.set(key, made);
      }
      return made;
    };
  }

  /* Each piece between two * is looked for once, left to right: linear, whatever the pattern. A "?"
     is one character, so a value with characters of two units is read as a list of them. */
  function pieceFinder(piece) {
    if (!piece.includes("")) {
      const whole = piece.join("");
      return { size: () => whole.length, sizeIn: Array.from(whole).length, chars: Array.from(whole),
        find: (text, start) => text.indexOf(whole, start) };
    }
    const chars = piece.flatMap((p) => (p === "" ? [null] : Array.from(p)));
    return { sizeIn: chars.length, chars: chars, find: null };
  }
  function findChars(text, chars, start) {
    for (let i = start; i + chars.length <= text.length; i++) {
      let k = 0;
      while (k < chars.length && (chars[k] === null || text[i + k] === chars[k])) k += 1;
      if (k === chars.length) return i;
    }
    return -1;
  }
  const likeTest = remember((pattern) => {
    const pieces = [[]];
    patternParts(fold(pattern)).forEach((part) => { if (part === null) pieces.push([]); else pieces[pieces.length - 1].push(part); });
    const any = pieces.some((piece) => piece.includes(""));
    if (pieces.length === 1 && !any) {
      const whole = pieces[0].join("");
      return (value) => fold(value) === whole;
    }
    if (pieces.length === 3 && !pieces[0].length && !pieces[2].length && !any) {
      const inside = pieces[1].join("");
      return (value) => fold(value).includes(inside);
    }
    const finders = pieces.map(pieceFinder), last = pieces.length - 1;
    return (value) => {
      const folded = fold(value);
      const text = any && /[\ud800-\udbff]/.test(folded) ? Array.from(folded) : folded;
      const size = (n) => (any ? finders[n].sizeIn : finders[n].size());
      const find = (n, start) => (typeof text === "string" && finders[n].find ? finders[n].find(text, start) : findChars(text, finders[n].chars, start));
      if (!last) return text.length === size(0) && find(0, 0) === 0;
      const end = text.length - size(last);
      if (end < size(0) || find(0, 0) !== 0 || find(last, end) !== end) return false;
      let at = size(0);
      for (let n = 1; n < last; n++) {
        at = find(n, at);
        if (at < 0) return false;
        at += size(n);
      }
      return at <= end;
    };
  }, 4096);

  /* The parsers' own regular expressions, as Python reads them: \s is ASCII, . is anything but \n, and
     $ may stand before a last \n. */
  function pythonRegex(pattern) {
    let out = "", inClass = false;
    for (let i = 0; i < pattern.length; i++) {
      const char = pattern[i];
      if (char === "\\") {
        const next = pattern[i + 1] || "";
        i += 1;
        if (next === "s") out += inClass ? " \\t\\n\\r\\f\\v" : "[ \\t\\n\\r\\f\\v]";
        else if (next === "S" && !inClass) out += "[^ \\t\\n\\r\\f\\v]";
        else out += char + next;
      } else if (inClass) { inClass = char !== "]"; out += char; }
      else if (char === "[") {
        inClass = true; out += char;
        if (pattern[i + 1] === "^") { out += "^"; i += 1; }
        if (pattern[i + 1] === "]") { out += "\\]"; i += 1; }
      }
      else if (char === ".") out += "[^\\n]";
      else if (char === "$") out += "(?=\\n?(?![^]))";
      else out += char;
    }
    return out;
  }

  /* A pattern of a query or a rule. See _Pattern in query.py: it is read once and written out in the
     part Python, Postgres and the browser agree on. */
  const WORD = "[A-Za-z0-9_]";
  const INSIDE = { d: "0-9", w: "A-Za-z0-9_", s: " \\t\\n\\r\\f\\v" };
  const EDGE = { b: "(?:(?<=" + WORD + ")(?!" + WORD + ")|(?<!" + WORD + ")(?=" + WORD + "))",
    B: "(?:(?<=" + WORD + ")(?=" + WORD + ")|(?<!" + WORD + ")(?!" + WORD + "))" };
  const REPEAT = /[*+?]|\{([0-9]{1,3})(?:,([0-9]{0,3}))?\}/y;
  const INVALID = "the regular expression is not valid";
  const isLetter = (item) => /^[A-Za-z]$/.test(item);
  const escaped = (char) => ("\\.^$*+?()[]{}|-".includes(char) ? "\\" + char : char);
  /* the other case of the ASCII letters in a range */
  function eitherCase(first, last) {
    let out = "";
    [["a", "z", -32], ["A", "Z", 32]].forEach(([low, high, shift]) => {
      const start = first > low ? first : low, end = last < high ? last : high;
      if (start > end) return;
      const other = [start, end].map((c) => String.fromCharCode(c.charCodeAt(0) + shift));
      out += start === end ? other[0] : other.join("-");
    });
    return out;
  }
  const blank = (item) => (/^\\[nrt]$/.test(item) ? " " : Array.from(item).pop());

  class Pattern {
    constructor(pattern, at) { this.text = Array.from(pattern); this.at = at; this.i = 0; }
    refuse(why) { return new QueryError(why || INVALID, this.at); }
    starts(text) { return this.text.slice(this.i, this.i + text.length).join("") === text; }
    next() {
      if (this.i >= this.text.length) throw this.refuse();
      this.i += 1;
      return this.text[this.i - 1];
    }
    escape() {
      const char = this.next();
      if (/[1-9]/.test(char)) throw this.refuse("back-references do not work in a regular expression");
      if ("dDwWsSbB".includes(char)) return char;
      if ("nrt".includes(char)) return "\\" + char;
      if (/[A-Za-z0-9]|[^\0-\x7f]/.test(char)) throw this.refuse("`\\" + char + "` does not work in a regular expression");
      return escaped(char);
    }
    oneOf() {
      let out = "[", first = true;
      if (this.starts("^")) { out = "[^"; this.i += 1; }
      for (;;) {
        let char = this.next();
        if (char === "]" && !first) return out + "]";
        first = false;
        if (char === "[" && [":", ".", "="].includes(this.text[this.i])) throw this.refuse("names like [:alpha:] do not work in a regular expression");
        const item = char === "\\" ? this.escape() : escaped(char);
        if (char === "\\" && isLetter(item)) {
          if (!has(INSIDE, item)) throw this.refuse("`\\" + item + "` does not work inside […]");
          out += INSIDE[item];
          if (this.starts("-")) { out += "\\-"; this.i += 1; }
          continue;
        }
        out += item;
        let end = blank(item);
        if (this.starts("-") && !this.starts("-]")) {
          this.i += 1;
          char = this.next();
          const last = char === "\\" ? this.escape() : escaped(char);
          if (char === "\\" && isLetter(last)) throw this.refuse();
          out += "-" + last;
          end = blank(last);
        }
        out += eitherCase(blank(item), end);
      }
    }
    read() {
      let out = "", depth = 0, repeatable = false;
      while (this.i < this.text.length) {
        const char = this.text[this.i];
        const ahead = this.text.slice(this.i, this.i + 9).join("");
        REPEAT.lastIndex = 0;
        const repeat = REPEAT.exec(ahead);
        if (repeat || (char === "{" && /^\{[0-9,]/.test(ahead))) {
          if (!repeat || Math.max(Number(repeat[1] || 0), Number(repeat[2] || 0)) > 255) throw this.refuse("a repeat is {n}, {n,} or {n,m}, at most 255");
          if (!repeatable) throw this.refuse();
          this.i += repeat[0].length;
          out += repeat[0];
          if (this.starts("?")) { out += "?"; this.i += 1; }
          else if (this.starts("+")) throw this.refuse("possessive repeats do not work in a regular expression");
          repeatable = false;
          continue;
        }
        this.i += 1;
        repeatable = true;
        if (char === "\\") {
          const item = this.escape();
          if (has(EDGE, item)) { out += EDGE[item]; repeatable = false; }
          else if (isLetter(item)) out += (has(INSIDE, item) ? "[" : "[^") + INSIDE[item.toLowerCase()] + "]";
          else out += item === "\\-" ? "-" : item;
        } else if (char === "[") out += this.oneOf();
        else if (char === "(") {
          if (this.starts("?")) {
            if (!this.starts("?:")) throw this.refuse("only plain and (?:…) groups work in a regular expression");
            this.i += 2;
          }
          out += "(?:"; depth += 1; repeatable = false;
        } else if (char === ")") { out += ")"; depth -= 1; if (depth < 0) throw this.refuse(); }
        else if (char === "|" || char === "^") { out += char; repeatable = false; }
        else if (char === "$") { out += "(?=\\n?(?!.))"; repeatable = false; }
        else if (char === ".") out += "[^\\n]";
        else {
          const other = eitherCase(char, char);
          out += other ? "[" + char + other + "]" : char === "-" ? char : escaped(char);
        }
      }
      if (depth) throw this.refuse();
      return out;
    }
  }
  function compileRegex(pattern, at) {
    if (Array.from(pattern).length > 500) throw new QueryError("a regular expression is at most 500 characters", at);
    const source = new Pattern(pattern, at).read();
    try { return new RegExp(source, "gsu"); }
    catch (_) { throw new QueryError(INVALID, at); }
  }
  function checkRegex(pattern, at) {
    if (pattern.startsWith("(?i)")) pattern = pattern.slice(4);
    compileRegex(pattern, at);
    return pattern;
  }
  const compiledRegex = remember((pattern) => compileRegex(pattern, 0), 1024);
  function regexFound(pattern, value) {
    const test = compiledRegex(pattern), text = cut(value, REGEX_INPUT);
    for (test.lastIndex = 0; ;) {
      const m = test.exec(text);
      if (!m) return false;
      /* V8 also looks for an empty match between the two halves of one character: not a place */
      if (!(m.index > 0 && /[\ud800-\udbff]/.test(text[m.index - 1]) && /[\udc00-\udfff]/.test(text[m.index] || ""))) return true;
      test.lastIndex = m.index + 1;
    }
  }

  /* ── addresses: IPv4 as a number, IPv6 as eight groups ── */
  function ipv4(text) {
    const parts = text.split(".");
    if (parts.length !== 4) return null;
    let value = 0;
    for (const part of parts) {
      if (!/^[0-9]{1,3}$/.test(part) || Number(part) > 255 || String(Number(part)) !== part) return null;
      value = value * 256 + Number(part);
    }
    return value;
  }
  function ipv6(text) {
    if (!/^[0-9A-Fa-f:.]{2,45}$/.test(text) || !text.includes(":")) return null;
    let tail = text;
    const lastColon = text.lastIndexOf(":");
    if (text.includes(".")) {
      const four = ipv4(text.slice(lastColon + 1));
      if (four === null) return null;
      tail = text.slice(0, lastColon + 1) + Math.floor(four / 65536).toString(16) + ":" + (four % 65536).toString(16);
    }
    const halves = tail.split("::");
    if (halves.length > 2) return null;
    const read = (half) => (half === "" ? [] : half.split(":"));
    const left = read(halves[0]), right = halves.length === 2 ? read(halves[1]) : [];
    if (left.concat(right).some((group) => !/^[0-9A-Fa-f]{1,4}$/.test(group))) return null;
    const missing = 8 - left.length - right.length;
    if (halves.length === 2 ? missing < 1 : missing !== 0) return null;
    return left.concat(Array(halves.length === 2 ? missing : 0).fill("0"), right).map((group) => parseInt(group, 16));
  }
  function ipv6Text(groups) {
    let best = -1, size = 1;
    for (let i = 0; i < 8; i++) {
      let n = 0;
      while (i + n < 8 && groups[i + n] === 0) n += 1;
      if (n > size) { best = i; size = n; }
    }
    const hex = groups.map((group) => group.toString(16));
    return best < 0 ? hex.join(":") : hex.slice(0, best).join(":") + "::" + hex.slice(best + size).join(":");
  }
  const network = remember((text) => {
    const [address, bits] = text.split("/");
    const length = Number(bits);
    const four = ipv4(address);
    if (four !== null) return length <= 32 ? { version: 4, base: Math.floor(four / 2 ** (32 - length)), shift: 2 ** (32 - length) } : false;
    const six = ipv6(address);
    return six !== null && length <= 128 ? { version: 6, groups: six, length: length } : false;
  }, 1024);
  function within(text, net) {
    if (!net) return false;
    if (net.version === 4) { const value = ipv4(text); return value !== null && Math.floor(value / net.shift) === net.base; }
    const groups = ipv6(text);
    if (!groups) return false;
    for (let n = 0, left = net.length; left > 0; n++, left -= 16) {
      const mask = left >= 16 ? 0xffff : (0xffff << (16 - left)) & 0xffff;
      if ((groups[n] & mask) !== (net.groups[n] & mask)) return false;
    }
    return true;
  }

  const number = (text) => (text !== undefined && text !== null && NUMBER.test(text) ? Number(text) : null);

  /* ── reading a query ── */
  class Reader {
    constructor(text) { this.text = text; this.i = 0; this.depth = 0; this.terms = 0; }
    match(pattern, at) { pattern.lastIndex = at === undefined ? this.i : at; return pattern.exec(this.text); }
    space() { while (this.i < this.text.length && " \t\r\n".includes(this.text[this.i])) this.i += 1; }
    peek() { this.space(); return this.i < this.text.length ? this.text[this.i] : ""; }
    keyword() { this.space(); const m = this.match(/(and|or|not)(?=[ \t\r\n("]|$)/iy); return m ? m[1].toLowerCase() : ""; }
    word(listed) {
      const start = this.i;
      while (this.i < this.text.length && !WORD_END.has(this.text[this.i]) && !(listed && this.text[this.i] === ",")) this.i += 1;
      return this.text.slice(start, this.i);
    }
    quoted() {
      const start = this.i;
      this.i += 1;
      let out = "";
      while (this.i < this.text.length) {
        const char = this.text[this.i];
        if (char === "\\" && this.text[this.i + 1] === "\"") { out += "\""; this.i += 2; continue; }
        this.i += 1;
        if (char === "\"") return out;
        out += char;
      }
      throw new QueryError("this quote is never closed", start);
    }
    deeper() { this.depth += 1; if (this.depth > MAX_DEPTH) throw new QueryError("too many brackets inside one another", this.i); }
    counted() { this.terms += 1; if (this.terms > MAX_TERMS) throw new QueryError("a query has at most " + MAX_TERMS + " terms", this.i); }

    anyOf() {
      this.deeper();
      const nodes = [this.allOf()];
      while (this.keyword() === "or") { this.i += 2; nodes.push(this.allOf()); }
      this.depth -= 1;
      return nodes.length === 1 ? nodes[0] : { or: nodes };
    }
    allOf() {
      const nodes = [this.unary()];
      for (;;) {
        const keyword = this.keyword();
        if (keyword === "and") this.i += 3;
        else if (keyword === "or" || ["", ")", "|"].includes(this.peek())) break;
        nodes.push(this.unary());
      }
      return nodes.length === 1 ? nodes[0] : { and: nodes };
    }
    unary() {
      const keyword = this.keyword();
      if (keyword === "not") {
        this.i += 3;
        this.deeper();
        const node = { not: this.unary() };
        this.depth -= 1;
        return node;
      }
      if (keyword) throw new QueryError("`" + keyword + "` needs something before it", this.i);
      const char = this.peek();
      if (char === "(") {
        const start = this.i;
        this.i += 1;
        const node = this.anyOf();
        if (this.peek() !== ")") throw new QueryError("this bracket is never closed", start);
        this.i += 1;
        return node;
      }
      if (char === "" || char === ")" || char === "|") throw new QueryError("something is missing here", this.i);
      return this.term();
    }
    term() {
      this.counted();
      if (this.text[this.i] === "\"") return { text: "*" + literal(this.quoted()) + "*" };
      const name = this.match(FIELD);
      if (name) {
        const end = this.i + name[0].length;
        const found = this.match(SIGN, end);
        let sign = found ? found[1] || found[2] : "";
        if (this.text.startsWith("::", end) || this.text.startsWith("://", end)) sign = "";
        if (sign) {
          const start = this.i;
          this.i = end + found[0].length;
          return this.value(name[0], sign, start);
        }
      }
      return { text: "*" + fromWord(this.word()) + "*" };
    }
    value(name, sign, start) {
      if (sign === "!=") return { not: this.value(name, ":", start) };
      if ((sign === ":" || sign === "=") && "<>".includes(this.text[this.i] || "x")) {
        sign = [">=", "<=", ">", "<"].find((s) => this.text.startsWith(s, this.i));
        this.i += sign.length;
      }
      if (sign !== ":" && sign !== "=") {
        this.space();
        const at = this.i;
        const wanted = number(this.word());
        if (wanted === null) throw new QueryError("`" + name + sign + "` needs a number", at);
        const op = { ">": "gt", ">=": "gte", "<": "lt", "<=": "lte" }[sign];
        return overFields(name, (f) => ({ f: f, [op]: wanted }));
      }
      this.space();
      const char = this.peek();
      if (char === "(") {
        const opened = this.i;
        this.i += 1;
        const nodes = [];
        for (;;) {
          if (["", ")", "|"].includes(this.peek())) throw new QueryError("`" + name + ":(…)` needs values inside", opened);
          nodes.push(this.one(name, true));
          if (this.keyword() === "or") this.i += 2;
          else if (this.peek() === ",") this.i += 1;
          else if (this.peek() === ")") { this.i += 1; return nodes.length === 1 ? nodes[0] : { or: nodes }; }
          else if (this.peek() === "") throw new QueryError("this bracket is never closed", opened);
          else if (this.keyword()) throw new QueryError("separate the values with `or`", this.i);
        }
      }
      if (char === "" || char === ")" || char === "|") throw new QueryError("`" + name + ":` needs a value", start);
      return this.one(name, false);
    }
    one(name, listed) {
      this.counted();
      if (this.text[this.i] === "\"") { const wanted = this.quoted(); return overFields(name, (f) => ({ f: f, eq: wanted })); }
      if (this.text[this.i] === "/") {
        const end = this.match(/\/((?:[^/\\]|\\[^\n])+)\/(?=[ \t\r\n()|,]|$)/y);
        if (end) {
          const at = this.i;
          this.i += end[0].length;
          const pattern = checkRegex(end[1].replace(/\\\//g, "/"), at);
          return overFields(name, (f) => ({ f: f, re: pattern }));
        }
      }
      const at = this.i;
      const word = this.word(listed);
      if (!word) throw new QueryError("`" + name + ":` needs a value", at);
      if (word === "*") return overFields(name, (f) => ({ f: f, exists: true }));
      if (CIDR.test(word)) {
        if (!network(word)) throw new QueryError("`" + word + "` is not a network", at);
        return overFields(name, (f) => ({ f: f, cidr: word }));
      }
      if (/[*?]/.test(word)) return overFields(name, (f) => ({ f: f, like: fromWord(word) }));
      return overFields(name, (f) => ({ f: f, eq: word }));
    }
    pipe() {
      this.i += 1;
      this.space();
      const at = this.i;
      const verb = this.match(/[a-z]+/iy);
      const name = verb ? verb[0].toLowerCase() : "";
      if (verb) this.i += verb[0].length;
      if (name === "top" || name === "rare") {
        this.space();
        const limit = this.match(/[0-9]{1,6}(?=[ \t\r\n])/y);
        if (limit) this.i += limit[0].length;
        const by = this.names("`" + name + "` needs a field");
        return { aggs: [{ fn: "count" }], by: by, order: name === "rare" ? "asc" : "desc",
          limit: limit ? Math.max(1, Math.min(Number(limit[0]), MAX_ROWS)) : 10 };
      }
      if (name !== "stats") throw new QueryError("after `|` comes `stats`, `top` or `rare`", at);
      const aggs = [];
      for (;;) {
        this.space();
        const agg = this.match(/(count|dc|sum|min|max|avg)\b(?:\([ \t]*([A-Za-z_@][A-Za-z0-9_.@-]*)?[ \t]*\))?/iy);
        if (!agg) throw new QueryError("`stats` takes count, dc(field), sum(field), min(field), max(field) or avg(field)", this.i);
        const fn = agg[1].toLowerCase(), field = agg[2];
        if (fn !== "count" && !field) throw new QueryError("`" + fn + "` needs a field: " + fn + "(field)", this.i);
        this.i += agg[0].length;
        aggs.push(fn === "count" ? { fn: fn } : { fn: fn, field: oneField(field) });
        if (this.peek() !== ",") break;
        this.i += 1;
      }
      if (aggs.length > 4) throw new QueryError("`stats` takes at most 4 figures", at);
      let by = [];
      this.space();
      if (this.match(/by[ \t\r\n]/iy)) { this.i += 2; by = this.names("`by` needs a field"); }
      return { aggs: aggs, by: by, order: "desc", limit: 100 };
    }
    names(missing) {
      const found = [];
      for (;;) {
        this.space();
        const name = this.match(FIELD);
        if (!name) throw new QueryError(missing, this.i);
        this.i += name[0].length;
        found.push(oneField(name[0]));
        if (this.peek() !== ",") break;
        this.i += 1;
      }
      if (found.length > 4) throw new QueryError("at most 4 fields to group by", this.i);
      return found;
    }
  }

  const aliasOf = (name) => (has(ALIASES, name.toLowerCase()) ? ALIASES[name.toLowerCase()] : [name]);
  const oneField = (name) => aliasOf(name)[0];
  function overFields(name, leaf) {
    const fields = aliasOf(name);
    return fields.length === 1 ? leaf(fields[0]) : { or: fields.map(leaf) };
  }

  function parseQuery(text) {
    if (Array.from(text).length > MAX_QUERY) throw new QueryError("a query is at most 4,000 characters", 0);
    const reader = new Reader(text);
    const where = ["", "|"].includes(reader.peek()) ? { all: true } : reader.anyOf();
    const stats = reader.peek() === "|" ? reader.pipe() : null;
    if (reader.peek()) throw new QueryError(reader.peek() === "|" ? "only one `|` in a query" : "this does not belong here", reader.i);
    return { where: where, stats: stats };
  }

  const COMPARE = { gt: (a, b) => a > b, gte: (a, b) => a >= b, lt: (a, b) => a < b, lte: (a, b) => a <= b };

  /* The tree as one function of an event ({field: text, …, message}). */
  function compileTest(node) {
    if (node.and) { const tests = node.and.map(compileTest); return (event) => tests.every((test) => test(event)); }
    if (node.or) { const tests = node.or.map(compileTest); return (event) => tests.some((test) => test(event)); }
    if (node.not) { const inner = compileTest(node.not); return (event) => !inner(event); }
    if (node.all) return () => true;
    if (has(node, "text")) { const found = likeTest(node.text); return (event) => found(event.message || ""); }
    const field = node.f;
    if (has(node, "eq")) { const wanted = fold(node.eq); return (event) => event[field] !== undefined && fold(event[field]) === wanted; }
    if (node.in) { const options = new Set(node.in.map(fold)); return (event) => event[field] !== undefined && options.has(fold(event[field])); }
    if (has(node, "like")) { const matches = likeTest(node.like); return (event) => event[field] !== undefined && matches(event[field]); }
    if (has(node, "re")) return (event) => event[field] !== undefined && regexFound(node.re, event[field]);
    if (node.cidr) { const net = network(node.cidr); return (event) => event[field] !== undefined && within(event[field], net); }
    if (node.exists) return (event) => event[field] !== undefined;
    for (const op of Object.keys(COMPARE)) {
      if (has(node, op)) { const limit = Number(node[op]); return (event) => { const value = number(event[field]); return value !== null && COMPARE[op](value, limit); }; }
    }
    throw new QueryError("unknown test: " + Object.keys(node).sort().join(", "));
  }

  function simplify(node) {
    if (node.not) return { not: simplify(node.not) };
    for (const op of ["and", "or"]) {
      if (!node[op]) continue;
      let flat = [];
      node[op].map(simplify).forEach((child) => { flat = flat.concat(child[op] || [child]); });
      if (op === "and") {
        flat = flat.filter((n) => !n.all);
        if (!flat.length) flat = [{ all: true }];
      } else {
        if (flat.some((n) => n.all)) return { all: true };
        const same = new Map(), rest = [];
        flat.forEach((n) => {
          if (has(n, "eq") || n.in) same.set(n.f, (same.get(n.f) || []).concat(n.in || [n.eq]));
          else rest.push(n);
        });
        flat = Array.from(same, ([f, v]) => (v.length === 1 ? { f: f, eq: v[0] } : { f: f, in: Array.from(new Set(v)) })).concat(rest);
      }
      return flat.length === 1 ? flat[0] : { [op]: flat };
    }
    return node;
  }

  /* A value as a query writes it: bare when it can be, or quoted. Inside quotes a backslash is a
     backslash, so Windows paths can be pasted, and only \" is special. A value that ends in one
     would take the closing quote with it, so that one is written as the expression that is it. */
  function exact(value) {
    if (/^(?!:)[A-Za-z0-9_.@:\\-]+$/.test(value) && !/^(and|or|not)$/i.test(value)) return value;
    if (value.endsWith("\\")) return "/^" + Array.from(value, (c) => (c === "/" ? "\\/" : c === "\n" ? "\\n" : escaped(c))).join("") + "$/";
    return quoted(value);
  }
  /* The query language knows one escape inside quotes, \", so that a Windows path is typed as it is. A
     backslash is therefore never doubled; what ends in one is written as an expression instead. */
  function quoted(text) { return "\"" + Array.from(text, (c) => (c === "\"" ? "\\\"" : c)).join("") + "\""; }

  /* A tree as the query that means it, so a rule can be read, and opened in the search. */
  const asRegex = (text) => "/" + text.replace(/\\[^]|\//g, (c) => (c === "/" ? "\\/" : c)) + "/";      // one already escaped stays as it is
  function likeQuery(field, pattern) {
    const parts = patternParts(pattern);
    if (parts.every((p) => p === null)) return field + ":*";
    const word = parts.map((p) => (p === null ? "*" : p === "" ? "?" : p)).join("");
    const plain = parts.every((p) => p === null || !/[*?]/.test(p)) && parts.some((p) => p === null || p === "");
    if (plain && /^[^\s()"|,]+$/.test(word) && word !== "*" && !/^[/<>]/.test(word) && !CIDR.test(word)) return field + ":" + word;
    let body = parts.map((p) => (p === null ? "[^]*" : p === "" ? "[^]" : escapeRegex(p))).join("");
    if (parts[0] === null) body = body.slice(4); else body = "^" + body;
    if (parts[parts.length - 1] === null) body = body.slice(0, -4); else body += "$";
    return field + ":" + asRegex(body.replace(/\[\^\]/g, "."));
  }
  function write(node, inside) {
    const group = (text) => (inside ? "(" + text + ")" : text);
    if (node.all) return "";
    if (node.and) return group(node.and.map((n) => write(n, true)).join(" and "));
    if (node.or) return group(node.or.map((n) => write(n, true)).join(" or "));
    if (node.not) return "not " + write(node.not, true);
    if (has(node, "text")) {
      const parts = patternParts(node.text);
      if (parts.length === 3 && parts[0] === null && parts[2] === null && parts[1] && !parts[1].endsWith("\\")) return quoted(parts[1]);
      if (parts.every((p) => p === null)) return "*";
      return likeQuery("message", node.text);
    }
    if (node.exists) return node.f + ":*";
    if (node.in) return node.f + ":(" + node.in.map(exact).join(" or ") + ")";
    if (has(node, "eq")) return node.f + ":" + exact(node.eq);
    if (has(node, "like")) return likeQuery(node.f, node.like);
    if (has(node, "re")) return node.f + ":" + asRegex(node.re);
    if (node.cidr) return node.f + ":" + node.cidr;
    const op = Object.keys(COMPARE).find((k) => has(node, k));
    return node.f + { gt: ">", gte: ">=", lt: "<", lte: "<=" }[op] + node[op];
  }

  /* ═══════════════════════════════════════════════════ events ═══ */
  const MAX_LINE = 8192, MAX_FIELDS = 200, MAX_VALUE = 8192, MAX_KEY = 120, MAX_NESTING = 8, DAY_MS = 86400000;
  const MONTHS = { jan: 1, feb: 2, mar: 3, apr: 4, may: 5, jun: 6, jul: 7, aug: 8, sep: 9, oct: 10, nov: 11, dec: 12 };
  const ISO = /^([0-9]{4})-([0-9][0-9])-([0-9][0-9])[T ]([0-9][0-9]):([0-9][0-9]):([0-9][0-9])(?:[.,]([0-9]{1,9}))? ?(Z|[+-][0-9][0-9]:?[0-9][0-9])?/;
  const CLF = /^([0-9][0-9])\/([A-Za-z]{3})\/([0-9]{4}):([0-9][0-9]):([0-9][0-9]):([0-9][0-9]) ([+-][0-9]{4})/;
  const BSD = /^([A-Z][a-z]{2}) +([0-9]{1,2}) (?:([0-9]{4}) )?([0-9][0-9]):([0-9][0-9]):([0-9][0-9])/;
  const EPOCH = /^(?:[0-9]{10}(?:\.[0-9]{1,9})?|[0-9]{13}|[0-9]{16}|[0-9]{19})$/;
  const trim = (text) => text.replace(/^[ \t\r\n\v\f]+|[ \t\r\n\v\f]+$/g, "");
  const strip = (text, chars) => { let a = 0, b = text.length; while (a < b && chars.includes(text[a])) a++; while (b > a && chars.includes(text[b - 1])) b--; return text.slice(a, b); };

  function offset(zone) {
    if (!zone || zone === "Z") return 0;
    const minutes = Number(zone.slice(1, 3)) * 60 + Number(zone.slice(-2));
    return zone[0] === "-" ? -minutes : minutes;
  }
  function utc(year, month, day, hour, minute, second) {
    if (!(year >= 1970 && year <= 2200 && month >= 1 && month <= 12 && day >= 1 && day <= 31 && hour < 24 && minute < 60 && second < 61)) return null;
    return Date.UTC(year, month - 1, day, hour, minute, second);
  }
  const thousandths = (digits) => Number(((digits || "") + "000").slice(0, 3));

  function parseTime(text, received) {
    text = trim(text);
    if (text.startsWith("audit(")) text = text.slice(6).split(":")[0];
    if (EPOCH.test(text)) {
      const [whole, fraction] = text.split(".");
      return whole.length === 10 ? Number(whole) * 1000 + thousandths(fraction) : Number(whole.slice(0, 13));
    }
    let m = ISO.exec(text);
    if (m) {
      const at = utc(Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6]));
      return at === null ? null : at + thousandths(m[7]) - offset(m[8]) * 60000;
    }
    m = CLF.exec(text);
    if (m) {
      const month = MONTHS[fold(m[2])];
      const at = month ? utc(Number(m[3]), month, Number(m[1]), Number(m[4]), Number(m[5]), Number(m[6])) : null;
      return at === null ? null : at - offset(m[7]) * 60000;
    }
    m = BSD.exec(text);
    if (m) {
      const month = MONTHS[fold(m[1])];
      if (!month) return null;
      const clock = [Number(m[2]), Number(m[4]), Number(m[5]), Number(m[6])];
      if (m[3]) return utc(Number(m[3]), month, ...clock);
      const year = 1970 + Math.floor(received / 31556952000);
      for (const candidate of [year + 1, year, year - 1]) {
        const at = utc(candidate, month, ...clock);
        if (at !== null && at <= received + DAY_MS) return at;
      }
    }
    return null;
  }

  function toText(value) {
    if (typeof value === "string") return value;
    if (value === true || value === false) return String(value);
    return typeof value === "number" ? String(Object.is(value, -0) ? 0 : value) : null;
  }

  function flatten(data, prefix) {
    const found = new Map();
    (function walk(node, path, depth) {
      if (Array.isArray(node)) node.slice(0, 50).forEach((child) => walk(child, path, depth));
      else if (node && typeof node === "object") {
        if (depth >= MAX_NESTING) return;
        Object.keys(node).forEach((key) => {
          const name = key.replace(/ /g, "").replace(/[^A-Za-z0-9_@.-]/gu, "_");
          walk(node[key], path ? path + "." + name : name, depth + 1);
        });
      } else {
        const text = toText(node);
        if (text !== null && path) {
          const name = path.slice(0, MAX_KEY);
          if (!found.has(name)) found.set(name, new Set());
          found.get(name).add(text);
        }
      }
    })(data, prefix || "", 0);
    return Array.from(found, ([name, values]) => [name, Array.from(values).join(" ")]);
  }

  function loads(text) {
    if ((text.match(/[[{]/g) || []).length > 5000) return null;
    try {
      /* a number of 16 digits or more is an id, and JavaScript would round it */
      const whole = /[0-9]{16}/.test(text)
        ? text.replace(/"(?:[^"\\]|\\[^])*"|(-?[1-9][0-9]{15,})(?![0-9.eE])/g, (all, digits) => (digits ? "\"" + digits + "\"" : all)) : text;
      const data = JSON.parse(whole);
      return data && typeof data === "object" && !Array.isArray(data) ? data : null;
    } catch (_) { return null; }
  }

  function cleanIp(text) {
    text = strip(trim(text), "[]");
    let port = "";
    let m = /^([0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9A-Fa-f:.]+\]):([0-9]{1,5})$/.exec(text);
    if (m) { text = m[1].replace(/\]+$/, ""); port = m[2]; }
    m = /^::ffff:([0-9]{1,3}(?:\.[0-9]{1,3}){3})$/i.exec(text);
    if (m) text = m[1];
    if (/^[0-9]{1,3}(?:\.[0-9]{1,3}){3}$/.test(text)) return ipv4(text) === null ? ["", ""] : [text, port];
    const groups = ipv6(text);
    return groups ? [ipv6Text(groups), port] : ["", ""];
  }

  const PRIVATE = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10",
    "::1/128", "fc00::/7", "fe80::/10"].map(network);
  const isPrivate = (ip) => PRIVATE.some((net) => within(ip, net));
  const basename = (path) => path.replace(/[\\/]+$/, "").split(/[\\/]/).pop();

  const EMPTY = new Set(["", "-", "N/A", "n/a", "(null)", "null", "None", "unknown", "<unknown>"]);
  const HASH = { 32: "md5", 40: "sha1", 64: "sha256" };
  const LEADING = new Set(["event", "host", "user", "source", "destination", "process", "file", "network", "url", "http",
    "dns", "user_agent", "threat", "rule", "cloud", "registry", "service"]);
  const EMAIL = /^([A-Za-z0-9_][A-Za-z0-9_.+-]*)@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)$/;
  const URL_PARTS = /^[A-Za-z][A-Za-z0-9+.-]*:\/\/(?:[^/@ \t\n\r\f\v]*@)?(\[[^\]]+\]|[^/:?# \t\n\r\f\v]+)(?::([0-9]+))?([^?# \t\n\r\f\v]*)(?:\?([^# \t\n\r\f\v]*))?/;

  /* Without NUL and halves of characters: JSON can carry both and no database takes either. */
  const storable = (text) => text.replace(/\0|[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g, "\ufffd");

  function normalise(fields) {
    const orElse = (name, value) => { if (!has(fields, name)) fields[name] = value; };
    Object.keys(fields).forEach((name) => { fields[name] = storable(fields[name]); });
    Object.keys(fields).forEach((name) => { if (EMPTY.has(trim(fields[name]))) delete fields[name]; });
    [["source.ip", "source.port"], ["destination.ip", "destination.port"]].forEach(([ipField, portField]) => {
      if (!has(fields, ipField)) return;
      const [ip, port] = cleanIp(fields[ipField]);
      if (ip) { fields[ipField] = ip; if (port) orElse(portField, port); }
      else {
        const name = trim(fields[ipField]);
        delete fields[ipField];
        if (/^[A-Za-z0-9_][A-Za-z0-9_.-]*$/.test(name)) orElse(ipField.replace(".ip", ".domain"), name);
      }
    });
    ["user.name", "user.target.name"].forEach((userField) => {
      const user = fields[userField] || "";
      const at = user.lastIndexOf("\\");
      if (at >= 0 && at < user.length - 1) {
        fields[userField] = user.slice(at + 1);
        if (at > 0) orElse(userField.replace(".name", ".domain"), user.slice(0, at));
      } else if (at < 0) {
        const email = EMAIL.exec(user);
        if (email) {
          orElse(userField.replace(".name", ".email"), user);
          orElse(userField.replace(".name", ".domain"), email[2]);
          fields[userField] = email[1];
        }
      }
    });
    ["process", "process.parent"].forEach((process) => {
      if (fields[process + ".executable"]) orElse(process + ".name", basename(fields[process + ".executable"]));
    });
    if (has(fields, "file.path")) orElse("file.name", basename(fields["file.path"]));
    if (has(fields, "hashes")) {
      const hashes = fields.hashes;
      delete fields.hashes;
      hashes.split(/[, \t\r\n]+/).forEach((part) => {
        const at = part.lastIndexOf("=");
        const kind = part.slice(0, Math.max(at, 0)), value = part.slice(at + 1);
        if (/^[0-9A-Fa-f]+$/.test(value) && HASH[value.length] && fold(kind) !== "imphash") orElse("file.hash." + HASH[value.length], fold(value));
      });
    }
    const url = fields["url.full"] && URL_PARTS.exec(fields["url.full"]);
    if (url) {
      orElse("url.domain", fold(strip(url[1], "[]")));
      orElse("url.path", url[3] || "/");
      if (url[4]) orElse("url.query", url[4]);
    }
    const original = fields["url.original"];
    if (original && original.startsWith("/")) {
      const at = original.indexOf("?");
      orElse("url.path", at < 0 ? original : original.slice(0, at));
      if (at >= 0 && at < original.length - 1) orElse("url.query", original.slice(at + 1));
    }
    if (fields["dns.question.name"]) {
      const name = fold(fields["dns.question.name"].replace(/\.+$/, "")) || ".";
      fields["dns.question.name"] = name;
      const labels = name.split(".");
      if (labels.length > 1 && !cleanIp(name)[0]) {
        orElse("dns.question.registered_domain", labels.slice(-2).join("."));
        if (labels.length > 2) orElse("dns.question.subdomain", labels.slice(0, -2).join("."));
      }
    }
    const status = fields["http.response.status_code"] || "";
    if (/^[0-9]{3}$/.test(status)) orElse("event.outcome", status >= "400" ? "failure" : "success");
    if (fields["source.ip"] && fields["destination.ip"]) {
      const from = isPrivate(fields["source.ip"]), to = isPrivate(fields["destination.ip"]);
      orElse("network.direction", from ? (to ? "internal" : "outbound") : to ? "inbound" : "external");
    }
    const names = Object.keys(fields);
    if (names.length > MAX_FIELDS) {
      const keep = new Set(names.filter((n) => LEADING.has(n.split(".")[0])).slice(0, MAX_FIELDS));
      names.forEach((n) => { if (keep.size < MAX_FIELDS) keep.add(n); });
      names.forEach((n) => { if (!keep.has(n)) delete fields[n]; });
      fields["event.truncated"] = "fields";
    }
    Object.keys(fields).forEach((name) => { fields[name] = cut(fields[name], MAX_VALUE); });
    return fields;
  }

  /* ═══════════════════════════════════════════════════ parse ═══ */
  const PAIR = /([A-Za-z_][A-Za-z0-9_.-]*)=("(?:[^"\\]|\\[^\n])*"|[^ \t\n\r\f\v]*)/g;
  const BSD_TIME = "[A-Z][a-z]{2} +[0-9]{1,2} (?:[0-9]{4} )?[0-9][0-9]:[0-9][0-9]:[0-9][0-9]";
  const ISO_TIME = "[0-9]{4}-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9](?:[.,][0-9]+)?(?:Z|[+-][0-9][0-9]:?[0-9][0-9])?";
  const S = "[ \\t\\n\\r\\f\\v]", NS = "[^ \\t\\n\\r\\f\\v]";
  const SYSLOG = new RegExp("^(?:<[0-9]{1,3}>)?(" + BSD_TIME + "|" + ISO_TIME + ")" + S + "+([A-Za-z0-9_.:-]+)" + S + "+([^]*)$");
  const RFC5424 = new RegExp("^<[0-9]{1,3}>1 (" + NS + "+) (" + NS + "+) (" + NS + "+) (" + NS + "+) " + NS + "+ (?:-|(?:\\[(?:[^\\]\\\\]|\\\\[^])*\\])+)" + S + "?([^]*)$");
  const TAG = new RegExp("^([A-Za-z0-9_./-]{1,64})(?:\\[([0-9]+)\\])?:" + S + "*([^]*)$");
  const CARRIED = ["message", "log", "MESSAGE", "_raw", "line"];

  function put(out, values) {
    Object.keys(values).map((name) => {
      const value = values[name];
      return [name, value.startsWith("$") ? out[value.slice(1)] : value];
    }).forEach(([name, value]) => { if (value !== undefined) out[name] = value; });
  }
  const timeText = (fields, name) => trim(name.split("+").map((part) => fields[part] || "").join(" "));

  class Parser {
    constructor(spec) {
      this.id = spec.id;
      this.name = spec.name;
      this.programs = new Set(spec.program || []);
      this.contains = spec.contains || "";
      this.patterns = (spec.patterns || []).map((p) => [new RegExp(pythonRegex(p.re)), p.set || {}]);
      this.pairs = Boolean(spec.pairs);
      this.reader = spec.reader || "";
      this.when = spec.when || [];
      this.whenAny = spec.when_any || [];
      this.prefix = spec.prefix || "";
      this.lift = spec.lift || [];
      this.time = spec.time || [];
      this.fields = Object.entries(spec.fields || {});
      this.joined = Object.entries(spec.joined || {});
      this.set = Object.entries(spec.set || {});
      this.by = (spec.codes && spec.codes.by) || "";
      this.codes = spec.codes || {};
      this.rules = (spec.if || []).map((r) => [compileTest(simplify(parseQuery(r.if).where)), r.set]);
    }
    finish(out, message) {
      const own = Object.assign({}, out);
      this.fields.forEach(([target, names]) => {
        const name = names.find((n) => { const v = has(out, n) ? out[n] : own[n]; return v !== undefined && !["", "-"].includes(trim(v)); });
        if (name !== undefined) out[target] = out[name];
      });
      this.joined.forEach(([target, stem]) => {
        const parts = [];
        for (let n = 0; out[stem + n] !== undefined; n++) parts.push(out[stem + n]);
        if (parts.length) out[target] = parts.join(" ");
      });
      if (!has(out, "event.dataset")) out["event.dataset"] = this.id;
      this.set.forEach(([name, value]) => { if (!has(out, name)) out[name] = value; });
      if (this.by) {
        const code = out[this.by] === undefined ? "" : out[this.by];
        if (code !== "by" && has(this.codes, code)) put(out, this.codes[code]);
      }
      if (this.rules.length) {
        const seen = Object.assign({}, out, { message: message });
        this.rules.forEach(([test, values]) => { if (test(seen)) { put(out, values); Object.assign(seen, out); } });
      }
      return out;
    }
  }
  let made = null;
  function parsers() {
    if (!made) made = { line: content.parsers.line.map((s) => new Parser(s)), json: content.parsers.json.map((s) => new Parser(s)) };
    return made;
  }

  function pairs(text) {
    const found = {};
    for (const m of text.matchAll(PAIR)) {
      let value = m[2];
      if (value.startsWith("\"") && value.endsWith("\"") && value.length > 1) value = value.slice(1, -1).replace(/\\([^\n])/g, "$1");
      if (!has(found, m[1])) found[m[1]] = value;
    }
    return found;
  }
  function bars(text, count) {
    const fields = [];
    let current = "", i = 0;
    while (i < text.length && fields.length < count) {
      if (text[i] === "\\" && (text[i + 1] === "|" || text[i + 1] === "\\")) { current += text[i + 1]; i += 2; continue; }
      if (text[i] === "|") { fields.push(current); current = ""; } else { current += text[i]; }
      i += 1;
    }
    return fields.length === count ? fields.concat([text.slice(i)]) : null;
  }
  const READERS = {
    cef(text) {
      const header = bars(text.slice(text.indexOf("CEF:")), 7);
      if (!header) return null;
      const found = { vendor: header[1], product: header[2], version: header[3], signature: header[4], name: header[5], severity: header[6] };
      const extension = header[7];
      const marks = Array.from(extension.matchAll(/(?:^|[ \t\n\r\f\v])([A-Za-z0-9_.]+)=/g));
      marks.forEach((mark, n) => {
        const end = n + 1 < marks.length ? marks[n + 1].index : extension.length;
        const value = trim(extension.slice(mark.index + mark[0].length, end));
        if (!has(found, mark[1])) found[mark[1]] = value.replace(/\\([^\n])/g, (_, c) => (c === "n" ? "\n" : c));
      });
      return found;
    },
    leef(text) {
      const body = text.slice(text.indexOf("LEEF:"));
      const two = body.startsWith("LEEF:2");
      const header = bars(body, two ? 6 : 5);
      if (!header) return null;
      const found = { vendor: header[1], product: header[2], version: header[3], event_id: header[4] };
      let mark = two && header[5] ? header[5] : "\t";
      const hex = /^(?:0x|x)([0-9A-Fa-f]{1,4})$/.exec(mark);
      if (hex) mark = String.fromCharCode(parseInt(hex[1], 16));
      header[header.length - 1].split(mark).forEach((part) => {
        const at = part.indexOf("=");
        const key = at < 0 ? "" : trim(part.slice(0, at));
        const name = key.replace(/[^A-Za-z0-9_.-]/gu, "_");
        if (key && !has(found, name)) found[name] = trim(part.slice(at + 1));
      });
      return found;
    }
  };
  const under = (prefix, fields) => { const out = {}; Object.keys(fields).forEach((k) => { out[prefix + "." + k] = fields[k]; }); return out; };

  function readLine(parser, program, text) {
    if (parser.programs.size && !parser.programs.has(program)) return null;
    if (parser.contains && !text.includes(parser.contains)) return null;
    if (parser.reader) { const found = READERS[parser.reader](text); return found && parser.finish(under(parser.prefix, found), text); }
    if (parser.pairs) return parser.finish(under(parser.prefix, pairs(text)), text);
    for (const [pattern, values] of parser.patterns) {
      const m = pattern.exec(text);
      if (!m) continue;
      const own = {};
      Object.entries(m.groups || {}).forEach(([name, value]) => { if (value) own[name.replace(/__/g, ".")] = value; });
      return parser.finish(Object.assign(own, values), text);
    }
    return parser.programs.size ? parser.finish({}, text) : null;
  }

  function timeOf(parser, fields, received) {
    for (const name of parser.time) {
      const text = timeText(fields, name);
      const at = text ? parseTime(text, received) : null;
      if (at !== null) return at;
    }
    return null;
  }

  function fromLine(line, received) {
    const raw = cut(strip(line, "\r\n\0 "), MAX_LINE);
    let at = null, host = "", program = "", pid = "", text = raw;
    let m = RFC5424.exec(raw);
    if (m) {
      at = parseTime(m[1], received);
      [host, program, pid, text] = [m[2], m[3], m[4], m[5]].map((v) => (v === "-" ? "" : v));
    } else if ((m = SYSLOG.exec(raw))) {
      at = parseTime(m[1], received); host = m[2]; text = m[3];
      const tag = TAG.exec(text);
      if (tag) { program = tag[1]; pid = tag[2] || ""; text = tag[3]; }
      else if (text.startsWith(": ")) text = text.slice(2);
    }
    program = fold(program.split("/").pop());
    let fields = null;
    const data = text.startsWith("{") ? loads(text) : null;
    if (data) {
      const inner = fromJson(data, received, raw);
      fields = inner.fields;
      if (inner.t !== received) at = inner.t;
    } else {
      for (const parser of parsers().line) {
        fields = readLine(parser, program, text);
        if (!fields) continue;
        const named = fields.time;
        delete fields.time;
        if (named) { const t = parseTime(named, received); if (t) at = t; }
        const t = timeOf(parser, fields, received);
        if (t) at = t;
        if (parser.reader) program = "";
        break;
      }
    }
    if (!fields) {
      fields = { "event.dataset": program || host ? "syslog" : "generic", "event.category": "host" };
      Object.entries(pairs(text)).slice(0, 50).forEach(([key, value]) => { fields["kv." + key] = value; });
    }
    [["host.name", host], ["process.name", program], ["process.pid", pid]].forEach(([name, value]) => { if (value && !has(fields, name)) fields[name] = value; });
    return { t: at === null ? received : at, fields: normalise(fields), message: raw };
  }

  function namedValues(node) {
    if (node && typeof node === "object" && !Array.isArray(node) && Array.isArray(node.Data)) node = node.Data;
    if (!Array.isArray(node)) return node;
    const found = {};
    node.forEach((item) => {
      if (!item || typeof item !== "object" || Array.isArray(item)) return;
      const key = ["@Name", "Name", "_Name"].find((k) => has(item, k));
      const value = ["#text", "Value", "_text", "text", "content"].find((k) => has(item, k));
      if (key && item[key]) found[String(item[key])] = value ? item[value] : null;
    });
    return Object.keys(found).length ? found : node;
  }
  function valueAt(data, path) {
    if (has(data, path)) return data[path];
    let node = data;
    for (const part of path.split(".")) {
      if (!node || typeof node !== "object" || Array.isArray(node) || !has(node, part)) return null;
      node = node[part];
    }
    return node;
  }
  const present = (data, name) => { const v = valueAt(data, name); return v !== null && v !== undefined; };

  function fromJson(data, received, raw) {
    for (const parser of parsers().json) {
      if (parser.when.length && !parser.when.every((name) => present(data, name))) continue;
      if (parser.whenAny.length && !parser.whenAny.some((name) => present(data, name))) continue;
      if (!parser.when.length && !parser.whenAny.length) {
        const carried = CARRIED.find((k) => typeof data[k] === "string" && trim(data[k]));
        if (carried) {
          const inner = fromLine(data[carried], received);
          if (!["generic", "syslog"].includes(inner.fields["event.dataset"])) {
            const rest = {};
            Object.keys(data).forEach((k) => { if (!CARRIED.includes(k)) rest[k] = data[k]; });
            const outer = parser.finish(Object.fromEntries(flatten(rest)), raw);
            if (inner.t === received) inner.t = timeOf(parser, outer, received) || received;
            if (has(outer, "host.name") && !has(inner.fields, "host.name")) inner.fields["host.name"] = outer["host.name"];
            return inner;
          }
        }
      }
      const own = {};
      parser.lift.forEach((path) => {
        const lifted = namedValues(valueAt(data, path));
        if (lifted && typeof lifted === "object" && !Array.isArray(lifted)) flatten(lifted, parser.prefix).forEach(([k, v]) => { if (!has(own, k)) own[k] = v; });
      });
      flatten(data, parser.prefix).forEach(([k, v]) => { if (!has(own, k)) own[k] = v; });
      const fields = parser.finish(own, raw);
      const at = timeOf(parser, fields, received);
      return { t: at === null ? received : at, fields: normalise(fields), message: cut(raw, MAX_LINE) };
    }
    throw new Error("the parsers end with one that takes any JSON");
  }

  /* One event, {t, fields, message}, from a line or a decoded JSON object. */
  function parse(record, received, host) {
    let event;
    if (record && typeof record === "object") event = fromJson(record, received, JSON.stringify(record));
    else {
      const text = trim(record);
      const data = text.startsWith("{") ? loads(text) : null;
      event = data ? fromJson(data, received, text) : fromLine(record, received);
    }
    if (host && !has(event.fields, "host.name")) event.fields["host.name"] = cut(storable(host), MAX_VALUE);
    event.message = storable(event.message);
    if (event.t > received + DAY_MS) { event.t = received; event.fields["event.clock"] = "ahead"; }
    return event;
  }
  const view = (event) => Object.assign({}, event.fields, { message: event.message });

  /* ═══════════════════════════════════════════════════ detect ═══ */
  const SAMPLE = 20;
  const GUARDS = ["event.action", "event.code", "event.dataset", "event.category"];

  class Span {
    constructor(first, last, count, ids, distinct) {
      this.first = first; this.last = last; this.count = count; this.ids = ids || []; this.distinct = distinct || 0;
    }
    join(hit) {
      this.first = Math.min(this.first, hit.t); this.last = Math.max(this.last, hit.t); this.count += 1;
      this.keep([hit.id]);
    }
    keep(ids) {
      ids.forEach((id) => {
        if (this.ids.includes(id)) return;
        if (this.ids.length >= SAMPLE) this.ids.splice(5, 1);
        this.ids.push(id);
      });
    }
  }

  function guard(where) {
    const parts = where.and || [where];
    for (const name of GUARDS) {
      const part = parts.find((p) => p.f === name && (has(p, "eq") || p.in));
      if (part) return [name, (part.in || [part.eq]).map(fold)];
    }
    return null;
  }
  const exceptionsOf = (rule) => ((rule.exceptions || []).length ? simplify({ or: rule.exceptions.map((e) => e.where) }) : null);

  class RuleSet {
    constructor(rules) {
      this.rules = new Map(Array.from(rules, (r) => [r.id, r]));
      const enabled = Array.from(this.rules.values()).filter((r) => r.enabled !== false);
      this.correlations = enabled.filter((r) => r.kind === "correlation");
      const needed = new Set(this.correlations.flatMap((r) => r.bases));
      this.tests = new Map();
      this.alerting = new Set();
      this.index = new Map();
      this.always = [];
      this.rules.forEach((rule, id) => {
        if (rule.kind !== "event") return;
        const alerts = rule.enabled !== false && !rule.silent;
        if (!alerts && !needed.has(id)) return;
        if (alerts) this.alerting.add(id);
        const excepted = exceptionsOf(rule);
        this.tests.set(id, compileTest(excepted ? simplify({ and: [rule.where, { not: excepted }] }) : rule.where));
        const found = guard(rule.where);
        if (!found) this.always.push(id);
        else found[1].forEach((value) => {
          const key = found[0] + "\n" + value;
          if (!this.index.has(key)) this.index.set(key, []);
          this.index.get(key).push(id);
        });
      });
      this.exceptions = new Map(this.correlations.map((r) => [r.id, exceptionsOf(r)]).filter(([, e]) => e).map(([id, e]) => [id, compileTest(e)]));
    }
    excepted(rule, event) { const test = this.exceptions.get(rule.id); return Boolean(test && test(event)); }
    match(event) {
      let candidates = this.always;
      GUARDS.forEach((name) => {
        const more = event[name] !== undefined && this.index.get(name + "\n" + fold(event[name]));
        if (more) candidates = candidates.concat(more);
      });
      return candidates.filter((id) => this.tests.get(id)(event));
    }
  }

  function groupOf(rule, event) {
    const values = {};
    rule.group_by.forEach((name) => { if (event[name] !== undefined) values[name] = event[name]; });
    return rule.kind === "correlation" && Object.keys(values).length < new Set(rule.group_by).size ? null : values;
  }
  const keyOf = (group) => cut(Object.keys(group).sort().map((name) => name + "=" + fold(group[name])).join("\n"), 500);

  /* Accounts every machine has, or that a guesser tries first: not one person (detect.py). */
  const SHARED = new Set(["root", "admin", "administrator", "system", "guest", "test", "user", "ubuntu", "oracle", "postgres", "pi", "nobody",
    "anonymous", "anonymous logon", "local service", "network service", "www-data", "daemon", "ec2-user"]);
  function entitiesOf(event) {
    const found = [];
    [["host.name", "host"], ["user.name", "user"], ["user.target.name", "user"], ["source.ip", "ip"], ["destination.ip", "ip"]].forEach(([name, kind]) => {
      if (kind === "user" && event[name] && (SHARED.has(fold(event[name])) || event[name].endsWith("$"))) return;
      if (event[name] && !found.some((e) => e.kind === kind && e.name === event[name])) found.push({ kind: kind, name: event[name] });
    });
    return found;
  }

  /* For each hit as the end of a window: [first hit's index, figure reached], or null. */
  function windows(rule, hits) {
    const span = rule.window * 1000, need = rule.at_least, kind = rule.type;
    const out = new Array(hits.length).fill(null);
    let left = 0;
    if (kind === "event_count" || kind === "value_count" || kind === "value_sum") {
      const seen = new Map();
      let total = 0;
      hits.forEach((hit, i) => {
        if (kind === "value_count") seen.set(hit.value || "", (seen.get(hit.value || "") || 0) + 1);
        else if (kind === "value_sum") total += number(hit.value) || 0;
        while (hits[left].t <= hit.t - span) {
          const gone = hits[left];
          if (kind === "value_count") {
            const n = seen.get(gone.value || "") - 1;
            if (n) seen.set(gone.value || "", n); else seen.delete(gone.value || "");
          } else if (kind === "value_sum") total -= number(gone.value) || 0;
          left += 1;
        }
        const reached = kind === "event_count" ? i - left + 1 : kind === "value_count" ? seen.size : Math.trunc(total);
        if (reached >= need) out[i] = [left, reached];
      });
      return out;
    }
    const steps = rule.steps, recent = steps.map(() => []), start = steps.map(() => null);
    hits.forEach((hit, i) => {
      for (let n = steps.length - 1; n >= 0; n--) {
        if (!hit.bases.has(steps[n].rule)) continue;
        recent[n].push(i);
        if (recent[n].length > steps[n].need) recent[n].shift();
        if (kind === "temporal_ordered") {
          if (n === 0) { if (recent[0].length === steps[0].need) start[0] = recent[0][0]; }
          else if (start[n - 1] !== null) start[n] = start[n - 1];
        }
      }
      const first = kind === "temporal"
        ? (recent.every((r, n) => r.length === steps[n].need) ? Math.min(...recent.map((r) => r[0])) : null)
        : (hit.bases.has(steps[steps.length - 1].rule) ? start[start.length - 1] : null);
      while (hits[left].t <= hit.t - span) left += 1;
      if (first !== null && first >= left) out[i] = [left, steps.length];
    });
    return out;
  }

  /* What the new hits of one group do: join the open alert, or make one. Returns the changed spans. */
  function advance(rule, hits, open) {
    const repeat = rule.fold * 1000, changed = [], counted = new Set();
    const correlated = rule.kind === "correlation";
    let current = open || null;
    const ends = correlated ? windows(rule, hits) : [];
    const following = new Array(hits.length).fill(null);
    for (let i = hits.length - 1, nearest = null; correlated && i >= 0; i--) { if (ends[i]) nearest = i; following[i] = nearest; }
    hits.forEach((hit, i) => {
      if (hit.new === false || counted.has(hit.id)) return;
      if (current && current.first - repeat <= hit.t && hit.t <= current.last + repeat) current.join(hit);
      else if (!correlated) current = new Span(hit.t, hit.t, 1, [hit.id]);
      else {
        const end = following[i];
        if (end === null || hits[end].t >= hit.t + rule.window * 1000 || ends[end][0] > i) return;
        const inside = hits.slice(ends[end][0], end + 1);
        current = new Span(inside[0].t, inside[inside.length - 1].t, inside.length, [], ends[end][1]);
        current.keep(inside.map((h) => h.id));
        inside.forEach((h) => counted.add(h.id));
      }
      if (changed[changed.length - 1] !== current) changed.push(current);
    });
    return changed;
  }

  /* The match of one event for a correlation, or null. */
  function correlationHit(rule, id, t, event, matched) {
    const bases = new Set(rule.bases.filter((base) => matched.includes(base)));
    const value = rule.field ? event[rule.field] : null;
    if (!bases.size || (rule.field && value === undefined)) return null;
    return { t: t, id: id, bases: bases, value: value === null ? null : fold(value) };
  }

  /* A whole log at once: [{t, view}] in, the alerts it makes out, oldest first. */
  function run(rules, events) {
    const order = events.map((_, i) => i).sort((a, b) => events[a].t - events[b].t || a - b);
    const matched = events.map((e) => rules.match(e.view));
    const alerts = [];
    const collect = (rule, pick) => {
      const groups = new Map();
      order.forEach((i) => {
        const hit = pick(i);
        const group = hit && groupOf(rule, events[i].view);
        if (!group || rules.excepted(rule, events[i].view)) return;
        const key = keyOf(group);
        if (!groups.has(key)) groups.set(key, [group, []]);
        groups.get(key)[1].push(hit);
      });
      groups.forEach(([group, hits], key) => advance(rule, hits, null).forEach((span) => alerts.push({
        rule: rule.id, level: rule.level, key: key, group: group, first: span.first, last: span.last, count: span.count,
        distinct: span.distinct, ids: span.ids
      })));
    };
    rules.alerting.forEach((id) => collect(rules.rules.get(id), (i) => (matched[i].includes(id) ? { t: events[i].t, id: i } : null)));
    rules.correlations.forEach((rule) => collect(rule, (i) => correlationHit(rule, i, events[i].t, events[i].view, matched[i])));
    const by = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
    return alerts.sort((a, b) => a.first - b.first || by(a.rule, b.rule) || by(a.key, b.key));
  }

  /* A technique with its name, its tactics and MITRE's page (backend/app/siem/attack.py). */
  function describe(id) {
    const { techniques, tactics, revoked } = content.attack;
    const now = has(revoked, id) ? revoked[id] : id;
    const [name, phases] = has(techniques, now) ? techniques[now] : ["Unmapped technique", []];
    const all = phases.map((n) => tactics[n]);
    return { id: now, name: name, tactic: all[0] || "Unknown", tactics: all, url: "https://attack.mitre.org/techniques/" + now.replace(".", "/") + "/" };
  }

  return {
    describe, QueryError, parseQuery, compileTest, simplify, likeTest, fold, literal, exact, write, aliases: ALIASES, oneField, number, checkRegex,
    parseTime, cleanIp, isPrivate, parse, view, cut,
    RuleSet, Span, groupOf, keyOf, entitiesOf, windows, advance, correlationHit, run,
    rules: content.rules, attack: content.attack, formats: content.formats
  };
});
