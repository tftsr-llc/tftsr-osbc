// SPDX-License-Identifier: AGPL-3.0-only

package render

// sdpLimitJS is the part of osbc-egress.js that bounds what the media relay is made to write (docs/SDP-LIMITS.md). RTPEngine returns an SDP as one string of at
// most 99,999 bytes and ends itself over a longer one; an answer that does not fit in a datagram never reaches Kamailio, which then takes the relay for dead.
// The size of a message says little about the size of what the relay makes of it, so it is worked out here, before the relay sees it, and never too low: a
// fuzz test against the real relay holds the numbers.
const sdpLimitJS = `
// ---- how large the relay's own description can get -------------------------------------------------------------------
// LIM_SECTIONS: the media sections of a call. The relay's answer to the end of a call holds up to 5 KB for each one (both sides and a recording), and has to
// fit in a datagram of 65,507 bytes. LIM_BYTES: the description the relay may write. A recording is given both sides of a call in one description, so twice
// this stays under the 99,999 bytes at which the relay ends itself. LIM_FIXED: what the relay writes of its own in a section (all key suites, a fingerprint, the
// attributes: 1,394 bytes measured). LIM_CUT: an emergency call with more sections than LIM_SECTIONS is carried with the first ones, up to this many in all.
// LIM_OFFER: what an emergency offer is cut to, where it can be, so that its answer has room left.
var LIM_SECTIONS = 10, LIM_BYTES = 48000, LIM_OFFER = 36000, LIM_FIXED = 1700, LIM_CUT = 64;

// What the relay takes for a payload type is a number read loosely ("096", "96x" and 2^32+96 are all 96), so anything but a plain number stands for every one.
function limPlain(t) { return /^(0|[1-9][0-9]{0,2})$/.test(t); }

// {costs, ses, bad}: the most the relay writes for each media section, the most it writes once, and why the description is refused whatever its size.
// The lines are the relay's: they end at a line feed and nowhere else, and only one that starts with exactly "m=" opens a section (it refuses "M=" and "m =").
// A payload type counts as often as the line names it, with its rtpmap and fmtp each time; an a=extmap of the session is written into every section.
function limMeasure(sdp) {
  var lines = sdp.split("\n"), all = [], costs = [], cur = null, ses = 0, every = 0, bad = "", i, k, l, m, f, w, cost, named;
  for (i = 0; i < lines.length; i++) {
    l = lines[i];
    if (l.substring(0, 2) === "m=") {
      f = l.substring(2).split(/[ \t\r]+/);
      if (f[0].length > 16 || (f[2] || "").length > 32) { bad = "a media type or protocol that is too long"; }
      cur = { size: LIM_FIXED + l.length, pts: f.slice(3).filter(function (t) { return t !== ""; }), of: {}, wild: 0, big: /[Ee][Vv][Ss]/.test(l) };
      all.push(cur);
      continue;
    }
    if (!/^[a-zA-Z]=/.test(l)) { continue; }
    if (cur === null) {
      if (/^a=extmap/i.test(l)) { every += l.length + 32; } else { ses += l.length + 32; }
      continue;
    }
    m = /^a=(rtpmap|fmtp|rtcp-fb):([^ \t\r]*)/i.exec(l);
    if (m === null) { cur.size += l.length + 32; continue; }
    if (/evs/i.test(l)) { cur.big = true; }
    if (limPlain(m[2])) { cur.of["p" + m[2]] = (cur.of["p" + m[2]] || 0) + l.length + 8; } else { cur.wild += l.length + 8; }
  }
  for (i = 0; i < all.length; i++) {
    cur = all[i]; w = 0; named = {};
    // looked up once for the section: a long list of payload types is not searched again for every one that has lines
    for (k = 0; k < cur.pts.length; k++) { named["p" + cur.pts[k]] = true; }
    cost = cur.size + every + cur.wild;
    // a line of a payload type that the section does not name is written once, as it came
    for (k in cur.of) {
      if (cur.of[k] > w) { w = cur.of[k]; }
      if (named[k] !== true) { cost += cur.of[k]; }
    }
    for (k = 0; k < cur.pts.length; k++) {
      cost += (cur.big ? 230 : 72) + cur.wild + (limPlain(cur.pts[k]) ? cur.of["p" + cur.pts[k]] || 0 : w);
    }
    costs.push(cost);
  }
  return { costs: costs, ses: ses, bad: bad };
}

// The relay keeps the sections of the earlier descriptions of a call and writes them again beside those of the last one, so what counts for each place is the
// most there has been in the call: "ses cost cost ..." is kept with the dialog.
function limKept(t) {
  if (!/^\d+( \d+)*$/.test(t || "")) { return { costs: [], ses: 0 }; }
  var v = t.split(" ").map(function (x) { return parseInt(x, 10); });
  return { ses: v[0], costs: v.slice(1) };
}

function limWith(a, b) {
  var costs = [], i;
  for (i = 0; i < a.costs.length || i < b.costs.length; i++) { costs.push(Math.max(a.costs[i] || 0, b.costs[i] || 0)); }
  return { costs: costs, ses: Math.max(a.ses, b.ses) };
}

function limSize(c) { return c.costs.reduce(function (sum, x) { return sum + x; }, c.ses); }

function limOver(c, most) { return c.costs.length > LIM_SECTIONS || limSize(c) > (most || LIM_BYTES); }

// why the relay is not given this description, or "" and what is kept with the call
function limCheck(sdp, kept) {
  var m = limMeasure(sdp), c;
  if (m.bad !== "") { return { why: m.bad, keep: "" }; }
  c = limWith(m, limKept(kept));
  if (limOver(c)) { return { why: "too large for the media relay: " + c.costs.length + " media sections, " + limSize(c) + " bytes", keep: "" }; }
  return { why: "", keep: [c.ses].concat(c.costs).join(" ") };
}

// The kinds of section that can be left out and named again as declined, by one letter and the place of the protocol in the list.
var LIM_TYPES = { audio: "a", video: "v", text: "t", application: "x", image: "i" }, LIM_NAMES = { a: "audio", v: "video", t: "text", x: "application", i: "image" };
var LIM_PROTOS = ["RTP/AVP", "RTP/SAVP", "RTP/AVPF", "RTP/SAVPF", "UDP/TLS/RTP/SAVP", "UDP/TLS/RTP/SAVPF", "udptl", "UDPTL", "UDP/BFCP", "TCP/BFCP", "TCP/TLS/BFCP", "UDP/DTLS/SCTP", "TCP/DTLS/SCTP", "DTLS/SCTP"];

function limKind(section) {
  var m = /^m=([a-z]+)[ \t]+\d+(?:\/\d+)?[ \t]+([^ \t\r\n]+)[ \t]/.exec(section);
  if (m === null || LIM_TYPES[m[1]] === undefined || LIM_PROTOS.indexOf(m[2]) < 0) { return ""; }
  return LIM_TYPES[m[1]] + LIM_PROTOS.indexOf(m[2]);
}

function limDeclined(kind, eol) {
  var proto = LIM_PROTOS[parseInt(kind.substring(1), 10)];
  return "m=" + LIM_NAMES[kind.charAt(0)] + " 0 " + proto + (/RTP/.test(proto) ? " 0" : /udptl/i.test(proto) ? " t38" : " *") + eol + "c=IN IP4 0.0.0.0" + eol;
}

// The section of an emergency call that always stays: its first audio section that is not declined, or with none the first section that is not; -1 when
// there is neither.
function limFirst(parts, live) {
  var active = function (re) { return live.filter(function (i) { return re.test(parts[i]); })[0]; };
  return active(/^m=audio[ \t]+[1-9]/) || active(/^m=[^ \t]+[ \t]+[1-9]/) || -1;
}

// An emergency offer is not refused for its sections: which of them ("parts", with the session first) are left out, by their place. The one that
// limFirst names always stays; the last ones go until the number is right, then the largest until the size is: LIM_OFFER where that can be reached,
// so that the answer has room, and the whole limit else. An empty list when nothing has to go, or when that would not help (the description is then
// refused like any other).
function limCut(parts, kept) {
  if (parts.length - 1 > LIM_CUT) { return []; }
  var before = limKept(kept), m = limMeasure(parts.join("")), live = [], first, i;
  if (m.bad !== "") { return []; }
  for (i = 1; i < parts.length; i++) {
    if (parts[i].substring(0, 10) === "m=message ") { continue; }
    live.push(i);
  }
  first = limFirst(parts, live);
  if (first < 0) { return []; }
  return limDown(parts, m, before, live.slice(), first, LIM_OFFER) || limDown(parts, m, before, live, first, LIM_BYTES) || [];
}

// the places to leave out to get down to "most", or null when leaving out cannot do it
function limDown(parts, m, before, live, first, most) {
  var out = [], i, big, cost = function (at) { return m.costs[at - 1]; };
  for (;;) {
    // the relay is given what is left, one after the other, so that is the place each has
    if (!limOver(limWith({ costs: live.map(cost), ses: m.ses }, before), most)) { return out; }
    big = -1;
    for (i = live.length - 1; i >= 0; i--) {
      if (live[i] === first || limKind(parts[live[i]]) === "") { continue; }
      if (big < 0 || (live.length <= LIM_SECTIONS && cost(live[i]) > cost(live[big]))) { big = i; }
    }
    if (big < 0) { return null; }
    out.push(live[big] - 1);
    live.splice(big, 1);
  }
}

// An answer to an emergency call cannot be refused: without it the call ends. What is too large in it is made smaller where it stands, so that every section
// keeps its place: sections the offer did not have go, the others but the one that stays (limFirst) are declined, the declined ones and then the largest
// first, and a session or a section that is still too large keeps only what the call needs, each line once. Message sections are the MSRP relay's and are
// not measured: the media relay never gets them. Returns the new parts and how many were changed, or null when nothing has to be done, or nothing helps.
function limAnswer(parts, kept) {
  var before = limKept(kept), out = parts.slice(), changed = 0, live = [], i, big, first, costs;
  var relayed = function () { return limMeasure(out.filter(function (s, at) { return at === 0 || s.substring(0, 10) !== "m=message "; }).join("")); };
  var fits = function () { var n = relayed(); return n.bad === "" && !limOver(limWith(n, before)); };
  if (!limOver(limWith(relayed(), before))) { return null; }
  var eol = parts.join("").indexOf("\r\n") >= 0 ? "\r\n" : "\n";
  for (i = 1; i < out.length; i++) {
    if (out[i].substring(0, 10) === "m=message ") { continue; }
    if (before.costs.length > 0 && live.length >= before.costs.length) { out[i] = ""; changed++; continue; }
    live.push(i);
  }
  first = limFirst(out, live);
  while (!fits()) {
    costs = relayed().costs;
    big = -1;
    var gone = false;
    for (i = 0; i < live.length; i++) {
      if (live[i] === first || out[live[i]] === limRefuse(out[live[i]], eol)) { continue; }
      var dead = !/^m=[^ \t]+[ \t]+[1-9]/.test(out[live[i]]);
      if (big < 0 || (dead && !gone) || (dead === gone && costs[i] > costs[big])) { big = i; gone = dead; }
    }
    if (big < 0) { break; }
    out[live[big]] = limRefuse(out[live[big]], eol);
    changed++;
  }
  if (!fits()) {
    out[0] = limSlimSession(out[0], eol);
    if (first > 0) { out[first] = limSlim(out[first], eol); }
    changed++;
  }
  return changed > 0 && fits() ? { parts: out, changed: changed } : null;
}

// the words of a media line, however far apart they are
function limWords(line) { return line.split(/[ \t]+/).filter(function (w) { return w !== ""; }); }

// a section of an answer, declined in its own words
function limRefuse(section, eol) {
  var f = limWords(section.split(/\r?\n/)[0]);
  return f[0] + " 0 " + (f[2] || "RTP/AVP").substring(0, 32) + " " + (f[3] || "0").substring(0, 32) + eol + "c=IN IP4 0.0.0.0" + eol;
}

var LIM_NEEDED = /^(c=|a=(sendrecv|sendonly|recvonly|inactive|ptime:|rtcp-mux|mid:|setup:|fingerprint:|ice-ufrag:|ice-pwd:))/;

// What a kept line says, so that it is kept once: a direction, an attribute, or the codec lines of one payload type.
function limSays(line) {
  var m = /^a=(rtpmap|fmtp):(\d{1,3}) /.exec(line);
  if (m !== null) { return m[1] + m[2]; }
  if (/^a=(sendrecv|sendonly|recvonly|inactive)/.test(line)) { return "direction"; }
  m = /^a=([^:]*)/.exec(line);
  return m !== null ? "a " + m[1] : line.charAt(0);
}

// the lines that "needed" takes, each thing once
function limOnce(lines, needed) {
  var seen = {};
  return lines.filter(function (l) {
    if (l === "" || l.length > 300 || !needed(l) || seen[limSays(l)] === true) { return false; }
    seen[limSays(l)] = true;
    return true;
  });
}

// the first format and the ones that go with it (telephone events, real-time text), what says how they are carried, and one key
function limSlim(section, eol) {
  var lines = section.split(/\r?\n/), f = limWords(lines[0]), pts = [f[3]], goes = {}, i, m;
  for (i = 1; i < lines.length; i++) {
    m = /^a=rtpmap:(\d{1,3}) (telephone-event|t140|red)\//i.exec(lines[i]);
    if (m !== null) { goes[m[1]] = true; }
  }
  for (i = 4; i < f.length && pts.length < 3; i++) {
    if (goes[f[i]] === true && pts.indexOf(f[i]) < 0) { pts.push(f[i]); }
  }
  var kept = limOnce(lines.slice(1), function (l) {
    var c = /^a=(rtpmap|fmtp):(\d{1,3}) /.exec(l);
    return c !== null ? pts.indexOf(c[2]) >= 0 : LIM_NEEDED.test(l) || /^a=crypto:/.test(l);
  });
  return [f.slice(0, 3).concat(pts).join(" ")].concat(kept).join(eol) + eol;
}

function limSlimSession(session, eol) {
  return limOnce(session.split(/\r?\n/), function (l) { return /^[vost]=/.test(l) || LIM_NEEDED.test(l); }).join(eol) + eol;
}

// before the relay: $var(sdplim) is 0 when the relay may be given the body, and $var(limkeep) what to keep with the call
function osbc_limit() {
  KSR.pv.seti("$var(sdplim)", 1);
  try {
    var body = bodyBytes();
    if (body === null) { return 1; }
    var r = limCheck(body, KSR.pv.get("$dlg_var(sdplim)"));
    if (r.why !== "") { warn("osbc-egress: SDP refused: " + r.why + "\n"); return 1; }
    if (KSR.pv.sets("$var(limkeep)", r.keep) !== true) { return 1; }
    KSR.pv.seti("$var(sdplim)", 0);
  } catch (e) { warn("osbc-egress: " + e + "\n"); }
  return 1;
}
`
