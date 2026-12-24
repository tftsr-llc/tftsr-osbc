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
var LIM_SECTIONS = 10, LIM_BYTES = 48000, LIM_FIXED = 1700, LIM_CUT = 64;

// What the relay takes for a payload type is a number read loosely ("096", "96x" and 2^32+96 are all 96), so anything but a plain number stands for every one.
function limPlain(t) { return /^(0|[1-9][0-9]{0,2})$/.test(t); }

// {n, max, ses, bad}: the media sections, the most the relay writes for one, the most it writes once, and why the description is refused whatever its size.
// The lines are the relay's: they end at a line feed and nowhere else, and only one that starts with exactly "m=" opens a section (it refuses "M=" and "m =").
// A payload type counts as often as the line names it, with its rtpmap and fmtp each time; an a=extmap of the session is written into every section.
function limMeasure(sdp) {
  var lines = sdp.split("\n"), all = [], cur = null, ses = 0, every = 0, bad = "", i, k, l, m, f, w, max = 0, cost;
  for (i = 0; i < lines.length; i++) {
    l = lines[i];
    if (l.substring(0, 2) === "m=") {
      f = l.substring(2).split(/[ \t\r]+/);
      if (l.substring(2).split(" ")[0].length > 16 || (l.split(" ")[2] || "").length > 32) { bad = "a media type or protocol that is too long"; }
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
    cur = all[i]; w = 0;
    cost = cur.size + every + cur.wild;
    // a line of a payload type that the section does not name is written once, as it came
    for (k in cur.of) {
      if (cur.of[k] > w) { w = cur.of[k]; }
      if (cur.pts.indexOf(k.substring(1)) < 0) { cost += cur.of[k]; }
    }
    for (k = 0; k < cur.pts.length; k++) {
      cost += (cur.big ? 230 : 72) + cur.wild + (limPlain(cur.pts[k]) ? cur.of["p" + cur.pts[k]] || 0 : w);
    }
    cur.cost = cost;
    if (cost > max) { max = cost; }
  }
  return { n: all.length, max: max, ses: ses, bad: bad, costs: all.map(function (s) { return s.cost; }) };
}

// The relay keeps the sections of the earlier descriptions of a call and writes them again beside those of the last one, so what counts is the most there has
// been in the call: "n max ses" is kept with the dialog.
function limKept(t) {
  var m = /^(\d+) (\d+) (\d+)$/.exec(t || "");
  return m === null ? { n: 0, max: 0, ses: 0 } : { n: parseInt(m[1], 10), max: parseInt(m[2], 10), ses: parseInt(m[3], 10) };
}

function limWith(a, b) { return { n: Math.max(a.n, b.n), max: Math.max(a.max, b.max), ses: Math.max(a.ses, b.ses) }; }

function limOver(c) { return c.n > LIM_SECTIONS || c.n * c.max + c.ses > LIM_BYTES; }

// why the relay is not given this description, or "" and what is kept with the call
function limCheck(sdp, kept) {
  var m = limMeasure(sdp), c;
  if (m.bad !== "") { return { why: m.bad, keep: "" }; }
  c = limWith(m, limKept(kept));
  if (limOver(c)) { return { why: "too large for the media relay: " + c.n + " media sections, " + (c.n * c.max + c.ses) + " bytes", keep: "" }; }
  return { why: "", keep: c.n + " " + c.max + " " + c.ses };
}

// The kinds of section that can be left out and named again as declined, by one letter and the place of the protocol in the list.
var LIM_TYPES = { audio: "a", video: "v", text: "t", application: "x", image: "i" }, LIM_NAMES = { a: "audio", v: "video", t: "text", x: "application", i: "image" };
var LIM_PROTOS = ["RTP/AVP", "RTP/SAVP", "RTP/AVPF", "RTP/SAVPF", "UDP/TLS/RTP/SAVP", "UDP/TLS/RTP/SAVPF", "udptl", "UDPTL", "UDP/BFCP", "TCP/BFCP", "TCP/TLS/BFCP", "UDP/DTLS/SCTP", "TCP/DTLS/SCTP", "DTLS/SCTP"];

function limKind(section) {
  var m = /^m=([a-z]+) \d+(?:\/\d+)? ([^ \r\n]+) /.exec(section);
  if (m === null || LIM_TYPES[m[1]] === undefined || LIM_PROTOS.indexOf(m[2]) < 0) { return ""; }
  return LIM_TYPES[m[1]] + LIM_PROTOS.indexOf(m[2]);
}

function limDeclined(kind, eol) {
  var proto = LIM_PROTOS[parseInt(kind.substring(1), 10)];
  return "m=" + LIM_NAMES[kind.charAt(0)] + " 0 " + proto + (/RTP/.test(proto) ? " 0" : /udptl/i.test(proto) ? " t38" : " *") + eol;
}

// An emergency call is not refused for its sections: which of them ("parts", with the session first) are left out, by their place. The first audio section that
// is not declined always stays; the last ones go until the number is right, then the largest until the size is. An empty list when nothing has to go, or when
// that would not help (the description is then refused like any other).
function limCut(parts, kept) {
  if (parts.length - 1 > LIM_CUT) { return []; }
  var before = limKept(kept), m = limMeasure(parts.join("")), live = [], out = [], first = -1, i, big, max;
  if (m.bad !== "") { return []; }
  for (i = 1; i < parts.length; i++) {
    if (parts[i].substring(0, 10) === "m=message ") { continue; }
    if (first < 0 && /^m=audio [1-9]/.test(parts[i])) { first = i; }
    live.push(i);
  }
  if (first < 0) { return []; }
  for (;;) {
    max = 0;
    for (i = 0; i < live.length; i++) { max = Math.max(max, m.costs[live[i] - 1]); }
    if (!limOver(limWith({ n: live.length, max: max, ses: m.ses }, before))) { return out; }
    big = -1;
    for (i = live.length - 1; i >= 0; i--) {
      if (live[i] === first || limKind(parts[live[i]]) === "") { continue; }
      if (big < 0 || (live.length <= LIM_SECTIONS && m.costs[live[i] - 1] > m.costs[live[big] - 1])) { big = i; }
    }
    if (big < 0) { return []; }
    out.push(live[big] - 1);
    live.splice(big, 1);
  }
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
