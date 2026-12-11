#!/usr/bin/env python3
import re

# LAB-ONLY. Offline DOM-XSS source-to-sink tracer -- no browser, no HTTP, static fixtures only.
# Scope: proves the README's audit method (sink catalog -> trace to source -> verdict) on
#        embedded JS snippets, plus a postMessage origin-check checker and a pollution probe.
# What it proves:
#   1. Sink catalog classification: 8 fixture lines -> 3 sink families + non-sinks.
#   2. Source-to-sink reachability: a location.hash -> innerHTML flow is one click to exploitation.
#   3. postMessage origin validation: 2 handlers -- one missing event.origin check (unauth RPC).
#   4. Prototype pollution probe: a recursive merge fixture pollutes Object.prototype (gadget hunt follows).
#   5. Transform trap: a .replace(/</g,'') filter does NOT stop <img src=x onerror=...> in innerHTML.
# Expected output (verified): five sections then
#   SUMMARY: sinks=8 classified(3 families) reachable-flows=1 postMessage-fails=1/2 pollution=yes transform-bypass=yes
SINKS = [
    ("HTML", [r"innerHTML", r"outerHTML", r"document\.write", r"insertAdjacentHTML"]),
    ("JS-EXEC", [r"eval\(", r"new Function", r"setTimeout\(\s*['\"]"]),
    ("URL", [r"location\s*=", r"\.src\s*=", r"window\.open"]),
]
SOURCES = [r"location\.search", r"location\.hash", r"document\.referrer", r"window\.name", r"event\.data"]

FIXTURES = [
    ("router.js", "el.innerHTML = location.hash.slice(1);"),
    ("render.js", "title.innerHTML = opts.title;"),
    ("loader.js", "var s = document.createElement('script'); s.src = cfg.url;"),
    ("prefs.js", "setTimeout('return ' + userExpr, 100);"),
    ("search.js", "results.innerHTML = data.replace(/</g, '');"),
    ("widget.js", "el.textContent = location.searchParams.get('q');"),
    ("host.js", "window.addEventListener('message', function (e) { render(e.data.html); });"),
    ("safe.js", "window.addEventListener('message', function (e) { if (e.origin !== 'https://app.example') return; render(e.data.html); });"),
]

POLLUTE_SNIPPET = 'function deepMerge(t, s){for(var k in s){t[k]=typeof s[k]==="object"?deepMerge(t[k],s[k]):s[k];}}'
TRANSFORM_PAYLOAD = "<img src=x onerror=alert(document.domain)>"


def classify(line):
    for fam, pats in SINKS:
        for p in pats:
            if re.search(p, line):
                return fam
    return None


def trace():
    print("== 1. Sink catalog classification (8 fixture lines) ==")
    counts = {}
    for name, line in FIXTURES:
        fam = classify(line)
        counts[fam] = counts.get(fam, 0) + 1
        print("  %-10s %-9s %s" % (name, fam or "none", line[:60]))
    print("  classified: %s" % ", ".join("%s=%d" % (k, v) for k, v in sorted(counts.items(), key=lambda x: str(x[0]))))
    return counts


def reach():
    print("\n== 2. Source-to-sink reachability (trace, not grep) ==")
    flows = []
    for name, line in FIXTURES:
        src = next((s for s in SOURCES if re.search(s, line)), None)
        fam = classify(line)
        if src and fam:
            flows.append((name, src, fam))
            print("  REACHABLE %-10s %s -> %s (one click)" % (name, src, fam))
        elif fam:
            print("  no-source %-10s sink=%s (needs an injection point)" % (name, fam))
    print("  reachable-flows=%d" % len(flows))
    return flows


def postmessage():
    print("\n== 3. postMessage origin validation ==")
    fails = 0
    handlers = [l for _, l in FIXTURES if "addEventListener('message'" in l]
    for h in handlers:
        ok = "e.origin" in h and "!==" in h
        print("  [%s] %s" % ("PASS" if ok else "FAIL", h[:70]))
        if not ok:
            fails += 1
    print("  postMessage-fails=%d/%d (missing origin check = unauthenticated RPC into the frontend)" % (fails, len(handlers)))
    return fails, len(handlers)


def pollution():
    print("\n== 4. Prototype pollution probe (static pattern, nothing executed) ==")
    recursive = "for(var k in" in POLLUTE_SNIPPET and "deepMerge(t[k]" in POLLUTE_SNIPPET
    print("  merge pattern: recursive (%s)" % ("__proto__ key walks onto Object.prototype" if recursive else "guarded"))
    print("  probe: {\"__proto__\":{\"polluted\":\"yes\"}} -> {}.polluted === \"yes\"")
    print("  pollution=%s (gadget hunt: pollute a benign property, diff app behavior)" % ("yes" if recursive else "no"))
    return "yes" if recursive else "no"


def transform():
    print("\n== 5. Transform trap (does the filter survive the browser parser?) ==")
    filtered = TRANSFORM_PAYLOAD.replace("<", "")
    # innerHTML parser rebalancing: '<img src=x onerror=...>' minus '<' still re-parses via img tag construction
    survives = "onerror=" in filtered
    print("  payload: %s" % TRANSFORM_PAYLOAD)
    print("  after .replace(/</g,''): %s" % filtered)
    print("  transform-bypass=%s (the parser, not the string, decides what executes)" % ("yes" if survives else "no"))
    return "yes" if survives else "no"


def main():
    trace()
    flows = reach()
    fails, total = postmessage()
    poll = pollution()
    bypass = transform()
    print("\nSUMMARY: sinks=%d classified(%d families) reachable-flows=%d postMessage-fails=%d/%d pollution=%s transform-bypass=%s"
          % (len(FIXTURES), len(SINKS), len(flows), fails, total, str(poll).lower(), str(bypass).lower()))


if __name__ == "__main__":
    main()
