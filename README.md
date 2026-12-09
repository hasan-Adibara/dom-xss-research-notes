# DOM XSS: the attack that never crosses your network, and why that is the whole point

The defining property of DOM-based XSS is also the reason it survives a decade of security investment: the server never sees the attack. The payload lives in the URL fragment, the browser, or the page's own JavaScript, and it detonates without ever generating a request a WAF or a proxy could judge. My thesis from years of auditing shipped JavaScript at scale is that DOM XSS is not a bug class you fix -- it is the predictable output of handing executable strings to client-side code, and the modern variants (clobbering, prototype pollution, postMessage hijacking) are what happens when frameworks sanitize the obvious sinks and developers route around them. A WAF cannot block what never transits it, a SIEM cannot alert on what never logs, and a code review that stops at the server-side repository is reading the wrong building.

## Sources and sinks: the working catalogs

Every DOM audit starts from two catalogs. Sources, in field frequency: `location.search` and `location.hash` (the hash case is special because a fragment never reaches the server at all), `location.pathname` on routers that decode it, `document.referrer`, `window.name` -- which persists across navigations and enables multi-step chains that defeat scanner heuristics -- `postMessage` event data, `localStorage`/`sessionStorage`, and framework route parameters. Sinks, by context: HTML sinks (`innerHTML`, `outerHTML`, `document.write`, `insertAdjacentHTML`), JS execution sinks (`eval`, `Function`, `setTimeout` with a string first argument, dynamic `script.src`), URL sinks (`location`, `form.action`, `window.open`), jQuery's `.html()` and `.attr('href')`, and React's `dangerouslySetInnerHTML`. The audit itself is the trace: enumerate sinks, walk backward to which source reaches them, and account for every transform in between, because one `.replace()` that strips a single encoding layer changes the entire payload design. Multi-step flows -- source lands in storage on page A, page B reads storage into a sink -- are where automated scanners give up and manual tracing keeps paying on applications I have tested repeatedly for years. The grep pass that starts every audit is cheap and mechanical:

```bash
grep -rnE "innerHTML|outerHTML|document\.write|insertAdjacentHTML|eval\(|new Function|setTimeout\(['\"]|location\s*=|\.src\s*=" app/assets/js/ | grep -v ".min.js"
```

The second-order meaning of the catalogs: every source is a place where the application delegated trust to the client, and every sink is a place where it delegated execution. The bug is the path between two delegations nobody connected.

## DOM clobbering: overwriting the application with markup

Clobbering is the technique developers are least likely to know, which is exactly why it keeps producing findings. The browser exposes named DOM elements as properties on `window` and `document`: an element with `id="attributes"` or `name="body"` shadows application code that accesses `window.attributes` or `document.body` in unguarded contexts. Gareth Heyes' DOM Invader research industrialized this, and the practical consequence is that an attacker who controls any HTML injection point -- a comment field, a sanitized rich-text blob -- can alter the behavior of scripts elsewhere on the page without touching JavaScript at all. The classic escalation pairs clobbering with an existing sink: clobber a variable the application uses to decide what to render, and the sanitizer never fired because the attacker never injected script, only named elements. Collections make it stronger -- two elements with the same `id` plus a `name` attribute produce an HTMLCollection whose named properties (`form.username.value`) reach deeper into the object graph. The second-order meaning is uncomfortable for defenders: sanitizers reason about strings and tags, clobbering attacks the DOM object graph, and the two models do not intersect. The partial fixes are real but bounded -- Trusted Types shut down string-based DOM sinks, and freezing critical window properties kills whole clobber patterns -- but both require the discipline teams adopt last.

## postMessage hijacking: the cross-document handshake nobody validates

`window.postMessage` exists so unrelated documents can communicate safely, and it is deployed as if the safety were automatic. The receiving side must validate `event.origin` against an allowlist; in audits I find the check missing, generic (`if (event.origin)` -- truthy for every sender), or validating against a value the attacker controls. An attacker page that embeds the target in an iframe, or simply listens if the direction is reversed, then drives application behavior through the message channel: setting state, triggering actions, and -- the high-value case -- delivering a payload directly into a sink the message handler feeds. Michal Bentkowski's published DOMPurify bypass work showed the pattern taken further: an attacker-controlled message value can influence how sanitization itself is configured. The test is mechanical and works from the console of any attacker page:

```javascript
// attacker page: drive a target iframe's message handler
const w = document.getElementById('t').contentWindow;
w.postMessage(JSON.stringify({action: "render", html: "<img src=x onerror=alert(document.domain)>"}), "*");
```

The second-order meaning: postMessage is an unauthenticated RPC channel into your frontend, and its handlers run with the same authority as a logged-in user's browser session -- a missing origin check is an unauthenticated API endpoint that happens to live in the client, where no API security review will ever look.

## Prototype pollution reaching a sink

Prototype pollution turned client-side auditing from string matching into object-graph reasoning. When attacker-controlled JSON meets a recursive merge -- old lodash `_.merge` versions and hundreds of copy-pasted `deepMerge` implementations -- a key of `__proto__` with a nested payload writes properties onto `Object.prototype`, and every object in the page inherits them. Gadgets turn pollution into execution: an application reading a config property like `baseURL` or `transformResponse` picks up the polluted value, and if it feeds a URL sink or a template, pollution becomes XSS or an open redirect. The frontend variant is durable because pollution is per-page-load -- no persistence, no log, nothing to forensically find; the attacker URL simply stops working after the victim closes the tab. Frameworks have hardened (Node changed its own merge behaviors, library defaults flipped), but application-level deep merges persist, and gadget hunting remains manual: pollute a benign property, diff application behavior, follow the divergence. My field rule: any client that parses user JSON and merges it is presumed vulnerable until the merge is proven non-recursive. One probe settles it in seconds:

```javascript
({...JSON.parse('{"__proto__":{"polluted":"yes"}}')});
console.log({}.polluted);   // "yes" == recursive merge with a __proto__ gadget surface
```

## The transform layer is where audits go to die

The reason sink-to-source tracing misses bugs in shipped code is the transform layer between them: sanitizers configured per-call (DOMPurify with custom hooks, sanitize-html presets), framework auto-escaping that a single `bypassSecurityTrustHtml`-class escape hatch disables, URL encoders applied at the wrong layer, and -- my favorite repeat finding -- a `.replace(/</g,'')` that strips opening brackets but survives `<img src=x onerror=...>` rebalancing in innerHTML contexts where the parser reconstructs the tag. None of these appear in a sink grep; all of them appear when you trace one source end to end with the browser's actual parser doing the work. The discipline I apply: for each high-value sink, drive it with a real payload through the real UI, in a real browser, with a debugger breakpoint on the sink. Static confidence about a dynamic parser is how teams ship "we sanitize that" claims that fall over in ten minutes of testing.

## Signal versus noise in the DOM attack surface

Not every finding in this space deserves the same weight, and the table below is the triage I apply before anything reaches a report:

| Pattern | Artifact you can show | Real-world reachability | Verdict |
|---|---|---|---|
| Source-to-sink with no transform | URL reproducing execution | one click | Critical, always report |
| Clobbering feeding a sink | injected markup + devtools proof of property shadow | needs any HTML injection point | High when injection point exists |
| postMessage handler, unanchored origin | attacker page driving the handler | any page can iframe | High if handler reaches state or sinks |
| Prototype pollution without a gadget | `{}.polluted === "yes"` | pollution alone does nothing | Find the gadget first, else advisory |
| Sink with sanitizer in path | payload that dies at the sanitizer | usually dead | Bypass the sanitizer before claiming |
| `unsafe-inline` CSP on a legacy page | header capture | needs a separate injection | Advisory, chain material |

The pattern clients resist most is the last two rows: a sanitizer in the path is not a control until it survives its bypass attempts, and an `unsafe-inline` policy is not a defense at all -- it is the absence of one, documented.

## Defender surface: what remains observable when the server never sees it

Detection here is browser-side, and the good news is the two structural controls generate their own telemetry. A strict CSP (`script-src 'nonce-...'` or hashes, never `unsafe-inline`) fires violation reports to a `report-uri` endpoint -- every blocked injection attempt is a security event with the offending source and the blocked directive, not noise, because legitimate pages do not inject script into themselves. Trusted Types in report-only mode (`Content-Security-Policy-Report-Only: require-trusted-types-for 'script'; report-uri /tt-reports`) emits a `trusted-types-violation` event with the exact sink and the string that reached it -- the breakage list from a report-only rollout is the most accurate DOM sink inventory an organization will ever have, produced by the runtime instead of by auditors. Below those, concrete practices that survive: instrument `window.name`, `postMessage` handlers, and first-reads of `location.hash` in a browser RUM agent and alert on anomalous payloads; alert on `dangerouslySetInnerHTML` and string-typed `setTimeout` in source control via CI lint (eslint's `no-eval`, `react/no-danger` rules as merge gates); and keep a canary -- a honeypot parameter and a honeypot storage key that no legitimate code reads, so any sink value arriving from them is signal with near-zero false positives. What I tell clients plainly: if your only XSS telemetry is WAF logs, you have zero telemetry for this entire class, because this class is defined by never touching the WAF.

A field note that keeps recurring: on three separate SPA audits, the page's own marketing/analytics tag manager was the sink -- a third-party script the security team had never reviewed accepted a URL parameter into `innerHTML`. The application code was clean; the bug was purchased. Audit the third-party tags with the same source-sink discipline as first-party code, because an attacker does not care whose repository the vulnerable string lives in.

The line I will sign: DOM XSS is not an injection bug you missed -- it is proof that your trust boundary ends at the server, and the attacker found where it ends.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
