# Maskbreak Node.js SDK

Trace a signup from an Express route to a server-side decision. The client uses the built-in Node.js fetch implementation.

**Node.js 18+ · JavaScript and TypeScript** · [npm package](https://www.npmjs.com/package/@sentinelsup/sdk) · [API reference](https://maskbreak.com/api)

## Install

**Upgrading an older app?** Versions 0.1.0, 0.1.1, 0.1.2, 0.2.1 and 0.3.0
default to the former `sntlhq.com` domain. Upgrade to 0.6.2 or newer before
using a live key. Check your endpoint settings and replace any `lookup()`
call with the [visitor check](#quick-start).

```sh
npm install @sentinelsup/sdk
```

[First visitor check](#quick-start) · [Signup guard](https://github.com/sentinelsup/maskbreak-node/blob/v0.7.0/examples/signup-guard.js) · [Test your integration](#testing) · [Integration guide](https://maskbreak.com/integrate.md)

## Quick start

Three steps give you the first complete check, one that carries both the
network token and the browser check. The Maskbreak dashboard's setup uses the
same names.

**1. Add the script to the page with your form.** For a new website, open
[Settings → Projects & sites](https://maskbreak.com/settings?open=projects#api-keys)
and create a project with the exact hostname of the HTTPS page, such as
`signup.yourdomain.com`. Replace `YOUR_SITE_ID` below with the public
`data-site` value from the project's script tag. An already confirmed site
can keep its current tag.

Use an API key from the same workspace on your server only. If you use a
project key, it must belong to that project. Add `class="monocle-enriched"`
to the `<form>` itself. Obtain any required consent before running the script.

```html
<script async src="https://maskbreak.com/assets/sentinel.js" data-site="YOUR_SITE_ID"></script>

<form class="monocle-enriched" method="post" action="/signup">
  <!-- your fields; the script adds monocle, sentinel_fp, sentinel_probe and sentinel_tz -->
</form>
```

Your site sends a Content-Security-Policy header? helmet's default policy does,
and it blocks the script until you add Maskbreak's hosts:
[the list](https://maskbreak.com/integrate.md#content-security-policy). The
hidden fields fill in a second or two after the page loads.

**2. Send the check from your server.** One field mapping, whichever way the
browser part sends it:

| Form field | `Sentinel.collect()` returns | Send to the API as |
|---|---|---|
| `monocle` (network token) | `token` | `token` |
| `sentinel_fp` (browser check) | `fingerprintEventId` | `fingerprintEventId` |
| `sentinel_probe` (browser evidence for Mask ID) | `browserProbe` | `browserProbe` |
| `sentinel_tz` (time zone) | `tz` | `tz` (optional; `evaluate()` sends it since 0.5.0) |

Set `event` to `signup` in the server handler. Project setup matches this label
to the form and requires both network and browser evidence on a live check.

Start in watch mode: every submission is checked and logged, a submission with
a missing field included (the dashboard then says which half did not arrive),
and nobody is blocked. `evaluate()` will not send a request without the network
token, so the quick start reports those submissions over plain HTTP:

```js
const Sentinel = require('@sentinelsup/sdk');

const sentinel = new Sentinel(); // reads MASKBREAK_API_KEY from the environment

// Start in watch mode: log Maskbreak's answer and let everyone through.
// When the Visit log looks right, set MASKBREAK_MODE=enforce and redeploy.
const MODE = process.env.MASKBREAK_MODE || 'watch';

// evaluate() refuses to send without the network token. In watch mode a
// submission without it is reported anyway, so the dashboard can say so.
async function reportWithoutToken(fields) {
  const response = await fetch('https://maskbreak.com/v1/evaluate', {
    method: 'POST',
    signal: AbortSignal.timeout(5000),
    headers: {
      Authorization: 'Bearer ' + process.env.MASKBREAK_API_KEY,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify(fields)
  });
  return response.ok ? response.json() : null;
}

app.post('/signup', async (req, res, next) => {
  const body = req.body || {};
  // Form fields -> API names. Sentinel.collect() already uses the API names.
  const token = body.monocle || body.token;
  const fingerprintEventId = body.sentinel_fp || body.fingerprintEventId;
  const browserProbe = body.sentinel_probe || body.browserProbe;
  const tz = body.sentinel_tz || body.tz;
  let result = null, problem = null, monthUsedUp = false;
  try {
    if (token) {
      result = await sentinel.evaluate({ event: 'signup', token, fingerprintEventId, browserProbe, tz });
    } else if (MODE !== 'enforce') {
      result = await reportWithoutToken({ event: 'signup', fingerprintEventId, browserProbe, tz });
    }
  } catch (err) {
    problem = err.message; // an uncaught rejection would end an Express 4 process
    monthUsedUp = err.status === 429 && err.body?.code === 'monthly_quota_exceeded';
  }
  console.log('[maskbreak]', MODE, result ? result.decision : 'no answer', result ? result.reasons : problem);
  // A test or sample answer is never a real visitor's verdict: anyone can send a test token.
  // A degraded answer is one the network check could not run for: no verdict either.
  const verifyAtLimit = (process.env.MASKBREAK_QUOTA_VERIFY_ACTIONS || '').split(',').map(s => s.trim()).includes('signup');
  if (MODE === 'enforce' && (!monthUsedUp || verifyAtLimit) && (!result || result.decision !== 'allow' || result.degraded || Sentinel.isFixtureAnswer(result))) {
    return res.status(result && result.decision === 'block' ? 403 : 409).json({ error: 'Verification required' });
  }
  next(); // watch mode, or an allow: your existing handler runs
});
```

**3. Submit your form once.** Run your app where you can open the page, on
your computer or on your site, and submit the form once. The first check then
appears in the dashboard (Get started page and Visit log), and
[`sentinel.setupStatus()`](#check-your-setup) shows setup details for your key.

A form your JavaScript renders and submits (fetch, React, Next.js, Vue) sends
`await window.Sentinel.collect()` with its data instead: see
[Next.js App Router](#nextjs-app-router) below. The full enforce policy
(review, missing evidence, test and degraded answers) is in
[integrate.md](https://maskbreak.com/integrate.md).

Get a free API key (no credit card) at [maskbreak.com/signup](https://maskbreak.com/signup).

Since v0.3.3, `new Sentinel()` without a key reads `MASKBREAK_API_KEY` from the environment; the older `SENTINEL_KEY` and `SENTINEL_API_KEY` names are still read as fallbacks.

## What's new

### 0.7.0

- `evaluate()` accepts a registered `attemptId` and optional `signupTiming`.
- The signup, login and payment examples forward the browser's `browserProbe` and `tz` alongside the token and event ID.

### 0.6.3

- The [login example](https://github.com/sentinelsup/maskbreak-node/blob/v0.6.3/examples/auth-flood-guard.js) limits repeat attempts only in enforce mode. The counter resets after one minute.
- The signup example holds a review for verification and counts only accepted signups.
- The setup types distinguish a project's latest live check from workspace history.

### 0.6.2

The SDK rejects HTTP redirects for both evaluation and setup. If you set a
custom endpoint, use the final API base URL. A redirect raises a
`SentinelError` with its HTTP status and a null body. The SDK never sends
the key or the evaluation to the redirect destination.

### 0.6.1

- The TypeScript types work in projects with ES modules, and an editor shows
  them in plain JavaScript too.
- The types include `mask_id_exact` and `mask_id_browsers`. See
  [Mask ID](#mask-id).
- The Google sign-in example checks the `audience`. If you copied it, add that
  line. Without it your handler accepts a sign-in made for another app.

### 0.6.0

**Breaking changes.** Remove calls to the retired `lookup` method and imports
of `LookupResponse`, `LookupNetwork` and `LookupSignals` before upgrading.
Use `evaluate()` for browser visits. A bare IP address cannot replace a
visitor token.

Some network flags can now be `null` when evidence is unavailable. Check
`network.complete` and `network.sdk_blocked` before relying on them. The
SDK no longer forwards phone numbers. For email checks, read
`email.disposable`. The updated examples use the public site ID and set
the event on the server.

### 0.5.6

Use `checkout` or `account_recovery` as the event on a browser-backed check. The Visit log and its CSV export can filter checks by these actions. Set the event from the handler processing the request.

### 0.5.5

The related links now point to the live connection check.

### 0.5.4

Version 0.5.4 kept the optional `network.risk_tags` and `network.service_tags`
arrays for historical responses. New checks omit them.

### 0.5.3

The TypeScript response types now include optional AI observations on visit checks
(`network.ai_agentic`, `network.ai_crawling`, `network.ai_operator`) and optional
arrays of historical IP lookup tags (`network.risk_tags`, `network.service_tags`).

### 0.5.2

- A `token` that is only whitespace (a space, a tab, a line break, U+00A0,
  U+FEFF) counts as missing: `evaluate()` and `shouldBlock()` throw, as for no
  token, and nothing is sent. The API reads such a token as no token and
  answers a degraded allow, so a visitor who typed a space into the token field
  turned the refusal of a missing token into an allow. A real token is sent
  unchanged.
- The enforce-mode examples (the quick start, the Next.js route, the checkout
  and login gate, the login example and `examples/auth-flood-guard.js`) hold a
  degraded answer (`degraded: true`), as [integrate.md](https://maskbreak.com/integrate.md)
  does: it had no network check.
- The docs say that the answer's legacy `isSuspicious` flag is no gate: a
  visitor can send a public test token such as `test_clean`, and that answer
  carries `isSuspicious: false`. Route on `decision` with
  `Sentinel.isFixtureAnswer(result)`, or use `shouldBlock()`, which counts a
  test, sandbox or sample answer as blocked whatever the predicate (since
  0.4.0). The answer itself is unchanged.

### 0.5.0 (2026-10-27)

- Added time zone and sign-in outcomes for account linking.
- A value the API would ignore or misread (an `event` such as `'signin'`, a
  `loginSucceeded` that is not `true` or `false`) throws a `SentinelError`
  before anything is sent, instead of a check that quietly runs without it.
- A check sent without `fingerprintEventId` prints one warning per process:
  such checks have no browser part. `new Sentinel({ warnMissingBrowserPart: false })`
  turns it off.
- New `sentinel.setupStatus()` (`GET /v1/setup`) says whether your checks
  arrive complete and what to fix.
- Types for `timezone`, `sandbox` and `sample`.

## What you get back

Illustrative response. The VPN/proxy service name is returned only when known; otherwise it is `null`. Device fields require a device check that we could read, not just a supplied `fingerprintEventId`.

```ts
{
  decision: 'review',          // 'allow' | 'review' (challenge) | 'block' — route on this
  isSuspicious: true,          // legacy flag, false on a test_clean answer; route on decision instead
  ip: '198.51.100.18',
  country: 'NL',
  network: {
    vpn: true, proxy: false, privacy_relay: false, datacenter: true, anonymous: true,
    residential: false, service: 'PROTON_VPN'
  },
  device: {                    // when we could read the device check
    antidetect: false,         // antidetect browser detected
    antidetect_product: undefined,    // named browser when matched (e.g. 'AdsPower', 'GoLogin', 'Dolphin Anty')
    antidetect_confidence: undefined, // 'confirmed' | 'likely'
    antidetect_label: undefined,      // e.g. 'Antidetect browser "AdsPower" detected'
    automation: false,         // bot / browser automation (plus automation_tool when named)
    emulator: false, virtual_machine: false, incognito: false,
    visitor_id: 'abc123'       // random ID for this browser in your workspace
  },
  reasons: ['vpn_detected', 'datacenter_asn']  // machine-readable codes
}
```

`risk_score`, `policy_score` and `device.tampering_score` are deprecated. They
leave API answers on 31 March 2027. Use `decision` and `reasons`.

Try the live sample (same shape, no key needed):
`curl "https://maskbreak.com/v1/evaluate/sample?scenario=vpn"`

Optional email and time-zone checks return `email.disposable` and `timezone` when available.

Legacy `details` / `deviceIntel` fields are still returned for backwards
compatibility with 0.1.0 integrations.

## Frontend setup

See the [quick start](#quick-start) for the script, CSP settings, POST form
and field mappings. Only marked forms get hidden fields. Put
`class="monocle-enriched"` on the `<form>` itself, never on an input.

A form your JavaScript submits collects the same evidence and sends it to your
backend. `collect()` waits at most 5 seconds for the device check
(`collect({ timeout: ms })` to change it); a value that is not there by then is
`null`. Check that the script is there, and never hold the form because of it:

```js
const evidence = window.Sentinel ? await window.Sentinel.collect() : {};
fetch('/checkout', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  // evidence = { token, fingerprintEventId, browserProbe, tz }, already the API's names
  body: JSON.stringify({ email: form.email.value, ...evidence })
});
```

## Examples

The examples below act on the decision, so they belong after the quick
start's watch mode, once the Visit log looks right. `evaluate()` throws when the
browser sent no token (outside the [account events](#account-events)) or the
API cannot be reached, so every handler below catches it. In Express 4 an async handler's uncaught error is an unhandled
rejection, which ends the whole Node process, not just the request. The
examples use this helper, which reads both namings (form fields and
`collect()`'s), and treat `null` as "no answer": decide what your endpoint does
then (here: continue).

```js
// Accept both form submissions and Sentinel.collect() results.
const evidence = body => ({
  token: body.token || body.monocle,
  fingerprintEventId: body.fingerprintEventId || body.sentinel_fp,
  browserProbe: body.browserProbe || body.sentinel_probe,
  tz: body.tz || body.sentinel_tz
});

async function check(input) {
  try {
    return await sentinel.evaluate(input);
  } catch (err) {
    console.log('[maskbreak] check unavailable:', err.message);
    return null;
  }
}
```

### Next.js App Router

Render `<script async src="https://maskbreak.com/assets/sentinel.js" data-site="YOUR_SITE_ID" />`
in the signup page's initial HTML. Collect on submit in the client component
and check in a Route Handler. The key stays in a server-only environment
variable, never a `NEXT_PUBLIC_` one.

```jsx
// app/signup/signup-form.js
'use client';

export default function SignupForm() {
  async function onSubmit(event) {
    event.preventDefault();
    const email = new FormData(event.currentTarget).get('email');
    // No script (blocked or not loaded)? The form still goes through.
    const evidence = window.Sentinel ? await window.Sentinel.collect() : {};
    await fetch('/api/signup', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, ...evidence })
    });
  }
  return (
    <form data-sentinel="" onSubmit={onSubmit}>
      <input type="email" name="email" required />
      <button type="submit">Sign up</button>
    </form>
  );
}
```

```js
// app/api/signup/route.js (server only)
import Sentinel from '@sentinelsup/sdk';

const MODE = process.env.MASKBREAK_MODE || 'watch';
// Created on the first request, not at import: `next build` imports route
// modules, and new Sentinel() throws when MASKBREAK_API_KEY is not set there.
let sentinel;

// evaluate() refuses to send without the network token; watch mode reports anyway.
async function reportWithoutToken(fields) {
  const response = await fetch('https://maskbreak.com/v1/evaluate', {
    method: 'POST',
    signal: AbortSignal.timeout(5000),
    headers: { Authorization: 'Bearer ' + process.env.MASKBREAK_API_KEY, 'Content-Type': 'application/json' },
    body: JSON.stringify(fields)
  });
  return response.ok ? response.json() : null;
}

export async function POST(request) {
  let body;
  try { body = await request.json(); }
  catch { return Response.json({ error: 'Malformed JSON.' }, { status: 400 }); }
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return Response.json({ error: 'Expected a JSON object.' }, { status: 400 });
  }
  const { token, fingerprintEventId, browserProbe, tz, email } = body; // collect()'s names
  let result = null, monthUsedUp = false;
  try {
    if (token) result = await (sentinel ??= new Sentinel()).evaluate({ event: 'signup', token, fingerprintEventId, browserProbe, tz, email }); // reads MASKBREAK_API_KEY
    else if (MODE !== 'enforce') result = await reportWithoutToken({ event: 'signup', fingerprintEventId, browserProbe, tz, email });
  } catch (err) {
    console.log('[maskbreak] check unavailable:', err.message);
    monthUsedUp = err.status === 429 && err.body?.code === 'monthly_quota_exceeded';
  }
  console.log('[maskbreak]', MODE, result ? result.decision : 'no answer');
  // A test or sample answer is never a real visitor's verdict: anyone can send a test token.
  // A degraded answer is one the network check could not run for: no verdict either.
  const verifyAtLimit = (process.env.MASKBREAK_QUOTA_VERIFY_ACTIONS || '').split(',').map(s => s.trim()).includes('signup');
  if (MODE === 'enforce' && (!monthUsedUp || verifyAtLimit) && (!result || result.decision !== 'allow' || result.degraded || Sentinel.isFixtureAnswer(result))) {
    return Response.json({ error: 'Verification required' }, { status: result && result.decision === 'block' ? 403 : 409 });
  }
  return createAccount(body); // your existing signup logic
}
```

### Stripe Checkout and login: check before the expensive step

Check before `stripe.paymentIntents.create()` and before the password hash
runs. Scripted card testing and credential stuffing often send no browser
token at all, so this gate does not wave such a request through: in enforce
mode only a real `allow` goes on, never a degraded one (`degraded: true`, the
answer to a check the network part could not run for).

```js
const stripe = require('stripe')(process.env.STRIPE_KEY);
const MODE = process.env.MASKBREAK_MODE || 'watch';

// Watch (the default) logs and always continues. Enforce holds everything but
// a real allow: no token, no answer, review, block, a degraded answer (no
// network check) or a test answer (anyone can send a test token). A used-up
// month uses the quota choice for the action set by this route.
async function gate(body, action) {
  const input = { ...evidence(body), event: action };
  let result = null, monthUsedUp = false;
  try {
    if (input.token) result = await sentinel.evaluate(input);
  } catch (err) {
    console.log('[maskbreak] check unavailable:', err.message);
    monthUsedUp = err.status === 429 && err.body?.code === 'monthly_quota_exceeded';
  }
  console.log('[maskbreak]', MODE, result ? result.decision : 'no answer');
  if (MODE !== 'enforce') return null;
  if (monthUsedUp) return (process.env.MASKBREAK_QUOTA_VERIFY_ACTIONS || '').split(',').map(s => s.trim()).includes(action) ? 409 : null;
  if (!result || result.decision !== 'allow' || result.degraded || Sentinel.isFixtureAnswer(result)) {
    return result && result.decision === 'block' ? 403 : 409; // 409: your verification flow
  }
  return null;
}

app.post('/api/checkout', async (req, res) => {
  const held = await gate(req.body, 'checkout');
  if (held) return res.status(held).json({ error: 'Verification required' });
  const intent = await stripe.paymentIntents.create({
    amount: calculateTotal(req.body.items), // from your own prices, never a submitted amount
    currency: 'usd',
    automatic_payment_methods: { enabled: true }
  });
  res.json({ clientSecret: intent.client_secret });
});

app.post('/api/login', async (req, res, next) => {
  const held = await gate(req.body, 'login'); // before bcrypt or argon2 runs
  if (held) return res.status(held).json({ error: 'Verification required' });
  next(); // your existing credential check
}, existingLoginHandler);
```

A visitor who passes still confirms the payment with the client secret and
can try another card on the same intent: keep Stripe Radar and your own
attempt limits. To link devices to accounts, pass your own user id as
`accountId` (from your database, never the email or another form field). On a
login route this gate runs before the password is checked, so leave
`accountId` off it: put it on a check made after the credential was accepted,
or on the [login check](#a-login) with `event: 'login'` and `loginSucceeded`.
Since 5 November 2026 a check with `event` `login`, `verification` or
`password_change` whose `loginSucceeded` (or `succeeded`) is not `true` counts
as a sign-in attempt in the `account` object, not as that account's own use; a
check without `event` counts as its own use.

### Signup — block fake Google sign-ins

```js
app.post('/auth/google', async (req, res) => {
  const ticket = await googleClient.verifyIdToken({
    idToken: req.body.credential,
    audience: process.env.GOOGLE_CLIENT_ID // refuse a sign-in made for another app
  });

  const result = await check({ ...evidence(req.body), event: 'signup' });
  if (result && (result.decision === 'block' || Sentinel.isFixtureAnswer(result))) return res.status(403).json({ error: 'signup_blocked' });

  await createUser(ticket.getPayload().email, result?.device?.visitor_id);
});
```

### Custom policy with `shouldBlock`

```js
// Keep the API's own blocks, and also block a VPN visitor whose device is
// already behind another of your accounts. The API alone answers review for
// that visit (a VPN is review; a shared device adds the multi_account_device
// reason without changing the decision). device.multi_account needs the
// accountId you pass and a readable device check. shouldBlock() throws like
// evaluate(): call it inside try/catch.
const blocked = await sentinel.shouldBlock(
  { token, fingerprintEventId, accountId: user.id },
  r => r.decision === 'block' || (r.network.vpn && r.device?.multi_account === true)
);
```

### Burner-email check at signup

```js
// Maskbreak checks the email domain against its disposable-domain list.
// A match adds disposable_email and raises allow to review by default.
const result = await check({ event: 'signup', token, email: req.body.email });
if (result?.email?.disposable) {
  // e.g. require a real address before granting the trial
}
```

## Check a sign-in

Use the account ID from your server and the credential result from your existing sign-in handler. The visitor check can prompt a second factor when your policy calls for review. A failed credential check never establishes a device link.

```js
app.post('/login', async (req, res) => {
  const user = await findUserByEmail(req.body.email);               // your database
  const passwordOk = Boolean(user && await verifyPassword(user, req.body.password));

  let result = null, monthUsedUp = false;
  try {
    result = await sentinel.evaluate({
      ...evidence(req.body),                          // the browser's token, fingerprintEventId, browserProbe and tz
      event: 'login',
      accountId: user ? String(user.id) : undefined,  // your own id for the account
      loginSucceeded: passwordOk,                     // send failed attempts too
    });
  } catch (err) {
    console.log('[maskbreak] check unavailable:', err.message);
    monthUsedUp = err.status === 429 && err.body?.code === 'monthly_quota_exceeded';
  }
  console.log('[maskbreak]', MODE, result ? result.decision : 'no answer');

  if (!passwordOk) return res.status(401).json({ error: 'Wrong email or password.' });
  const verifyAtLimit = (process.env.MASKBREAK_QUOTA_VERIFY_ACTIONS || '').split(',').map(s => s.trim()).includes('login');
  if (MODE === 'enforce' && (!monthUsedUp || verifyAtLimit)) {
    if (result && result.decision === 'block') return res.status(403).json({ error: 'Sign-in unavailable.' });
    // Review, no answer, a degraded or a test answer: a second factor, not a refusal.
    if (!result || result.decision !== 'allow' || result.degraded || Sentinel.isFixtureAnswer(result)) return sendSecondFactor(res, user);
  }
  return signIn(res, user); // your existing session code
});
```

## Check your setup

Submit your form once, then call `setupStatus()` (`GET /v1/setup`).
A project key automatically checks that project. To confirm your submission,
look for `verification.scope` of `form` and `verification.state` of `verified`.
Match the project, event, origin and `last_check_at` to your submission.
A workspace key returns history that can include an older check or another
project. To select a specific form, use the [setup API](https://docs.maskbreak.com/api/setup).

```js
const setup = await sentinel.setupStatus();
console.log(setup.status, '-', setup.message);
if (setup.next_step) console.log('Next:', setup.next_step);
```

| Field | What it says |
|---|---|
| `status` | What the latest check showed: `waiting` (no matching visit in seven days, or no recent workspace activity and no past success), `complete` (both parts, live key), `missing_network` (no network token), `network_unavailable` (a token that could not be read), `missing_device` (no device check result), `device_unavailable` (a result that could not be read), `test_mode` (a test token, or the test key without both parts), `test_complete` (the test key with both parts: swap in the live key), `ip_restricted`, `rate_limited` (an hourly limit; no account has one since 29 October 2026), `monthly_quota_exceeded` (this month's checks are used up: `next_step` links to the plan that raises the allowance) or `request_failed` |
| `verification` | Form states are `pending` (no match), `stale` (too old), `incomplete` and `verified`. Workspace history is `unscoped` or `stale`. |
| `complete` | For a form, the latest matching live check was complete and less than seven days old. For workspace history, at least one live check was ever complete. |
| `message` / `next_step` | What the latest check showed, and what to do next (`null` when nothing is left) |
| `last_check_at`, `complete_checks`, `last_complete_at` | Times of the latest check and latest complete check. The count covers the last 48 matching live checks in seven days for forms, or the lifetime total for workspace history. |
| `website` | `{ confirmed, origin }`: the public website confirmed by a complete check in this scope |
| `script_seen` | Unverified page report (`{ origin, at, verified: false }`) matching an independently confirmed website, or `null`. Use a live check to verify installation. |
| `site_id`, `key_type`, `docs` | Your site ID, which key made the call (`live` or `test`), and a link to the guide |

It works with the live key and the test key, and returns the answer as the
API sends it.

## API

### `new Sentinel({ apiKey?, endpoint?, timeoutMs?, allowTestResults?, warnMissingBrowserPart? })`

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `apiKey` | string | `$MASKBREAK_API_KEY` (then `$SENTINEL_KEY`, `$SENTINEL_API_KEY`) | Your key starting with `sk_live_`; required unless one of those env vars is set |
| `endpoint` | string | `https://maskbreak.com` | Override base URL |
| `timeoutMs` | number | `5000` | Per-request timeout |
| `allowTestResults` | boolean | `false` | Only for your own test runs: `shouldBlock()` treats test, sandbox and sample answers as a normal decision |
| `warnMissingBrowserPart` | boolean | `true` | `false` turns off the one-time warning for a check sent without `fingerprintEventId` (since 0.5.0) |

### `sentinel.evaluate(input)`

Returns `EvaluateResult`. Throws `SentinelError` when `token` is missing, empty or only whitespace (except for the four account events below), for a value the API would ignore or misread, and on network/API failure — an API error carries `.status` and `.body`.

| Field | Sent as | Notes |
|---|---|---|
| `token` | `token` | The browser's network token. Required, except for `event` `password_change`, `verification`, `logout` and `account_change` |
| `browserProbe` | `browserProbe` | Forward the loader’s browser evidence unchanged for Mask ID |
| `fingerprintEventId` | `fingerprintEventId` | The browser check; without it the SDK warns once (below) |
| `accountId` | `accountId` | Your own id for the account (string or number) |
| `email` | `email` | The address the person gave |
| `tz` | `tz` | The visitor's IANA time zone (since 0.5.0) |
| `event` | `event` | `login`, `signup`, `password_change`, `verification`, `logout`, `account_change`, `checkout` or `account_recovery` (since 0.5.0) |
| `attemptId` | `attemptId` | UUID v4 registered by your server with a full-scope live key. Use the matching signup, login or checkout event. A retry must reuse the same ID and inputs. |
| `signupTiming` | `signupTiming` | Optional on signup. For example, `{ browser: 'ios_safari', waitMs: 380 }` measures whole milliseconds from submit to sending the request. |
| `loginSucceeded` | `loginSucceeded` | With `login`: `true` or `false` |
| `succeeded` | `succeeded` | With `password_change` or `verification`: `true` or `false` (absent means pending) |

- `fingerprintEventId` — requests device signals (tampering, automation, emulator, …). `device.visitor_id` is a random ID for this browser in your workspace; it ends when the visitor clears the browser's storage. `device.times_seen`, `device.first_seen` and `device.returning` count that ID in your workspace (before 24 December 2026 across all customers). These records are pruned after 90 days of inactivity.
- `accountId` — your own user id for this session (take it from your server-side session, never from a form field); with an identified device, enables customer-scoped account linking (`device.linked_accounts` / `device.multi_account`). With a live key the response also carries the `account` object (the account network, since 18 October 2026): devices this account used in 24 hours and 90 days, your accounts on this device in 24 hours, `new_device` for a returning account, and how many of your other accounts it shares a device with. Its reasons `account_new_device` and `account_many_devices` inform only; `device_many_accounts` (3+ of your accounts on one device within 24 hours) raises an allow to review. Links are keyed hashes and never cross customers; the account network also keeps your accountId encrypted so your console can show which accounts are linked. Both are pruned 90 days after last use. At sign-in, send it once the credential was accepted, or with `event: 'login'` and `loginSucceeded`: since 5 November 2026 a check with `event` `login`, `verification` or `password_change` whose `loginSucceeded` (or `succeeded`) is not `true` counts as a sign-in attempt, which adds nothing to the account's own devices or connected accounts.
- New `device.customer_history` reports distinct verified events, first/latest visit and associated account counts **only for your customer account** over a rolling 90-day window. Fresh live-key events start this history; test keys and duplicate event submissions do not add to it. Derive `accountId` from your backend's authenticated session, never a browser-claimed account ID. Shared devices are not automatically fraud.
- `email` — adds `email.disposable` to the response. A disposable domain raises `allow` to `review` by default.

A check sent without `fingerprintEventId` skips device checks for automation,
fake browsers and emulators. The dashboard marks the browser part as missing. The first such call in a process prints one `console.warn` line
saying so and how to fix it; it never contains your key or anything about the
visitor. The fixed `test_*` tokens and the four account events never trigger
it. `new Sentinel({ warnMissingBrowserPart: false })` turns it off.

### Mask ID

The standard loader includes Mask ID on every eligible live check.
Pass `token`, `fingerprintEventId` and the unchanged `browserProbe` from
`Sentinel.collect()` to `evaluate()`. Read
`result.device?.mask_id` and `result.device?.mask_id_basis`.
Both fields can be absent if device evidence is unavailable. An ID from
`graphics` can match across browsers. The `browser` fallback is
browser-specific. Compare IDs only within one workspace, project and HTTPS
origin.

`result.device?.mask_id_exact` is `true` when the ID stands for one computer or
phone, whichever browser it uses. `result.device?.mask_id_browsers` then lists
the browsers seen on it, such as `["Chrome", "Safari"]`. When it is `false`,
similar devices can share the ID. Several people can use one device, so never
use Mask ID to authorize a visitor.

`result.device?.mask_id_times_seen` counts verified visits with this Mask ID
in the past 90 days, including this visit. Each event counts once, even on
retries. The field is absent when the count is unavailable.

### Agent identification

Pass the visitor's original `userAgent` to `evaluate()`. For Web Bot Auth, add
`agentRequest` with the original `host`, `signatureAgent`, `signatureInput`
and `signature` strings. Include `method` and `path` when signed. Never send
the entire header collection, cookies or authorization credentials.

A match returns `result.agent`. Check `detection_method` before using its
name. A self-declared User-Agent can be copied. For crawlers without a browser
token, use [POST /v1/evaluate](https://maskbreak.com/api#evaluate) directly.
Set `recordAgent: true` to count and record an otherwise silent tokenless
match. The SDK's token requirements still apply.

### `sentinel.setupStatus()`

Wraps `GET /v1/setup` (since 0.5.0) and returns its answer as is: see [Check your setup](#check-your-setup). Throws `SentinelError` on network/API failure.

### `sentinel.shouldBlock(input, predicate?)`

Convenience: runs `evaluate()` and returns a boolean; it throws `SentinelError` in the same cases (no token, API failure), so call it inside `try`/`catch`. Default predicate is `r => r.decision === 'block'` (honors your dashboard rules and allow/block pins). Pass your own to build custom policies.

Since **0.4.0** a test, sandbox or sample answer (`test`, `sandbox` or `sample` is `true`) makes `shouldBlock()` return `true` whatever the predicate: the fixed test tokens are public, so a visitor whose real visit would be blocked could type `test_clean` into your form field. In your own test runs, create the client with `new Sentinel({ allowTestResults: true })`. `Sentinel.isFixtureAnswer(result)` tells you the same for a result you route yourself.

> `accountId` and `email` require **v0.2.1 or later** (`npm install @sentinelsup/sdk@latest`) — the older 0.1.2 silently ignores `accountId`/`email`. `tz`, `event` and sign-in outcome fields, and `setupStatus()`, require **v0.5.0 or later**: older versions leave them out of the request.

## Testing

Deterministic test tokens exercise every decision path from a terminal — authenticated and rate-limited like real calls, but never billed, stored, or webhooked (responses carry `"test": true`):

```js
await sentinel.evaluate({ token: 'test_vpn' });   // → engine decision: 'review' (your rules/pins may override)
await sentinel.evaluate({ token: 'test_clean' }); // → decision: 'allow' path
// also: test_proxy, test_datacenter
```

- **No account yet?** The public sandbox key `sk_test_sandbox` answers the same `test_*` tokens with the same shapes — no signup, nothing stored.
- **CI / staging with real traffic:** every account also has a personal `sk_test_…` key (Settings → API keys) that runs the live detection — the device check, your rules and exception pins (the account network does not run for it, and it adds nothing to `times_seen` or `linked_accounts`, which its answers leave out). Its events are marked test, kept out of your stats and never fire webhooks; its checks count toward the monthly allowance (the fixed `test_*` tokens and `sk_test_sandbox` do not). It is exempt from the account's IP allowlist.

## Rate limits

Visitor checks (`evaluate()`) are counted per calendar month in UTC, with no hourly cap: **Free — 10,000 a month, no credit card**; paid plans from €29 a month ([pricing](https://maskbreak.com/pricing)). A used-up month answers `429` with `code: "monthly_quota_exceeded"` and `Retry-After` until the 1st; there are no overage charges. At this limit, the examples log the refusal. Set `MASKBREAK_QUOTA_VERIFY_ACTIONS=checkout,account_recovery` on your server to require verification for those actions in enforce mode. Other actions continue unchecked.

On `503` with `.body.code === 'storage_unavailable'`, the key could not be checked at that moment (not an invalid key; `401` is): retry later and apply your outage policy meanwhile.

On `429`, the thrown `SentinelError` has `.status === 429`. This SDK exposes status and body, not HTTP response headers. If your integration needs `Retry-After`, use raw HTTP and read that header from the response (the `X-RateLimit-*` headers are not sent since 29 October 2026: no account has an hourly limit). Use bounded backoff and an endpoint-specific fallback; an unavailable check is not an allow verdict. Approved public-interest accounts have no monthly allowance and are exempt from the per-address request ceiling; `/v1/usage` and invalid-key protection keep their own limits.

`evaluate()` requires a token that is not empty or only whitespace, except for the account events `password_change`, `verification`, `logout` and `account_change` (since 0.5.0). Raw HTTP accepts a missing or empty token for any check, as a degraded evaluation: use the [HTTP reference](https://maskbreak.com/api#evaluate) for that path, as the quick start's watch mode does. Missing network evidence does not prove a visitor is safe.

## Development checks

```bash
npm ci --ignore-scripts
npm test
npm pack --dry-run --ignore-scripts
npm audit
```

Tests use local fixtures, not production keys. CI checks Node.js 18, 22 and 24. These commands do not publish a package.

## TypeScript

The package includes `EvaluateResult`, `DeviceIntel`, `EvaluateDetails`, `SentinelError`, `TimezoneSignal`, `EmailSignals` and `SetupStatus`. Use `EvaluateInput` for checks with a token and `AccountEventInput` for the four account events that can omit it.

Use `email.disposable` for the disposable-domain check. The deprecated `AccountTakeover`, `AccountEvent`, `PhoneIntelligence` and email scoring fields remain available for reading historical responses.

```ts
import Sentinel, { type EvaluateResult, type SetupStatus } from '@sentinelsup/sdk';
```

In a CommonJS file, write `import Sentinel = require('@sentinelsup/sdk')`. The types are then `Sentinel.EvaluateResult` and so on.

To pass the library on from a file of your own, name each export, as in `export { Sentinel, SentinelError, type EvaluateResult } from '@sentinelsup/sdk'`. TypeScript refuses `export *` here.

## What Maskbreak detects

Visitor checks can identify VPNs, proxies and cloud hosting. When known, the response names the VPN or proxy service. Device evidence can indicate browser tampering, automation, emulators and virtual machines. Check which readings arrived before using a recommendation.

## Related

- **Python SDK** — [`maskbreak`](https://github.com/sentinelsup/maskbreak-python) on PyPI
- [Test your connection](https://maskbreak.com/#scanner)

## License

MIT © Sentinel Edge Networks LTD

## Links

- Website — [maskbreak.com](https://maskbreak.com)
- API docs — [maskbreak.com/api](https://maskbreak.com/api)
- Blog — [maskbreak.com/blog](https://maskbreak.com/blog)
