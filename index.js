/**
 * Sentinel Node.js SDK — thin, zero-dependency wrapper around the
 * Sentinel fraud detection API at https://maskbreak.com/v1/evaluate.
 *
 * Usage:
 *   const Sentinel = require('@sentinelsup/sdk');
 *   const sentinel = new Sentinel();   // reads MASKBREAK_API_KEY from the env
 *   let result = null;   // evaluate() throws without a token or when the API fails
 *   try { result = await sentinel.evaluate({ token, fingerprintEventId }); } catch (err) { console.log(err.message); }
 *   if (result && result.decision === 'block') return res.status(403).end();
 */

const DEFAULT_ENDPOINT = 'https://maskbreak.com';

// Read the shipped version to keep the User-Agent in sync with the package.
// Sandboxes without require send the SDK name alone.
const USER_AGENT = (() => {
    if (typeof require !== 'function') return 'sentinel-node';
    const { version } = require('./package.json');
    if (typeof version !== 'string' || !version) throw new Error('Sentinel SDK version is missing from package.json');
    return `sentinel-node/${version}`;
})();

class SentinelError extends Error {
    constructor(message, { status, body } = {}) {
        super(message);
        this.name = 'SentinelError';
        this.status = status;
        this.body = body;
    }
}

// MASKBREAK_API_KEY is the name every doc surface uses. SENTINEL_KEY and
// SENTINEL_API_KEY are older names, still read so existing installs keep
// working; the first non-empty one wins.
const API_KEY_ENV_NAMES = ['MASKBREAK_API_KEY', 'SENTINEL_KEY', 'SENTINEL_API_KEY'];

function apiKeyFromEnv() {
    const env = (typeof process !== 'undefined' && process && process.env) || {};
    for (const name of API_KEY_ENV_NAMES) {
        if (typeof env[name] === 'string' && env[name]) return env[name];
    }
    return '';
}

// evaluate() sends a field only when it is given: undefined, null and ''
// stay out of the request.
const given = value => value !== undefined && value !== null && value !== '';

// Visitors control this field. Match the API's missing-token check so spaces
// cannot satisfy it, and send nonblank tokens unchanged.
const blankToken = value => typeof value === 'string' && value.trim() === '';

// Action labels recorded with a check. Reject unknown names before sending.
const EVENTS = ['login', 'signup', 'password_change', 'verification', 'logout', 'account_change', 'checkout', 'account_recovery'];
// Account events a server reports on its own, often with no page in front of
// it: the API records them without the visit's network token. A login and a
// signup are visits and still need the token.
const TOKENLESS_EVENTS = ['password_change', 'verification', 'logout', 'account_change'];
const ATTEMPT = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const SIGNUP_BROWSERS = ['iphone_safari', 'ios_safari', 'ios_chrome', 'ios_other', 'android_chrome', 'android_other', 'chrome', 'safari', 'firefox', 'other'];
const CHOICES = {
    event: EVENTS,
    reason: ['user', 'forgot', 'forced'],
    verificationType: ['email', 'sms', 'phone_call', 'app', 'push', 'security_key', 'captcha'],
    verifiedEvent: ['login', 'signup', 'password_change', 'account_change']
};
// These fields require JSON booleans. A string must never enable recording.
const BOOLEANS = ['loginSucceeded', 'succeeded', 'recordAgent'];
// The API reads these only when they are strings.
const STRINGS = ['tz', 'userAgent', 'ip', 'browserProbe', 'siteId'];
const MAX_SESSION_ID = 256;

// The request body for POST /v1/evaluate, and whether this call is one of the
// account events that may go without the network token. Throws SentinelError
// for a value the API would ignore or misread; nothing is sent then.
function evaluateBody(input) {
    const picked = {};
    for (const [name, allowed] of Object.entries(CHOICES)) {
        if (!given(input[name])) continue;
        const value = typeof input[name] === 'string' ? input[name].trim().toLowerCase() : null;
        if (!allowed.includes(value)) {
            throw new SentinelError(`Sentinel.evaluate: ${name} must be one of ${allowed.join(', ')}.`);
        }
        picked[name] = value;
    }
    const accountEvent = TOKENLESS_EVENTS.includes(picked.event);
    const token = blankToken(input.token) ? undefined : input.token;
    if (!given(token) && !accountEvent) {
        throw new SentinelError('Sentinel.evaluate: token (client-side Sentinel token) is required (only the account events password_change, verification, logout and account_change can be sent without it)');
    }
    if (given(token) && typeof token !== 'string') {
        throw new SentinelError('Sentinel.evaluate: token (client-side Sentinel token) must be a string');
    }
    const body = {};
    if (given(token)) body.token = token;
    for (const name of ['fingerprintEventId', 'accountId', 'email']) {
        if (given(input[name])) body[name] = input[name];
    }
    // Retain legacy validation without sending phone numbers.
    if (given(input.phone) && typeof input.phone !== 'string') throw new SentinelError('Sentinel.evaluate: phone must be a string.');
    for (const name of STRINGS) {
        if (!given(input[name])) continue;
        if (typeof input[name] !== 'string') throw new SentinelError(`Sentinel.evaluate: ${name} must be a string.`);
        body[name] = input[name];
    }
    if (given(input.agentRequest)) {
        const request = input.agentRequest;
        if (typeof request !== 'object' || Array.isArray(request)) {
            throw new SentinelError('Sentinel.evaluate: agentRequest must be an object.');
        }
        // Copy only the original request components used by Web Bot Auth.
        // A server's complete headers can include cookies and credentials.
        body.agentRequest = {};
        for (const name of ['host', 'signatureAgent', 'signatureInput', 'signature', 'method', 'path']) {
            const value = request[name];
            if ((name === 'method' || name === 'path') && !given(value)) continue;
            if (typeof value !== 'string' || !value.trim() || /[\r\n]/.test(value)) {
                throw new SentinelError(`Sentinel.evaluate: agentRequest.${name} must be a non-empty, single-line string.`);
            }
            body.agentRequest[name] = value;
        }
    }
    if (picked.event) body.event = picked.event;
    for (const name of BOOLEANS) {
        if (!given(input[name])) continue;
        if (typeof input[name] !== 'boolean') throw new SentinelError(`Sentinel.evaluate: ${name} must be true or false.`);
        body[name] = input[name];
    }
    if (given(input.sessionId)) {
        const id = input.sessionId;
        if (!(typeof id === 'string' || (typeof id === 'number' && Number.isFinite(id))) || String(id).trim().length > MAX_SESSION_ID) {
            throw new SentinelError(`Sentinel.evaluate: sessionId must be a string or a number of at most ${MAX_SESSION_ID} characters; for a longer session value, send a shorter ID for the session (a hash of it, for example).`);
        }
        body.sessionId = id;
    }
    if (given(input.projectId)) {
        const pid = input.projectId;
        if (typeof pid !== 'number' || !Number.isSafeInteger(pid) || pid < 1) {
            throw new SentinelError('Sentinel.evaluate: projectId must be a positive integer.');
        }
        body.projectId = pid;
    }
    if (given(input.attemptId)) {
        if (typeof input.attemptId !== 'string' || !ATTEMPT.test(input.attemptId) ||
            !['signup', 'login', 'checkout'].includes(picked.event)) {
            throw new SentinelError('Sentinel.evaluate: attemptId requires a registered UUID v4 and its signup, login or checkout event.');
        }
        body.attemptId = input.attemptId;
    }
    if (given(input.signupTiming)) {
        const { browser, waitMs } = input.signupTiming;
        if (picked.event !== 'signup' || !SIGNUP_BROWSERS.includes(browser) || !Number.isSafeInteger(waitMs) || waitMs < 0) {
            throw new SentinelError('Sentinel.evaluate: signupTiming requires a signup event, browser family and nonnegative integer waitMs.');
        }
        body.signupTiming = { browser, waitMs };
    }
    Object.assign(body, picked);
    return { body, accountEvent };
}

// The fixed test tokens (test_clean, test_vpn, ...) describe a pretend visitor
// and never carry a browser part; a terminal test needs no warning about it.
const isTestToken = token => typeof token === 'string' && token.startsWith('test_');

// Checks that arrive without the browser part (the dashboard's
// missing_device) are a broken integration that is easy to miss. Said once
// per process, never with the key or anything about the visitor.
const MISSING_BROWSER_PART_WARNING = 'Sentinel: a check was sent without fingerprintEventId, so Maskbreak checks it without the browser part (device checks for automation, fake browsers and emulators are skipped): keep the script on the page with your form and forward its sentinel_fp field (or the fingerprintEventId from Sentinel.collect()) as fingerprintEventId. Shown once per process; new Sentinel({ warnMissingBrowserPart: false }) turns it off.';
let warnedMissingBrowserPart = false;
function warnMissingBrowserPartOnce() {
    if (warnedMissingBrowserPart) return;
    if (typeof console === 'undefined' || !console || typeof console.warn !== 'function') return;
    warnedMissingBrowserPart = true;
    try {
        console.warn(MISSING_BROWSER_PART_WARNING);
    } catch {
        // A host with a broken warning sink must still be able to check a visit.
        warnedMissingBrowserPart = false;
        if (typeof process !== 'undefined' && typeof process.emitWarning === 'function') {
            process.emitWarning(MISSING_BROWSER_PART_WARNING);
            warnedMissingBrowserPart = true;
        }
    }
}

class Sentinel {
    /**
     * @param {object} [opts]
     * @param {string} [opts.apiKey] — your Sentinel API key (starts with sk_live_).
     *   Falls back to the MASKBREAK_API_KEY env var, then SENTINEL_KEY, then SENTINEL_API_KEY.
     * @param {string} [opts.endpoint] — override the default API base URL (for testing)
     * @param {number} [opts.timeoutMs=5000] — per-request timeout
     * @param {boolean} [opts.allowTestResults=false] — only for your own test runs: let shouldBlock()
     *   treat test, sandbox and sample answers as a normal decision
     * @param {boolean} [opts.warnMissingBrowserPart=true] — false turns off the one-time console
     *   warning for a check sent without fingerprintEventId (0.5.0)
     */
    constructor(opts = {}) {
        opts = opts || {};
        // Trimmed (a key read from a file or a secret store often ends in a
        // line break), and never echoed: a key with a space or control
        // character inside made fetch throw an error quoting the whole
        // Authorization header, which ended up in logs (0.4.0).
        const apiKey = ((typeof opts.apiKey === 'string' && opts.apiKey) || apiKeyFromEnv()).trim();
        if (!apiKey) {
            throw new SentinelError('Sentinel: apiKey is required. Pass it explicitly or set MASKBREAK_API_KEY (the older SENTINEL_KEY still works). Get one free at https://maskbreak.com/signup');
        }
        if (/[\s\u0000-\u001f\u007f]/.test(apiKey)) {
            throw new SentinelError('Sentinel: the API key contains a space, a line break or another control character. Copy it again from the dashboard (Settings, API keys).');
        }
        this.apiKey = apiKey;
        this.endpoint = (opts.endpoint || DEFAULT_ENDPOINT).replace(/\/$/, '');
        this.timeoutMs = opts.timeoutMs || 5000;
        // Fixture answers (the fixed test_* tokens, the sandbox key, samples)
        // describe a pretend visitor, not this one: shouldBlock() treats them
        // as a block unless the caller's own test run says otherwise (0.4.0).
        this.allowTestResults = opts.allowTestResults === true;
        // A check sent without fingerprintEventId gets one console warning per
        // process (0.5.0); false turns it off.
        this.warnMissingBrowserPart = opts.warnMissingBrowserPart !== false;
    }

    /**
     * True for an answer that is not a verdict on a real visitor: a fixed test
     * token, the public sandbox key or a sample. A visitor can type a test
     * token into your form field, so production code must never treat such an
     * answer as an allow.
     * @param {EvaluateResult} result
     * @returns {boolean}
     */
    static isFixtureAnswer(result) {
        return !!(result && (result.test === true || result.sample === true || result.sandbox === true));
    }

    // An error message with the key taken out, whatever produced it.
    _scrub(message) {
        const text = String(message == null ? '' : message);
        return this.apiKey ? text.split(this.apiKey).join('[api key]') : text;
    }

    /**
     * Shared transport: auth header, timeout, JSON parsing, error mapping.
     * @private
     */
    async _request(path, init) {
        const controller = new AbortController();
        const abortTimer = setTimeout(() => controller.abort(), this.timeoutMs);

        let res;
        try {
            res = await fetch(`${this.endpoint}${path}`, {
                ...init,
                // Never replay an evaluation or send credentials to a new URL.
                redirect: 'manual',
                headers: {
                    'Authorization': `Bearer ${this.apiKey}`,
                    'User-Agent': USER_AGENT,
                    ...(init && init.headers)
                },
                signal: controller.signal
            });
        } catch (err) {
            clearTimeout(abortTimer);
            if (err && err.name === 'AbortError') {
                throw new SentinelError(`Sentinel: request timed out after ${this.timeoutMs}ms`);
            }
            throw new SentinelError(`Sentinel: network error — ${this._scrub(err && err.message)}`);
        }

        if (res.status >= 300 && res.status < 400) {
            clearTimeout(abortTimer);
            controller.abort();
            // Neither the Location nor the response body belongs in logs.
            throw new SentinelError(`Sentinel: refused HTTP ${res.status} redirect. Use the final API endpoint.`,
                { status: res.status, body: null });
        }

        // Body read stays under the abort timer too — otherwise a stalled
        // response body hangs the call far past timeoutMs.
        let json;
        try { json = await res.json(); } catch (err) {
            if (err && err.name === 'AbortError') {
                throw new SentinelError(`Sentinel: request timed out after ${this.timeoutMs}ms`);
            }
            const message = res.ok ? 'invalid JSON response from API'
                : `API returned ${res.status} with an unreadable error response`;
            throw new SentinelError('Sentinel: ' + message, { status: res.status, body: null });
        } finally {
            clearTimeout(abortTimer);
        }

        if (!res.ok) {
            if (!json || typeof json !== 'object' || Array.isArray(json)) {
                throw new SentinelError(`Sentinel: API returned ${res.status} with an unreadable error response`,
                    { status: res.status, body: null });
            }
            throw new SentinelError(
                `Sentinel: API returned ${res.status}${json && json.error ? ` — ${json.error}` : ''}`,
                { status: res.status, body: json }
            );
        }

        if (!json || typeof json !== 'object' || Array.isArray(json)) {
            throw new SentinelError('Sentinel: invalid JSON response from API', { status: res.status, body: json });
        }

        return json;
    }

    /**
     * Evaluate a visitor session for fraud signals.
     *
     * Every field but `token` is optional and sent only when given (not
     * undefined, null or ''). A value the API would ignore or misread (an
     * unknown `event`, a non-boolean `loginSucceeded`, ...) throws a
     * SentinelError before anything is sent. A token that is only whitespace
     * counts as missing, as the API reads it (0.5.2).
     *
     * @param {object} input
     * @param {string} [input.token] — Sentinel client-side token from the frontend SDK. Required, except
     *   for the account events password_change, verification, logout and account_change (0.5.0); a
     *   token that is only whitespace counts as missing (0.5.2)
     * @param {string} [input.fingerprintEventId] — the result of the device check (sentinel_fp in a form)
     * @param {string|number} [input.accountId] — optional account/user id (from your server-side session, never a form
     *   field): multi-accounting detection and, with a live key, the `account` object (account network).
     * @param {string} [input.email] — optional signup email for the disposable-domain check
     * @param {string} [input.tz] — the visitor's IANA time zone (`tz` from Sentinel.collect(), or the
     *   form's sentinel_tz field); adds `timezone` when recognised (0.5.0)
     * @param {string} [input.phone] — deprecated, accepted for compatibility and never sent
     * @param {'login'|'signup'|'password_change'|'verification'|'logout'|'account_change'|'checkout'|'account_recovery'} [input.event] —
     *   action label recorded with the visitor check
     * @param {string} [input.attemptId] — registered attempt ID for this signup, login or checkout
     * @param {import('./index').SignupTiming} [input.signupTiming] — optional signup form wait time
     * @param {boolean} [input.loginSucceeded] — with event 'login': whether the credential was right
     * @param {boolean} [input.succeeded] — outcome of a login, password change or verification, overriding loginSucceeded
     * @param {string|number} [input.sessionId] — optional session identifier forwarded for compatibility (at most 256 characters)
     * @param {string} [input.userAgent] — the visitor's User-Agent header as your server received it
     * @param {object} [input.agentRequest] — original host, signatureAgent, signatureInput and signature, optionally method and path
     * @param {boolean} [input.recordAgent] — count and record an otherwise silent tokenless agent match
     * @param {string} [input.ip] — visitor IP forwarded for compatibility, with no effect on the network verdict
     * @param {'user'|'forgot'|'forced'} [input.reason] — password-change reason forwarded for compatibility
     * @param {'email'|'sms'|'phone_call'|'app'|'push'|'security_key'|'captcha'} [input.verificationType] — verification method forwarded for compatibility
     * @param {'login'|'signup'|'password_change'|'account_change'} [input.verifiedEvent] — verified action forwarded for compatibility
     * @returns {Promise<EvaluateResult>}
     */
    async evaluate(input = {}) {
        input = input || {};
        const { body, accountEvent } = evaluateBody(input);
        // Account events may come from server code with no page in front of
        // them; anything else that lacks the browser part is a broken
        // integration, and says so once.
        if (this.warnMissingBrowserPart && !accountEvent && !given(input.fingerprintEventId) && !isTestToken(input.token)) {
            warnMissingBrowserPartOnce();
        }
        const result = await this._request('/v1/evaluate', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body)
        });
        if (!['allow', 'review', 'block'].includes(result.decision)) {
            throw new SentinelError('Sentinel.evaluate: invalid decision in API response', { body: result });
        }
        return result;
    }

    /**
     * Whether your integration's checks arrive complete, and what to fix next
     * (GET /v1/setup, since 0.5.0). A project key checks the latest matching
     * live visit. A workspace key returns history across the workspace.
     * The answer is returned as the API sends it.
     *
     * @returns {Promise<SetupStatus>}
     */
    async setupStatus() {
        return this._request('/v1/setup', { method: 'GET' });
    }

    /**
     * Convenience helper: returns true if the session should be blocked.
     * Defaults to the API's own decision === 'block' — this honors your
     * dashboard rules and allow/block pins, and matches the documented
     * routing contract. (Earlier versions gated on isSuspicious, which
     * blocked 'review' traffic and ignored customer allow-pins.)
     * Pass a custom predicate to build your own policy.
     *
     * A test, sandbox or sample answer always returns true (since 0.4.0):
     * the fixed test tokens are public, and a visitor whose real visit would
     * be blocked could type one into your form field. Construct the client
     * with { allowTestResults: true } in your own test runs.
     *
     * @param {object} input — same as evaluate()
     * @param {(r: EvaluateResult) => boolean} [predicate]
     * @returns {Promise<boolean>}
     */
    async shouldBlock(input, predicate) {
        const result = await this.evaluate(input);
        if (!this.allowTestResults && Sentinel.isFixtureAnswer(result)) return true;
        return predicate ? !!predicate(result) : result.decision === 'block';
    }
}

module.exports = Sentinel;
module.exports.SentinelError = SentinelError;
module.exports.default = Sentinel;
module.exports.Sentinel = Sentinel;

/**
 * @typedef {object} EvaluateResult
 * @property {'allow'|'review'|'block'} decision — route on this; review means challenge: ask for one more step
 * @property {number} risk_score — deprecated, leaves the API on 2027-03-31; use decision and reasons
 * @property {boolean} isSuspicious — legacy flag: true when VPN, proxy, antidetect, automation, emulator or virtual machine fired (not a datacenter or anonymous network alone); false on the answer to the public test_clean token, so route on `decision` with Sentinel.isFixtureAnswer(), or use shouldBlock()
 * @property {string|null} ip
 * @property {string|null} country — 2-letter country code
 * @property {object} network — { vpn, proxy, privacy_relay, datacenter, anonymous, residential, service }; privacy_relay (since 2026-10-10) is true for Apple's iCloud Private Relay, which is review on its own
 * @property {object} [device] — { antidetect, antidetect_product, antidetect_confidence, antidetect_label, automation, automation_tool, emulator, virtual_machine, incognito, visitor_id, probe_signals, ... } when fingerprintEventId was supplied
 * @property {string[]} reasons — machine-readable reason codes (vpn_detected, proxy_detected, privacy_relay, ...)
 * @property {number} evaluated_in_ms
 * @property {EmailSignals} [email] — present when the optional email input was supplied
 * @property {object} [account] — the account network (since 2026-10-18): present when accountId was sent with a live key; { seen_before, first_seen, new_device, devices_24h, devices_90d, device_accounts_24h, ip_accounts_24h, connected_accounts, connected_by_device }
 * @property {AccountTakeover} [account_takeover] — historical login score from before this feature was retired
 * @property {AccountEvent} [account_event] — historical account-event provider response
 * @property {PhoneIntelligence} [phone] — historical response field
 * @property {TimezoneSignal} [timezone] — present when a recognised tz was sent and the address's country is known (0.5.0)
 * @property {boolean} [degraded] — true when the network part was unavailable (no or an unreadable token)
 * @property {boolean} [sandbox] — true when the public sk_test_sandbox key answered
 * @property {boolean} [sample] — true on GET /v1/evaluate/sample answers
 * @property {'allow'|'review'|'block'} [engine_decision] — present when your own rules/exceptions changed `decision`
 * @property {'rules'|'exception'} [decision_source] — who authored the final decision when it was not the engine
 * @property {string[]} [rule_matched] — signals that triggered a custom rule
 * @property {string[]} [exception_matched] — matched per-IP/visitor pins
 * @property {boolean} [test] — present on test-token / test-key responses (test-key checks count toward the monthly allowance; the fixed test_* tokens never count)
 * @property {'ok'|'unavailable'|'not_sent'} [device_evidence] — whether the device layer was usable; hold sensitive actions when not 'ok'
 * @property {{network_age_s?: number, device_age_s?: number, device_replayed?: boolean}} [evidence] — how fresh the evidence was (known fields only)
 * @property {EvaluateDetails} details — legacy network signals (backwards compatibility)
 * @property {DeviceIntel|null} [deviceIntel] — legacy device signals (backwards compatibility)
 */

/**
 * @typedef {object} EmailSignals
 * @property {boolean} disposable — the domain is on Maskbreak's disposable email list
 * @property {boolean} [checked] — false on current responses, independent of the disposable-domain check
 * @property {'not_enabled'|'not_available'|'quota'|'invalid'|'test'|'busy'|'unavailable'} [why] — current responses use not_available or test
 * @property {number|null} [score] — historical responses only
 * @property {'low'|'medium'|'high'|null} [risk] — historical responses only
 * @property {string[]} [signals] — historical responses only
 * @property {number|null} [online_accounts] — historical responses only
 * @property {number|null} [breaches] — historical responses only
 * @property {boolean|null} [deliverable] — historical responses only
 * @property {boolean|null} [free_provider] — historical responses only
 * @property {string|null} [domain_created] — historical responses only
 */

/**
 * @typedef {object} PhoneIntelligence
 * @deprecated Retained for reading historical responses.
 * @property {boolean} checked — true when the number was scored
 * @property {number|null} [score] — historical responses only
 * @property {'low'|'medium'|'high'|null} [risk]
 * @property {string[]} [signals]
 * @property {boolean|null} [valid]
 * @property {string|null} [line_type] — mobile, fixed_line, voip, ...
 * @property {string|null} [carrier]
 * @property {string|null} [country] — 2-letter country code of the number
 * @property {boolean|null} [disposable]
 * @property {number|null} [online_accounts]
 * @property {'not_enabled'|'not_available'|'quota'|'invalid'|'test'|'busy'|'unavailable'} [why] — when checked is false
 */

/**
 * @typedef {object} AccountTakeover
 * @deprecated Retained for reading historical login scores.
 * @property {boolean} checked
 * @property {number} [score]
 * @property {'low'|'medium'|'high'} [risk]
 * @property {string[]} [signals]
 * @property {'not_enabled'|'not_available'|'no_account_id'|'test'|'busy'|'unavailable'} [why] — when checked is false
 */

/**
 * @typedef {object} AccountEvent
 * @deprecated Retained for reading historical account-event responses.
 * @property {'signup'|'password_change'|'verification'|'logout'|'account_change'} event
 * @property {boolean} recorded
 * @property {'not_enabled'|'not_available'|'no_account_id'|'test'|'busy'|'unavailable'} [why] — when recorded is false
 */

/**
 * @typedef {object} TimezoneSignal
 * @property {string} reported — the IANA zone that was sent
 * @property {string} country — the country that zone belongs to
 * @property {boolean} matches_ip — the zone's country equals the address's country
 * @property {boolean} checked — false on a VPN, proxy, or datacenter exit, where a mismatch is expected
 */

/**
 * @typedef {object} SetupStatus
 * @property {'waiting'|'complete'|'missing_network'|'network_unavailable'|'missing_device'|'device_unavailable'|'test_mode'|'test_complete'|'ip_restricted'|'rate_limited'|'monthly_quota_exceeded'|'request_failed'} status — what the latest check showed
 * @property {import('./index').SetupVerification} [verification] — scope and freshness of the check
 * @property {boolean} complete — latest matching live check complete within seven days for form scope, any complete live check for workspace history
 * @property {string} message — what the latest check showed, in words
 * @property {string|null} next_step — what to do next, or null
 * @property {string|null} last_check_at — ISO time of the latest check
 * @property {number} complete_checks — among the last 48 matching live checks in seven days, or the workspace lifetime total
 * @property {string|null} last_complete_at — ISO time of the latest complete check
 * @property {{confirmed: boolean, origin: string|null}} website
 * @property {{origin: string, at: string, verified?: false}|null} script_seen — unverified page report for the confirmed website
 * @property {string|null} site_id
 * @property {'live'|'test'} key_type — which key made this call
 * @property {string} docs — a link to the setup guide
 */

/**
 * @typedef {object} EvaluateDetails
 * @property {string} ip
 * @property {string} cc — 2-letter country code
 * @property {boolean} vpn
 * @property {boolean} proxied
 * @property {boolean} dch — datacenter flag
 * @property {boolean} anon
 * @property {boolean} [crawler]
 * @property {string} [service]
 */

/**
 * @typedef {object} DeviceIntel
 * @property {string|null} visitorId
 * @property {boolean} browserTampering
 * @property {boolean} botDetected
 * @property {boolean} vpnDetected - Deprecated, repeats network.vpn since 2026-12-24.
 * @property {boolean} proxyDetected - Deprecated, repeats network.proxy since 2026-12-24.
 * @property {boolean} [torDetected] - Deprecated, no longer returned. A Tor exit sets network.proxy.
 * @property {boolean} ipBlocklisted
 * @property {boolean} incognito
 * @property {boolean} virtualMachine
 * @property {boolean} emulator
 * @property {number} [tamperingScore] - Deprecated, the same number as device.tampering_score.
 * @property {boolean} [privacySettings]
 * @property {boolean} [highActivity]
 */
