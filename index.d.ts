declare class Sentinel {
    constructor(opts?: Sentinel.SentinelOptions);
    /** Throws SentinelError without a token, or with one that is only whitespace (except
     *  for the four account events in AccountEventInput), for a value the API would
     *  ignore or misread, and when the API fails. */
    evaluate(input: Sentinel.EvaluateInput | Sentinel.AccountEventInput): Promise<Sentinel.EvaluateResult>;
    /** GET /v1/setup (since 0.5.0). A project key checks the latest matching live visit.
     *  A workspace key returns history across the workspace. */
    setupStatus(): Promise<Sentinel.SetupStatus>;
    /** Runs evaluate() and returns a boolean; throws SentinelError like evaluate()
     *  (no token, API failure). Default predicate (since 0.3.0):
     *  `r => r.decision === 'block'` — honors your dashboard rules and
     *  allow/block pins. Pass your own predicate for custom policy.
     *  A test, sandbox or sample answer returns true whatever the predicate
     *  (since 0.4.0), unless the client was made with allowTestResults. */
    shouldBlock(input: Sentinel.EvaluateInput | Sentinel.AccountEventInput, predicate?: (r: Sentinel.EvaluateResult) => boolean): Promise<boolean>;
    /** True for a test-token, sandbox or sample answer: never a verdict on a
     *  real visitor, so never a reason to let one through. */
    static isFixtureAnswer(result: Sentinel.EvaluateResult | null | undefined): boolean;
}

declare namespace Sentinel {
    export interface EvaluateDetails {
        ip: string;
        cc: string;
        vpn: boolean | null;
        proxied: boolean | null;
        dch: boolean | null;
        anon: boolean | null;
        /** False for incomplete live readings. */
        complete?: boolean;
        crawler?: boolean;
        service?: string;
    }

    export interface DeviceIntel {
        visitorId: string | null;
        browserTampering: boolean;
        botDetected: boolean;
        /** @deprecated Repeats network.vpn since 2026-12-24. Use network.vpn and network.vpn_unconfirmed. */
        vpnDetected: boolean;
        /** @deprecated Repeats network.proxy since 2026-12-24. Use network.proxy and network.proxy_unconfirmed. */
        proxyDetected: boolean;
        /** @deprecated No longer returned. A Tor exit sets network.proxy. */
        torDetected?: boolean;
        ipBlocklisted: boolean;
        incognito: boolean;
        virtualMachine: boolean;
        emulator: boolean;
        /** @deprecated The same number as device.tampering_score. */
        tamperingScore?: number;
        /** Legacy name of device.privacy_mode. */
        privacySettings?: boolean;
        /** Legacy name of device.high_activity. */
        highActivity?: boolean;
    }

    export interface NetworkSignals {
        /** Operator-published IP ranges. A range may have more than one published use. */
        ai_bot_range?: { operator: string; type: 'crawler' | 'agent' | 'mixed'; bots: { name: string; category: string }[] };
        vpn: boolean | null;
        /** Also true for Apple's iCloud Private Relay (see privacy_relay). */
        proxy: boolean | null;
        /** Present and true for a possible VPN on a partial or blocked reading. */
        vpn_unconfirmed?: boolean;
        /** A possible proxy alone defaults to review. Explicit rules still apply. */
        proxy_unconfirmed?: boolean;
        /** True when the proxy is Apple's iCloud Private Relay (since 2026-10-10;
         *  sent on every evaluation). On its own it is `review`, never `block`, with
         *  the reason `privacy_relay` instead of `proxy_detected`. */
        privacy_relay?: boolean | null;
        datacenter: boolean | null;
        anonymous: boolean | null;
        residential: boolean | null;
        /** VPN/proxy service name when known; otherwise null. */
        service: string | null;
        /** AI agent or crawler activity observed on the source IP, when measured. */
        ai_agentic?: boolean;
        ai_crawling?: boolean;
        /** AI operator observed on the source IP, when known. */
        ai_operator?: string;
        /** False for a partial or missing network reading. */
        complete?: boolean;
        /** True when a token arrived but the network check could not measure the
         *  visitor. Check this even when complete is true. */
        sdk_blocked?: boolean;
    }

    export interface EvidenceFreshness {
        /** Seconds between the network reading and this call */
        network_age_s?: number;
        /** Seconds between the device check and this call */
        device_age_s?: number;
        /** Always false since 2026-12-24: the result of a device check works only once. */
        device_replayed?: boolean;
    }

    /** A boolean device field backed by an explicit result (device.checked_signals). */
    export type DeviceCheckedSignal =
        | 'antidetect' | 'automation' | 'emulator' | 'virtual_machine' | 'incognito'
        | 'privacy_mode' | 'privacy_extension' | 'ip_blocklisted' | 'high_activity';

    /** The opt-in browser-consistency beta (raw HTTP `browserEvidence`). Browser-reported,
     *  forgeable observations, not hardware attestation. */
    export interface BrowserConsistencyResult {
        status: 'consistent' | 'inconsistent' | 'inconclusive' | 'disabled' | 'invalid'
            | 'expired_or_used' | 'not_saved' | 'unavailable';
        experimental: true;
        source?: 'browser_reported';
        /** True when a finding raised this answer from allow to review (never to block). */
        affects_decision?: boolean;
        findings?: Array<'browser_context' | 'gpu_calculation' | 'gpu_os_plausibility' | 'gpu_backend_os' | 'gpu_vendor_agreement'>;
        checks?: Array<{
            id: 'browser_context' | 'graphics_paths' | 'gpu_calculation' | 'gpu_os_plausibility' | 'gpu_backend_os' | 'gpu_vendor_agreement';
            status: 'consistent' | 'mismatch' | 'different' | 'unavailable';
            fields?: Array<'browser' | 'os'>;
        }>;
        /** 8-character hashes of three canvases drawn in the browser (never an image). */
        measurements?: {
            canvas_default?: string | null;
            canvas_cpu?: string | null;
            canvas_hardware?: string | null;
            canvas_acceleration?: 'accelerated' | 'software' | 'unavailable';
        };
        hardware_profiles?: number;
        machine_profiles?: number;
    }

    /** Advisory comparison within one workspace, project and HTTPS origin. The ID is temporary. */
    export type CrossBrowserComparison = (
        | { basis: 'account'; window_hours: 168 }
        | { basis: 'network'; window_hours: 24 }
    ) & { webgpu: boolean } & (
        | { status: 'observed' | 'possible_match'; id: string; browsers: string[] }
        | { status: 'ambiguous'; id?: never; browsers?: never }
    );

    export interface DeviceSignals {
        /** True when the tests for tampering and automation ran. Informational. */
        complete?: boolean;
        /** The tests that really ran. A field missing here was not checked, even when its
         *  compatibility boolean is false. */
        checked_signals?: DeviceCheckedSignal[];
        antidetect: boolean;
        /** Present and true for a possible fake browser: little evidence and no confirmed name. Alone it defaults to review. */
        antidetect_unconfirmed?: boolean;
        /** Matched antidetect browser product name when identified (e.g. "AdsPower", "GoLogin", "Dolphin Anty", "Multilogin", "Kameleo", "MoreLogin", "ixBrowser", "BitBrowser", "Nstbrowser", "Undetectable", "Incogniton"). */
        antidetect_product?: string;
        /** Confidence for antidetect_product: "confirmed" on a direct signature match with clean controls, or "likely" on a shared fork artifact. */
        antidetect_confidence?: 'confirmed' | 'likely';
        /** Ready-to-display verdict summary when antidetect_product is present, e.g. 'Antidetect browser "AdsPower" detected'. */
        antidetect_label?: string;
        /** Identified browser automation framework when matched (e.g. "Playwright", "Puppeteer", "Selenium"). */
        automation_tool?: string;
        /** Machine-readable first-party probe signal IDs that fired for this visit. */
        probe_signals?: string[];
        /** Optional on eligible live visits. Never use as proof of identity. */
        cross_browser?: CrossBrowserComparison;
        /** Mask ID on eligible live checks, scoped to one workspace, project and HTTPS origin. Advisory only. */
        mask_id?: string;
        /** An ID from graphics can match across browsers. The fallback is browser-specific. */
        mask_id_basis?: 'graphics' | 'browser';
        /** True when the ID stands for one computer or phone, whichever browser it uses. False when similar devices can share it. */
        mask_id_exact?: boolean;
        /** Browsers and antidetect browsers seen on this device in the past 90 days, with an exact ID only. */
        mask_id_browsers?: string[];
        /** Distinct verified visits with this Mask ID in the past 90 days, including this visit. */
        mask_id_times_seen?: number;
        automation: boolean;
        emulator: boolean;
        virtual_machine: boolean;
        incognito: boolean;
        privacy_mode: boolean;
        /** A privacy add-on changes what a page can read of this browser (since 2026-12-24). */
        privacy_extension?: boolean;
        /** No longer checked since 2026-12-24: always false and never in checked_signals. */
        ip_blocklisted: boolean;
        /** Random ID for this browser in your workspace. The script keeps it in the browser's
         *  local storage on your site, so it ends when the visitor clears that storage. IDs
         *  from before 2026-12-24 do not match new visits. */
        visitor_id: string | null;
        /** @deprecated Leaves the API on 2027-03-31. 1 for a changed browser, otherwise 0.
         *  Use antidetect and checked_signals. */
        tampering_score: number;
        /** 30 or more checks from this browser in your workspace within 24 hours. Informational. */
        high_activity: boolean;
        /** How many times this visitor_id was checked in your workspace (before 2026-12-24
         *  across all customers). Records are pruned after 90 days of inactivity. */
        times_seen?: number;
        /** ISO 8601 time of the first of those checks, not necessarily the first visit ever. */
        first_seen?: string;
        returning?: boolean;
        /** Distinct accountIds linked to this device for your customer account only.
         *  Requires accountId and an identified device; links are pruned after 90 days of inactivity. */
        linked_accounts?: number;
        multi_account?: boolean;
        /** Customer-only distinct verified events in the last 90 days. Test keys excluded. */
        customer_history?: {
            device_key: string; window_days: 90; visits: number; returning: boolean;
            first_seen: string; last_seen: string; accounts: number;
        };
        /** Optional HTTP-only beta. Resemblance is not identity or a fraud score. */
        gpu_evidence?: {
            experimental: true;
            status: 'recorded' | 'disabled' | 'invalid' | 'expired_or_used' | 'not_saved' | 'unavailable';
            nearest?: {device_key: string; distance: number} | null;
        };
        /** Opt-in browser-consistency beta (raw HTTP `browserEvidence`). */
        browser_consistency?: BrowserConsistencyResult;
    }

    export type ReasonCode =
        | 'vpn_detected' | 'proxy_detected' | 'privacy_relay' | 'datacenter_asn'
        | 'anonymous_network' | 'antidetect_browser' | 'automation_detected'
        | 'emulator_detected' | 'virtual_machine' | 'privacy_extension' | 'ip_blocklisted' | 'private_browsing'
        | 'high_activity_device' | 'multi_account_device' | 'disposable_email' | 'timezone_mismatch'
        | 'account_new_device' | 'account_many_devices' | 'device_many_accounts' | 'device_account_burst'
        | 'browser_evidence_unavailable'
        /** Opt-in browser-consistency beta (since 17 October 2026): each raises allow to review, never to block. */
        | 'gpu_inconsistent' | 'antidetect_randomization' | 'antidetect_profile_burst'
        /** Historical responses only. */
        | 'tor_exit_node' | 'ip_many_accounts' | 'account_takeover_risk' | 'email_high_risk' | 'phone_high_risk';

    /** The account network (since 18 October 2026): present when you send
     *  accountId with a live key. New checks only link devices within your workspace. */
    export interface AccountNetwork {
        /** This accountId was checked before, within 90 days. */
        seen_before: boolean;
        first_seen: string | null;
        /** Checked before on another device, never on this one (account_new_device). Null without device evidence. */
        new_device: boolean | null;
        /** Devices this account used in 24 h; 3+ adds account_many_devices. */
        devices_24h: number;
        devices_90d: number;
        /** Your accounts on this device in 24 h, this one included; 3+ adds
         *  device_many_accounts and raises allow to review. Null without device evidence. */
        device_accounts_24h: number | null;
        /** @deprecated Historical count. New website checks return null. */
        ip_accounts_24h: number | null;
        /** Accounts that shared a device within 90 days, including any unexpired historical address links. */
        connected_accounts: number;
        connected_by_device: number;
    }

    /** @deprecated Risk categories from historical provider responses. */
    export type RiskBand = 'low' | 'medium' | 'high';

    /** Current responses use not_available for live checks and test for test or console checks. */
    export type ContactCheckWhy = 'not_enabled' | 'not_available' | 'quota' | 'invalid' | 'test' | 'busy' | 'unavailable';

    export interface EmailSignals {
        /** True when the address uses a domain on Maskbreak's disposable email list. */
        disposable: boolean;
        /** Always false for provider scoring. The disposable-domain check runs independently. */
        checked?: boolean;
        /** Why provider scoring was skipped. */
        why?: ContactCheckWhy;
        /** @deprecated Historical responses only. */
        score?: number | null;
        /** @deprecated Historical responses only. */
        risk?: RiskBand | null;
        /** @deprecated Historical responses only. */
        signals?: string[];
        /** @deprecated Historical responses only. */
        online_accounts?: number | null;
        /** @deprecated Historical responses only. */
        breaches?: number | null;
        /** @deprecated Historical responses only. */
        deliverable?: boolean | null;
        /** @deprecated Historical responses only. */
        free_provider?: boolean | null;
        /** @deprecated Historical responses only. */
        domain_created?: string | null;
    }

    /** @deprecated Retained for reading historical responses. */
    export interface PhoneIntelligence {
        checked: boolean;
        score?: number | null;
        risk?: RiskBand | null;
        signals?: string[];
        valid?: boolean | null;
        /** mobile, fixed_line, fixed_line_or_mobile, voip, toll_free, premium_rate, ... */
        line_type?: string | null;
        carrier?: string | null;
        /** 2-letter country code of the number. */
        country?: string | null;
        /** A temporary or virtual number. */
        disposable?: boolean | null;
        online_accounts?: number | null;
        /** Present when checked is false. */
        why?: ContactCheckWhy;
    }

    /** @deprecated Status codes in historical login and account-event responses. */
    export type LoginProtectionWhy = 'not_enabled' | 'not_available' | 'no_account_id' | 'test' | 'busy' | 'unavailable';

    /** @deprecated Retained for reading historical login scores. */
    export interface AccountTakeover {
        checked: boolean;
        score?: number;
        risk?: RiskBand;
        signals?: string[];
        why?: LoginProtectionWhy;
    }

    /** @deprecated Retained for reading historical account-event responses. */
    export interface AccountEvent {
        event: AccountEventName;
        recorded: boolean;
        why?: LoginProtectionWhy;
    }

    /** Present when a recognised tz was sent and the address's country is known. */
    export interface TimezoneSignal {
        /** The IANA zone that was sent, echoed back. */
        reported: string;
        /** The country that zone belongs to. */
        country: string;
        /** True when the zone's country equals the address's country. */
        matches_ip: boolean;
        /** False where a mismatch is expected and nothing is raised: on a VPN, proxy, or
         *  datacenter exit, or when browsers use this zone in both countries. Read
         *  matches_ip as information then. */
        checked: boolean;
    }

    /** Web Bot Auth components of the original request to your application. */
    export interface AgentRequest {
        host: string;
        signatureAgent: string;
        signatureInput: string;
        signature: string;
        method?: string;
        path?: string;
    }

    /** A match describes the agent. A claimed User-Agent alone does not verify its identity. */
    export interface AgentIdentity {
        id: string;
        name: string;
        provider: string | null;
        type: 'ai_agent' | 'ai_assistant' | 'ai_crawler' | 'crawler' | 'automation' | 'other';
        detection_method: 'signed' | 'self_declared' | 'inferred';
        detection_signals: ('cryptographic' | 'user_agent' | 'device' | 'network')[];
    }

    export interface EvaluateResult {
        /** "allow" | "review" | "block" — route on this. "review" means challenge: ask for
         *  one more step, such as an email code. */
        decision: 'allow' | 'review' | 'block';
        /** @deprecated Leaves the API on 2027-03-31. Use decision and reasons. 0–100. */
        risk_score: number;
        /** Legacy convenience flag: true when VPN, proxy, antidetect, automation,
         *  emulator or virtual machine fired. A datacenter or anonymous network alone does
         *  not set it, and email, timezone, rules and pins never change it — route on
         *  `decision` instead. It is no gate on its own: a visitor can send the public
         *  test_clean token, whose answer carries false. Check Sentinel.isFixtureAnswer()
         *  too, or use shouldBlock(). */
        isSuspicious: boolean;
        ip: string | null;
        country: string | null;
        network: NetworkSignals;
        /** Present when the request matches a known agent, crawler or automation tool. */
        agent?: AgentIdentity;
        /** Present only when fingerprintEventId was supplied */
        device?: DeviceSignals;
        /** Present when accountId was supplied with a live key (since 18 October 2026) */
        account?: AccountNetwork;
        /** Machine-readable reason codes for the verdict */
        reasons: ReasonCode[];
        evaluated_in_ms: number;
        /** Present when the optional `email` input was supplied */
        email?: EmailSignals;
        /** @deprecated Historical response field. */
        phone?: PhoneIntelligence;
        /** @deprecated Historical response field for records created before login scoring was retired. */
        account_takeover?: AccountTakeover;
        /** @deprecated Historical provider response. Current checks record the event name. */
        account_event?: AccountEvent;
        /** Present when you sent a recognised `tz` and the address's country is known */
        timezone?: TimezoneSignal;
        /** Present only when your own rules/exceptions changed `decision`:
         *  the engine's own verdict */
        engine_decision?: 'allow' | 'review' | 'block';
        /** Who authored the final decision when it was not the engine */
        decision_source?: 'rules' | 'exception';
        /** Signals that triggered a custom rule (decision_source === 'rules') */
        rule_matched?: string[];
        /** Matched per-IP/visitor pins (decision_source === 'exception') */
        exception_matched?: string[];
        /** Present on test-token / sk_test_ key responses. Test-key checks count toward
         *  the monthly allowance; the fixed test_* tokens never count. */
        test?: boolean;
        /** Whether the device layer was usable: "ok" (device present),
         *  "unavailable" (we could not read the result you sent) or
         *  "not_sent". Hold sensitive actions when it is not "ok". */
        device_evidence?: 'ok' | 'unavailable' | 'not_sent';
        /** How fresh the evidence was; only known fields are present */
        evidence?: EvidenceFreshness;
        /** Present and true when the network layer was unavailable (no token, or one that
         *  could not be read): the decision then says nothing about the visitor's network */
        degraded?: boolean;
        /** True when the public sk_test_sandbox key answered */
        sandbox?: boolean;
        /** True on GET /v1/evaluate/sample answers */
        sample?: boolean;
        /** Legacy fields (kept for backwards compatibility) */
        status: string;
        details: EvaluateDetails;
        deviceIntel?: DeviceIntel | null;
    }

    export interface SentinelOptions {
        /** Your Sentinel API key (starts with sk_live_). Get one free at https://maskbreak.com/signup
         *  Omitted: read from the MASKBREAK_API_KEY env var (older SENTINEL_KEY / SENTINEL_API_KEY still work). */
        apiKey?: string;
        /** Override the API base URL (default: https://maskbreak.com) */
        endpoint?: string;
        /** Per-request timeout in ms (default: 5000) */
        timeoutMs?: number;
        /** Let shouldBlock() treat test, sandbox and sample answers as a normal
         *  decision (since 0.4.0 it returns true for them). Only for your own
         *  test runs: the fixed test tokens are public, so a visitor can send one. */
        allowTestResults?: boolean;
        /** False turns off the one-time console warning for a check sent without
         *  fingerprintEventId (since 0.5.0; on by default). */
        warnMissingBrowserPart?: boolean;
    }

    /** Action labels accepted by evaluate(). */
    export type EvaluateEvent = 'login' | 'signup' | 'password_change' | 'verification' | 'logout' | 'account_change' | 'checkout' | 'account_recovery';
    /** @deprecated Event names in historical AccountEvent responses. Use EvaluateEvent for input. */
    export type AccountEventName = 'signup' | 'password_change' | 'verification' | 'logout' | 'account_change';
    /** The account events evaluate() sends without the network token (since 0.5.0). */
    export type TokenlessEvent = 'password_change' | 'verification' | 'logout' | 'account_change';

    export interface SignupTiming {
        browser: 'iphone_safari' | 'ios_safari' | 'ios_chrome' | 'ios_other' | 'android_chrome' | 'android_other' | 'chrome' | 'safari' | 'firefox' | 'other';
        /** Whole milliseconds from submission to sending the signup request. */
        waitMs: number;
    }

    /** Every field but `token` is optional and sent only when given (not undefined, null
     *  or ''). A value the API would ignore or misread (an unknown event, a non-boolean
     *  loginSucceeded, ...) throws a SentinelError before anything is sent. */
    export interface EvaluateInput {
        /** Client-side Sentinel token from the frontend SDK. A token that is only whitespace
         *  counts as missing, as the API reads it (since 0.5.2). */
        token: string;
        /** The result of the device check, sentinel_fp in a form. Without it the check has no
         *  browser part, and the SDK warns once (see warnMissingBrowserPart). */
        fingerprintEventId?: string;
        /** Optional account/user id (your own internal ID, never an email) — enables
         *  multi-accounting detection (device.linked_accounts / device.multi_account)
         *  and the `account` object with a live key. */
        accountId?: string | number;
        /** Optional signup email for the disposable-domain check (`email.disposable`). */
        email?: string;
        /** The visitor's IANA time zone: `tz` from Sentinel.collect(), or the form's
         *  sentinel_tz field (since 0.5.0). Adds `timezone`; a country that disagrees with
         *  an ordinary-looking address adds timezone_mismatch (allow → review). */
        tz?: string;
        /** @deprecated Accepted for compatibility and never sent. */
        phone?: string;
        /** Action label recorded with the check. Read case-insensitively. */
        event?: EvaluateEvent;
        /** Server-registered UUID v4 for this signup, login or checkout. Reuse the original inputs on retry. */
        attemptId?: string;
        /** Optional form timing for a signup. */
        signupTiming?: SignupTiming;
        /** With event 'login': whether the password (or other credential) was right. Send
         *  failed attempts too. */
        loginSucceeded?: boolean;
        /** Outcome of a login, password change or verification. Takes precedence over loginSucceeded. */
        succeeded?: boolean;
        /** Optional session identifier, at most 256 characters. Forwarded for compatibility. */
        sessionId?: string | number;
        /** The visitor's User-Agent header as your server received it. */
        userAgent?: string;
        agentRequest?: AgentRequest;
        /** Count and record an otherwise silent tokenless agent match. Token requirements still apply. */
        recordAgent?: boolean;
        /** Visitor IP forwarded for compatibility. Does not determine the network verdict. */
        ip?: string;
        /** Password-change reason forwarded for compatibility. */
        reason?: 'user' | 'forgot' | 'forced';
        /** Verification method forwarded for compatibility. */
        verificationType?: 'email' | 'sms' | 'phone_call' | 'app' | 'push' | 'security_key' | 'captcha';
        /** Verified action forwarded for compatibility. */
        verifiedEvent?: 'login' | 'signup' | 'password_change' | 'account_change';
        /** Sealed antidetect browser probe envelope (`browserProbe` from Sentinel.collect(),
         *  or the form's `sentinel_probe` field) for named antidetect & stealth automation checks. */
        browserProbe?: string;
        /** Optional workspace project ID (positive integer) for multi-site attribution. */
        projectId?: number;
        /** Optional public site ID (`site_...`) to attribute the check to a project. */
        siteId?: string;
    }

    /** An account event your server reports on its own (since 0.5.0): password_change,
     *  verification, logout and account_change may go without the network token. A
     *  login or a signup is a visit and needs the token (EvaluateInput). Without a token
     *  the answer is degraded: its decision says nothing about the visitor's network. */
    export interface AccountEventInput extends Omit<EvaluateInput, 'token' | 'event'> {
        token?: string | null;
        event: TokenlessEvent;
    }

    /** What the latest check showed (GET /v1/setup): waiting (no recent match or past workspace success), complete
     *  (both parts, live key), missing_network (no network token), network_unavailable
     *  (a token that could not be read), missing_device (no device check result),
     *  device_unavailable (a result that could not be read), test_mode (a test
     *  token, or the test key without both parts), test_complete (the test key with both
     *  parts: swap in the live key), ip_restricted (refused by your allowed server
     *  addresses), rate_limited (refused by an hourly limit; no account has one since
     *  2026-10-29), monthly_quota_exceeded (this month's checks are used up, since
     *  2026-10-27), request_failed (the call failed, for example an invalid token). */
    export type SetupStatusCode =
        | 'waiting' | 'complete' | 'missing_network' | 'network_unavailable' | 'missing_device'
        | 'device_unavailable' | 'test_mode' | 'test_complete' | 'ip_restricted' | 'rate_limited'
        | 'monthly_quota_exceeded' | 'request_failed';

    /** A project key automatically selects form scope. Check the event, origin and time of your submission. */
    export type SetupVerification =
        | { scope: 'workspace'; state: 'unscoped' | 'stale' }
        | {
            scope: 'form';
            state: 'pending' | 'stale' | 'incomplete' | 'verified';
            project_id: number | null;
            event: 'signup' | 'login' | 'checkout' | null;
            origin: string | null;
        };

    /** GET /v1/setup (since 0.5.0): whether your checks arrive complete, and what to fix. */
    export interface SetupStatus {
        status: SetupStatusCode;
        verification?: SetupVerification;
        /** Form scope requires the latest matching live check to be complete and less than seven days old.
         *  Workspace scope reports whether any live check was ever complete. */
        complete: boolean;
        /** What the latest check showed, in words. */
        message: string;
        /** What to do next, or null when nothing is left to do. */
        next_step: string | null;
        /** ISO 8601 time of the latest check, or null. */
        last_check_at: string | null;
        /** Complete checks among the last 48 matching live checks in seven days, or the workspace lifetime total. */
        complete_checks: number;
        /** ISO 8601 time of the latest complete check, or null. */
        last_complete_at: string | null;
        website: { confirmed: boolean; origin: string | null };
        /** Unverified page report for the confirmed website, or null. */
        script_seen: { origin: string; at: string; verified?: false } | null;
        site_id: string | null;
        /** Which key made this call. */
        key_type: 'live' | 'test';
        /** A link to the setup guide. */
        docs: string;
    }

    export class SentinelError extends Error {
        status?: number;
        body?: unknown;
    }

    export { self as Sentinel, self as default };
}

import self = Sentinel;
export = Sentinel;
