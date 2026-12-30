/**
 * Example customer policy: count signups per identified device (not email).
 * A shared device is not itself proof of fraud. Choose your own threshold.
 *
 *   MASKBREAK_API_KEY=sk_live_xxx node examples/signup-guard.js
 */
const Sentinel = require('@sentinelsup/sdk');
const sentinel = new Sentinel({ apiKey: process.env.MASKBREAK_API_KEY });

// Demo-only, in-memory state. Production needs an atomic, persistent counter.
const signupsByVisitor = new Map();

async function handleSignup({ token, fingerprintEventId, browserProbe, tz }) {
    const result = await sentinel.evaluate({ event: 'signup', token, fingerprintEventId, browserProbe, tz });
    if (result.degraded || Sentinel.isFixtureAnswer(result)) {
        throw new Error('A live check is required');
    }
    if (result.decision === 'block') {
        throw new Error('Signup blocked — high-risk session');
    }
    // Complete a separate verification step for review before accepting or counting a signup.
    if (result.decision !== 'allow') throw new Error('Additional verification required');
    const visitorId = result.device && result.device.visitor_id;

    // Do not merge unrelated users behind a shared or missing IP into one device.
    if (!visitorId) throw new Error('Device check unavailable — retry or use a separate verification step');
    const prior = signupsByVisitor.get(visitorId) || 0;

    if (prior >= 3) {
        throw new Error(`Signup blocked — device has already created ${prior} accounts`);
    }
    signupsByVisitor.set(visitorId, prior + 1);
    console.log('✓ Accepted signup');
}

// Demo
handleSignup({ token: 'YOUR_TOKEN_HERE', fingerprintEventId: 'YOUR_EVENT_ID_HERE' })
    .catch(() => console.error('✗ Signup held for review'));
