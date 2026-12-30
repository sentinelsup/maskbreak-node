/**
 * Check a login before the password hash runs (credential stuffing, auth floods).
 *
 *   npm install express helmet @sentinelsup/sdk
 *
 *   MASKBREAK_API_KEY=sk_live_xxx MASKBREAK_MODE=enforce node examples/auth-flood-guard.js
 */
const express = require('express');
const helmet = require('helmet');
const Sentinel = require('@sentinelsup/sdk');

const app = express();
app.use(helmet());
app.use(express.json());

const sentinel = new Sentinel({ apiKey: process.env.MASKBREAK_API_KEY });
// 'watch' (default): log and continue. 'enforce': check the verdict and limit repeat attempts.
const MODE = process.env.MASKBREAK_MODE || 'watch';

// Demo-only, in-memory state. Production needs an atomic store with a TTL (e.g. Redis).
const attemptsByVisitor = new Map();

app.post('/api/login', async (req, res) => {
    const { email, password, token, fingerprintEventId, browserProbe, tz } = req.body || {};
    if (!email || !password) return res.status(400).json({ error: 'Missing credentials.' });

    // 1. Check before the expensive password verification (bcrypt/argon2).
    // Scripted logins often send no browser token: in enforce mode that is held,
    // never waved through. A used-up month continues, logged, until the 1st.
    let result = null, monthUsedUp = false;
    try {
        if (token) result = await sentinel.evaluate({ event: 'login', token, fingerprintEventId, browserProbe, tz });
    } catch (err) {
        console.log('[maskbreak] check unavailable:', err.status || 'unavailable');
        monthUsedUp = err.status === 429 && err.body?.code === 'monthly_quota_exceeded';
    }
    // Never log the email, password or tokens.
    console.log('[maskbreak]', MODE, result ? result.decision : 'no answer', result ? result.reasons : '');
    // A test or sample answer is never a real visitor's verdict: anyone can send a test token.
    // A degraded answer is one the network check could not run for: no verdict either.
    if (MODE === 'enforce' && !monthUsedUp &&
        (!result || result.decision !== 'allow' || result.degraded || Sentinel.isFixtureAnswer(result))) {
        // 409: send the person to your verification step (an email code, a second factor).
        return res.status(result && result.decision === 'block' ? 403 : 409).json({ error: 'Verification required.' });
    }

    // 2. In enforce mode allow up to ten attempts per browser per minute.
    // A refused attempt never extends the minute.
    const visitorId = result?.device?.visitor_id;
    if (MODE === 'enforce' && visitorId) {
        if (!attemptsByVisitor.has(visitorId)) {
            setTimeout(() => attemptsByVisitor.delete(visitorId), 60_000).unref();
        }
        const attempts = (attemptsByVisitor.get(visitorId) || 0) + 1;
        attemptsByVisitor.set(visitorId, attempts);
        if (attempts > 10) return res.status(429).json({ error: 'Too many attempts. Try again later.' });
    }

    // 3. Your existing password check runs here. To link devices to accounts,
    // pass your own user id as accountId (from your database, never the email).
    res.json({ message: 'Authentication proceeding.' });
});

app.listen(3001, '127.0.0.1', () => console.log('Auth flood guard demo listening on :3001'));
