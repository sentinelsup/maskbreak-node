// How plain JavaScript uses the library: an editor offers the same types. Checked by `npm run test:types`.
const Sentinel = require('@sentinelsup/sdk');
const { Sentinel: Named, SentinelError } = require('@sentinelsup/sdk');

const client = new Sentinel({ apiKey: 'sk_test_sandbox' });
const same = new Named({ apiKey: 'sk_test_sandbox' });

/** @returns {Promise<'allow' | 'review' | 'block'>} */
const decision = async () => (await client.evaluate({ token: 'test_clean' })).decision;
/** @returns {Promise<string | null>} */
const site = async () => (await same.setupStatus()).site_id;
/** @param {unknown} error */
const status = error => error instanceof SentinelError ? error.status : undefined;

module.exports = { decision, site, status };
