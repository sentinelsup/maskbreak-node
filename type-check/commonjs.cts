// How a TypeScript project with CommonJS uses the library. Checked by `npm run test:types`.
import Sentinel = require('@sentinelsup/sdk');

const client = new Sentinel({ apiKey: 'sk_test_sandbox' });
const same = new Sentinel.Sentinel({ apiKey: 'sk_test_sandbox' });

export const check = (): Promise<Sentinel.EvaluateResult> => client.evaluate({ token: 'test_clean' });
export const setup = (): Promise<Sentinel.SetupStatus> => same.setupStatus();
export const status = (error: unknown): number | undefined => error instanceof Sentinel.SentinelError ? error.status : undefined;
