// How a TypeScript project with ES modules uses the library. Checked by `npm run test:types`.
import Sentinel, { SentinelError, type EvaluateInput, type EvaluateResult, type SetupStatus } from '@sentinelsup/sdk';
import { Sentinel as Named } from '@sentinelsup/sdk';
import * as all from '@sentinelsup/sdk';

const client = new Sentinel({ apiKey: 'sk_test_sandbox', timeoutMs: 1000 });
const same: Sentinel = new Named({ apiKey: 'sk_test_sandbox' });
const alsoSame: Named = new all.Sentinel({ apiKey: 'sk_test_sandbox' });
const input: EvaluateInput = { token: 'test_clean', event: 'signup' };

export const check = (): Promise<EvaluateResult> => client.evaluate(input);
export const decision = async (): Promise<'allow' | 'review' | 'block'> => (await check()).decision;
export const setup = (): Promise<SetupStatus> => (same || alsoSame).setupStatus();
export const status = (error: unknown): number | undefined => error instanceof SentinelError ? error.status : undefined;
export const fixture: boolean = Sentinel.isFixtureAnswer(null);

// @ts-expect-error A misspelled field is refused.
client.evaluate({ token: 'test_clean', evnt: 'signup' });
