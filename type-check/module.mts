// How a TypeScript project with ES modules uses the library. Checked by `npm run test:types`.
import Sentinel, { SentinelError, type EvaluateInput, type EvaluateResult, type SetupStatus } from '@sentinelsup/sdk';
import { Sentinel as Named } from '@sentinelsup/sdk';
import * as all from '@sentinelsup/sdk';

const client = new Sentinel({ apiKey: 'sk_test_sandbox', timeoutMs: 1000 });
const same: Sentinel = new Named({ apiKey: 'sk_test_sandbox' });
const alsoSame: Named = new all.Sentinel({ apiKey: 'sk_test_sandbox' });
const input: EvaluateInput = {
    token: 'tok', event: 'signup', attemptId: '124e4567-e89b-42d3-a456-426614174000',
    signupTiming: { browser: 'ios_safari', waitMs: 380 }
};
// @ts-expect-error The API accepts only the documented browser families.
const invalidTiming: Sentinel.SignupTiming = { browser: 'unknown', waitMs: 0 };

export const check = (): Promise<EvaluateResult> => client.evaluate(input);
export const decision = async (): Promise<'allow' | 'review' | 'block'> => (await check()).decision;
export const setup = (): Promise<SetupStatus> => (same || alsoSame).setupStatus();
export function verifiedSignup(result: SetupStatus, project: number, origin: string): boolean {
    const v = result.verification;
    return v?.scope === 'form' && v.state === 'verified' && v.project_id === project
        && v.event === 'signup' && v.origin === origin;
}
// @ts-expect-error Workspace history cannot verify a particular form.
const invalid: SetupStatus['verification'] = { scope: 'workspace', state: 'verified' };
export const status = (error: unknown): number | undefined => error instanceof SentinelError ? error.status : undefined;
export const fixture: boolean = Sentinel.isFixtureAnswer(null);

// Another file can pass the library on by name. `export *` ends in TS2498, because index.d.ts uses `export =`.
export { Sentinel, SentinelError, type EvaluateResult, default } from '@sentinelsup/sdk';

// @ts-expect-error A misspelled field is refused.
client.evaluate({ token: 'test_clean', evnt: 'signup' });
