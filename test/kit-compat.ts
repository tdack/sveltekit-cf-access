// Compile-time check (npm run check): accessHandle must be assignable to SvelteKit's Handle.
import type { Handle } from '@sveltejs/kit/hooks';
import { accessHandle } from '../src/sveltekit.js';

export const plain: Handle = accessHandle();
export const withEnv: Handle = accessHandle({ env: () => ({ ACCESS_TEAM_DOMAIN: 'x', ACCESS_AUD: 'y' }), bypassAllowed: false });
