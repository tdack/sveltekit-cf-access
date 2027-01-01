# sveltekit-cf-access

Cloudflare Access authentication for Cloudflare Workers apps, especially SvelteKit ones. It gives you one well-tested way to:

- **verify the Access JWT** on every request (RS256 or ML-DSA-44 signature, `iss`, `aud`, `exp`/`nbf`), with signing-key caching and handling for key rotation
- **authorise requests** in a SvelteKit `handle` hook or a plain Worker `fetch` handler
- **block CSRF** on state-changing requests
- **bypass auth in local dev**, safely
- **sign test tokens** in your own unit tests

It is small on purpose: one dependency ([jose](https://github.com/panva/jose)), no framework dependency, and Kit 2 and 3 both work.

## Why the Worker verifies at all

Access protects a hostname at the edge, but the Worker can't assume every request came through it. A `workers.dev` or preview URL, a hostname added without a policy, or an Access app that was deleted or narrowed would all reach the app with no check. Verifying the `Cf-Access-Jwt-Assertion` JWT in the Worker means misconfiguration fails closed. **Never trust `Cf-Access-Authenticated-User-Email` on its own**: anyone can send that header straight to a `workers.dev` URL.

## Install

```sh
npm i sveltekit-cf-access   # or pnpm add / yarn add
```

Needs a runtime with WebCrypto (Workers, Node 20+). ML-DSA-44 tokens need [more](#post-quantum-signing-ml-dsa-44).

## Choose your application shape

**Shape A, whole site behind Access.** Every path needs a signed-in person: a dashboard, an admin tool, a personal app. Access covers the whole hostname, and the Worker checks the header on every request.

**Shape B, Access as the sign-in door.** The app has its own members, invites or public pages: a family photo library with share links, a shared catalogue, an app with roles. Access covers only some paths (e.g. `/login`, `/api`). Other paths are optional: they read the `CF_Authorization` cookie if it's there and otherwise carry on with `locals.access = null`. See [Shape B: what your app owns](#shape-b-what-your-app-owns).

Use Shape A unless the app genuinely needs anonymous visitors or its own membership model.

## SvelteKit

`src/hooks.server.ts`:

```ts
import { dev } from '$app/env'; // Kit 2: '$app/environment'
import { env } from 'cloudflare:workers'; // adapter-cloudflare 8+; older adapters: omit `env` and it reads event.platform.env
import { accessHandle } from 'sveltekit-cf-access/sveltekit';

// Shape A: everything requires a valid Access JWT.
export const handle = accessHandle({ env: () => env, bypassAllowed: dev });
```

Shape B: make some paths optional and accept the cookie there.

```ts
export const handle = accessHandle({
	env: () => env,
	bypassAllowed: dev,
	cookie: true,
	required: (url) => url.pathname === '/login' || url.pathname.startsWith('/api/')
});
```

Compose with other hooks using `sequence(accessHandle(...), yourHandle)`.

`src/app.d.ts`:

```ts
import type { AccessPrincipal } from 'sveltekit-cf-access';

declare global {
	namespace App {
		interface Locals {
			access: AccessPrincipal | null;
		}
	}
}
```

`locals.access` is one of:

| `kind` | When | Fields |
|---|---|---|
| `user` | A person signed in through your identity provider | `email` (lower-cased), `sub` (stable Access user id), `name?` |
| `service` | An Access service token (CLI, agent, cron) | `commonName` (the token's Client ID) |
| `bypass` | Local dev bypass | `email` |
| `null` | Optional path with no valid token (Shape B only) | |

Rejections are answered as plain text without calling `resolve`: `401 Unauthorized` (missing or invalid token), `403 Forbidden` (failed the CSRF check), `503 Service unavailable` (Access vars not set). The detailed reason goes to `console.warn` (override with `log`), never to the client. The token itself is never logged.

## Shape B: what your app owns

Access answers one question: *who is this person?* It proves they signed in through your identity provider. It does **not** know whether they belong in your app or what they're allowed to do. In Shape B that is your app's job, and this package deliberately does none of it:

- **Members.** A table of people allowed in, keyed by `sub` (stable for the life of the Access user) with `email` alongside. Email can change at the identity provider, so match on `sub` once you have it, and on `email` only to claim a pending invite.
- **First run.** Decide who the first admin is (e.g. a `BOOTSTRAP_OWNER_EMAIL` var), rather than letting whoever signs in first take over.
- **Invites.** Create a pending row for an email. The first time that email signs in, attach its `sub` and activate it. The Access policy must also let that person authenticate, so either keep the policy's email list in step with your invites, or make the policy broad (e.g. any account from your identity provider, or one-time PIN) and let the app's members table be the real gate.
- **Removal.** Disable the member row. Their Access session (and `CF_Authorization` cookie) stays valid until it expires, so the per-request membership check is what actually cuts them off. Revoking their Access session in Zero Trust as well is optional.
- **Roles and permissions.** Stored with the member and checked in each route or action.
- **Sessions.** The simplest option is to re-verify the Access cookie on every request (`cookie: true`), which this package does. If you want sessions longer than the Access session, mint your own session cookie at `/login` instead.
- **Logout.** Clear your own session (if any), then redirect to `accessLogoutUrl(env, url.origin)` to end the Access session too.
- **Anonymous surfaces.** Public pages and share links run with `locals.access === null`. Never fall back to a default user.

A typical setup resolves the member once per request in a second hook, then routes check it:

```ts
// src/hooks.server.ts
import { dev } from '$app/env';
import { env } from 'cloudflare:workers';
import { sequence } from '@sveltejs/kit/hooks';
import type { Handle } from '@sveltejs/kit/hooks';
import { accessHandle } from 'sveltekit-cf-access/sveltekit';

const member: Handle = async ({ event, resolve }) => {
	const access = event.locals.access;
	event.locals.member = null;
	// 'bypass' is the local dev identity; treat it like a signed-in person.
	if (access?.kind === 'user' || access?.kind === 'bypass') {
		event.locals.member = await env.DB.prepare(
			'SELECT id, email, role FROM members WHERE email = ? AND disabled_at IS NULL'
		)
			.bind(access.email)
			.first<App.Member>();
	}
	return resolve(event);
};

export const handle = sequence(
	accessHandle({
		env: () => env,
		bypassAllowed: dev,
		cookie: true,
		required: (url) => url.pathname === '/login' || url.pathname.startsWith('/api/')
	}),
	member
);
```

```ts
// src/routes/api/albums/[id]/+server.ts
import { error } from '@sveltejs/kit';
import { env } from 'cloudflare:workers';
import type { RequestHandler } from './$types';

export const DELETE: RequestHandler = async ({ locals, params }) => {
	// Signed in through Access, but not (or no longer) a member of this app.
	if (!locals.member) error(403, 'Not a member');

	const album = await env.DB.prepare('SELECT owner_id FROM albums WHERE id = ?').bind(params.id).first<{ owner_id: string }>();
	if (!album) error(404);
	if (album.owner_id !== locals.member.id && locals.member.role !== 'admin') error(403);

	await env.DB.prepare('DELETE FROM albums WHERE id = ?').bind(params.id).run();
	return new Response(null, { status: 204 });
};
```

```ts
// src/app.d.ts
import type { AccessPrincipal } from 'sveltekit-cf-access';

declare global {
	namespace App {
		interface Member {
			id: string;
			email: string;
			role: 'admin' | 'member';
		}
		interface Locals {
			access: AccessPrincipal | null;
			member: Member | null;
		}
	}
}
```

The CSRF check has already run before your route does, so a cross-site `DELETE` never reaches it.

## Plain Workers (not SvelteKit)

```ts
import { authorizeRequest } from 'sveltekit-cf-access';

export default {
	async fetch(request, env) {
		// __DEV__: a build-time constant, e.g. `wrangler dev --define __DEV__:true` (and `false` for deploy)
		const auth = await authorizeRequest(request, env, { bypassAllowed: __DEV__ });
		if (!auth.ok) {
			console.warn(`[access] ${auth.status} ${auth.reason}`);
			return new Response(auth.status === 503 ? 'Service unavailable' : 'Forbidden', { status: auth.status });
		}
		// auth.principal is the caller
	}
};
```

The building blocks are exported too: `verifyAccessJwt`, `readAccessJwt`, `configFromEnv`, `normaliseTeamDomain`, `accessLogoutUrl`, `isSameOrigin`, `isLoopbackHost`.

## Service tokens

A service token reaches the Worker as a JWT carrying `common_name` (its Client ID) and no email, so `locals.access.kind === 'service'`. The Access policy decides *which* tokens get in. If one route must only accept one particular token, check it in that route:

```ts
if (locals.access?.kind !== 'service' || locals.access.commonName !== env.ACCESS_SERVICE_CLIENT_ID) error(403);
```

Clients send `CF-Access-Client-Id` and `CF-Access-Client-Secret` headers. Access swaps them for the JWT at the edge.

## CSRF

The Access edge builds the `Cf-Access-Jwt-Assertion` header **from the browser's `CF_Authorization` cookie**, so a cross-site request that carries the cookie arrives fully authenticated. Reading only the header doesn't protect you. This package therefore refuses any `POST`, `PUT`, `PATCH` or `DELETE` unless its `Origin` header equals the request's own origin. A missing `Origin` is refused too, since browsers always send one on these methods. The exception is service-token callers, because they aren't browsers. This applies on optional paths as well. As a second layer, set the Access cookie to SameSite Lax (see below).

`GET` and `HEAD` are never checked, so keep them free of side effects.

## Local development

There's no Access in front of `vite dev` or `wrangler dev`. To sign in as someone locally, put this in `.dev.vars` (gitignored):

```
AUTH_BYPASS=you@example.com
```

The bypass applies only when **all three** of these hold:

1. `bypassAllowed` is true. Pass a **build-time** constant (SvelteKit's `dev`, or a Vite `define`) so the bypass is compiled out of deployed builds.
2. `AUTH_BYPASS` is non-empty.
3. The request's hostname is loopback (`localhost`, `127.0.0.1`, `[::1]`, `*.localhost`).

If the var leaks into a deployment, it does nothing.

## Testing your app

`sveltekit-cf-access/testing` has throwaway keys and a fake certs endpoint:

```ts
import { verifyAccessJwt, clearJwksCache, configFromEnv } from 'sveltekit-cf-access';
import { TEST_ENV, certsFetch, generateSigningKeys, signToken } from 'sveltekit-cf-access/testing';

const keys = await generateSigningKeys();
const certs = await certsFetch(keys); // pass `fetch: certs.fetch` to accessHandle / authorizeRequest / verifyAccessJwt
const token = await signToken(keys, { email: 'a@example.com' }); // or { commonName: 'x.access' }, { aud: 'other' }, { expiresAt: 0 } ...
const request = new Request('https://app.example/', { headers: { 'cf-access-jwt-assertion': token } });
```

Call `clearJwksCache()` in `beforeEach`, because the key cache is module state. For ML-DSA-44 tokens, use `generateSigningKeys('some-kid', 'ML-DSA-44')` (Node 24.7+).

## Expected Cloudflare configuration

### Access application (Zero Trust → Access → Applications)

- **Type:** Self-hosted.
- **Destinations:** Shape A: the app's hostname (e.g. `app.example.com`). Shape B: only the paths that must challenge (e.g. `app.example.com/login`, `app.example.com/api/*`). Destinations must use the hostname the Worker actually serves. A stale hostname means the protected paths get no JWT, and the app answers 401.
- **Policies:** `Allow` with your emails or email domain for people. `Service Auth` (not `Allow`) for service tokens: a service token has no identity, so an `Allow` rule never matches it.
- **Session duration:** whatever suits the app. In Shape B with `cookie: true`, this is also how long a sign-in lasts.
- **Cookie settings** (Advanced settings → Cookies): **SameSite: Lax** and **HttpOnly: on**.
- **Application Audience (AUD) tag:** Overview tab → copy it into `ACCESS_AUD`.

### Worker

```jsonc
// wrangler.jsonc
{
	"routes": [{ "pattern": "app.example.com", "custom_domain": true }],
	"workers_dev": false, // these would bypass a hostname-based Access app
	"preview_urls": false,
	"vars": {
		"ACCESS_TEAM_DOMAIN": "https://<team>.cloudflareaccess.com",
		"ACCESS_AUD": "<application AUD tag>"
	}
}
```

Neither var is secret: the team domain and AUD tag appear in every token. If you need `workers.dev` or preview URLs (e.g. while an app is a work in progress), protect them with an Access app whose destination is the Worker itself (Workers → your Worker → Settings → Domains & Routes → enable Access on `workers.dev`/previews). The in-Worker check still applies.

If either var is missing, every required path answers **503**. Nothing is served unauthenticated.

### Post-quantum signing (ML-DSA-44)

Access signs with RS256 unless you [switch an application to ML-DSA-44](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/validating-json/#post-quantum-jwt-signing) (beta). This package accepts both, with no option to set, but the Worker must be ready **before** you switch, or every required path answers 401:

1. Deploy the Worker with this package at 0.2.0 or later and the compatibility flag that gives Workers ML-DSA:

   ```jsonc
   // wrangler.jsonc
   "compatibility_flags": ["webcrypto_modern_algorithms"]
   ```
2. Provision the account's ML-DSA-44 keys, then set the application's `assertion_alg` to `ML-DSA-44`. Cloudflare's page above has the API calls. Provisioned keys can't be removed, but `assertion_alg` can go back to `RS256`.

RS256 applications need neither step. Keep RS256 for an application that uses Tunnel's "Protect with Access", because `cloudflared` can't validate ML-DSA-44.

### API tokens

**At runtime, no token is needed.** The signing keys come from the public `https://<team>.cloudflareaccess.com/cdn-cgi/access/certs` endpoint (`/cdn-cgi/access/keys` for ML-DSA-44), and the Worker makes no Cloudflare API calls.

Tokens are only needed by the tooling that sets things up. Scope them to the one account:

| Task | Permission (API token builder) |
|---|---|
| Deploy the Worker, set custom domains, turn off `workers.dev`/previews | Account → **Workers Scripts: Edit** (custom domains also need Zone → **Workers Routes: Edit** on the zone) |
| Create or update the Access application and its policies, read the AUD tag | Account → **Access: Apps and Policies: Edit** (read-only checks: **Access: Apps and Policies: Read**) |
| Create a service token | Account → **Access: Service Tokens: Edit** |

## How verification works

- `alg` must be `RS256` or `ML-DSA-44`, so `none`, HS256 key confusion and anything else are refused before a key is used. Each algorithm only accepts its own type of key.
- RS256 keys come from `/cdn-cgi/access/certs` and ML-DSA-44 keys from `/cdn-cgi/access/keys`, cached separately, so a problem with one endpoint doesn't affect the other algorithm.
- `iss` must equal the normalised team domain. `normaliseTeamDomain` accepts `team.cloudflareaccess.com`, a trailing slash or a path, and always yields `https://team.cloudflareaccess.com`.
- `aud` must contain `ACCESS_AUD`, so a token for another Access app on the same team is refused.
- `exp` and `nbf` are checked with 30 s of clock leeway.
- A token must carry `email` + `sub` (a person) or `common_name` (a service token). A token with neither is refused.
- Signing keys are cached per isolate for an hour, and concurrent fetches share one request (3 s timeout). An unknown `kid` (Access rotated its key) forces one refetch at most once a minute, because the `kid` comes from the attacker.
- Every failure is an `AccessError`, and an unreachable key endpoint fails closed.

## Development

```sh
npm install
npm test        # type-check (including a check that accessHandle matches SvelteKit's Handle) + vitest
npm run build   # dist/
```

Releases follow semver. `npm publish` runs the tests and build first.

## Licence

MIT
