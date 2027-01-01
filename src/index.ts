/**
 * Cloudflare Access JWT verification and request authorisation for Workers.
 *
 * Every request the Worker serves is checked here, never trusted because Access
 * "should" be in front: a workers.dev or preview URL, a hostname added without
 * a policy, or a deleted Access app would otherwise reach the app unchecked.
 */
import { createLocalJWKSet, decodeProtectedHeader, jwtVerify, type JWK } from 'jose';

/** Header Access adds to every request it lets through. */
export const ACCESS_JWT_HEADER = 'cf-access-jwt-assertion';
/** Cookie Access sets in the browser. Same JWT as the header. */
export const ACCESS_JWT_COOKIE = 'CF_Authorization';

/** The Worker vars this package reads. */
export interface AccessEnv {
	/** `https://<team>.cloudflareaccess.com` (a bare hostname is accepted). */
	ACCESS_TEAM_DOMAIN?: string;
	/** The Access application's Application Audience (AUD) tag. */
	ACCESS_AUD?: string;
	/** Local dev only: an email to sign in as. Ignored unless the caller allows it and the host is loopback. */
	AUTH_BYPASS?: string;
}

export interface AccessConfig {
	/** Normalised `https://<team>.cloudflareaccess.com`; also the expected `iss`. */
	teamDomain: string;
	aud: string;
}

/** Who a verified token says the caller is: a person, or an Access service token. */
export type AccessPrincipal =
	| { readonly kind: 'user'; readonly email: string; readonly sub: string; readonly name?: string }
	| { readonly kind: 'service'; readonly commonName: string }
	| { readonly kind: 'bypass'; readonly email: string };

/** A rejected request. `status` is what to answer; `message` is for logs, never for clients. */
export class AccessError extends Error {
	constructor(
		message: string,
		readonly status: 401 | 403 | 503 = 401
	) {
		super(message);
		this.name = 'AccessError';
	}
}

export interface VerifyOptions {
	fetch?: typeof fetch;
	/** Current time in ms; tests only. */
	now?: () => number;
}

const CLOCK_TOLERANCE_S = 30;
const JWKS_TTL_MS = 60 * 60 * 1000;
/** Minimum gap between unknown-`kid` refetches: the `kid` is attacker-controlled. */
const JWKS_REFETCH_COOLDOWN_MS = 60 * 1000;
const JWKS_FETCH_TIMEOUT_MS = 3000;

/** `https://` origin of the team domain, or null if unusable. Trailing slashes and paths never survive. */
export function normaliseTeamDomain(raw: string | undefined): string | null {
	const trimmed = raw?.trim();
	if (!trimmed) return null;
	try {
		const url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`);
		return url.protocol === 'https:' ? url.origin : null;
	} catch {
		return null;
	}
}

/** The verification config from env, or null when it is incomplete (callers fail closed). */
export function configFromEnv(env: AccessEnv | undefined): AccessConfig | null {
	const teamDomain = normaliseTeamDomain(env?.ACCESS_TEAM_DOMAIN);
	const aud = env?.ACCESS_AUD?.trim();
	return teamDomain && aud ? { teamDomain, aud } : null;
}

/**
 * The Access JWT on a request: the header, then (only with `cookie: true`) the
 * `CF_Authorization` cookie, which is all a path outside the Access app's
 * destinations will carry.
 */
export function readAccessJwt(request: Request, options: { cookie?: boolean } = {}): string | undefined {
	const header = request.headers.get(ACCESS_JWT_HEADER)?.trim();
	if (header) return header;
	if (!options.cookie) return undefined;
	for (const part of (request.headers.get('cookie') ?? '').split(';')) {
		const eq = part.indexOf('=');
		if (eq !== -1 && part.slice(0, eq).trim() === ACCESS_JWT_COOKIE) {
			try {
				return decodeURIComponent(part.slice(eq + 1).trim()) || undefined;
			} catch {
				return undefined;
			}
		}
	}
	return undefined;
}

// --- signing keys -----------------------------------------------------------

interface KeySet {
	keys: JWK[];
	fetchedAt: number;
}
// shortcut: per-isolate cache (one certs fetch per isolate per hour), move to KV if fetch volume ever matters.
// All three maps are keyed by key-set URL.
const keySets = new Map<string, KeySet>();
const inflight = new Map<string, Promise<KeySet>>();
const lastForcedAt = new Map<string, number>();

/** Forget cached keys and throttles. Tests only. */
export function clearJwksCache(): void {
	keySets.clear();
	inflight.clear();
	lastForcedAt.clear();
}

function fetchKeys(keysUrl: string, fetchImpl: typeof fetch, now: number): Promise<KeySet> {
	// Concurrent misses share one outbound request.
	let pending = inflight.get(keysUrl);
	if (pending) return pending;
	pending = (async () => {
		let res: Response;
		try {
			res = await fetchImpl(keysUrl, {
				signal: AbortSignal.timeout(JWKS_FETCH_TIMEOUT_MS)
			});
		} catch (err) {
			throw new AccessError(`Access signing keys fetch failed: ${describe(err)}`);
		}
		if (!res.ok) throw new AccessError(`Access signing keys fetch failed: HTTP ${res.status}`);
		const body = (await res.json().catch(() => null)) as { keys?: unknown } | null;
		const keys = Array.isArray(body?.keys) ? (body.keys as JWK[]).filter((k) => k?.kty === 'RSA' || k?.kty === 'AKP') : [];
		if (keys.length === 0) throw new AccessError('Access signing keys response held no usable keys');
		const set = { keys, fetchedAt: now };
		keySets.set(keysUrl, set);
		return set;
	})().finally(() => inflight.delete(keysUrl));
	inflight.set(keysUrl, pending);
	return pending;
}

async function currentKeys(keysUrl: string, fetchImpl: typeof fetch, now: number): Promise<KeySet> {
	const set = keySets.get(keysUrl);
	return set && now - set.fetchedAt < JWKS_TTL_MS ? set : fetchKeys(keysUrl, fetchImpl, now);
}

// --- verification -----------------------------------------------------------

/**
 * Verify an Access JWT: RS256 or ML-DSA-44 signature (key chosen by `kid`),
 * `iss` = team domain, `aud` contains the app's AUD tag, `exp`/`nbf` with 30 s leeway.
 * An unknown `kid` (Access rotated its key) forces one throttled refetch.
 *
 * @throws AccessError for every failure; nothing else escapes.
 */
export async function verifyAccessJwt(
	token: string,
	config: AccessConfig,
	options: VerifyOptions = {}
): Promise<AccessPrincipal> {
	const fetchImpl = options.fetch ?? ((input, init) => fetch(input, init));
	const now = options.now ?? Date.now;
	const verifyWith = async (set: KeySet, alg: string) =>
		(
			await jwtVerify(token, createLocalJWKSet({ keys: set.keys }), {
				algorithms: [alg],
				issuer: config.teamDomain,
				audience: config.aud,
				clockTolerance: CLOCK_TOLERANCE_S,
				currentDate: new Date(now()),
				requiredClaims: ['exp']
			})
		).payload;

	let payload: Record<string, unknown>;
	try {
		// The header is untrusted: it only picks between two fixed algorithm + endpoint pairs.
		// `/certs` never lists ML-DSA keys; RS256 stays on it so the beta endpoint can't affect RS256 apps.
		const [alg, path] = decodeProtectedHeader(token).alg === 'ML-DSA-44' ? ['ML-DSA-44', 'keys'] : ['RS256', 'certs'];
		const keysUrl = `${config.teamDomain}/cdn-cgi/access/${path}`;
		try {
			payload = await verifyWith(await currentKeys(keysUrl, fetchImpl, now()), alg);
		} catch (err) {
			if ((err as { code?: string })?.code !== 'ERR_JWKS_NO_MATCHING_KEY') throw err;
			const last = lastForcedAt.get(keysUrl) ?? -Infinity;
			if (now() - last < JWKS_REFETCH_COOLDOWN_MS) throw err;
			lastForcedAt.set(keysUrl, now());
			payload = await verifyWith(await fetchKeys(keysUrl, fetchImpl, now()), alg);
		}
	} catch (err) {
		if (err instanceof AccessError) throw err;
		throw new AccessError(`Access JWT rejected: ${describe(err)}`);
	}
	return principalFrom(payload);
}

/** `email` wins over `common_name`, so a person is never demoted and a service token never promoted. */
function principalFrom(payload: Record<string, unknown>): AccessPrincipal {
	const claim = (key: string) => {
		const v = payload[key];
		return typeof v === 'string' && v.length > 0 ? v : undefined;
	};
	const email = claim('email');
	const sub = claim('sub');
	if (email && sub) return { kind: 'user', email: email.toLowerCase(), sub, name: claim('name') };
	const commonName = claim('common_name');
	if (commonName) return { kind: 'service', commonName };
	throw new AccessError('token carries neither email+sub nor common_name');
}

// --- request authorisation --------------------------------------------------

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

export function isLoopbackHost(hostname: string): boolean {
	return ['localhost', '127.0.0.1', '[::1]'].includes(hostname) || hostname.endsWith('.localhost');
}

/** True when the request's `Origin` header names the request's own origin. */
export function isSameOrigin(request: Request): boolean {
	const origin = request.headers.get('origin');
	return origin !== null && origin === new URL(request.url).origin;
}

export interface AuthorizeOptions extends VerifyOptions {
	/**
	 * Whether `AUTH_BYPASS` may be honoured. Pass a build-time constant
	 * (SvelteKit's `dev`, or a Vite `define`) so the bypass is compiled out of
	 * deployed builds. Even when true, it only applies on a loopback host.
	 */
	bypassAllowed?: boolean;
	/**
	 * Whether this request must carry a valid Access JWT. Default: every request.
	 * When false, a missing or invalid token yields `principal: null` and the
	 * request continues (for public pages in a "sign-in door" app).
	 */
	required?: boolean | ((url: URL) => boolean);
	/** Also read the `CF_Authorization` cookie. Needed on paths outside the Access app's destinations. */
	cookie?: boolean;
}

export type AuthorizeResult =
	| { ok: true; principal: AccessPrincipal | null }
	| { ok: false; status: 401 | 403 | 503; reason: string };

/**
 * Decide whether a request may proceed: dev bypass, then JWT verification,
 * then the CSRF rule. The `reason` is for logs, never for the client.
 *
 * CSRF: Access's edge builds the JWT header from the browser's cookie, so a
 * cross-site request carrying the cookie arrives fully authenticated. Any
 * unsafe method therefore needs an `Origin` matching this site. A missing
 * `Origin` is refused too (browsers always send one on unsafe methods),
 * except for service tokens, which are not browsers.
 */
export async function authorizeRequest(
	request: Request,
	env: AccessEnv | undefined,
	options: AuthorizeOptions = {}
): Promise<AuthorizeResult> {
	const url = new URL(request.url);
	const principal = await identify(request, url, env, options);
	if (!principal.ok) return principal;

	if (!SAFE_METHODS.has(request.method.toUpperCase()) && principal.principal?.kind !== 'service') {
		if (!isSameOrigin(request)) {
			return { ok: false, status: 403, reason: `cross-origin ${request.method} from ${request.headers.get('origin') ?? '(no Origin)'}` };
		}
	}
	return principal;
}

async function identify(request: Request, url: URL, env: AccessEnv | undefined, options: AuthorizeOptions): Promise<AuthorizeResult> {
	const bypassEmail = env?.AUTH_BYPASS?.trim();
	if (options.bypassAllowed && bypassEmail && isLoopbackHost(url.hostname)) {
		return { ok: true, principal: { kind: 'bypass', email: bypassEmail.toLowerCase() } };
	}

	const required = typeof options.required === 'function' ? options.required(url) : (options.required ?? true);
	const config = configFromEnv(env);
	const token = readAccessJwt(request, { cookie: options.cookie });

	if (!config) {
		return required
			? { ok: false, status: 503, reason: 'Access is not configured (ACCESS_TEAM_DOMAIN / ACCESS_AUD)' }
			: { ok: true, principal: null };
	}
	if (!token) return required ? { ok: false, status: 401, reason: 'missing Access JWT' } : { ok: true, principal: null };
	try {
		return { ok: true, principal: await verifyAccessJwt(token, config, options) };
	} catch (err) {
		if (!(err instanceof AccessError)) throw err;
		return required ? { ok: false, status: err.status, reason: err.message } : { ok: true, principal: null };
	}
}

/** URL that ends the Access session and returns to `origin`, or null when Access is not configured. */
export function accessLogoutUrl(env: AccessEnv | undefined, origin: string): string | null {
	const teamDomain = normaliseTeamDomain(env?.ACCESS_TEAM_DOMAIN);
	return teamDomain ? `${teamDomain}/cdn-cgi/access/logout?returnTo=${encodeURIComponent(`${origin}/`)}` : null;
}

function describe(err: unknown): string {
	return err instanceof Error ? err.message : String(err);
}
