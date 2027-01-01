/**
 * Test fixtures for apps using this package: a throwaway key pair, a fake
 * signing-key endpoint and a token signer. Never import from production code.
 */
import { SignJWT, exportJWK, generateKeyPair } from 'jose';

export const TEST_TEAM_DOMAIN = 'https://test-team.cloudflareaccess.com';
export const TEST_AUD = 'test-aud-tag';
export const TEST_KID = 'test-kid';
export const TEST_ENV = { ACCESS_TEAM_DOMAIN: TEST_TEAM_DOMAIN, ACCESS_AUD: TEST_AUD };

export interface TestKeys {
	privateKey: CryptoKey;
	publicKey: CryptoKey;
	kid: string;
	/** Default 'RS256'. */
	alg?: TestAlg;
}

export type TestAlg = 'RS256' | 'ML-DSA-44';

/** 'ML-DSA-44' needs Node 24.7+, or Workers with the `webcrypto_modern_algorithms` flag. */
export async function generateSigningKeys(kid = TEST_KID, alg: TestAlg = 'RS256'): Promise<TestKeys> {
	return { ...(await generateKeyPair(alg, { extractable: true })), kid, alg };
}

/**
 * A `fetch` stand-in for `<team>/cdn-cgi/access/certs` (RS256 keys only, as
 * Access does) and `/cdn-cgi/access/keys` (all keys).
 * `calls` counts requests; `setKeys` swaps the served set (to simulate rotation).
 */
export async function certsFetch(...keys: TestKeys[]) {
	const toJwks = async (ks: TestKeys[]) => ({
		keys: await Promise.all(
			ks.map(async (k) => ({ ...(await exportJWK(k.publicKey)), kid: k.kid, alg: k.alg ?? 'RS256', use: 'sig' }))
		)
	});
	let body = await toJwks(keys);
	const calls: string[] = [];
	const fetchImpl = (async (input: string | URL | Request) => {
		const url = input instanceof Request ? input.url : String(input);
		calls.push(url);
		return Response.json(url.endsWith('/certs') ? { keys: body.keys.filter((k) => k.alg === 'RS256') } : body);
	}) as typeof fetch;
	return {
		fetch: fetchImpl,
		calls,
		setKeys: async (...next: TestKeys[]) => {
			body = await toJwks(next);
		}
	};
}

export interface TokenClaims {
	email?: string;
	sub?: string;
	name?: string;
	commonName?: string;
	iss?: string;
	aud?: string | string[];
	/** jose duration ('5m') or epoch seconds. Default '5m'. null omits exp. */
	expiresAt?: string | number | null;
	notBefore?: string | number;
	kid?: string;
}

/** Sign an Access-shaped JWT. Defaults to a user token valid for TEST_ENV. */
export async function signToken(keys: TestKeys, claims: TokenClaims = { email: 'user@example.com' }): Promise<string> {
	const body: Record<string, unknown> = {};
	if (claims.email !== undefined) body.email = claims.email;
	if (claims.name !== undefined) body.name = claims.name;
	if (claims.commonName !== undefined) body.common_name = claims.commonName;
	const jwt = new SignJWT(body)
		.setProtectedHeader({ alg: keys.alg ?? 'RS256', kid: claims.kid ?? keys.kid })
		.setIssuer(claims.iss ?? TEST_TEAM_DOMAIN)
		.setAudience(claims.aud ?? TEST_AUD)
		.setIssuedAt();
	if (claims.expiresAt !== null) jwt.setExpirationTime(claims.expiresAt ?? '5m');
	if (claims.sub !== undefined || claims.email !== undefined) jwt.setSubject(claims.sub ?? 'user-sub');
	if (claims.notBefore !== undefined) jwt.setNotBefore(claims.notBefore);
	return jwt.sign(keys.privateKey);
}
