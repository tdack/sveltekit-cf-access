/**
 * Test fixtures for apps using this package: a throwaway RSA key pair, a fake
 * certs endpoint and a token signer. Never import from production code.
 */
import { SignJWT } from 'jose';

export const TEST_TEAM_DOMAIN = 'https://test-team.cloudflareaccess.com';
export const TEST_AUD = 'test-aud-tag';
export const TEST_KID = 'test-kid';
export const TEST_ENV = { ACCESS_TEAM_DOMAIN: TEST_TEAM_DOMAIN, ACCESS_AUD: TEST_AUD };

export interface TestKeys {
	privateKey: CryptoKey;
	publicKey: CryptoKey;
	kid: string;
}

export async function generateSigningKeys(kid = TEST_KID): Promise<TestKeys> {
	const pair = (await crypto.subtle.generateKey(
		{ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
		true,
		['sign', 'verify']
	)) as CryptoKeyPair;
	return { privateKey: pair.privateKey, publicKey: pair.publicKey, kid };
}

/**
 * A `fetch` stand-in for `<team>/cdn-cgi/access/certs` serving the given keys.
 * `calls` counts requests; `setKeys` swaps the served set (to simulate rotation).
 */
export async function certsFetch(...keys: TestKeys[]) {
	const toJwks = async (ks: TestKeys[]) => ({
		keys: await Promise.all(
			ks.map(async (k) => ({ kid: k.kid, alg: 'RS256', use: 'sig', ...(await crypto.subtle.exportKey('jwk', k.publicKey)) }))
		)
	});
	let body = await toJwks(keys);
	const calls: string[] = [];
	const fetchImpl = (async (input: string | URL | Request) => {
		calls.push(String(input));
		return Response.json(body);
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
		.setProtectedHeader({ alg: 'RS256', kid: claims.kid ?? keys.kid })
		.setIssuer(claims.iss ?? TEST_TEAM_DOMAIN)
		.setAudience(claims.aud ?? TEST_AUD)
		.setIssuedAt();
	if (claims.expiresAt !== null) jwt.setExpirationTime(claims.expiresAt ?? '5m');
	if (claims.sub !== undefined || claims.email !== undefined) jwt.setSubject(claims.sub ?? 'user-sub');
	if (claims.notBefore !== undefined) jwt.setNotBefore(claims.notBefore);
	return jwt.sign(keys.privateKey);
}
