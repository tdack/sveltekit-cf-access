import { beforeEach, describe, expect, it } from 'vitest';
import { SignJWT, base64url } from 'jose';
import {
	AccessError,
	accessLogoutUrl,
	clearJwksCache,
	configFromEnv,
	normaliseTeamDomain,
	readAccessJwt,
	verifyAccessJwt
} from '../src/index.js';
import { TEST_AUD, TEST_ENV, TEST_TEAM_DOMAIN, certsFetch, generateSigningKeys, signToken, type TestKeys } from '../src/testing.js';

const config = { teamDomain: TEST_TEAM_DOMAIN, aud: TEST_AUD };
let keys: TestKeys;

beforeEach(async () => {
	clearJwksCache();
	keys ??= await generateSigningKeys();
});

async function rejects(token: string, opts: Parameters<typeof verifyAccessJwt>[2], match: RegExp) {
	const err = await verifyAccessJwt(token, config, opts).catch((e: unknown) => e);
	expect(err).toBeInstanceOf(AccessError);
	expect((err as AccessError).message).toMatch(match);
}

describe('normaliseTeamDomain', () => {
	it.each([
		['https://team.cloudflareaccess.com', 'https://team.cloudflareaccess.com'],
		['https://team.cloudflareaccess.com/', 'https://team.cloudflareaccess.com'],
		['team.cloudflareaccess.com', 'https://team.cloudflareaccess.com'],
		['  team.cloudflareaccess.com//  ', 'https://team.cloudflareaccess.com'],
		['https://team.cloudflareaccess.com/some/path', 'https://team.cloudflareaccess.com']
	])('%s -> %s', (input, expected) => expect(normaliseTeamDomain(input)).toBe(expected));

	it.each([undefined, '', '   ', 'http://team.cloudflareaccess.com', 'https://'])('rejects %j', (input) =>
		expect(normaliseTeamDomain(input)).toBeNull()
	);
});

describe('configFromEnv', () => {
	it('needs both vars', () => {
		expect(configFromEnv(TEST_ENV)).toEqual(config);
		expect(configFromEnv({ ACCESS_TEAM_DOMAIN: TEST_TEAM_DOMAIN })).toBeNull();
		expect(configFromEnv({ ACCESS_AUD: TEST_AUD })).toBeNull();
		expect(configFromEnv({ ACCESS_TEAM_DOMAIN: TEST_TEAM_DOMAIN, ACCESS_AUD: '  ' })).toBeNull();
		expect(configFromEnv(undefined)).toBeNull();
	});
});

describe('verifyAccessJwt', () => {
	it('accepts a user token and lower-cases the email', async () => {
		const certs = await certsFetch(keys);
		const token = await signToken(keys, { email: 'Troy@Example.com', sub: 'abc', name: 'Troy' });
		expect(await verifyAccessJwt(token, config, certs)).toEqual({ kind: 'user', email: 'troy@example.com', sub: 'abc', name: 'Troy' });
	});

	it('accepts a service token', async () => {
		const certs = await certsFetch(keys);
		const token = await signToken(keys, { commonName: 'abc.access' });
		expect(await verifyAccessJwt(token, config, certs)).toEqual({ kind: 'service', commonName: 'abc.access' });
	});

	it('prefers email over common_name', async () => {
		const certs = await certsFetch(keys);
		const token = await signToken(keys, { email: 'a@b.c', commonName: 'x.access' });
		expect((await verifyAccessJwt(token, config, certs)).kind).toBe('user');
	});

	it('accepts aud as an array containing ours', async () => {
		const certs = await certsFetch(keys);
		const token = await signToken(keys, { email: 'a@b.c', aud: ['other', TEST_AUD] });
		expect((await verifyAccessJwt(token, config, certs)).kind).toBe('user');
	});

	it('rejects a token for another Access application', async () => {
		await rejects(await signToken(keys, { email: 'a@b.c', aud: 'other-app' }), await certsFetch(keys), /aud/);
	});

	it('rejects a token from another team', async () => {
		await rejects(await signToken(keys, { email: 'a@b.c', iss: 'https://evil.cloudflareaccess.com' }), await certsFetch(keys), /iss/);
	});

	it('rejects an expired token, allowing 30 s of clock skew', async () => {
		const certs = await certsFetch(keys);
		const exp = Math.floor(Date.now() / 1000) - 10;
		const token = await signToken(keys, { email: 'a@b.c', expiresAt: exp });
		expect((await verifyAccessJwt(token, config, certs)).kind).toBe('user');
		await rejects(token, { ...certs, now: () => (exp + 31) * 1000 }, /exp/);
	});

	it('rejects a token with no exp', async () => {
		await rejects(await signToken(keys, { email: 'a@b.c', expiresAt: null }), await certsFetch(keys), /exp/);
	});

	it('rejects a token that is not yet valid', async () => {
		const nbf = Math.floor(Date.now() / 1000) + 120;
		await rejects(await signToken(keys, { email: 'a@b.c', notBefore: nbf, expiresAt: nbf + 300 }), await certsFetch(keys), /nbf/);
	});

	it('rejects a token signed by a different key with the same kid', async () => {
		const impostor = await generateSigningKeys(keys.kid);
		await rejects(await signToken(impostor, { email: 'a@b.c' }), await certsFetch(keys), /signature/);
	});

	it('rejects a tampered payload', async () => {
		const [h, , s] = (await signToken(keys, { email: 'a@b.c' })).split('.');
		const forged = base64url.encode(JSON.stringify({ email: 'admin@b.c', sub: 'x', iss: TEST_TEAM_DOMAIN, aud: TEST_AUD, exp: 9e9 }));
		await rejects(`${h}.${forged}.${s}`, await certsFetch(keys), /signature/);
	});

	it('rejects alg none', async () => {
		const enc = (o: object) => base64url.encode(JSON.stringify(o));
		const token = `${enc({ alg: 'none', kid: keys.kid })}.${enc({ email: 'a@b.c', sub: 'x', iss: TEST_TEAM_DOMAIN, aud: TEST_AUD, exp: 9e9 })}.`;
		await rejects(token, await certsFetch(keys), /rejected/);
	});

	it('rejects HS256 (key confusion)', async () => {
		const token = await new SignJWT({ email: 'a@b.c', sub: 'x' })
			.setProtectedHeader({ alg: 'HS256', kid: keys.kid })
			.setIssuer(TEST_TEAM_DOMAIN)
			.setAudience(TEST_AUD)
			.setExpirationTime('5m')
			.sign(new TextEncoder().encode('shared-secret-shared-secret-1234'));
		await rejects(token, await certsFetch(keys), /alg/i);
	});

	it('rejects a token with no identity claims', async () => {
		await rejects(await signToken(keys, {}), await certsFetch(keys), /neither/);
	});

	it('rejects garbage', async () => {
		await rejects('not-a-jwt', await certsFetch(keys), /rejected/);
	});

	it('fails closed when the certs endpoint is down', async () => {
		const token = await signToken(keys);
		await rejects(token, { fetch: (async () => new Response('nope', { status: 502 })) as typeof fetch }, /HTTP 502/);
		await rejects(token, { fetch: (async () => { throw new TypeError('network'); }) as typeof fetch }, /network/);
		await rejects(token, { fetch: (async () => Response.json({ keys: [] })) as typeof fetch }, /no usable keys/);
		await rejects(token, { fetch: (async () => new Response('<html>')) as typeof fetch }, /no usable keys/);
	});
});

// Node gained ML-DSA in WebCrypto in 24.7.
const hasMlDsa = await generateSigningKeys('probe', 'ML-DSA-44').then(
	() => true,
	() => false
);

describe.skipIf(!hasMlDsa)('ML-DSA-44', () => {
	let pq: TestKeys;
	beforeEach(async () => {
		pq ??= await generateSigningKeys('pq-kid', 'ML-DSA-44');
	});

	it('accepts user and service tokens, with keys from /keys', async () => {
		const certs = await certsFetch(keys, pq);
		expect(await verifyAccessJwt(await signToken(pq, { email: 'A@b.c', sub: 's' }), config, certs)).toMatchObject({ kind: 'user', email: 'a@b.c' });
		expect((await verifyAccessJwt(await signToken(pq, { commonName: 'x.access' }), config, certs)).kind).toBe('service');
		expect(certs.calls).toEqual([`${TEST_TEAM_DOMAIN}/cdn-cgi/access/keys`]);
	});

	it('still checks claims and signature', async () => {
		const certs = await certsFetch(keys, pq);
		await rejects(await signToken(pq, { email: 'a@b.c', aud: 'other-app' }), certs, /aud/);
		await rejects(await signToken(pq, { email: 'a@b.c', iss: 'https://evil.cloudflareaccess.com' }), certs, /iss/);
		await rejects(await signToken(pq, { email: 'a@b.c', expiresAt: null }), certs, /exp/);
		await rejects(await signToken(await generateSigningKeys(pq.kid, 'ML-DSA-44')), certs, /signature/);
	});

	it('refuses a key of the other algorithm with the same kid', async () => {
		const sameKid = await generateSigningKeys(keys.kid, 'ML-DSA-44');
		await rejects(await signToken(sameKid), await certsFetch(keys), /no applicable key/);
		clearJwksCache();
		await rejects(await signToken(keys), { fetch: (await certsFetch(sameKid)).fetch }, /no usable keys/);
	});

	it('adopts a rotated key and throttles unknown kids', async () => {
		const certs = await certsFetch(keys, pq);
		await verifyAccessJwt(await signToken(pq), config, certs);
		const rotated = await generateSigningKeys('pq-rotated', 'ML-DSA-44');
		await certs.setKeys(keys, rotated);
		expect((await verifyAccessJwt(await signToken(rotated), config, certs)).kind).toBe('user');
		await rejects(await signToken(pq, { kid: 'junk' }), certs, /no applicable key/);
		expect(certs.calls.length).toBe(2);
	});
});

it('rejects an ML-DSA-44 token without affecting RS256 when /keys is down', async () => {
	const certs = await certsFetch(keys);
	const fetchImpl = (async (input: string) => (input.endsWith('/keys') ? new Response('', { status: 404 }) : certs.fetch(input))) as typeof fetch;
	const header = base64url.encode(JSON.stringify({ alg: 'ML-DSA-44', kid: 'x' }));
	await rejects(`${header}.e30.AA`, { fetch: fetchImpl }, /HTTP 404/);
	expect((await verifyAccessJwt(await signToken(keys), config, { fetch: fetchImpl })).kind).toBe('user');
});

describe('signing key cache', () => {
	it('fetches once per hour', async () => {
		const certs = await certsFetch(keys);
		const start = Date.now();
		const token = await signToken(keys, { email: 'a@b.c', expiresAt: Math.floor(start / 1000) + 3 * 3600 });
		let now = start;
		const opts = { fetch: certs.fetch, now: () => now };
		await verifyAccessJwt(token, config, opts);
		now = start + 59 * 60 * 1000;
		await verifyAccessJwt(token, config, opts);
		expect(certs.calls).toEqual([`${TEST_TEAM_DOMAIN}/cdn-cgi/access/certs`]);
		now = start + 61 * 60 * 1000;
		await verifyAccessJwt(token, config, opts);
		expect(certs.calls.length).toBe(2);
	});

	it('coalesces concurrent fetches', async () => {
		const certs = await certsFetch(keys);
		const token = await signToken(keys);
		await Promise.all(Array.from({ length: 10 }, () => verifyAccessJwt(token, config, certs)));
		expect(certs.calls.length).toBe(1);
	});

	it('adopts a rotated key straight away', async () => {
		const certs = await certsFetch(keys);
		await verifyAccessJwt(await signToken(keys), config, certs);
		const rotated = await generateSigningKeys('rotated-kid');
		await certs.setKeys(keys, rotated);
		expect((await verifyAccessJwt(await signToken(rotated), config, certs)).kind).toBe('user');
		expect(certs.calls.length).toBe(2);
	});

	it('throttles refetches driven by unknown kids', async () => {
		const certs = await certsFetch(keys);
		await verifyAccessJwt(await signToken(keys), config, certs);
		for (let i = 0; i < 20; i++) {
			await rejects(await signToken(keys, { email: 'a@b.c', kid: `junk-${i}` }), certs, /no applicable key|matching key/i);
		}
		expect(certs.calls.length).toBe(2);
	});

	it('allows another unknown-kid refetch once the cooldown has passed', async () => {
		const certs = await certsFetch(keys);
		let now = Date.now();
		const opts = { fetch: certs.fetch, now: () => now };
		await verifyAccessJwt(await signToken(keys), config, opts);
		await rejects(await signToken(keys, { email: 'a@b.c', kid: 'junk' }), opts, /key/i);
		expect(certs.calls.length).toBe(2);
		const rotated = await generateSigningKeys('rotated-later');
		await certs.setKeys(keys, rotated);
		now += 30_000;
		await rejects(await signToken(rotated), opts, /key/i);
		expect(certs.calls.length).toBe(2);
		now += 31_000;
		expect((await verifyAccessJwt(await signToken(rotated), config, opts)).kind).toBe('user');
		expect(certs.calls.length).toBe(3);
	});
});

describe('readAccessJwt', () => {
	const req = (headers: Record<string, string>) => new Request('https://app.example/', { headers });

	it('reads the header', () => {
		expect(readAccessJwt(req({ 'cf-access-jwt-assertion': ' abc ' }))).toBe('abc');
	});

	it('ignores the cookie unless asked', () => {
		const r = req({ cookie: 'a=1; CF_Authorization=tok%2E1; b=2' });
		expect(readAccessJwt(r)).toBeUndefined();
		expect(readAccessJwt(r, { cookie: true })).toBe('tok.1');
	});

	it('prefers the header to the cookie', () => {
		expect(readAccessJwt(req({ 'cf-access-jwt-assertion': 'h', cookie: 'CF_Authorization=c' }), { cookie: true })).toBe('h');
	});

	it('treats a malformed cookie as absent', () => {
		expect(readAccessJwt(req({ cookie: 'CF_Authorization=%E0%A4%A' }), { cookie: true })).toBeUndefined();
	});
});

describe('accessLogoutUrl', () => {
	it('builds the team logout URL', () => {
		expect(accessLogoutUrl(TEST_ENV, 'https://app.example')).toBe(
			`${TEST_TEAM_DOMAIN}/cdn-cgi/access/logout?returnTo=${encodeURIComponent('https://app.example/')}`
		);
		expect(accessLogoutUrl({}, 'https://app.example')).toBeNull();
	});
});
