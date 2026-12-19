import { beforeEach, describe, expect, it } from 'vitest';
import { authorizeRequest, clearJwksCache, type AccessEnv } from '../src/index.js';
import { accessHandle } from '../src/sveltekit.js';
import { TEST_ENV, certsFetch, generateSigningKeys, signToken, type TestKeys } from '../src/testing.js';

let keys: TestKeys;
let certs: Awaited<ReturnType<typeof certsFetch>>;

beforeEach(async () => {
	clearJwksCache();
	keys ??= await generateSigningKeys();
	certs = await certsFetch(keys);
});

const APP = 'https://app.example';
function request(path: string, init: { method?: string; token?: string; cookie?: string; origin?: string; host?: string } = {}) {
	const headers = new Headers();
	if (init.token) headers.set('cf-access-jwt-assertion', init.token);
	if (init.cookie) headers.set('cookie', `CF_Authorization=${init.cookie}`);
	if (init.origin) headers.set('origin', init.origin);
	return new Request(`${init.host ?? APP}${path}`, { method: init.method ?? 'GET', headers });
}

describe('authorizeRequest', () => {
	it('admits a valid token', async () => {
		const res = await authorizeRequest(request('/', { token: await signToken(keys) }), TEST_ENV, certs);
		expect(res).toMatchObject({ ok: true, principal: { kind: 'user', email: 'user@example.com' } });
	});

	it('refuses a missing token with 401', async () => {
		expect(await authorizeRequest(request('/'), TEST_ENV, certs)).toMatchObject({ ok: false, status: 401 });
	});

	it('refuses an invalid token with 401', async () => {
		const token = await signToken(keys, { email: 'a@b.c', aud: 'other' });
		expect(await authorizeRequest(request('/', { token }), TEST_ENV, certs)).toMatchObject({ ok: false, status: 401 });
	});

	it('fails closed with 503 when Access is not configured', async () => {
		const token = await signToken(keys);
		for (const env of [undefined, {}, { ACCESS_TEAM_DOMAIN: TEST_ENV.ACCESS_TEAM_DOMAIN }] as (AccessEnv | undefined)[]) {
			expect(await authorizeRequest(request('/', { token }), env, certs)).toMatchObject({ ok: false, status: 503 });
		}
	});

	describe('optional paths', () => {
		const required = (url: URL) => url.pathname.startsWith('/app');

		it('lets anonymous requests through with a null principal', async () => {
			expect(await authorizeRequest(request('/'), TEST_ENV, { ...certs, required })).toEqual({ ok: true, principal: null });
		});

		it('treats a bad token as anonymous', async () => {
			const token = await signToken(keys, { email: 'a@b.c', aud: 'other' });
			expect(await authorizeRequest(request('/', { token }), TEST_ENV, { ...certs, required })).toEqual({ ok: true, principal: null });
		});

		it('still identifies a valid token', async () => {
			const res = await authorizeRequest(request('/', { token: await signToken(keys) }), TEST_ENV, { ...certs, required });
			expect(res).toMatchObject({ ok: true, principal: { kind: 'user' } });
		});

		it('still enforces required paths', async () => {
			expect(await authorizeRequest(request('/app/x'), TEST_ENV, { ...certs, required })).toMatchObject({ ok: false, status: 401 });
		});

		it('reads the cookie only when asked', async () => {
			const cookie = await signToken(keys);
			expect(await authorizeRequest(request('/', { cookie }), TEST_ENV, { ...certs, required: false })).toEqual({ ok: true, principal: null });
			expect(await authorizeRequest(request('/', { cookie }), TEST_ENV, { ...certs, required: false, cookie: true })).toMatchObject({
				ok: true,
				principal: { kind: 'user' }
			});
		});
	});

	describe('dev bypass', () => {
		const env = { ...TEST_ENV, AUTH_BYPASS: 'Dev@Example.com' };

		it.each(['http://localhost:5173', 'http://127.0.0.1:8787', 'http://[::1]:5173', 'http://app.localhost:5173'])('applies on %s', async (host) => {
			const res = await authorizeRequest(request('/', { host }), env, { ...certs, bypassAllowed: true });
			expect(res).toEqual({ ok: true, principal: { kind: 'bypass', email: 'dev@example.com' } });
		});

		it('is ignored unless the build allows it', async () => {
			const res = await authorizeRequest(request('/', { host: 'http://localhost:5173' }), env, certs);
			expect(res).toMatchObject({ ok: false, status: 401 });
		});

		it.each([APP, 'https://localhost.evil.example', 'http://0.0.0.0:5173', 'http://192.168.1.2:5173'])('is ignored on %s', async (host) => {
			const res = await authorizeRequest(request('/', { host }), env, { ...certs, bypassAllowed: true });
			expect(res).toMatchObject({ ok: false, status: 401 });
		});

		it('is ignored when AUTH_BYPASS is empty', async () => {
			const res = await authorizeRequest(request('/', { host: 'http://localhost' }), { ...TEST_ENV, AUTH_BYPASS: ' ' }, { ...certs, bypassAllowed: true });
			expect(res).toMatchObject({ ok: false, status: 401 });
		});
	});

	describe('CSRF', () => {
		it.each(['POST', 'PUT', 'PATCH', 'DELETE'])('refuses a cross-origin %s', async (method) => {
			const res = await authorizeRequest(request('/api/x', { method, token: await signToken(keys), origin: 'https://evil.example' }), TEST_ENV, certs);
			expect(res).toMatchObject({ ok: false, status: 403 });
		});

		it('refuses a browser POST with no Origin', async () => {
			const res = await authorizeRequest(request('/api/x', { method: 'POST', token: await signToken(keys) }), TEST_ENV, certs);
			expect(res).toMatchObject({ ok: false, status: 403 });
		});

		it('allows a same-origin POST', async () => {
			const res = await authorizeRequest(request('/api/x', { method: 'POST', token: await signToken(keys), origin: APP }), TEST_ENV, certs);
			expect(res).toMatchObject({ ok: true });
		});

		it('allows a service token POST with no Origin', async () => {
			const token = await signToken(keys, { commonName: 'cli.access' });
			const res = await authorizeRequest(request('/api/x', { method: 'POST', token }), TEST_ENV, certs);
			expect(res).toMatchObject({ ok: true, principal: { kind: 'service' } });
		});

		it('does not check safe methods', async () => {
			const res = await authorizeRequest(request('/', { token: await signToken(keys), origin: 'https://evil.example' }), TEST_ENV, certs);
			expect(res).toMatchObject({ ok: true });
		});

		it('applies to anonymous requests on optional paths', async () => {
			const res = await authorizeRequest(request('/', { method: 'POST', origin: 'https://evil.example' }), TEST_ENV, { ...certs, required: false });
			expect(res).toMatchObject({ ok: false, status: 403 });
		});
	});
});

describe('accessHandle', () => {
	type Event = { request: Request; locals: { access?: unknown }; platform?: { env?: unknown } };
	const resolve = (event: Event) => new Response(`ok ${JSON.stringify(event.locals.access)}`);

	it('sets locals.access and resolves', async () => {
		const handle = accessHandle<Event>({ fetch: certs.fetch });
		const event: Event = { request: request('/', { token: await signToken(keys) }), locals: {}, platform: { env: TEST_ENV } };
		const res = await handle({ event, resolve });
		expect(res.status).toBe(200);
		expect(event.locals.access).toMatchObject({ kind: 'user', email: 'user@example.com' });
	});

	it('answers a rejection without resolving and without leaking the reason', async () => {
		const logs: string[] = [];
		const handle = accessHandle<Event>({ fetch: certs.fetch, env: () => TEST_ENV, log: (m) => logs.push(m) });
		const res = await handle({ event: { request: request('/secret'), locals: {} }, resolve: () => { throw new Error('resolved'); } });
		expect(res.status).toBe(401);
		expect(await res.text()).toBe('Unauthorized');
		expect(logs[0]).toMatch(/401 GET \/secret: missing Access JWT/);
	});

	it('uses the env callback', async () => {
		const handle = accessHandle<Event>({ fetch: certs.fetch, env: () => undefined, log: () => {} });
		const res = await handle({ event: { request: request('/', { token: await signToken(keys) }), locals: {}, platform: { env: TEST_ENV } }, resolve });
		expect(res.status).toBe(503);
	});
});
