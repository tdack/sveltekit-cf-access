/**
 * SvelteKit `handle` hook. Typed structurally so it works with Kit 2 and 3
 * without depending on either.
 */
import { authorizeRequest, type AccessEnv, type AccessPrincipal, type AuthorizeOptions } from './index.js';

interface HandleEvent {
	request: Request;
	locals: object;
	platform?: { env?: unknown } | undefined;
}

export interface AccessHandleOptions<E extends HandleEvent> extends AuthorizeOptions {
	/** Where the Worker's vars come from. Default: `event.platform.env`. With adapter-cloudflare 8+, pass `() => env` from `cloudflare:workers`. */
	env?: (event: E) => AccessEnv | undefined;
	/** Called with the rejection reason; default `console.warn`. */
	log?: (message: string) => void;
}

/**
 * A `handle` that authorises every request and sets `event.locals.access`
 * to the caller (or `null` on an optional path). Compose with `sequence()`.
 */
export function accessHandle<E extends HandleEvent>(options: AccessHandleOptions<E> = {}) {
	const getEnv = options.env ?? ((event: E) => event.platform?.env as AccessEnv | undefined);
	const log = options.log ?? ((m: string) => console.warn(m));
	return async ({ event, resolve }: { event: E; resolve: (event: E) => Response | Promise<Response> }): Promise<Response> => {
		const result = await authorizeRequest(event.request, getEnv(event), options);
		if (!result.ok) {
			log(`[cf-access] ${result.status} ${event.request.method} ${new URL(event.request.url).pathname}: ${result.reason}`);
			return new Response(result.status === 503 ? 'Service unavailable' : result.status === 403 ? 'Forbidden' : 'Unauthorized', {
				status: result.status,
				headers: { 'content-type': 'text/plain; charset=utf-8' }
			});
		}
		(event.locals as { access: AccessPrincipal | null }).access = result.principal;
		return resolve(event);
	};
}
