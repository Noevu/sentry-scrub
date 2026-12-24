// Runs the real SDK end to end. Nothing leaves the process: the transport only
// collects envelopes and the DSN host cannot resolve.
import { createServer, get, request, type RequestListener, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import * as Sentry from '@sentry/node';
import { createBeforeSend, createBeforeBreadcrumb } from '../src/index';

// Assembled, so the source lines the SDK attaches to a frame never hold them whole.
const value = (name: string) => ['zq', name, 'qz'].join('-');
const AMOUNT = value('amount');
const BORN = value('born');
const FRAGMENT = value('fragment');
const REFERRED = value('referred');
const VALUES = [AMOUNT, BORN, FRAGMENT, REFERRED];

const query = `?amount=${AMOUNT}&born=${BORN}`;
const hash = `#${FRAGMENT}`;

const envelopes: unknown[] = [];
const servers: Server[] = [];

beforeAll(() => {
	Sentry.init({
		dsn: 'https://public@sentry.invalid/1',
		sendDefaultPii: false,
		tracesSampleRate: 1,
		// makes a captured message carry itself as an exception value too
		attachStacktrace: true,
		integrations: [Sentry.dedupeIntegration()],
		release: 'app@1.2.3',
		environment: 'test',
		beforeSend: createBeforeSend() as any,
		beforeSendTransaction: createBeforeSend() as any,
		beforeBreadcrumb: createBeforeBreadcrumb() as any,
		transport: () => ({
			send: (envelope) => {
				envelopes.push(envelope);
				return Promise.resolve({});
			},
			flush: () => Promise.resolve(true),
		}),
	});
});

beforeEach(() => {
	envelopes.length = 0;
});

afterAll(async () => {
	for (const server of servers) server.close();
	await Sentry.close(2000);
});

async function listen(handler: RequestListener): Promise<number> {
	const server = createServer(handler);
	servers.push(server);
	await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
	return (server.address() as AddressInfo).port;
}

function call(port: number, path: string, headers: Record<string, string> = {}): Promise<void> {
	return new Promise((resolve, reject) => {
		const req = request({ host: '127.0.0.1', port, path, headers }, (res) => {
			res.resume();
			res.on('end', () => resolve());
		});
		req.on('error', reject);
		req.end();
	});
}

const settle = async () => {
	await new Promise((resolve) => setTimeout(resolve, 50));
	await Sentry.flush(2000);
};

function items(type: 'event' | 'transaction'): any[] {
	return (envelopes as any[]).flatMap((envelope) =>
		envelope[1].filter((item: any) => item[0].type === type).map((item: any) => item[1]),
	);
}

function expectClean() {
	const wire = JSON.stringify(envelopes);
	for (const secret of VALUES) expect(wire).not.toContain(secret);
}

describe('with the real SDK', () => {
	it('an error raised during an incoming request with query, referer and fragment', async () => {
		const port = await listen((req, res) => {
			Sentry.captureException(new TypeError('boom in handler'));
			res.statusCode = 500;
			res.end();
		});

		await call(port, `/tool${query}${hash}`, {
			referer: `https://example.com/from?ref=${REFERRED}${hash}`,
			'x-invoke-query': encodeURIComponent(JSON.stringify({ amount: AMOUNT })),
		});
		await settle();

		const event = items('event')[0];
		expect(event.request.url).toBe(`http://127.0.0.1:${port}/tool`);
		expect(event.request.method).toBe('GET');
		expect(event.request.headers.referer).toBe('https://example.com/from');
		expect(event.exception.values[0].type).toBe('TypeError');
		expect(items('transaction').length).toBeGreaterThan(0);
		expectClean();
	});

	it('the breadcrumbs of outgoing requests before an error', async () => {
		const port = await listen((_req, res) => {
			res.statusCode = 503;
			res.end();
		});

		await Sentry.withIsolationScope(async () => {
			await new Promise<void>((resolve, reject) => {
				get(`http://127.0.0.1:${port}/upstream${query}${hash}`, (res) => {
					res.resume();
					res.on('end', () => resolve());
				}).on('error', reject);
			});
			await (await fetch(`http://127.0.0.1:${port}/fetched${query}${hash}`)).text();
			await new Promise((resolve) => setTimeout(resolve, 50));
			Sentry.captureException(new RangeError('upstream failed'));
		});
		await settle();

		const event = items('event')[0];
		const crumbs = event.breadcrumbs.filter((b: any) => b.category === 'http');
		const urls = crumbs.map((b: any) => b.data.url);
		expect(urls).toContain(`http://127.0.0.1:${port}/upstream`);
		expect(urls).toContain(`http://127.0.0.1:${port}/fetched`);
		const crumb = crumbs.find((b: any) => b.data.url.endsWith('/upstream'));
		expect(crumb.data.status_code).toBe(503);
		expect(crumb.data['http.method']).toBe('GET');
		expect(event.exception.values[0].type).toBe('RangeError');
		expectClean();
	});

	it('an error message, tags, extra and contexts holding addresses', async () => {
		const address = `https://example.com/tool${query}${hash}`;
		Sentry.withScope((scope) => {
			scope.setTag('page.url', address);
			scope.setTag('page', address);
			scope.setExtra('target', address);
			scope.setExtra('note', `opened ${address} twice`);
			scope.setContext('page', { href: address, query: { amount: AMOUNT } });
			scope.setFingerprint(['{{ default }}', address]);
			scope.setTransactionName(`GET /tool${query}${hash}`);
			Sentry.addBreadcrumb({ message: `visit ${address}`, data: { to: `/tool${query}` } });
			Sentry.captureException(new SyntaxError(`could not read ${address}.`));
		});
		Sentry.captureMessage(Sentry.logger.fmt`GET https://example.com/tool?born=${BORN} failed`);
		await settle();

		const events = items('event');
		const error = events.find((e) => !e.logentry);
		const message = events.find((e) => e.logentry);
		expect(error.exception.values[0].type).toBe('SyntaxError');
		expect(error.exception.values[0].value).toBe('could not read https://example.com/tool.');
		expect(error.transaction).toBe('GET /tool');
		expect(error.tags.page).toBe('https://example.com/tool');
		expect(message.logentry.message).toBe('GET https://example.com/tool failed');
		expect(message.exception.values[0].value).toBe('GET https://example.com/tool failed');
		expectClean();
	});

	it('still recognises a repeated error that holds an address', async () => {
		const captured = async (capture: () => void) => {
			// flushed first: nothing is still under way, and all five calls then
			// have the same call stack
			await Sentry.flush(2000);
			envelopes.length = 0;
			for (let i = 0; i < 5; i++) {
				capture();
				await Sentry.flush(2000);
			}
			return items('event').length;
		};
		const error = (text: string) => () => Sentry.captureException(new Error(text));
		const message = (text: string) => () => Sentry.captureMessage(text);

		expect(await captured(error(`GET /tool${query} failed`))).toBe(1);
		expectClean();
		expect(await captured(error('plain error'))).toBe(1);
		expect(await captured(message(`GET /other${query} failed`))).toBe(1);
		expect(await captured(message('plain message'))).toBe(1);
	});

	it('a tracing header from a caller whose transaction name holds an address', async () => {
		const port = await listen((_req, res) => {
			Sentry.captureException(new URIError('bad input'));
			res.end();
		});
		const caller = encodeURIComponent(`GET /tool${query}${hash}`);

		await call(port, '/in', { baggage: `sentry-transaction=${caller},other=${AMOUNT}` });
		await settle();

		expect(items('event')[0].exception.values[0].type).toBe('URIError');
		expectClean();
	});

	it('a transaction with spans, including the envelope headers', async () => {
		const port = await listen((_req, res) => {
			res.statusCode = 201;
			res.end();
		});
		const name = `job https://example.com/tool${query}${hash}`;

		await Sentry.startSpan({ name, op: 'task' }, async () => {
			await (await fetch(`http://127.0.0.1:${port}/fetched${query}${hash}`)).text();
			await call(port, `/called${query}${hash}`);
			Sentry.startSpan(
				{ name: `GET /child${query}`, op: 'http.client', attributes: { 'url.full': `/child${query}${hash}` } },
				() => Sentry.captureException(new EvalError('inside the job')),
			);
		});
		await settle();

		const job = items('transaction').find((t) => t.transaction.startsWith('job '));
		expect(job.transaction).toBe('job https://example.com/tool');
		const wire = JSON.stringify(job);
		expect(wire).toContain('/fetched');
		expect(wire).toContain('/called');
		expect(wire).toContain('/child');
		expect(wire).toContain('GET');
		expect(wire).toContain('201');
		expect(job.spans.length).toBeGreaterThan(0);
		expect(items('event')[0].exception.values[0].type).toBe('EvalError');
		// the trace header carries the transaction name of a custom span
		const headers = (envelopes as any[]).map((envelope) => envelope[0].trace?.transaction);
		expect(headers).toContain('job https://example.com/tool');
		expectClean();
	});
});
