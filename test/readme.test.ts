// The real SDK with exactly the options the README shows, plus a transport that
// only collects. It runs in its own file: the SDK keeps one set of options.
import { createServer, request } from 'node:http';
import type { AddressInfo } from 'node:net';
import { describe, it, expect } from 'vitest';
import * as Sentry from '@sentry/node';
import { createBeforeSend, createBeforeBreadcrumb, normalizeGlitchtipDsn } from '../src/index';

const AMOUNT = ['zq', 'amount', 'qz'].join('-');

describe('the README options', () => {
	it('send no transaction, even when the caller sends a sampled trace header', async () => {
		const envelopes: any[] = [];
		Sentry.init({
			dsn: normalizeGlitchtipDsn('https://public@sentry.invalid/1'),
			sendDefaultPii: false,
			beforeSend: createBeforeSend() as any,
			beforeSendTransaction: () => null,
			beforeBreadcrumb: createBeforeBreadcrumb() as any,
			transport: () => ({
				send: (envelope) => {
					envelopes.push(envelope);
					return Promise.resolve({});
				},
				flush: () => Promise.resolve(true),
			}),
		});

		const server = createServer((_req, res) => {
			Sentry.captureException(new TypeError('boom'));
			res.end();
		});
		await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
		const { port } = server.address() as AddressInfo;
		await new Promise<void>((resolve, reject) => {
			const headers = { 'sentry-trace': '0123456789abcdef0123456789abcdef-0123456789abcdef-1' };
			const req = request({ host: '127.0.0.1', port, path: `/tool?amount=${AMOUNT}`, headers }, (res) => {
				res.resume();
				res.on('end', () => resolve());
			});
			req.on('error', reject);
			req.end();
		});
		await new Promise((resolve) => setTimeout(resolve, 100));
		await Sentry.close(2000);
		server.close();

		const types = envelopes.flatMap((envelope) => envelope[1].map((item: any) => item[0].type));
		expect(types).toContain('event');
		expect(types).not.toContain('transaction');
		expect(types).not.toContain('span');
		expect(JSON.stringify(envelopes)).not.toContain(AMOUNT);
	});
});
