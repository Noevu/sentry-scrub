import { readFileSync } from 'node:fs';
import { describe, it, expect } from 'vitest';
import { createBeforeSend, createBeforeBreadcrumb, cutAddresses, scrubEvent } from '../src/index';
import { maskString, scrubValue, REDACTED, REDACTED_NUM, type ScrubEvent } from '../src/scrub';

const BASE = 'https://example.com/tool';
const ADDRESS = `${BASE}?amount=81234&born=1965-04-01#x`;
const VALUES = ['81234', '1965-04-01'];

const run = (event: ScrubEvent): any => createBeforeSend()(event);

function expectClean(out: unknown) {
	const json = JSON.stringify(out);
	for (const value of VALUES) expect(json).not.toContain(value);
}

describe('known address fields are cut to the end of the string', () => {
	it('request.url', () => {
		expect(run({ request: { url: ADDRESS } }).request.url).toBe(BASE);
		expect(run({ request: { url: `${BASE}?name=a b 81234` } }).request.url).toBe(BASE);
		expect(run({ request: { url: `${BASE}#part 81234` } }).request.url).toBe(BASE);
	});

	it.each([
		'referer',
		'Referer',
		'REFERER',
		'referrer',
		'Location',
		'Content-Location',
		'Origin',
		'X-Original-URL',
		'X-Original-URI',
		'X-Rewrite-URL',
		'X-Forwarded-Uri',
		'X-Forwarded-Path',
		'X-Matched-Path',
		'X-Invoke-Path',
		'Next-Url',
	])('header %s', (name) => {
		const out = run({ request: { headers: { [name]: `${BASE}?a=1 81234 and 1965-04-01` } } });
		expect(out.request.headers[name]).toBe(BASE);
	});

	it('event.transaction and event.culprit', () => {
		const out = run({ transaction: 'GET /tool?amount=81234 born 1965-04-01', culprit: ADDRESS });
		expect(out.transaction).toBe('GET /tool');
		expect(out.culprit).toBe(BASE);
	});

	it.each([
		'url',
		'uri',
		'href',
		'location',
		'target',
		'redirectUrl',
		'http.url',
		'url.full',
		'url.path',
		'http.target',
		'request_path',
		'path',
		'HTTP_REFERER',
		'REQUEST_URI',
		'http.request.header.referer',
		'http.response.header.location',
	])('key %s in extra, contexts, tags, frame vars, breadcrumb data and span data', (key) => {
		const value = () => ({ [key]: `/tool?q=a 81234 1965-04-01` });
		const out = run({
			extra: value(),
			contexts: { custom: value() },
			tags: value(),
			exception: { values: [{ stacktrace: { frames: [{ vars: value() }] } }] },
			breadcrumbs: [{ category: 'http', data: value() }],
			spans: [{ data: value() }],
		});
		expect(out.extra[key]).toBe('/tool');
		expect(out.contexts.custom[key]).toBe('/tool');
		expect(out.tags[key]).toBe('/tool');
		expect(out.exception.values[0].stacktrace.frames[0].vars[key]).toBe('/tool');
		expect(out.breadcrumbs[0].data[key]).toBe('/tool');
		expect(out.spans[0].data[key]).toBe('/tool');
	});

	it('cuts an address value nested deep in frame vars', () => {
		const out = run({
			exception: { values: [{ stacktrace: { frames: [{ vars: { req: { options: [{ url: ADDRESS }] } } }] } }] },
		});
		expect(out.exception.values[0].stacktrace.frames[0].vars.req.options[0].url).toBe(BASE);
	});

	it('does not let a non-string in an address field pass raw', () => {
		const out = run({
			request: { url: { pathname: '/tool', search: '?amount=81234' } },
			transaction: ['/tool?amount=81234'],
			extra: { url: ['a?81234', `${BASE}#1965-04-01`], location: { born: '1965-04-01' } },
		});
		expect(out.request.url).toEqual({ pathname: '/tool', search: REDACTED });
		expect(out.transaction).toEqual(['/tool']);
		expect(out.extra.url).toEqual(['a', BASE]);
		expect(out.extra.location).toEqual({ born: '1965-04-01' });
	});

	it('keeps the positions of an address taken apart and redacts the rest', () => {
		const location = { file: `${BASE}?a b 81234`, line: 3, column: 9, amount: 81234, ok: true, inner: { a: 'b' } };
		const out = run({ extra: { location } });
		expect(out.extra.location).toEqual({
			file: BASE,
			line: 3,
			column: 9,
			amount: REDACTED_NUM,
			ok: REDACTED,
			inner: REDACTED,
		});
	});

	it('keeps the masks and the key rules inside an address taken apart', () => {
		const location = { file: '/u/erika@example.com', search: '?a', name: 'Anna' };
		expect(run({ extra: { location } }).extra.location).toEqual({
			file: '/u/[email]',
			search: REDACTED,
			name: REDACTED,
		});
	});

	it.each([
		'location',
		'Location',
		'LOCATION',
		'origin',
		'target',
		'redirectLocation',
		'redirect_target',
		'x-forwarded-origin',
		'HTTP_ORIGIN',
	])('takes %s as an address key', (key) => {
		expect(run({ extra: { [key]: '/tool?a b 81234' } }).extra[key]).toBe('/tool');
	});

	it.each(['allocation', 'geolocation', 'retarget', 'Allocation'])('does not take %s as an address key', (key) => {
		const value = { status: 500, note: 'n', ok: true };
		expect(run({ extra: { [key]: value } }).extra[key]).toEqual(value);
	});

	it.each([
		['GET /:lang?/blog/:slug?', 'GET /:lang?/blog/:slug?'],
		['GET /users/:id?', 'GET /users/:id?'],
		['GET /:lang?/blog?amount=81234', 'GET /:lang?/blog'],
		['GET /users/:id?amount=81234', 'GET /users/:id'],
		['GET /:lang?#81234', 'GET /:lang'],
		['GET /:lang??', 'GET /:lang'],
		['GET /users/::id?', 'GET /users/::id?'],
		['GET /users/id?/81234', 'GET /users/id'],
		['https://example.com:8080?amount=81234', 'https://example.com:8080'],
	])('keeps an optional route parameter: %s', (name, expected) => {
		const out = run({ transaction: name, culprit: name, request: { url: name } });
		expect([out.transaction, out.culprit, out.request.url]).toEqual([expected, expected, expected]);
	});

	it('cuts a `#` in an address field in every case', () => {
		const out = run({ transaction: 'users/list#show', request: { url: '/tool#81234' } });
		expect(out.transaction).toBe('users/list');
		expect(out.request.url).toBe('/tool');
	});

	it.each([
		['/login/%2Ftool%3Famount%3D81234', '/login/%2Ftool'],
		['/a%2Fb?x=81234%23', '/a%2Fb'],
		['/wiki/why%3F', '/wiki/why%3F'],
		['/tool?/81234', '/tool'],
	])('cuts %s in an address field', (url, expected) => {
		expect(run({ request: { url } }).request.url).toBe(expected);
	});

	it('keeps the other masks on an address field', () => {
		const out = run({ request: { url: 'https://example.com/u/erika@example.com?x=1' } });
		expect(out.request.url).toBe('https://example.com/u/[email]');
	});
});

describe('query fields are replaced as a whole', () => {
	it.each([
		['a string', 'amount=81234&born=1965-04-01'],
		['an object', { amount: '81234', born: '1965-04-01' }],
		['an array of pairs', [['amount', '81234']]],
		['a number', 81234],
	])('request.query_string as %s', (_label, query) => {
		expect(run({ request: { query_string: query } }).request.query_string).toBe(REDACTED);
	});

	it.each([
		'query',
		'querystring',
		'query_string',
		'QUERY_STRING',
		'queryParams',
		'http.query',
		'url.query',
		'http.fragment',
		'url.fragment',
		'search',
		'searchParams',
		'x-invoke-query',
		'x-now-route-matches',
		'http.request.header.x_invoke_query',
		'baggage',
		'http.request.header.baggage',
		'x-forwarded-query',
		'x-nextjs-rewritten-query',
		'next-router-state-tree',
		'urlSearchParams',
		'rawQuery',
		'queryStringParameters',
		'parsedQuery',
		'requestQuery',
		'http.request.query',
		'originalQuery',
	])('key %s', (key) => {
		const out = run({ extra: { [key]: 'born=1965-04-01' }, tags: { [key]: 'born=1965-04-01' } });
		expect(out.extra[key]).toBe(REDACTED);
		expect(out.tags[key]).toBe(REDACTED);
	});

	it.each([
		['hash', '#1965-04-01'],
		['fragment', 'born=1965-04-01'],
		['hash', 'access_token=81234'],
	])('redacts %s when it reads like a fragment (%s)', (key, value) => {
		expect(run({ extra: { [key]: value }, tags: { [key]: value } }).extra[key]).toBe(REDACTED);
		expect(run({ tags: { [key]: value } }).tags[key]).toBe(REDACTED);
	});

	it('leaves a hash that is a plain digest', () => {
		expect(run({ extra: { hash: '9f86d081884c', fragment: 'intro' } }).extra).toEqual({
			hash: '9f86d081884c',
			fragment: 'intro',
		});
	});

	it.each(['url', 'baseURL'])('redacts params next to %s', (key) => {
		const out = run({ extra: { config: { [key]: BASE, params: { born: '1965-04-01' } } } });
		expect(out.extra.config.params).toBe(REDACTED);
	});

	it('keeps params without an address next to them', () => {
		expect(run({ extra: { params: { slug: 'intro' } } }).extra.params).toEqual({ slug: 'intro' });
		expect(run({ extra: { url: BASE, params: {} } }).extra.params).toEqual({});
	});

	it('leaves an empty query tag empty', () => {
		expect(run({ tags: { query: '' } }).tags).toEqual({ query: '' });
	});

	it('covers a query header and a query header on the request', () => {
		const out = run({ request: { headers: { 'X-Invoke-Query': '%7B%22amount%22%3A%2281234%22%7D' } } });
		expect(out.request.headers['X-Invoke-Query']).toBe(REDACTED);
	});

	it.each([['', ''], ['null', null], ['undefined', undefined], ['{}', {}], ['[]', []]])(
		'leaves an empty value (%s) as it is',
		(_label, empty) => {
			const out = run({ request: { query_string: empty }, extra: { query: empty } });
			expect(out.request.query_string).toEqual(empty);
			expect(out.extra.query).toEqual(empty);
		},
	);

	it('does not hit words that only end alike', () => {
		const extra = { research: 'market', jquery: '3.7', 'db.query.text': 'select 1', searching: 'yes' };
		expect(run({ extra: { ...extra } }).extra).toEqual(extra);
	});
});

describe('addresses inside free text', () => {
	it.each([
		['middle of a sentence', `Request to ${ADDRESS} failed with 500`, `Request to ${BASE} failed with 500`],
		['relative address', 'cannot load /tool?amount=81234 today', 'cannot load /tool today'],
		['relative without a slash', 'cannot load tool?amount=81234 today', 'cannot load tool today'],
		['protocol-relative', 'see //example.com/tool?x=1 now', 'see //example.com/tool now'],
		['fragment with a value', 'at /tool#born=1965-04-01 it broke', 'at /tool it broke'],
		['fragment of a full address', `at ${BASE}#born-1965-04-01 it broke`, `at ${BASE} it broke`],
		['hash route with a query', 'at /#/route?born=1965-04-01 now', 'at / now'],
		['raw JSON in the query', 'Failed to parse URL from /api?filter={"amount":"81234"}', 'Failed to parse URL from /api'],
		['raw JSON after a full address', `fetch ${BASE}?filter={"amount":81234} failed`, `fetch ${BASE} failed`],
		['a space in a value', 'from /api?name=Anna Muster&born=1965-04-01', 'from /api'],
		['a space, text behind', `${BASE}?name=Anna Muster&born=1965-04-01 returned 500`, `${BASE} returned 500`],
		['several spaces', '(/a?x=81234 and 1965-04-01&born=x). Then', '(/a). Then'],
		['a list in quotes', "GET /tool?in=['a','81234'] failed", 'GET /tool failed'],
		['a quote and a dot', "GET /tool?q='.81234 failed", 'GET /tool failed'],
		['angle brackets as a value', 'GET /tool?q=<81234> failed', 'GET /tool failed'],
		['a line break in a value', `${BASE}?note=a\n81234&x=1`, BASE],
		['a non-breaking space in a value', `${BASE}?name=a\u00a081234`, BASE],
		['an apostrophe in the path', "open '/o'brien?born=1965-04-01' now", "open '/o'brien' now"],
		['a quote that had closed before', '"a",/p?q=1",81234', '"a",/p'],
		['an apostrophe inside a quoted address', "'/a?name=o'brien-81234' x", "'/a' x"],
		['angle brackets, then a bare address', '</a?x=1>,/b?y=2>,81234', '</a>,/b'],
		['a query without a sign', 'GET /tool?81234 failed', 'GET /tool failed'],
		['escaped JSON inside a value',`{"u":"${BASE}?f={\\"a\\":\\"81234\\"}"}`, `{"u":"${BASE}"}`],
		['JSON encoded twice', `{\\"u\\":\\"${BASE}?a=81234\\",\\"n\\":1}`, `{\\"u\\":\\"${BASE}\\",\\"n\\":1}`],
		['two quoted addresses in one stretch', '["/a?x=81234","/b?y=1965-04-01"]', '["/a","/b"]'],
		['a second address with its own query', '/a?x=81234 to /b?y=2&z=81234 lost', '/a to /b lost'],
		['percent-encoded address', 'to https%3A%2F%2Fexample.com%2Ftool%3Famount%3D81234 failed', 'to https%3A%2F%2Fexample.com%2Ftool failed'],
		['percent-encoded fragment, lower case', 'to %2ftool%23born%3d1965-04-01 failed', 'to %2ftool failed'],
		['percent-encoded', 'GET /tool?born=1965-04-01%20x%26y%3D81234 failed', 'GET /tool failed'],
		['two addresses', 'from /a?x=81234 to /b?y=1965-04-01 lost', 'from /a to /b lost'],
		['in parentheses', `failed (${ADDRESS}) again`, `failed (${BASE}) again`],
		['followed by a full stop', `Failed at ${ADDRESS}.`, `Failed at ${BASE}.`],
		['followed by a comma', `${BASE}?a=81234, then`, `${BASE}, then`],
		['in quotes', `"${ADDRESS}" and '${ADDRESS}' and \`${ADDRESS}\``, `"${BASE}" and '${BASE}' and \`${BASE}\``],
		['in angle brackets', `<${ADDRESS}>; rel=next`, `<${BASE}>; rel=next`],
		['inside JSON', `{"u":"${BASE}?a=81234","n":"y"}`, `{"u":"${BASE}","n":"y"}`],
		['a quote inside the query', "GET /tool?name=O'1965-04-01 failed", 'GET /tool failed'],
		['across lines', `a\n${ADDRESS}\nb`, `a\n${BASE}\nb`],
	])('%s', (_label, text, expected) => {
		expect(maskString(text)).toBe(expected);
		expect(cutAddresses(text)).toBe(expected);
	});

	it.each([
		'see docs#12',
		'really?',
		'issue #123',
		'a ? b : c',
		'C#/F# developers',
		'cannot read obj?.name',
		'colour #fff',
		'a = ? and b = ?',
		'path/to/file.js:1:2',
		'users/list#show',
		'Issue org/repo#123 open',
		'plugin/foo#bar failed',
		'escaped %3F without an address',
	])('leaves %s untouched', (text) => {
		expect(maskString(text)).toBe(text);
	});

	it.each([
		['/a?token=se cret', '/a'],
		['/a?password=my secret pass&x=1', '/a'],
		['/a?x=1&password="s3":"cret"', '/a'],
		['https://example.com/a?token=ab","cd', 'https://example.com/a'],
		['token=se cret', 'token=[stripped]'],
	])('masks a secret before cutting: %s', (text, expected) => {
		expect(maskString(text)).toBe(expected);
	});

	it('applies the `#` rule to fingerprints and tags', () => {
		const names = ['users/list#show', 'org/repo#123'];
		const out = run({ fingerprint: [...names], tags: { a: names[0], b: names[1] } });
		expect(out.fingerprint).toEqual(names);
		expect(out.tags).toEqual({ a: names[0], b: names[1] });
	});

	it('applies to exception, message, logentry, breadcrumb message, span description and extra', () => {
		const text = `failed: ${ADDRESS} (500)`;
		const out = run({
			exception: { values: [{ type: text, value: text }] },
			message: text,
			logentry: { message: text, params: [ADDRESS] },
			breadcrumbs: [{ category: 'http', message: text }],
			spans: [{ description: text, data: { note: text } }],
			extra: { note: text },
			contexts: { custom: { note: text } },
		});
		const expected = `failed: ${BASE} (500)`;
		expect(out.exception.values[0].type).toBe(expected);
		expect(out.exception.values[0].value).toBe(expected);
		expect(out.message).toBe(expected);
		expect(out.logentry.message).toBe(expected);
		expect(out.breadcrumbs[0].message).toBe(expected);
		expect(out.spans[0].description).toBe(expected);
		expect(out.spans[0].data.note).toBe(expected);
		expect(out.extra.note).toBe(expected);
		expect(out.contexts.custom.note).toBe(expected);
		expectClean(out);
	});

	it('drops logentry params that fill the query of a template', () => {
		const out = run({ logentry: { message: 'GET /tool?born=%s failed', params: ['1965-04-01'] } });
		expect(out.logentry.message).toBe('GET /tool failed');
		expect(out.logentry.params).toBe(REDACTED);
	});

	it('drops logentry params when the query is a parameter of its own', () => {
		const out = run({ logentry: { message: '%s?%s', params: [BASE, 'born=1965-04-01'] } });
		expect(out.logentry.params).toBe(REDACTED);
	});

	it('keeps logentry params of a template without a query, under the usual rules', () => {
		const out = run({ logentry: { message: 'failed for %s, %s', params: ['erika@example.com', 81234] } });
		expect(out.logentry.params).toEqual(['[email]', REDACTED_NUM]);
	});

	it('treats a string object, as a parameterised message is one, like a string', () => {
		const message = Object.assign(new String(`GET ${ADDRESS} failed`), {
			__sentry_template_string__: 'GET %s failed',
			__sentry_template_values__: [ADDRESS],
		});
		const out = run({ exception: { values: [{ value: message }] }, message, extra: { note: message } });
		const expected = `GET ${BASE} failed`;
		expect(out.exception.values[0].value).toBe(expected);
		expect(out.message).toBe(expected);
		expect(out.extra.note).toBe(expected);
	});

	it('cuts an address used as an object key', () => {
		const out = scrubValue({ [ADDRESS]: 'hit' }, 'extra') as Record<string, unknown>;
		expect(Object.keys(out)).toEqual([BASE]);
	});

	it('breadcrumb of an outgoing http request', () => {
		const crumb = createBeforeBreadcrumb()({
			category: 'http',
			data: {
				url: BASE,
				status_code: 500,
				'http.method': 'GET',
				'http.query': '?amount=81234&born=1965-04-01',
				'http.fragment': '#x',
			},
		})!;
		expect(crumb.data).toEqual({
			url: BASE,
			status_code: 500,
			'http.method': 'GET',
			'http.query': REDACTED,
			'http.fragment': REDACTED,
		});
		// the SDK runs the crumb through beforeSend once more
		expect(run({ breadcrumbs: [crumb] }).breadcrumbs[0].data).toEqual(crumb.data);
	});
});

describe('further event fields', () => {
	it('tags: strings are scrubbed, numbers and booleans stay', () => {
		const out = run({ tags: { page: ADDRESS, shard: 7, beta: true, email: 'erika@example.com', search: 81234 } });
		expect(out.tags).toEqual({ page: BASE, shard: 7, beta: true, email: '[email]', search: 81234 });
	});

	it('tags: a key that is sensitive elsewhere does not redact them', () => {
		const tags = { token: 'no-token', name: 'nightly-job', session: 'new', zip: 'yes', target: 'web' };
		expect(run({ tags: { ...tags } }).tags).toEqual(tags);
	});

	it('tags: an address in a key is cut', () => {
		expect(run({ tags: { [ADDRESS]: 'a' } }).tags).toEqual({ [BASE]: 'a' });
		expect(run({ tags: [[ADDRESS, 'a']] }).tags).toEqual([[BASE, 'a']]);
	});

	it('does not let tags or headers of an unknown shape pass', () => {
		expect(run({ tags: ADDRESS }).tags).toBe(REDACTED);
		expect(run({ tags: [ADDRESS] }).tags).toEqual([REDACTED]);
		expect(run({ request: { headers: ADDRESS } }).request.headers).toBe(REDACTED);
		expect(run({ request: { headers: [['x-invoke-query', '%7B81234']] } }).request.headers).toBe(REDACTED);
	});

	it('tags: an object is scrubbed, an address tag keeps the format masks', () => {
		const out = run({ tags: { request: { url: ADDRESS }, url: 'https://example.com/u/erika@example.com' } });
		expect(out.tags).toEqual({ request: { url: BASE }, url: 'https://example.com/u/[email]' });
	});

	it('redacts headers that hold credentials', () => {
		const out = run({ request: { headers: { 'Proxy-Authorization': 'Basic zq', 'X-API-Key': 'zq' } } });
		expect(out.request.headers).toEqual({ 'Proxy-Authorization': REDACTED, 'X-API-Key': REDACTED });
	});

	it.each(['request', 'exception', 'threads', 'debug_meta', 'logentry', 'breadcrumbs', 'spans', 'fingerprint'])(
		'does not let %s of an unknown shape pass',
		(name) => {
			expect(run({ [name]: ADDRESS })[name]).toBe(REDACTED);
		},
	);

	it('does not let source lines of an unknown shape pass', () => {
		const frames = [{ context_line: { a: ADDRESS }, pre_context: [[ADDRESS]] }];
		const out = run({ exception: { values: [{ stacktrace: { frames } }] } });
		expect(out.exception.values[0].stacktrace.frames[0]).toEqual({
			context_line: REDACTED,
			pre_context: [REDACTED],
		});
	});

	it('keeps the event when a logentry parameter cannot become text', () => {
		const bare = Object.assign(Object.create(null), { url: ADDRESS });
		expect(run({ logentry: { message: 'got %s', params: [bare] } }).logentry.params).toEqual([{ url: BASE }]);
		expect(run({ logentry: { message: 'GET /tool?born=%s', params: [bare] } }).logentry.params).toBe(REDACTED);
	});

	it('logentry parameters without a template', () => {
		expect(run({ logentry: { params: { url: ADDRESS } } }).logentry.params).toEqual({ url: BASE });
	});

	it('a user of an unknown shape', () => {
		expect(run({ user: 'erika@example.com' }).user).toStrictEqual({});
	});

	it('leaves null as null', () => {
		const event = () => ({
			message: null,
			logentry: null,
			transaction: null,
			culprit: null,
			tags: null,
			fingerprint: [null],
			spans: null,
			threads: null,
			debug_meta: null,
			user: null,
			extra: null,
			contexts: null,
			breadcrumbs: [null],
			sdkProcessingMetadata: null,
			request: { headers: null, data: null, url: null },
			exception: {
				values: [
					null,
					{ value: null, mechanism: null, stacktrace: null },
					{
						stacktrace: {
							frames: [
								null,
								{ filename: null, vars: null, context_line: null, pre_context: [null], post_context: null },
							],
						},
					},
				],
			},
		});
		expect(run(event())).toStrictEqual(event());
	});

	it('leaves null in place of a whole part, and as a tag value', () => {
		const event = () => ({ request: null, exception: null, breadcrumbs: null, tags: { name: null, token: null } });
		expect(run(event())).toStrictEqual(event());
	});

	it.each(['/desk#zq-frag', '/desk#/person/zq-frag'])('cuts the addresses of a navigation breadcrumb: %s', (address) => {
		const crumb = () => ({ category: 'navigation', data: { from: address, to: address } });
		const cut = { from: '/desk', to: '/desk' };

		const given = crumb();
		expect((createBeforeBreadcrumb()(given) as any).data).toEqual(cut);
		expect(given).toEqual(crumb());

		const inEvent = crumb();
		expect(run({ breadcrumbs: [inEvent] }).breadcrumbs[0].data).toEqual(cut);
		expect(inEvent).toEqual(crumb());
	});

	it('treats only navigation breadcrumbs with data that way', () => {
		expect(createBeforeBreadcrumb()({ category: 'navigation' })).toEqual({ category: 'navigation' });
		const other = { category: 'ui.click', data: { from: 'org/repo#123' } };
		expect(createBeforeBreadcrumb()(other)).toEqual(other);
	});

	it('uses no lookbehind, which older browsers reject when they load the file', () => {
		const source = readFileSync(new URL('../src/scrub.ts', import.meta.url), 'utf8');
		expect(source.match(/\(\?<[=!].*/g)).toBeNull();
	});

	it('span links', () => {
		const link = { trace_id: 'a'.repeat(32), span_id: 'b'.repeat(16), attributes: { url: ADDRESS } };
		const out = run({ spans: [{ links: [link] }] });
		expect(out.spans[0].links).toEqual([{ ...link, attributes: { url: BASE } }]);
	});

	it('debug file of a debug image', () => {
		const out = run({ debug_meta: { images: [{ type: 'wasm', code_file: 'a.wasm', debug_file: ADDRESS }] } });
		expect(out.debug_meta.images[0].debug_file).toBe(BASE);
	});

	it('does not let a file name of an unknown shape pass', () => {
		const out = run({
			exception: { values: [{ stacktrace: { frames: [{ filename: [ADDRESS] }] } }] },
			debug_meta: { images: [{ code_file: { href: ADDRESS } }] },
		});
		expect(out.exception.values[0].stacktrace.frames[0].filename).toBe(REDACTED);
		expect(out.debug_meta.images[0].code_file).toBe(REDACTED);
	});

	it('breadcrumb data that is not an object', () => {
		expect(run({ breadcrumbs: [{ data: ADDRESS }] }).breadcrumbs[0].data).toBe(BASE);
	});

	it('the formatted text of a logentry', () => {
		expect(run({ logentry: { formatted: `GET ${ADDRESS}` } }).logentry.formatted).toBe(`GET ${BASE}`);
	});

	it('fingerprint numbers stay', () => {
		expect(run({ fingerprint: ['form', 404] }).fingerprint).toEqual(['form', 404]);
	});

	it('scrubEvent scrubs the very event handed in, for callers who ignore the result', () => {
		const values = [{ value: ADDRESS }];
		const event = { message: ADDRESS, exception: { values } };

		expect(scrubEvent(event)).toBe(event);

		expect(event.message).toBe(BASE);
		expect(event.exception.values[0]?.value).toBe(BASE);
		expect(values[0]?.value).toBe(ADDRESS);
	});

	it('changes no object it was given', () => {
		const frozen = <T>(value: T): T => {
			if (value && typeof value === 'object') Object.values(value).forEach(frozen);
			return Object.freeze(value);
		};
		const event = frozen({
			message: ADDRESS,
			transaction: ADDRESS,
			fingerprint: [ADDRESS],
			tags: { page: ADDRESS },
			extra: { url: ADDRESS },
			request: { url: ADDRESS, data: { url: ADDRESS }, headers: { referer: ADDRESS } },
			exception: {
				values: [
					{
						value: ADDRESS,
						mechanism: { type: 'generic', data: { url: ADDRESS } },
						stacktrace: { frames: [{ filename: ADDRESS, context_line: 'a', vars: { url: ADDRESS } }] },
					},
				],
			},
			threads: { values: [{ stacktrace: { frames: [{ filename: ADDRESS }] } }] },
			debug_meta: { images: [{ code_file: ADDRESS }] },
			logentry: { message: ADDRESS, params: [ADDRESS] },
			breadcrumbs: [{ message: ADDRESS, data: { url: ADDRESS } }],
			spans: [{ description: ADDRESS }],
			user: { id: 'u', email: 'erika@example.com' },
		});
		const before = JSON.stringify(event);

		const out = createBeforeSend()(event as ScrubEvent);

		expect(out).not.toBeNull();
		expect(out).not.toBe(event);
		expect(JSON.stringify(event)).toBe(before);
	});

	it('tags as an array of pairs', () => {
		const out = run({ tags: [['url', `${BASE}?a=b 81234`], ['query', 'a=81234'], ['shard', 7]] });
		expect(out.tags).toEqual([['url', BASE], ['query', REDACTED], ['shard', 7]]);
	});

	it('spans: description and data only, ids and timestamps unchanged', () => {
		const ids = {
			span_id: 'a1b2c3d4e5f60718',
			parent_span_id: '1122334455667788',
			trace_id: '0123456789abcdef0123456789abcdef',
			start_timestamp: 1766570000.123,
			timestamp: 1766570001.456,
			op: 'http.client',
		};
		const out = run({
			spans: [{ ...ids, description: `GET ${ADDRESS}`, data: { 'url.full': ADDRESS, 'http.response.status_code': 503 } }],
		});
		expect(out.spans[0]).toEqual({
			...ids,
			description: `GET ${BASE}`,
			data: { 'url.full': BASE, 'http.response.status_code': 503 },
		});
	});

	it('keeps the status code of an http span', () => {
		const out = run({ contexts: { trace: { data: { 'http.status_code': 500, 'http.response.status_code': 500 } } } });
		expect(out.contexts.trace.data).toEqual({ 'http.status_code': 500, 'http.response.status_code': 500 });
	});

	it('leaves ids, release, environment and server name unchanged', () => {
		const ids = {
			event_id: '0123456789abcdef0123456789abcdef',
			release: 'app@1.2.3',
			environment: 'production',
			server_name: 'web-1',
		};
		const trace = { trace_id: '0123456789abcdef0123456789abcdef', span_id: 'a1b2c3d4e5f60718' };
		const out = run({ ...ids, contexts: { trace: { ...trace } } });
		expect(out).toMatchObject(ids);
		expect(out.contexts.trace).toEqual(trace);
	});

	it('fingerprint strings', () => {
		const out = run({ fingerprint: ['{{ default }}', ADDRESS] });
		expect(out.fingerprint).toEqual(['{{ default }}', BASE]);
	});

	it('request.env', () => {
		const out = run({ request: { env: { QUERY_STRING: 'amount=81234', HTTP_REFERER: ADDRESS, REQUEST_URI: ADDRESS } } });
		expect(out.request.env).toEqual({ QUERY_STRING: REDACTED, HTTP_REFERER: BASE, REQUEST_URI: BASE });
	});

	it('mechanism data', () => {
		const out = run({ exception: { values: [{ mechanism: { type: 'generic', data: { url: ADDRESS } } }] } });
		expect(out.exception.values[0].mechanism.data.url).toBe(BASE);
	});

	it('thread frames', () => {
		const out = run({
			threads: { values: [{ stacktrace: { frames: [{ filename: ADDRESS, vars: { url: ADDRESS } }] } }] },
		});
		expect(out.threads.values[0].stacktrace.frames[0]).toEqual({ filename: BASE, vars: { url: BASE } });
	});

	it('frame file names and debug images are cut the same way', () => {
		const file = 'https://example.com/assets/app.js?v=81234#1965-04-01';
		const cut = 'https://example.com/assets/app.js';
		const out = run({
			exception: { values: [{ stacktrace: { frames: [{ filename: file, abs_path: file, module: 'app.js?v=81234' }] } }] },
			debug_meta: { images: [{ type: 'sourcemap', debug_id: 'abc', code_file: file }] },
		});
		expect(out.exception.values[0].stacktrace.frames[0]).toEqual({ filename: cut, abs_path: cut, module: 'app.js' });
		expect(out.debug_meta.images[0]).toEqual({ type: 'sourcemap', debug_id: 'abc', code_file: cut });
	});

	it('source context lines are code: masked, not cut', () => {
		const line = "const u = a?.b ?? '/tool?x=1#y'; // erika@example.com";
		const out = run({
			exception: {
				values: [{ stacktrace: { frames: [{ context_line: line, pre_context: [line], post_context: [line] }] } }],
			},
		});
		const frame = out.exception.values[0].stacktrace.frames[0];
		const masked = line.replace('erika@example.com', '[email]');
		expect(frame).toEqual({ context_line: masked, pre_context: [masked], post_context: [masked] });
	});

	it('transaction name in the trace header data, without touching the shared object', () => {
		const dsc = Object.freeze({ trace_id: 'abc', transaction: `job ${ADDRESS}`, release: 'app@1.2.3' });
		const out = run({ sdkProcessingMetadata: { dynamicSamplingContext: dsc } });
		expect(out.sdkProcessingMetadata.dynamicSamplingContext).toEqual({
			trace_id: 'abc',
			transaction: `job ${BASE}`,
			release: 'app@1.2.3',
		});
		expect(dsc.transaction).toBe(`job ${ADDRESS}`);
	});

	it('drops the event when a new field throws', () => {
		const tags = Object.defineProperty({}, 'boom', {
			enumerable: true,
			get() {
				throw new Error('explode');
			},
		});
		expect(createBeforeSend()({ tags })).toBeNull();
	});
});

describe('address cutting stays linear on long input', () => {
	const SIZE = 200_000;
	const LIMIT_MS = 900;
	const fill = (unit: string) => unit.repeat(Math.ceil(SIZE / unit.length)).slice(0, SIZE);

	it.each([
		['slashes', fill('/')],
		['question marks', fill('?')],
		['hashes', fill('#')],
		['letters', fill('a')],
		['equals signs', fill('=')],
		['mixed', fill('/?#a=')],
		['mixed without a slash', fill('a?#')],
		['short runs', fill('/?a= ')],
		['quotes between letters', fill("a'")],
		['quotes only', fill("'")],
		['quote and punctuation', fill("'.")],
		['punctuation after a query, then a letter', `/a?${fill(').')}b`],
		['punctuation at the end of a query', `/a?${fill(')')}`],
		['one query as long as the input', `/a?${fill('x=1&')}`],
		['pairs behind spaces', `/a?${fill('x&a= ')}`],
		['many addresses with spaces', fill('/a?b &a= ')],
		['ampersands without a sign', fill('&a ')],
		['one long pair name', `/a?x &${fill('a')}`],
		['quoted addresses in one stretch', fill('"/a?",')],
		['opened quotes that never close', fill('"/a?')],
		['quotes before every mark', fill('"?"a')],
		['question marks without a slash', fill('a?"')],
		['escaped quotes', fill('\\"/a?\\"')],
		['encoded marks', fill('%2F%3F%23')],
		['encoded marks without a slash', fill('%3F')],
		['route parameters', fill(':a?/')],
		['letters before a route parameter', `:${fill('a')}?`],
		['letters before a question mark', `${fill('a')}?/`],
	])('%s', (_label, input) => {
		const start = performance.now();
		cutAddresses(input);
		maskString(input);
		const out = createBeforeSend()({ request: { url: input }, transaction: input });
		expect(performance.now() - start).toBeLessThan(4 * LIMIT_MS);
		expect(out).not.toBeNull();
	});

	it('does not take a long input without a query apart', () => {
		const input = 'a '.repeat(4_000_000);
		const start = performance.now();
		expect(cutAddresses(input)).toBe(input);
		expect(performance.now() - start).toBeLessThan(LIMIT_MS / 2);
	});

	it('stays fast on a very long key', () => {
		const start = performance.now();
		const key = fill('aB');
		scrubValue({ [key]: 'x', [`${key}location`]: 'y' }, 'extra');
		expect(performance.now() - start).toBeLessThan(LIMIT_MS);
	});

	it('takes several million characters with quotes inside one address', () => {
		const input = `/a?${"b'".repeat(2_500_000)}`;
		// no quote opened the address, so it runs to the end
		expect(cutAddresses(input)).toBe('/a');
		// opened by a quote, it ends at the last one
		expect(cutAddresses(`'${input} x`)).toBe("'/a' x");
	});
});
