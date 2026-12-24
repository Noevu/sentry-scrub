// @noevu/sentry-scrub — PII scrubber for Sentry/GlitchTip events (server-side only).
//
// Scrubs EVERY channel an event carries PII in, not just request data:
//   1. request data / cookies / Authorization headers / query string
//   2. console breadcrumbs (dropped) + breadcrumb data
//   3. stack-frame locals (`exception.values[].stacktrace.frames[].vars`)
//      and `extra` / `contexts`
//   4. numeric values by a key-path allowlist — salary is NOT regex-detectable
//      (a bare 4-5 digit int looks like any number), so numbers are DROPPED
//      unless their key is known-safe; this catches salary under an unexpected
//      key (e.g. `reductionSteps[0]`). Format-detectable fields (email / IBAN /
//      AHV) are masked on top.
//   5. query and fragment of addresses, wherever they appear
//
// Fail-closed wrapping lives in index.ts: any throw here → the event is dropped,
// never sent raw.

export const REDACTED = '[redacted]';
export const REDACTED_NUM = '[redacted:num]';

// Structural Sentry shapes — typed locally so the package has ZERO runtime
// dependency on a specific @sentry/* version (the event shape is stable across
// @sentry/node and @sentry/nextjs, both built on @sentry/core).
export interface ScrubFrame {
	vars?: Record<string, unknown>;
	context_line?: unknown;
	pre_context?: unknown;
	post_context?: unknown;
	[k: string]: unknown;
}
export interface ScrubException {
	type?: unknown;
	value?: unknown;
	stacktrace?: { frames?: ScrubFrame[] };
	[k: string]: unknown;
}
export interface ScrubBreadcrumb {
	category?: string;
	message?: unknown;
	data?: Record<string, unknown>;
	[k: string]: unknown;
}
export interface ScrubEvent {
	request?: Record<string, unknown>;
	exception?: { values?: ScrubException[] };
	extra?: Record<string, unknown>;
	contexts?: Record<string, unknown>;
	breadcrumbs?: ScrubBreadcrumb[];
	user?: Record<string, unknown>;
	message?: unknown;
	logentry?: unknown;
	transaction?: unknown;
	culprit?: unknown;
	tags?: unknown;
	fingerprint?: unknown;
	spans?: unknown;
	threads?: unknown;
	debug_meta?: unknown;
	sdkProcessingMetadata?: unknown;
	[k: string]: unknown;
}

// Keys whose VALUE is always PII or a secret → redact entirely (string OR number).
// `raw`/`body`/`payload` cover the stringified POST body in frame locals, where a
// JSON blob like `{"salary":50000}` is not key-path-analysable and salary inside
// it is not regex-detectable — so the whole blob is dropped.
const DENY_KEY_RE =
	/^(?:e?mail|phone|tel|telefon|mobile|handy|name|vorname|nachname|firstname|lastname|fullname|displayname|password|passwort|pwd|secret|token|authorization|auth|cookie|session|sessionid|apikey|dsn|salary|salaer|salär|saläre|brutto|bruttolohn|nettolohn|lohn|gehalt|einkommen|income|wage|iban|ahv|ahvnr|svnr|geburtsdatum|geburtstag|birthdate|birthday|dob|address|adresse|strasse|street|plz|zip|postalcode|ssn|consent|raw|body|rawbody|requestbody|payload)$/i;

// Keys under which a NUMBER is debug data worth keeping. Everything else numeric
// is dropped. Deliberately tight: keeps HTTP status + timings + positions (the
// data that makes an error debuggable) and nothing domain-specific that could
// carry salary/age. Reviewed when a new numeric debug field is added.
const SAFE_NUM_KEYS = new Set<string>([
	'status', 'statuscode', 'httpstatus', 'httpstatuscode', 'httpresponsestatuscode', 'code', 'statusgroup',
	'line', 'lineno', 'colno', 'column', 'col',
	'count', 'length', 'size', 'index', 'idx', 'offset', 'limit', 'page', 'pages', 'total',
	'durationms', 'duration', 'dauer', 'ms', 'elapsed', 'elapsedms', 'latency',
	'timeout', 'timeoutms', 'ttl', 'maxage',
	'retries', 'retry', 'attempt', 'attempts',
	'port', 'pid', 'version',
]);

// Format-detectable PII inside free strings.
// Bounded lengths: otherwise a long run without `@` is read again from every position.
const EMAIL_RE = /[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,255}\.[A-Za-z]{2,63}/g;
const AHV_RE = /\b756[.\s]?\d{4}[.\s]?\d{4}[.\s]?\d{2}\b/g;
const IBAN_RE = /\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]){10,30}\b/g;
// Secret query params (incl. the CMS live-preview `?token=` param). The leading
// `(?:[?&]|^)` is load-bearing: Sentry/GlitchTip delivers `request.query_string`
// WITHOUT a leading `?`, so the first param (e.g. `token=…`) sits at start-of-
// string — `[?&]` alone would miss it and leak the secret. `^` only matches once
// (no `m` flag); subsequent params are caught by the `[?&]` alternative.
const SECRET_QS_RE =
	/(^|[?&])(token|secret|password|pwd|apikey|api_key|auth|dsn|sig|signature|preview)=[^&#]*/gi;

// Keys of fields that hold an address: matched against the normalised name (lower
// case, letters and digits only) ...
const ADDRESS_KEY_RE = /(?:url|uri|href|referer|referrer|urlfull|(?:url|request|invoke|matched|forwarded)path)$|^path$/;
// ... and these three only as a word of their own: `allocation` is no address.
const ADDRESS_WORD_RE = /(?:^|[^a-z])(?:location|origin|target)$/;
// A query field holds what stood behind `?` or `#`, so nothing of it can stay.
// The headers `baggage` (caller's transaction name) and `next-router-state-tree`
// (search params) hold such values percent-encoded, where no `?` can be seen.
const QUERY_KEY_RE =
	/^(?:query|queryparams|search|searchparams|urlsearchparams|httpquery|urlquery|httpfragment|urlfragment)$|(?:querystring(?:parameters)?|(?:invoke|forwarded|rewritten|original|request|raw|parsed)query|routematches|routerstatetree|baggage)$/;
const FRAGMENT_KEY_RE = /^(?:hash|fragment)$/;
const SECRET_HEADERS = new Set(['authorization', 'cookie', 'proxy-authorization', 'x-api-key']);

// ASCII white space only: a non-breaking space can sit inside a value.
const SPACE_RE = /([ \t\n\r\f\v]+)/;
// What can open an address (a quote, `<`) or start what has to go.
const MARK_RE = /["'`<]|[?#]|%3f|%23/gi;
// What can follow a quote or `>` that closes an address.
const AFTER_CLOSING = ')]}>.,;:!<"\'`\\';
const LETTER_RE = /[A-Za-z0-9]/;
const PAIR_RE = /&[^&=?]+=/;
const TRAILING_PUNCTUATION = ').,;:!';
// In an address field: `?` of an optional route parameter (`/:lang?/`) is no query.
// The first group takes such a parameter whole, so that its `?` is passed over.
const FIELD_MARK_RE = /(:\w+\?(?=\/|$))|[?#]/g;

const MAX_DEPTH = 8;

// GlitchTip issues ProjectKey public keys as DASHED UUIDs (`00000000-0000-…`),
// but the Sentry SDK DSN parser matches the public key with `(\w+)` — `\w`
// excludes `-`, so a dashed key yields "Invalid Sentry Dsn" and the transport is
// DISABLED (zero events sent, silently). GlitchTip accepts the de-dashed 32-hex
// form on ingest (same 128-bit value), so strip dashes from the public-key
// segment only — host/path/secret untouched. Returns the input unchanged if it
// is not a parseable DSN. Idempotent. Apply to every GlitchTip DSN before init.
export function normalizeGlitchtipDsn(dsn: string | undefined): string | undefined {
	if (!dsn) return dsn;
	const m = /^(\w+:\/\/)([^:@/]+)(:[^@/]*)?(@.+)$/.exec(dsn);
	if (!m) return dsn;
	const [, proto, key, secret = '', rest] = m;
	return `${proto}${(key as string).replace(/-/g, '')}${secret}${rest}`;
}

function punctuationAtEnd(word: string, min: number): string {
	// a loop, not a pattern anchored at the end, which would be quadratic
	let end = word.length;
	while (end > min && TRAILING_PUNCTUATION.includes(word.charAt(end - 1))) end--;
	return word.slice(end);
}

// Where the quote or `<` at `opener` closes again, or -1.
function closingAt(word: string, opener: number, from: number): number {
	const closer = word[opener] === '<' ? '>' : word.charAt(opener);
	// inside encoded JSON both are written with a backslash
	const escaped = word[opener - 1] === '\\';
	for (let i = word.indexOf(closer, from); i >= 0; i = word.indexOf(closer, i + 1)) {
		if ((word[i - 1] === '\\') !== escaped) continue;
		// the empty string after the last character passes, too
		if (AFTER_CLOSING.includes(word.charAt(i + 1))) return escaped ? i - 1 : i;
	}
	return -1;
}

// Cuts the addresses in one stretch without white space. A `?` counts as part of
// an address when a `/` stands before it or a `=` behind it, a `#` when the
// stretch has `://` or a `=` behind it. `open` tells that the last address ran to
// the end of the stretch.
function cutWord(word: string): { text: string; open: boolean } {
	const scheme = word.includes('://');
	const encoded = /%2f/i.test(word);
	const lastEquals = word.lastIndexOf('=');
	const slash = word.indexOf('/');
	let text = '';
	let start = 0;
	let opener = -1;
	for (const { 0: mark, index } of word.matchAll(MARK_RE)) {
		if (index < start) continue;
		if (mark === '"' || mark === "'" || mark === '`' || mark === '<') {
			// inside a word it is an apostrophe and opens nothing; at the end of one it closes
			if (!LETTER_RE.test(word.charAt(index - 1))) opener = index;
			else if (!LETTER_RE.test(word.charAt(index + 1))) opener = -1;
			continue;
		}
		const cuts =
			mark.length > 1
				? encoded
				: lastEquals > index || (mark === '#' ? scheme : slash >= 0 && slash < index);
		if (!cuts) continue;
		// only an address that was opened by a quote or `<` can end inside the stretch
		const end = opener >= start ? closingAt(word, opener, index) : -1;
		if (end < 0) {
			return { text: text + word.slice(start, index) + punctuationAtEnd(word, index + mark.length), open: true };
		}
		text += word.slice(start, index);
		start = end;
	}
	return { text: text + word.slice(start), open: false };
}

// `…&name=…` without an address of its own
function holdsPairs(word: string): boolean {
	const query = word.indexOf('?');
	return PAIR_RE.test(query < 0 ? word : word.slice(0, query));
}

// Removes query and fragment of addresses inside free text.
export function cutAddresses(s: string): string {
	// splitting a long text into words costs far more than looking for a mark
	if (!/[?#]|%3f|%23/i.test(s)) return s;
	const parts = s.split(SPACE_RE);
	let lastPairs = -1;
	parts.forEach((part, i) => {
		if (holdsPairs(part)) lastPairs = i;
	});
	let text = '';
	for (let i = 0; i < parts.length; i++) {
		const word = cutWord(parts[i] as string);
		text += word.text;
		// a value with unencoded spaces reaches at least to the last `&name=`
		if (word.open && lastPairs > i) {
			text += punctuationAtEnd(parts[lastPairs] as string, 0);
			i = lastPairs;
		}
	}
	return text;
}

function maskSecrets(s: string): string {
	return s.replace(SECRET_QS_RE, '$1$2=[stripped]');
}

function maskFormats(s: string): string {
	return s.replace(EMAIL_RE, '[email]').replace(AHV_RE, '[ahv]').replace(IBAN_RE, '[iban]');
}

// For code and for address fields: the masks without the free-text cut.
function maskPatterns(s: string): string {
	return maskFormats(maskSecrets(s));
}

export function maskString(s: string): string {
	// secrets first: a secret with a space would otherwise lose its `?` and stay
	return maskFormats(cutAddresses(maskSecrets(s)));
}

function fieldMarkAt(s: string): number {
	for (const match of s.matchAll(FIELD_MARK_RE)) {
		if (!match[1]) return match.index;
	}
	return -1;
}

function cutToEnd(s: string): string {
	let at = fieldMarkAt(s);
	if (/%2f/i.test(s)) {
		const encodedAt = s.search(/%3f|%23/i);
		if (encodedAt >= 0 && (at < 0 || encodedAt < at)) at = encodedAt;
	}
	return at < 0 ? s : s.slice(0, at);
}

function isEmpty(value: unknown): boolean {
	if (value === null || value === undefined || value === '') return true;
	return typeof value === 'object' && Object.keys(value).length === 0;
}

function normKey(key: string | number): string {
	return String(key).toLowerCase().replace(/[^a-z0-9]/g, '');
}

function isAddressKey(key: string | number): boolean {
	// camel case counts as separate words
	const words = String(key).replace(/([a-z0-9])([A-Z])/g, '$1 $2').toLowerCase();
	return ADDRESS_KEY_RE.test(normKey(key)) || ADDRESS_WORD_RE.test(words);
}

function isQuery(nk: string, value: unknown): boolean {
	if (QUERY_KEY_RE.test(nk)) return true;
	// `hash` and `fragment` also name digests and page parts
	return FRAGMENT_KEY_RE.test(nk) && typeof value === 'string' && (value.startsWith('#') || value.includes('='));
}

// An address taken apart, or a position in a source file: text is cut like an
// address, numbers follow the usual rule, anything else goes.
function scrubAddressPart(value: unknown, key: string): unknown {
	if (typeof value === 'number') return scrubValue(value, key);
	if (typeof value !== 'string') return REDACTED;
	// a name that asks for the whole value to go still does
	return scrubValue(value, key) === REDACTED ? REDACTED : maskPatterns(cutToEnd(value));
}

// Recursively scrub a value. `key` is the key the value sits under — array
// elements inherit their array's key, so a salary number inside
// `reductionSteps: [50000]` is judged under `reductionSteps` (unsafe) → dropped.
export function scrubValue(value: unknown, key: string | number, depth = 0): unknown {
	if (depth > MAX_DEPTH) return REDACTED;
	const nk = normKey(key);

	if (nk && DENY_KEY_RE.test(nk)) {
		return typeof value === 'number' || typeof value === 'bigint' ? REDACTED_NUM : REDACTED;
	}

	if (isQuery(nk, value)) return isEmpty(value) ? value : REDACTED;

	if (value === null || value === undefined) return value;

	// The SDK makes a parameterised message a `String` object with its raw
	// parameters attached: keep the text only.
	if (value instanceof String) return scrubValue(value.valueOf(), key, depth);

	switch (typeof value) {
		case 'number':
		case 'bigint':
			return SAFE_NUM_KEYS.has(nk) ? value : REDACTED_NUM;
		case 'boolean':
			return value;
		case 'string':
			return isAddressKey(key) ? maskPatterns(cutToEnd(value)) : maskString(value);
		case 'object': {
			if (Array.isArray(value)) {
				return value.map((v) => scrubValue(v, key, depth + 1));
			}
			const entries = Object.entries(value as Record<string, unknown>);
			if (isAddressKey(key)) {
				return Object.fromEntries(entries.map(([k, v]) => [cutAddresses(k), scrubAddressPart(v, k)]));
			}
			// request options keep the query in `params`, apart from the address
			const besideUrl = entries.some(([k]) => /^(?:base)?url$/.test(normKey(k)));
			const out: Record<string, unknown> = {};
			for (const [k, v] of entries) {
				out[cutAddresses(k)] =
					besideUrl && normKey(k) === 'params' && !isEmpty(v) ? REDACTED : scrubValue(v, k, depth + 1);
			}
			return out;
		}
		default:
			return REDACTED; // function / symbol
	}
}

// Tags and fingerprints: numbers and booleans stay, and no key is redacted for
// its name alone.
function scrubTag(value: unknown, key: string): unknown {
	if (value === null || typeof value === 'number' || typeof value === 'boolean') return value;
	if (typeof value !== 'string') return scrubValue(value, key);
	if (isQuery(normKey(key), value)) return value && REDACTED;
	return isAddressKey(key) ? maskPatterns(cutToEnd(value)) : maskString(value);
}

type Fields = Record<string, unknown>;
type Scrub = (value: unknown) => unknown;

function isFields(value: unknown): value is Fields {
	return value !== null && typeof value === 'object' && !Array.isArray(value);
}

// `null` holds nothing and stays `null`, here and in lists.
function update(target: Fields, name: string, scrub: Scrub): void {
	if (target[name] !== undefined && target[name] !== null) target[name] = scrub(target[name]);
}

// Every part of the event is edited as a copy: the SDK keeps what it handed over,
// to recognise repeated errors. A part of an unexpected shape does not pass.
function copied(edit: (copy: Fields) => void): Scrub {
	return (value) => {
		if (!isFields(value)) return REDACTED;
		const copy = { ...value };
		edit(copy);
		return copy;
	};
}

function each(scrub: Scrub): Scrub {
	return (list) =>
		Array.isArray(list) ? list.map((item) => (item === null ? null : scrub(item))) : REDACTED;
}

function scrubFields(target: Fields, names: string[], key?: string): void {
	for (const name of names) update(target, name, (value) => scrubValue(value, key ?? name));
}

function scrubHeaders(headers: unknown): unknown {
	if (!isFields(headers)) return REDACTED;
	return Object.fromEntries(
		Object.entries(headers).map(([name, value]) => [
			name,
			SECRET_HEADERS.has(name.toLowerCase()) ? REDACTED : scrubValue(value, name),
		]),
	);
}

function scrubTags(tags: unknown): unknown {
	// the SDK sends an object; a list of pairs is the other form of the protocol
	if (Array.isArray(tags)) {
		return tags.map((pair) =>
			Array.isArray(pair)
				? [cutAddresses(String(pair[0])), scrubTag(pair[1], String(pair[0]))]
				: REDACTED,
		);
	}
	if (!isFields(tags)) return REDACTED;
	return Object.fromEntries(Object.entries(tags).map(([k, v]) => [cutAddresses(k), scrubTag(v, k)]));
}

const scrubRequest = copied((req) => {
	for (const key of Object.keys(req)) {
		if (key === 'cookies') req[key] = REDACTED;
		else if (key === 'headers') update(req, key, scrubHeaders);
		// drop raw string bodies wholesale; scrub structured form data field-wise
		else if (key === 'data' && typeof req[key] === 'string') req[key] = REDACTED;
		else scrubFields(req, [key]);
	}
});

// File names in frames and in debug images must be cut alike, or they no longer
// match. No other mask runs on them: a version behind `@` reads like an e-mail.
function cutFileNames(target: Fields, names: string[]): void {
	for (const name of names) {
		update(target, name, (value) => (typeof value === 'string' ? cutToEnd(value) : REDACTED));
	}
}

// Source-context lines (the code around the throw) are captured verbatim and can
// hold an email/IBAN/AHV/secret literal. Mask the format-detectable PII only:
// `?` and `#` are ordinary code here.
const maskLine: Scrub = (line) => (typeof line === 'string' ? maskPatterns(line) : REDACTED);

const scrubStacktrace = copied((stacktrace) => {
	update(
		stacktrace,
		'frames',
		each(
			copied((frame) => {
				scrubFields(frame, ['vars']);
				cutFileNames(frame, ['filename', 'abs_path', 'module']);
				update(frame, 'context_line', maskLine);
				update(frame, 'pre_context', each(maskLine));
				update(frame, 'post_context', each(maskLine));
			}),
		),
	);
});

const scrubException = copied((exception) => {
	scrubFields(exception, ['value', 'type']);
	update(exception, 'mechanism', copied((mechanism) => scrubFields(mechanism, ['data'])));
	update(exception, 'stacktrace', scrubStacktrace);
});

const scrubLogEntry = copied((entry) => {
	const { message: template } = entry;
	update(entry, 'params', (params) => {
		// a value behind `?` may sit in a parameter of its own, apart from the `?`
		let i = 0;
		const filled =
			typeof template === 'string' && Array.isArray(params)
				? template.replace(/%s/g, () => {
						const part: unknown = params[i++];
						// an object may have no way to become text; it is scrubbed below anyway
						return typeof part === 'object' ? '' : String(part);
					})
				: '';
		return cutAddresses(filled) === filled ? scrubValue(params, 'params') : REDACTED;
	});
	scrubFields(entry, ['message', 'formatted']);
});

export function scrubBreadcrumb(b: ScrubBreadcrumb): ScrubBreadcrumb {
	// the browser SDK writes both as relative addresses
	if (b.category === 'navigation' && isFields(b.data)) {
		b.data = { ...b.data };
		scrubFields(b.data, ['from', 'to'], 'url');
	}
	scrubFields(b, ['message', 'data']);
	return b;
}

export function scrubEvent(event: ScrubEvent): ScrubEvent {
	return Object.assign(event, scrubbedCopy(event));
}

// Leaves everything handed in as it was.
export function scrubbedCopy(input: ScrubEvent): ScrubEvent {
	const event: Fields = { ...input };

	// 1. request data / cookies / headers / url / query string / env
	update(event, 'request', scrubRequest);

	// 2. exception message + stack-frame locals. The Error message
	// (`exception.values[].value`) is the channel GlitchTip derives the issue
	// title / `metadata.value` from — an interpolated `Error(`… ${email} …`)`
	// leaks there even though request data + frame locals are scrubbed. maskString
	// strips format-detectable PII (email / IBAN / AHV / secret query params).
	// NOTE: a bare PII NUMBER baked into a message string (e.g. `salary=84500`) is
	// NOT regex-detectable and cannot be masked here — do not interpolate raw
	// numeric PII into Error messages; keep it in structured locals/extra/request
	// where the key-path allowlist catches it.
	update(event, 'exception', copied((exception) => update(exception, 'values', each(scrubException))));
	update(
		event,
		'threads',
		copied((threads) =>
			update(threads, 'values', each(copied((thread) => update(thread, 'stacktrace', scrubStacktrace)))),
		),
	);
	update(
		event,
		'debug_meta',
		copied((meta) =>
			update(meta, 'images', each(copied((image) => cutFileNames(image, ['code_file', 'debug_file'])))),
		),
	);

	// 3. extra / contexts
	scrubFields(event, ['extra', 'contexts']);

	// 4. user — keep id only (sendDefaultPii:false should already strip, belt + braces)
	update(event, 'user', (user) => {
		const { id } = user as Fields;
		return id === undefined ? {} : { id };
	});

	// 5. breadcrumbs — drop console (existing routes log PII via console.*), scrub rest
	const scrubCrumb = copied((crumb) => scrubBreadcrumb(crumb as ScrubBreadcrumb));
	update(event, 'breadcrumbs', (list) =>
		each(scrubCrumb)(Array.isArray(list) ? list.filter((b) => b?.category !== 'console') : list),
	);

	// 6. messages, names, tags, fingerprint
	scrubFields(event, ['message']);
	update(event, 'logentry', scrubLogEntry);
	scrubFields(event, ['transaction', 'culprit'], 'url');
	update(event, 'tags', scrubTags);
	update(event, 'fingerprint', each((part) => scrubTag(part, 'fingerprint')));

	// 7. spans of a transaction; ids and timestamps stay
	update(event, 'spans', each(copied((span) => scrubFields(span, ['description', 'data', 'links']))));

	// 8. the SDK builds the envelope's trace header from this, after `beforeSend`.
	// The object is shared with the running trace, so it is copied, not changed.
	update(
		event,
		'sdkProcessingMetadata',
		copied((meta) =>
			update(meta, 'dynamicSamplingContext', copied((dsc) => scrubFields(dsc, ['transaction'], 'url'))),
		),
	);

	return event as ScrubEvent;
}
