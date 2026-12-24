# @noevu/sentry-scrub

Fail-closed PII scrubber for **Sentry / GlitchTip** events. Server-side only. Used
across the Noevu fleet so that error traces never carry personal data — salary,
income, AHV numbers, emails, IBANs, names, cookies, auth headers, or secret query
params (incl. CMS live-preview `?token=`).

## Why

A captured error must never become the leak you were preventing. A naïve
`beforeSend` that only filters request bodies leaves PII in **other channels** of
the same event. This scrubber covers all of them and **fails closed** — if scrubbing
throws for any reason, the event is dropped rather than sent raw.

## Install

```sh
npm install @noevu/sentry-scrub
```

`.npmrc` (the package lives on GitHub Packages under the Noevu org):

```
@noevu:registry=https://npm.pkg.github.com
```

## Use

```js
import * as Sentry from '@sentry/node'; // or @sentry/nextjs
import { createBeforeSend, createBeforeBreadcrumb, normalizeGlitchtipDsn } from '@noevu/sentry-scrub';

Sentry.init({
  dsn: normalizeGlitchtipDsn(process.env.GLITCHTIP_DSN),
  sendDefaultPii: false,
  beforeSend: createBeforeSend(),
  beforeSendTransaction: () => null,
  beforeBreadcrumb: createBeforeBreadcrumb(),
});
```

Import it at the **top** of your init file so it resolves before `Sentry.init()`.

Leave `tracesSampleRate` out, do not set it to `0`: `0` still counts as tracing
configured, and a caller's sampled trace header wins. With tracing in use, pass
`createBeforeSend()` as `beforeSendTransaction` instead.

## What it scrubs

- **Request data** — bodies dropped, form fields (incl. salary/income) stripped,
  cookies + `Authorization` removed, secret params (`token`/`secret`/… incl.
  start-of-string) masked in any string.
- **Console breadcrumbs** — dropped (existing routes often `console.log` PII).
- **Stack-frame locals / `extra` / `contexts`** — numbers redacted unless under a
  known-safe debug key (`status`, `durationMs`, `line`, …); a bare salary number is
  not regex-detectable, so unknown numeric keys are dropped.
- **Exception message** (`exception.values[].value` — GlitchTip's issue title) and
  **source-context lines** — email / IBAN / AHV masked.
- Format-detectable PII — `email`, `IBAN`, Swiss `AHV` (`756.xxxx.xxxx.xx`).
- **Addresses** — query and fragment are removed from addresses in URL fields,
  headers, breadcrumbs, spans and free text; query fields are replaced as a whole.
  Values in the **path** itself (`/reset/<value>`) are not detected, nor the words
  behind an unencoded space in the last value of free text (`?name=Anna Muster`),
  nor unencoded JSON in an address between double quotes.
- Streamed spans (the default with tracing in `@sentry/node` 11) do not pass through
  `beforeSend`: with tracing on, set `traceLifecycle: 'static'`.
- User feedback, logs, metrics, attachments and check-ins do not pass `beforeSend`.

`normalizeGlitchtipDsn` de-dashes GlitchTip's UUID public key — the Sentry SDK DSN
parser uses `(\w+)`, which rejects `-`, silently disabling the transport.

> A bare numeric PII value baked into an Error **message string** (e.g.
> `Error("salary=84500")`) is NOT regex-detectable and cannot be masked — keep
> numeric PII in structured locals/extra/request, where the key-path allowlist
> catches it.

## License

MIT
