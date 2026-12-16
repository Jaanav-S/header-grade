# header-grade

Checks the HTTP security headers your site sends and grades them A–F, with a
concrete suggestion for every problem. No dependencies; needs Node 18+.

## Usage

```
node cli.js https://your-site.example
node cli.js --file saved-headers.txt
node cli.js https://your-site.example --json
```

## What it checks

| Header | Looks for |
|---|---|
| `Content-Security-Policy` | Present, `default-src` or `script-src` set, no `'unsafe-inline'`/`'unsafe-eval'`/`*` for scripts, `object-src` and `base-uri` locked down |
| `Strict-Transport-Security` | `max-age` of at least 180 days, `includeSubDomains` |
| `X-Content-Type-Options` | `nosniff` |
| Clickjacking | `frame-ancestors` in CSP or `X-Frame-Options` |
| `Referrer-Policy` | A value that doesn't leak full URLs cross-origin |
| `Permissions-Policy` | Present |
| `Cross-Origin-Opener-Policy` | Present |
| `Set-Cookie` | `Secure`, `HttpOnly`, `SameSite` on every cookie |
| `Server`, `X-Powered-By` | Not revealing software versions |

## Grading

Every check is worth points; failures lose them according to severity.
90+ is an A, 75+ a B, 60+ a C, 45+ a D, anything lower an F.

## Saved headers format

For `--file`, paste the raw response headers, one `Name: value` per line
(for example, copied from your browser's network tab).

## Tests

```
npm test
```
