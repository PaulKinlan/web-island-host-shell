# web-island-host-shell

Reference `<web-island>` host shell demonstrating manifest-driven island mounting from `/.well-known/web-island.json`, `MessageChannel` theme and `ResizeObserver` geometry negotiation, unified CSS token sanitization, pinned ECDSA P-256 receipt verification, and human-approved cross-island tool routing.

## Isolation Topology

- **Island 1 (`seats`)**: Deployed as a separate-origin companion Worker (`web-island-seats-origin.kinlan-test.workers.dev` via `wrangler.seats.jsonc` + `src/seats-worker.ts`) framed with `sandbox="allow-scripts allow-same-origin"`. Because it runs on a separate origin, it retains its own publisher origin and issuer-side ECDSA P-256 signing (`/api/sign-seat-hold`, pinned via its own `/.well-known/web-island.json`) while parent DOM access still throws `SecurityError`.
- **Islands 2 & 3 (`budget`, `calendar`)**: Served by the host Worker inside opaque-origin (`sandbox="allow-scripts"`) frames simulating distinct publishers (`finance.publisher-b.example`, `schedule.publisher-c.example`).

## Local Development & Verification

```bash
npm run types
npm run check
npm run dev
```

## Deploy & Cloudflare Workers Git Integration

Deploy the host shell Worker:

```bash
npx wrangler deploy
```

Deploy the separate-origin companion seats Worker:

```bash
npx wrangler deploy -c wrangler.seats.jsonc
```

In the Cloudflare dashboard: connect `PaulKinlan/web-island-host-shell` (`main`) with deploy command `npx wrangler deploy`.
