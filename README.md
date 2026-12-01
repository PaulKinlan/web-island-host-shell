# web-island-host-shell

Reference multi-island host shell demonstrating `<web-island>` UI composition over `sandbox="allow-scripts"`, `MessageChannel`, allowlisted CSS custom properties, `ResizeObserver`, `/.well-known/web-island.json` discovery, and human-approved cross-island WebMCP tool routing.

## Local Development & Verification

```bash
npm install
npm run types
npm run check
npm run dev
```

## Deploy & Cloudflare Workers Git Integration

```bash
npx wrangler deploy
```

In the Cloudflare dashboard: connect `PaulKinlan/web-island-host-shell` (`main`) with deploy command `npx wrangler deploy`.
