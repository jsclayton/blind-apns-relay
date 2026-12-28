# blind-apns-relay

A small push relay for iOS apps, built for a Cloudflare Worker. A device proves with App Attest that it runs a real copy of a listed app, and the relay hands back its APNs token sealed under the relay's own key. Anyone who holds that sealed handle can then post it with a blob, and the relay opens the handle and forwards the blob to Apple's push service as a background push. The blob is opaque to the relay: it can be encrypted to a key only the app holds, so the relay can't read what it carries.

The relay is generic and stateless. Its configuration is the app IDs it may push to and the APNs key. It keeps nothing: no database, no stored registrations, and no log of tokens, handles or sender addresses. The source is open so that anyone can check what it does. The protocol it speaks is in [`docs/protocol/PROTOCOL.md`](docs/protocol/PROTOCOL.md).

This repository is the library. You run the relay from your own repository, an **instance**, which imports this one at a pinned version and holds your route, your app IDs and your limits. Nothing deploys from this repository.

## What the relay sees, keeps and logs

The full account is in § 11 of the protocol. In short:

**What it sees in passing.** To make handles, the relay sees the device's APNs token, its App Attest objects and the address it calls from. To send a push, it opens each handle and sees the token, the app ID and the APNs environment inside, the blob beside it, how many pairs the request holds, and the address of the sender. It uses each of these to answer the request, and then lets it go.

**What it keeps: nothing.** It has no database and no storage of any kind: no KV, D1, R2, Durable Objects, Cache API or Analytics Engine. Every value it needs later, it seals under its own key and hands back. It writes nothing about a request to the console, and an error answers with a code, never with what the request held. The instance's Wrangler file turns Cloudflare's logs, traces and Logpush off, and lets no other Worker tail it. Anyone with access to the Cloudflare account could still watch requests live with `wrangler tail` while it runs, but nothing from that is stored.

A test, `test/keeps-nothing.test.ts`, checks this. It sends every route every kind of request, with marker values in place of tokens, handles, blobs and addresses, and fails if the relay touches storage, writes to the console, or puts a marker anywhere it shouldn't. It also reads the example `wrangler.jsonc` below, so an example that turns a log on fails the test.

**What Cloudflare keeps.** Cloudflare's analytics keep a sample of the requests to the relay's path for up to 31 days, with each request's address, path and user agent, and Security Events record each request a rate limiting rule blocks. Neither holds a request's body, so neither holds a token, a handle or a blob.

**What its answers never say.** A device can hand handles to several senders, or several handles to one. When one request holds handles for the same device, the relay sends that device one push, not several. The relay's answers never say which handles share a device: each pair's answer depends only on where it stands in the request, on its own handle and blob, and on what Apple said about its device. One limit remains (§ 8.3). Apple's answer for a device reaches every handle for that device at once, for example when the app is deleted. So a sender that watched for handles that always fail together could, over time, guess that they share a device.

## Run your own instance

An instance is a small repository with four files: `package.json`, `src/index.ts`, `tsconfig.json` and `wrangler.jsonc`. You need a Cloudflare account with a zone for the relay's hostname, an APNs key (`.p8`) from your Apple developer account, and Node 24 or later.

### 1. Import the relay at a pinned version

`package.json`:

```json
{
  "name": "my-push-relay",
  "private": true,
  "type": "module",
  "scripts": {
    "lint": "tsc --noEmit"
  },
  "dependencies": {
    "blind-apns-relay": "github:jsclayton/blind-apns-relay#v1.1.0"
  },
  "devDependencies": {
    "@cloudflare/workers-types": "5.20261129.1",
    "typescript": "7.0.2",
    "wrangler": "4.171.0"
  }
}
```

The `#v1.1.0` names a release tag. `npm install` records the commit that tag points to in `package-lock.json`, and `npm ci` installs exactly that commit, so a moved tag can't change what you deploy. To upgrade, change the tag, run `npm install`, and read what changed before you deploy.

`src/index.ts` is one line. The relay reads every setting from the Worker's environment:

```ts
export { default } from "blind-apns-relay";
```

The library ships TypeScript source, and Wrangler bundles it. For `tsc` to check it, `tsconfig.json` allows `.ts` imports and loads the Workers types:

```json
{
  "compilerOptions": {
    "target": "es2024",
    "module": "es2022",
    "moduleResolution": "bundler",
    "lib": ["es2024"],
    "types": ["@cloudflare/workers-types"],
    "strict": true,
    "noEmit": true,
    "allowImportingTsExtensions": true,
    "skipLibCheck": true
  },
  "include": ["src"]
}
```

### 2. Configure it

`wrangler.jsonc` holds the route and every setting that isn't secret. Replace the placeholders: the hostname and zone, your team ID, your app IDs, and the mount in `BASE_PATH`, which must match the route's path. Keep every log setting as it is.

```jsonc
{
  "$schema": "node_modules/wrangler/config-schema.json",
  "name": "push-relay",
  "main": "src/index.ts",
  "compatibility_date": "2026-11-25",

  // The relay keeps nothing and logs nothing (PROTOCOL.md § 11).
  // Every Cloudflare log and trace stays off, and no Worker tails this one.
  "observability": {
    "enabled": false,
    "logs": { "enabled": false, "invocation_logs": false },
    "traces": { "enabled": false },
    "issues": { "enabled": false }
  },
  "logpush": false,
  "tail_consumers": [],
  "streaming_tail_consumers": [],

  // No public workers.dev address and no preview URLs: the relay answers only on
  // the route you give it.
  "workers_dev": false,
  "preview_urls": false,

  // A zone route, so the relay's requests never reach another Worker on the same
  // hostname. Use your own zone and mount, and set BASE_PATH to the mount.
  "routes": [{ "pattern": "push.example.com/apns/*", "zone_name": "example.com" }],

  // PROTOCOL.md § 13. Set the secrets with `wrangler secret put`, never here:
  // SEAL_KEY_CURRENT (and SEAL_KEY_PREVIOUS during a rotation), APNS_KEY and APNS_KEY_ID.
  // Until they are set, every route answers 503.
  "vars": {
    "BASE_PATH": "/apns",
    "APNS_TEAM_ID": "ABCDE12345",
    "APP_IDS": "ABCDE12345.com.example.pushapp",
    "ALLOWED_CATEGORIES": "2,4",
    "ALLOW_DEVELOPMENT": "false",
    "ALLOW_NO_CATEGORY": "true",
    // Workers Free: 50 subrequests per invocation, less two spare.
    "SEND_BUDGET": "48",
    "MAX_OPEN": "100"
  }

  // No bindings: no KV, D1, R2, Durable Objects, Analytics Engine or queue.
  // Every value the relay needs later, it seals and hands back.
}
```

| Setting | What it is |
|---|---|
| `APP_IDS` | The apps the relay mints and pushes for, `TEAMID.bundle.id`, comma-separated. Each must be under `APNS_TEAM_ID` |
| `APNS_TEAM_ID` | The team your APNs key belongs to |
| `BASE_PATH` | The mount, such as `/apns`. Unset, the relay serves at the root |
| `ALLOWED_CATEGORIES` | App Attest validation categories to accept: `2` TestFlight, `3` development signing, `4` App Store, `5` enterprise or ad hoc. Default `2,4` |
| `ALLOW_DEVELOPMENT` | `true` accepts App Attest's development environment and category 3, for Debug builds. Default `false` |
| `ALLOW_NO_CATEGORY` | `true` accepts an attestation with no category (older iOS versions). Default `true` |
| `SEND_BUDGET` | Pushes sent per request. Default 48, for Workers Free; raise it on Workers Paid |
| `MAX_OPEN` | Handles opened per request. Default 100 |
| `SEAL_KEYS_RETIRED` | The key IDs of seal keys you have retired, comma-separated, such as `1` or `1,2`. Leave it out until your first rotation ends (below) |

The relay checks every setting before it serves anything. If one is missing or malformed, every route answers `503 unavailable`, and nothing is sealed, opened or sent. § 13 of the protocol has the exact rules.

### 3. Set the secrets

Only the account's owner sets the secrets, and only with `wrangler secret put`: never in `wrangler.jsonc`, and never in the repository. The secrets belong to the Worker's `name`, so keep the name once they are set.

```sh
# The seal key: a key ID (1 to 255) and at least 32 random bytes, in standard base64.
# Make it, and save the whole line in a password manager before you go on.
printf '1:%s\n' "$(openssl rand -base64 32)"
# Then set it: paste the saved line at Wrangler's prompt, then clear the terminal.
npx wrangler secret put SEAL_KEY_CURRENT
```

```sh
# The APNs key: the body of the .p8, without its BEGIN and END lines.
grep -v -- '-----' AuthKey_KEYID12345.p8 | tr -d '\n' | npx wrangler secret put APNS_KEY

# The APNs key's ID: 10 characters.
printf 'KEYID12345' | npx wrangler secret put APNS_KEY_ID
```

Wrangler never shows a secret again, so the saved line is your only copy. If you lose the copy while the Worker still holds the key, nothing stops working: only a rotation needs the copy. Without it you can't rotate and keep the handles: replacing the key then loses them, as below. A seal key lost from the Worker, with no copy to set it from, can't be recovered: every handle and attested key sealed under it stops opening, and every app must attest and mint again. If that happens, set a new key under a new key ID, then list the lost key's ID in `SEAL_KEYS_RETIRED` and deploy: until it is listed, handles under the lost key answer `again` for ever, and no sender drops them.

To rotate the seal key, follow these steps in order. They are the two-step way of § 2.1 of the protocol, which says why each one matters. Use it rather than the one-step way: only here can the relay check your copy of the old key.

**Compare before you set.** Wrangler never shows a secret again, so compare each value with your saved copy, the key ID and the secret both. A wrong secret under a key ID in use makes every handle under it answer `gone`, and senders drop those handles for good (§ 2.2).

1. Set `SEAL_KEY_PREVIOUS` to the value `SEAL_KEY_CURRENT` has now: the same key ID and the same secret. Compare the key ID with special care. When that deployment is live, check that the relay still answers a challenge (the `curl` under "Deploy by hand" below). A `503` means the secrets differ, or the value you set is cut short, empty or malformed: set `SEAL_KEY_PREVIOUS` again. The relay compares the secrets only when the two key IDs are the same.
2. Set `SEAL_KEY_CURRENT` to a new secret under a new key ID, one you have never used. Save a copy first, and leave `SEAL_KEY_PREVIOUS` as it is.
3. Wait 65 days: a handle's 60-day life, and 5 days to spare.
4. Take the previous secret away: `npx wrangler secret delete SEAL_KEY_PREVIOUS`.
5. Add the old key's ID to `SEAL_KEYS_RETIRED` under `vars` in `wrangler.jsonc`, such as `"SEAL_KEYS_RETIRED": "1"`, and deploy.

Don't leave out step 5: until the old ID is listed, a handle left behind under the old key answers `again` for ever, and its sender never drops it. The ID stays in the list for good.

If a seal key leaks, don't wait. If it is the current key, set `SEAL_KEY_CURRENT` to a new secret under a new key ID, and don't keep the leaked one as the previous key. If `SEAL_KEY_PREVIOUS` holds it, delete that. Then list the leaked key's ID in `SEAL_KEYS_RETIRED` and deploy. Senders then drop every handle under it, and each app makes new ones.

### 4. Deploy by hand

```sh
npm ci
npm run lint
npx wrangler deploy
```

Deploy from your instance, by hand, when you choose to. Before a deployment that changes the seal keys, `SEAL_KEYS_RETIRED` or `APP_IDS`, read § 2.2 of the protocol: such a change goes to every request at once, never as a gradual deployment, and is never rolled back.

Two more settings live in Cloudflare's dashboard, not in the Worker:

- **A rate limiting rule** on the relay's path, such as 20 requests per 10 seconds per address (§ 9.1). Cloudflare applies it before the Worker runs.
- **The route fails closed.** On Workers Free, once the daily request quota is spent, the route answers an error and never falls through to another Worker on the same hostname.

Check the relay is up: `curl -i -X POST -H 'content-type: application/json' https://push.example.com/apns/v1/challenge` answers a challenge with status `200`. A `503` means a setting or a secret is missing or malformed, or two of them disagree.

## Work on the library

```sh
npm ci
npm run lint                         # tsc --noEmit
npm test                             # node --test test/
npm ci --prefix docs/protocol/gen
npm run vectors                      # rebuilds the protocol's test vectors and fails on any difference
```

`wrangler.jsonc` here is the example above, and `test/keeps-nothing.test.ts` checks that it matches this README and keeps every log off.

## License

MIT. See [`LICENSE`](LICENSE). The licence covers the code, not the name or the logo.
