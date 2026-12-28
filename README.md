# blind-apns-relay

A small push relay for iOS apps, built for a Cloudflare Worker. A device proves with App Attest that it runs a real copy of a listed app, and the relay hands back its APNs token sealed under the relay's own key. Anyone who holds that sealed handle can then post it with a blob, and the relay opens the handle and forwards the blob to Apple's push service as a background push. The blob is opaque to the relay: it can be encrypted to a key only the app holds, so the relay can't read what it carries.

An instance can also serve a second version of the push route, **v2**, which passes on Apple's own headers and payload, so an app can show a notification. It is in beta, and off unless you turn it on: see [Serve version 2](#5-serve-version-2-optional).

The relay is generic and stateless. Its configuration is the app IDs it may push to and the APNs key. It keeps nothing: no database, no stored registrations, and no log of tokens, handles or sender addresses. Two optional parts of v2 need a small store, which holds no token and no handle: see [Two parts with a small store](#6-two-parts-with-a-small-store-optional). The source is open so that anyone can check what it does. The protocol it speaks is in [`docs/protocol/PROTOCOL.md`](docs/protocol/PROTOCOL.md).

This repository is the library. You run the relay from your own repository, an **instance**, which imports this one at a pinned version and holds your route, your app IDs and your limits. Nothing deploys from this repository.

## What the relay sees, keeps and logs

The full account is in § 11 of the protocol. In short:

**What it sees in passing.** To make handles, the relay sees the device's APNs token, its App Attest objects and the address it calls from. To send a push, it opens each handle and sees the token, the app ID and the APNs environment inside, the blob beside it, how many pairs the request holds, and the address of the sender. It uses each of these to answer the request, and then lets it go.

**What it keeps: nothing.** Unless an instance turns on one of the two parts in section 6, it has no database and no storage of any kind: no KV, D1, R2, Durable Objects, Cache API or Analytics Engine. Every value it needs later, it seals under its own key and hands back. It writes nothing about a request to the console, and an error answers with a code, never with what the request held. The two optional parts of v2 that need a store are off until an instance turns them on, and section 6 below says what they keep. The instance's Wrangler file turns Cloudflare's logs, traces and Logpush off, and lets no other Worker tail it. Anyone with access to the Cloudflare account could still watch requests live with `wrangler tail` while it runs, but nothing from that is stored.

A test, `test/keeps-nothing.test.ts`, checks this. It sends every route every kind of request, with marker values in place of tokens, handles, blobs and addresses, and fails if the relay touches storage, writes to the console, or puts a marker anywhere it shouldn't. It also reads the example `wrangler.jsonc` below, so an example that turns a log on fails the test. With the two optional parts on, it reads every row that the store holds and compares it with § 19 of the protocol.

**What Cloudflare keeps.** Cloudflare's analytics keep a sample of the requests to the relay's path for up to 31 days, with each request's address, path and user agent, and Security Events record each request a rate limiting rule blocks. Neither holds a request's body, so neither holds a token, a handle or a blob.

**What its answers never say.** A device can hand handles to several senders, or several handles to one. When one request holds handles for the same device, the relay sends that device one push, not several. The relay's answers never say which handles share a device: each pair's answer depends only on where it stands in the request, on its own handle and blob, and on what Apple said about its device. One limit remains (§ 8.3). Apple's answer for a device reaches every handle for that device at once, for example when the app is deleted. So a sender that watched for handles that always fail together could, over time, guess that they share a device.

**At v2.** The relay also sees each sender's public key, inside its handle, and the headers and payload it passes on. A payload that isn't encrypted is readable by the relay as it passes, and by Apple. With `SEALED_ONLY`, the relay refuses a payload that holds anything beside a value of the sealed form and one fixed alert. That narrows what can be readable, but the relay can't check that the value is really encrypted. It keeps and logs as little as at v1: nothing. § 16 and § 19 of the protocol say what links two handles at v2, and what doesn't.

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
    "@cloudflare/workers-types": "5.20261201.1",
    "typescript": "7.0.2",
    "wrangler": "4.171.0"
  }
}
```

The `#v1.1.0` names a release tag, the latest stable one. `npm install` records the commit that tag points to in `package-lock.json`, and `npm ci` installs exactly that commit, so a moved tag can't change what you deploy. To upgrade, change the tag, run `npm install`, and read what changed before you deploy.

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
3. Wait 65 days: a handle's 60-day life, and 5 days to spare. With `HANDLE_DAYS` (section 6), wait that many days and 5 more.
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

### 5. Serve version 2 (optional)

**This is a beta.** The pre-release `v2.0.0-beta.1` serves v2, and no stable release does yet. Its v2 routes have been tested against a stand-in for Apple's service, but never with Apple itself or on a device. What they take and answer may still change before `v2.0.0`, and apps may then have to make their handles again. So try it on an instance of its own, and leave the one that your apps rely on at the stable release.

To try it, name its tag in the instance's `package.json`, and run `npm install`:

```json
"blind-apns-relay": "github:jsclayton/blind-apns-relay#v2.0.0-beta.1"
```

At v1 a sender posts a blob, and the relay makes the background push around it. At v2 (§ 14 to § 20 of the protocol) a sender posts Apple's own headers and payload, and the relay passes them on as they are:

- An app names its senders' public keys when it mints, and gets one handle for each. At v2, a push by such a handle needs that sender's signature.
- The answer holds a result for each notification, with Apple's own status and reason, and how long to wait before that one is sent again.
- `/v1` goes on as before, beside it. Its push route takes the new handles too, for a background push with a blob, and asks for no signature.

Four settings under `vars` in `wrangler.jsonc` control it. Left out, they leave an instance as it was:

| Setting | What it is |
|---|---|
| `VERSIONS` | The route versions served: `1`, or `1,2`. Default `1` |
| `PUSH_TYPES` | The push types taken at v2, comma-separated, such as `background,alert`. `*` takes any. Default `background` |
| `SEALED_ONLY` | `true` takes only payloads that hold a sealed value and nothing readable, apart from `OUTER_ALERT`. Default `false` |
| `OUTER_ALERT` | The one alert that a push may show under `SEALED_ONLY`, as compact JSON. Needed there unless `PUSH_TYPES` is `background` alone |

For example, for an app that decrypts each alert on the device:

```json
{
  "VERSIONS": "1,2",
  "PUSH_TYPES": "background,alert",
  "SEALED_ONLY": "true",
  "OUTER_ALERT": "{\"body\":\"New message\"}"
}
```

`VERSIONS` out of form answers `503` on every route. Any of the other three out of form answers `503` on the v2 routes alone.

**Turn it on in two deployments,** where an older release serves now. It can't read the handles that v2 makes, and answers `again` for them. An instance that is new can start at step 2.

1. Deploy the release that knows v2, with `VERSIONS` left at `1`. It already reads the new handles, and makes none.
2. Once that deployment serves every request, set `VERSIONS` to `1,2` and the other settings, and deploy again. On Workers Free, lower `MAX_OPEN` in the same deployment (below).
3. Check that v2 is up: the `curl` of [Deploy by hand](#4-deploy-by-hand), with `/v2/` in place of `/v1/`, answers a challenge too. A `404` means that `VERSIONS` isn't set, and a `503` at `/v2/` alone that one of the other three settings is out of form.

Send each deployment to all requests at once, never as a gradual deployment, and from step 2 on never roll back to a release that doesn't know v2 (§ 2.2).

**Lower `MAX_OPEN` on Workers Free.** The relay checks every signature before it sends the first push, so a request that runs out of CPU sends nothing. Workers Free allows 10 ms of CPU for each request. In `workerd` on an Apple silicon Mac, with Apple's service replaced by a stand-in, a push request took this much CPU, in ms:

| Notifications in the request | 1 | 25 | 50 | 100 |
|---|---|---|---|---|
| v2, signed, 300-byte payloads | 0.2 | 1.9 | 3.8 | 7.2 |
| v2, signed, 4,096-byte payloads | 0.2 | 2.4 | 4.5 | 9.2 |
| v1, 480-byte blobs | | | | 2.6 |

These are for a Worker that is already warm. The first push after a start took 6 to 10 ms more. Cloudflare's servers may be slower than that Mac, and real sends to Apple cost some CPU too, so read the table for its proportions and measure your own instance.

- **On Workers Free**, set `MAX_OPEN` to `25` before you set `VERSIONS` to `1,2`, and raise it only after you measure. Even then **the first push after a start can go over the 10 ms**: with 25 notifications of 4,096 bytes it took 10.2 and 12.1 ms in two runs on that Mac. If Cloudflare ends such a request, the sender sends it again. `MAX_OPEN` holds for `/v1` too: a pair or notification past it isn't opened, and the sender is told to send it again at once.
- **On Workers Paid**, whose default limit is 30 seconds, the default of 100 fits.

### 6. Two parts with a small store (optional)

These are in the same beta, `v2.0.0-beta.1`, and what section 5 says of it holds for them. Both are parts of v2 and off by default, and an instance that turns on neither has no database and keeps nothing.

- **A second proof, for apps without App Attest** (§ 18), such as Mac apps. The relay sends a sealed ticket to the app's token, and the app gives it back for its handles.
- **Ending a handle early** (§ 21). An app that no longer trusts a sender ends the handle it gave it, and every push checks the list of ended handles. Handles can then live longer than 60 days.

| Setting | What it is |
|---|---|
| `APP_PROOFS` | Which proof each app may use, `<app ID>:<proof>`, comma-separated with no spaces. The proof is `attest` (App Attest), `push` (the ticket) or `attest+push`. An app that isn't named has `attest` |
| `PROOF_ALERT` | The alert of the push that carries a ticket, as compact JSON of at most 1,024 bytes, with a title, a subtitle or a body. Needed when an app may use `push` |
| `ENDED_HANDLES` | `true` lets apps end handles, and has every push check the list, at `/v1` too. Default `false` |
| `HANDLE_DAYS` | The life of a new handle, 60 to 365 days. Over 60 only with `ENDED_HANDLES`. Default `60` |

`PROOF_ALERT` out of form answers `503` on the v2 routes alone. Any of the other three out of form answers `503` on every route.

**What the relay then keeps.** The store holds two tables, and § 19 of the protocol says exactly what is in them:

- For each token that asked for a ticket, a number, under a keyed hash of the token and the minute. It goes when the minute is over.
- For each ended handle, a fingerprint of it and a day: the first midnight, UTC, after the handle would have expired. It goes on that day.

What is over is deleted the next time that an app asks for a ticket or ends a handle. **Cloudflare's backups keep it longer:** D1 always has [a history](https://developers.cloudflare.com/d1/reference/time-travel/) from which a deleted row can be restored, of 30 days on Workers Paid and 7 on Free, and it can show when each row was written. Say so where you tell people what your instance keeps.

**Turn them on:**

1. Turn on [version 2](#5-serve-version-2-optional) first, with none of the four settings above, and let that deployment serve every request. An older release doesn't know the list, so never go back to one after step 5: ended handles would work again.
2. Put the rate limiting rule of [Deploy by hand](#4-deploy-by-hand) in place, if it isn't. `prove` answers callers who have proved nothing, and the rule is all that holds back a flood of made-up tokens (§ 9.1).
3. Make the database, and its tables. Running the second command again changes nothing.

   ```sh
   npx wrangler d1 create push-relay
   npx wrangler d1 execute push-relay --remote --file node_modules/blind-apns-relay/src/store-d1.sql
   ```

   The first command may offer to add the database to `wrangler.jsonc`. If you let it, give `STORE` as the binding's name.

4. See that `wrangler.jsonc` binds it under the name `STORE`, beside `vars` and with a comma between the two. The ID is the one that the first command printed:

   ```json
   "d1_databases": [
     { "binding": "STORE", "database_name": "push-relay", "database_id": "00000000-0000-0000-0000-000000000000" }
   ]
   ```

5. Add the settings of the part you want to `vars`, and deploy to all requests at once. For both:

   ```json
   {
     "APP_PROOFS": "ABCDE12345.com.example.macapp:push",
     "PROOF_ALERT": "{\"body\":\"Setting up notifications\"}",
     "ENDED_HANDLES": "true",
     "HANDLE_DAYS": "180"
   }
   ```

   Each app in `APP_PROOFS` stands in `APP_IDS` too.

6. Check that the parts are on: `curl -i -X POST -H 'content-type: application/json' -d '{}' https://push.example.com/apns/v2/end` answers `400`, and `/v2/prove` does the same. A `404` means that the part is off, and a `503` that a setting is out of form. This doesn't ask the database: if that is missing or has no tables, pushes answer `again`, and `prove` and `end` answer `503`.

**Before you turn them on, know that:**

- **An app ID can stand for two apps.** When a Mac app and an iPhone app share a bundle ID, `push` opens the weaker proof for both, and `push` alone takes App Attest away from both.
- **Anyone who knows a token can make `PROOF_ALERT`'s words appear on that device,** so let them ask for nothing and report no fault.
- **A push fails closed.** With `ENDED_HANDLES` on and the database missing, slow or out of its quota, nothing is sent, and senders are told to try again after a minute.
- **The list costs CPU at each push.** On the same Mac as in section 5, one look at it added 0.6 ms to a request with 25 handles, and 1 to 2 ms to one with 100. The first push after a start took 9 to 17 ms with 25, which can go over the 10 ms of Workers Free. `prove`, `handles` and `end` took 1 ms or less once warm.
- **On Workers Free, a flood can use up D1's day.** Each `prove` writes a row and deletes it later, and D1 Free allows 100,000 written rows a day for the whole account. Past that [every query fails](https://developers.cloudflare.com/d1/platform/pricing/) until midnight, UTC, and with `ENDED_HANDLES` on so does every push. One address at 20 requests in 10 seconds gets there in under a day. D1 Free stops at 5 million rows read a day too. `prove` doesn't get there, but someone who holds 100 handles and pushes to all of them each time does, in 25,000 to 50,000 requests. With `MAX_OPEN` at `25` (section 5), Workers Free's own 100,000 requests a day are used up by then. Use Workers Paid when you turn on both.
- **`HANDLE_DAYS` makes a rotation of the seal key wait longer:** the previous key is held for the longest life that a handle in use was made with, and 5 days more, in place of the 65 days above.
- **If the list is lost, ended handles work again** until they expire. Restoring the database to an earlier time loses those ended since. § 21.5 says what to do.

**Another host, or another database.** The relay asks for its store through the four calls of `src/store.ts`, which § 22 describes. A copy of this repository can pass one of its own to `makeHandler` in `src/index.ts`, and run `test/store-suite.ts` against it: that holds § 22's promises as tests. An instance that imports the package can't yet, as the package doesn't export all that `makeHandler` needs.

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
