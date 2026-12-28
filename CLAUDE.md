# blind-apns-relay: notes for agents

A stateless push relay for iOS apps, as a library for a Cloudflare Worker. It turns an app's APNs token into a sealed handle, and forwards opaque blobs to Apple. It keeps nothing and logs nothing. An instance (another repository) imports it at a pinned tag and holds the deployment's settings. The README says more.

## Where things are

- `docs/protocol/PROTOCOL.md`: the protocol the relay implements. It is the spec: when the code and the spec disagree, the spec wins until a pull request changes it.
- `docs/protocol/vectors/`: the protocol's test vectors. `docs/protocol/gen/` makes them; never edit a vector by hand.
- `src/`: the Worker, exported from `src/index.ts`. `wrangler.jsonc`: the example instance configuration, with placeholders. The README embeds it, and a test checks the two match.
- `test/`: the tests, run with `node --test`.

## The wire format is fixed

Every label (`blind-relay/seal/v1` and the rest), route, JSON field and error code is a protocol constant. Live handles and attested keys depend on them byte for byte. Never change one without a new protocol version (PROTOCOL.md § 10). The labels keep the relay's first name on purpose.

## This repository is public

The repository will be public. Write every commit, pull request, issue, comment, doc and line of code for a public reader, from the first commit:

- No session links, session lines, model names or `Co-Authored-By` trailers in commits.
- No ticket IDs or links to any private tracker, no paths or names of private repositories, no hand-offs or briefs.
- No real server name, host or address, no real team ID or app ID, and no device identifiers. Use `example.com`-style names and the vectors' made-up IDs (`ABCDE12345.com.example.pushapp`) in examples.
- No secrets: no keys, tokens or `.p8` files. Test keys are derived from labels, as in `docs/protocol/gen/`.
- Speak only of this relay and the public protocol. Don't mention the apps or servers that use it.

Keep notes, hand-offs and scratch files in the gitignored `.agent/` and `.scratch/`.

## The relay keeps nothing

- No storage binding (KV, D1, R2, Durable Objects, Cache API, Analytics Engine) without a change to the protocol first. The protocol allows one store, for two parts that are off by default: the count of § 18.4 and the list of ended handles of § 21. It holds what § 19 names and nothing more. An instance that turns on neither has no store, and the example `wrangler.jsonc` has none.
- Nothing about a request (token, handle, blob, address, header) is logged, written to the console or echoed in an answer.
- The example `wrangler.jsonc` keeps Cloudflare's logs and traces off, `logpush` off, no `tail_consumers` or `streaming_tail_consumers`, and no `workers.dev` or preview address. A change to any of them is a change to the protocol's § 11.

## Pull requests

- `main` takes changes only through pull requests, merged by squash. Never push to `main`, never force-push it.
- Work on a branch. The pull request's title is a Conventional Commit with a lowercase subject, at most 92 characters. It becomes the commit on `main`.
- The body says what changed and why, and `Closes #N` for its issue.
- Required checks:
  - `PR Title`: the title rule above.
  - `lint`: `npm run lint` (`tsc --noEmit`).
  - `test`: `npm test`, then `npm run vectors`, which rebuilds the protocol's test vectors and fails on any difference.
  - `review`: a commit status set by a reviewer who wrote none of the change.
- Run `npm run lint`, `npm test` and `npm run vectors` (after `npm ci --prefix docs/protocol/gen`) before you push.
- Pin every dependency and every GitHub Action to an exact version (an action by its commit SHA).

## Releases

Instances import a release tag (`v1.1.0`). A tag is made only on the maintainer's word. Nothing deploys from this repository: each instance deploys itself, by hand.
