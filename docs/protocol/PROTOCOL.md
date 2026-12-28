# The relay protocol

Version 1, and a second push route, version 2, which is in beta (§ 14 to § 22). This document is the contract between the relay and the two kinds of client that call it:

- **The relay** (`blind-apns-relay`): a stateless Cloudflare Worker. It turns an app's APNs token into a sealed **handle**, and forwards opaque **blobs** to Apple as background pushes. It knows nothing about the apps it serves beyond their app IDs, and nothing about what a blob holds.
- **The app**: an iOS app listed in the relay's configuration. It proves itself to the relay with App Attest, gets handles for its APNs token, and gives them to the senders it trusts.
- **A sender**: anything that holds a handle, typically a server the app talks to. It posts `{handle, blob}` pairs to the relay. The blob is whatever the sender and the app agree on, usually a message encrypted to a key only the app holds.

How the app hands a handle to a sender, and what a blob holds, are between the app and its senders. They are outside this protocol: to the relay, a blob is opaque bytes.

Each route, byte layout, limit, error and version is below. The test vectors in `vectors/` hold the bytes, and `gen/` makes them (§ 12).

## Contents

1. [Conventions](#1-conventions)
2. [The relay seal](#2-the-relay-seal)
3. [The challenge](#3-the-challenge)
4. [The attested key](#4-the-attested-key)
5. [The handle](#5-the-handle)
6. [The relay's routes: challenge, attest, mint](#6-the-relays-routes-challenge-attest-mint)
7. [The APNs provider token](#7-the-apns-provider-token)
8. [The relay's push route](#8-the-relays-push-route)
9. [Limits](#9-limits)
10. [Versions](#10-versions)
11. [What the relay sees, keeps and logs](#11-what-the-relay-sees-keeps-and-logs)
12. [Test vectors](#12-test-vectors)
13. [The relay's configuration](#13-the-relays-configuration)

[The v2 route](#the-v2-route-apples-notifications-passed-on), which is in beta:

14. [The v2 routes](#14-the-v2-routes)
15. [The push](#15-the-push)
16. [What links devices, and what doesn't](#16-what-links-devices-and-what-doesnt)
17. [The sealed payload](#17-the-sealed-payload)
18. [A second proof of a token](#18-a-second-proof-of-a-token)
19. [What the relay sees, at v2](#19-what-the-relay-sees-at-v2)
20. [Settings](#20-settings)
21. [Ending a handle](#21-ending-a-handle)
22. [The store, and what a host gives the relay](#22-the-store-and-what-a-host-gives-the-relay)

## How it fits together

```
app ──challenge, attest, mint──▶ relay          (App Attest; the app gets handles)
app ──handle (outside this protocol)──▶ sender
sender ──push {handle, blob}×n─▶ relay ──▶ Apple ──▶ the device (a background push)
```

1. **Mint.** When the app needs handles, it asks the relay for a challenge, proves with App Attest that it is a real copy of a listed app, and sends its APNs token. The relay answers with handles: the token, the app ID, the APNs environment and an expiry, sealed under the relay's own key. The relay stores nothing.
2. **Hand over.** The app gives a handle to each sender it wants to hear from, in whatever way the two agree. A sender can't read a handle: it names a device without showing its token.
3. **Send.** A sender posts one batch of `{handle, blob}` pairs to the relay.
4. **Forward.** The relay opens each handle, sends one background push per APNs token, answers each pair, and forgets the request.
5. **Wake.** The app receives the blob in the push's payload, and reads it as it agreed with the sender.

## 1. Conventions

- **Binary in JSON** is base64url ([RFC 4648 § 5](https://www.rfc-editor.org/rfc/rfc4648#section-5)) with no padding. A reader refuses any other alphabet, padding, or a string that doesn't encode back to itself.
- **Integers** in byte layouts are unsigned and big-endian. `u8` is one byte, `u32` four.
- **Times** in byte layouts and in the relay's JSON are Unix seconds.
- **Strings** in byte layouts are UTF-8, preceded by a `u8` length (`str8`), 1 to 255 bytes.
- **The relay's clock** is the only clock that judges a challenge, a handle or an attested key. The app never compares the relay's times with its own, beyond scheduling renewals.
- **Hex** appears only in the APNs token inside client data (§ 6.4) and in the test vectors.
- **Unknown JSON fields** are ignored by every reader, so a later version can add one.
- "Refuse" means: answer the error named, and change nothing.

## 2. The relay seal

Every value the relay hands out and later takes back (a challenge, an attested key, a handle) is sealed the same way. Only the relay can open it, and the holder can neither read nor change it.

**The cipher:** AES-256-GCM. A 96-bit random IV per seal, a 128-bit tag.

**The key:** one per relay secret and per purpose:

```
key = HKDF-SHA256(ikm = secret, salt = "blind-relay/seal/v1", info = purpose, length = 32)
purpose ∈ { "challenge", "attested-key", "handle", "ticket" }
```

A secret is at least 32 random bytes. The v2 route adds a second layout of the handle (§ 14.2): a relay that knows it reads both. Every other purpose has layout `0x01` alone. The purpose `ticket` is § 18's.

The labels here and in the AAD below say `blind-relay`, the relay's first name. They are protocol constants: a relay that changed them could open no handle it sealed before.

**The layout:**

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | seal version, `0x01` |
| 1 | 1 | key ID, 1 to 255 |
| 2 | 12 | IV |
| 14 | n | ciphertext of the purpose's layout (§ 3 to § 5, § 14.2, § 18.2) |
| 14 + n | 16 | GCM tag |

**The AAD:** the UTF-8 of `"blind-relay/seal/v1/" + purpose`, then the two header bytes. So a value sealed for one purpose never opens as another, and a changed version or key ID fails the tag.

**Opening, in order:**

| Check | Refusal |
|---|---|
| At least 30 bytes | `too_short` |
| Byte 0 is `0x01` | `newer_version` when byte 0 is higher than any seal version the relay knows, else `unknown_version` |
| The relay holds a secret for byte 1 | `retired_key` when `SEAL_KEYS_RETIRED` (§ 13) lists byte 1, else `unknown_key` |
| AES-GCM opens with this purpose's key and AAD | `does_not_open` |
| The plaintext's byte 0 is a layout version the relay knows for this purpose | `newer_version` when higher than any it knows for this purpose, else `bad_layout` |
| The plaintext parses as the purpose's layout, exactly | `bad_layout` |

How each route reports these is in § 6, § 8, § 18 and § 21. A route never says which check failed beyond its own error code.

**`newer_version` is not the holder's fault.** It means a relay that is older than the one that sealed the value: a rollback, or two versions serving at once. So no route treats it as a dead value: the push route answers `again` (§ 8.3), and `attest` and `mint` answer `503 unavailable` (§ 6.1).

**`unknown_key` doesn't end a handle.** The relay can't tell why it doesn't hold that key: a secret may be missing for a moment in a rotation, or an older set of secrets may have come back. So the push route answers `again`. Only the operator can say that a key is gone for good, by listing its ID (§ 2.1): that is `retired_key`, and the push route answers `gone`. A challenge or an attested key is refused the same under both (§ 6.1), since the app makes a new one.

Every other refusal is final.

**IVs are random**, so sealing the same value twice gives different bytes. The bound is per key, and each purpose has its own key: at 2³² seals under one purpose's key, the chance of an IV repeating reaches 2⁻³². Callers can drive these keys:

- **`challenge`.** A repeated IV there could at worst let someone forge challenges, which only widens the replay window of § 11.
- **`ticket`,** at an instance that allows § 18's proof. A repeated IV would matter more here: whoever held both tickets could work out how to forge one, and so get handles for any token they know. But only a device gets a ticket, and the relay sends one token at most 3 in a minute, which is 4,320 in a day. Someone who receives the pushes of 1,000 devices needs more than two years to collect 2³². Tickets for made-up tokens count toward the relay's own total, and nobody receives them. At 1,000 a second without a pause, that total reaches 2³² after 50 days, and the chance of any repeat is then still under 2⁻³².
- **`handle`.** Each one comes after a proof, but a proof can be used again while it lasts: a ticket for its hour, an `attest` or `mint` for its challenge's 120 seconds, for up to 20 handles each time. The caller receives them all, and a repeated IV could let them forge a handle for any token they know. At 1,000 requests a second, 2³² handles take 2.5 days. From one address at § 9.1's limit they take 3.4 years. The chance of any repeat is by then still under 2⁻³². An `attest` or `mint` seals one attested key as well, so that key is never nearer the bound.

Rotate the secret long before any key nears the bound, and after a long flood of `prove`, `handles`, `attest` or `mint` (§ 2.1).

### 2.1 Rotation

The relay holds a **current** secret and, during a rotation, a **previous** one. Each has its own key ID, chosen by the operator. Key ID 0 is never used. The one exception is the middle step of a two-step rotation (below): the previous secret may carry the current key ID while it is **the same secret**, so the relay still holds just one key.

- The current secret seals and opens. The previous one only opens.
- **To rotate:** the new secret becomes current with a new key ID, and the old current becomes previous.
- **Keep the previous secret for 65 days**: the handle's 60-day life plus 5 days. An instance that has raised the handle's life (§ 21.4) keeps it for that life plus 5 days, wherever this section says 65. An app that renews its handles before they expire (at 20 days, § 9) has replaced them, and handed the new ones to its senders, by then. Every mint re-seals the app's attested key under the current secret (§ 6.5).
- **Then take the previous secret away, and list its key ID in `SEAL_KEYS_RETIRED`** (§ 13). Both belong to the last step. Without the ID in the list, a handle left behind under the old key answers `again` for ever: the relay can't open it, so it can't read that it has expired. With it, that handle answers `gone`.
- **A handle survives a rotation** for as long as the previous secret is held: up to its own expiry when the operator waits the 65 days.
- **An attested key** sealed under a dropped secret answers `attested_key_invalid`, and the app attests a new key. Only an install that hasn't minted for the whole 65 days meets this.
- **An emergency rotation** (a leaked or lost secret) replaces that secret with a new one under a new key ID, doesn't keep the old one as the previous secret, and lists its key ID in `SEAL_KEYS_RETIRED`, without the 65 days' wait. Every handle under the old secret then answers `gone`, so senders drop them, and each app mints and hands over new ones. Every attested key answers `attested_key_invalid` and is attested again.
- **A listed key ID stays listed**, and is never used for a new key.

The relay never holds more than two secrets.

**The order matters.** Each `wrangler secret put` is its own deployment. If the new current secret lands first, the relay holds only the new key until the previous one lands, and in that gap every live handle answers `again`, and every attested key answers `attested_key_invalid`, so an app that mints then has to attest a new key. So, either:

1. **in one step:** set both in one deployment, with `wrangler secret bulk`; or
2. **in two steps:** set `SEAL_KEY_PREVIOUS` to a copy of the current setting (the same key ID and the same secret), wait for that deployment, and only then set `SEAL_KEY_CURRENT` to the new secret with a new key ID. Between the two, both settings carry the same key ID and the same secret: that middle state is allowed (§ 13), and the relay serves as before.

**Only the two-step way checks the copy.** In its middle state both settings carry the same key ID, so a copy whose secret differs fails § 13's check: every route answers `503 unavailable`, and no handle is lost. In one step the two settings carry different key IDs, so the relay can't see that the previous secret is wrong, and every handle under it answers `gone` (§ 2.2).

**The last step does no harm in either order.** When the secret is taken away first, handles left under it answer `again` until its ID is listed; when the ID is listed first, the relay answers `503 unavailable` until the secret is gone (§ 13).

### 2.2 Deployments and rollbacks

A deployment that changes the seal secrets, `SEAL_KEYS_RETIRED`, a layout or seal version, `APP_IDS`, `APP_PROOFS` or `ENDED_HANDLES` goes to every request at once:

- **Never a gradual deployment** (two versions serving at once) for such a change. While it runs, the old version can't open what the new one sealed.
- **Never a rollback** past such a change. An older relay doesn't know a newer seal or layout version, and one from before § 21 doesn't check the list of ended handles.

If either happens anyway, two answers keep handles from being dropped: the push route answers `again` for `newer_version` and for a key ID the relay doesn't hold (§ 2), and senders drop at most a few blobs. A rollback that brings back an older set of secrets still costs something: an app whose attested key is sealed under a secret the relay no longer holds has to attest a new one.

**Three mistakes are not covered**, in any deployment. Each one makes every handle it touches answer `gone` at the first push, and senders drop them for good:

- **An `APP_IDS` that drops an app**: every handle for that app.
- **A `SEAL_KEYS_RETIRED` that lists a key ID whose handles are still in use**, once the relay no longer holds that key: every handle under it.
- **A wrong secret under a key ID that handles in use carry**: a mistyped copy, the two secrets mixed up, or a key ID used again for a new secret. The relay can't tell this from a changed handle, because in both cases the tag fails. § 13's check finds it only when both settings carry the same key ID, as in the middle step of a two-step rotation (§ 2.1). For the same reason, `end` (§ 21.2) answers `200` for such a handle and keeps nothing. Once the secret is mended, a handle that its app ended meanwhile works again.

So check `APP_IDS`, `SEAL_KEYS_RETIRED`, the key IDs and the secrets themselves before every deployment, and roll back only code, never the secrets.

The relay also checks its own configuration before it serves anything (§ 13), so a malformed setting answers `503 unavailable`, which every client treats as "try later", not `gone`.

## 3. The challenge

A challenge is a sealed, short-lived nonce. It proves that an attestation or assertion was made for this relay, recently.

**Layout v1** (purpose `challenge`), 21 bytes:

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | layout version, `0x01` |
| 1 | 4 | `expiresAt`, u32: the relay's clock plus 120 seconds |
| 5 | 16 | random nonce |

Sealed, it is 51 bytes, and the **challenge string** is its base64url: 68 characters.

- **Life:** 120 seconds. Past `expiresAt`, it is refused as `challenge_expired`.
- **Not single-use.** The relay keeps no list of used challenges. A request replayed inside the 120 seconds is accepted again (§ 11 says what that costs).
- A challenge is used inside client data (§ 6.4), never on its own.

## 4. The attested key

App Attest's public key, which the app keeps sealed and sends back with each mint. The relay keeps nothing.

**Layout v1** (purpose `attested-key`):

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | layout version, `0x01` |
| 1 | 4 | `expiresAt`, u32 |
| 5 | 1 | App Attest environment: `0` development, `1` production |
| 6 | 1 | validation category (§ 6.3), or `0` when the attestation carried none |
| 7 | 1 + n | app ID, `str8`: `TEAMID.bundle.id` |
| 8 + n | 65 | the key's public point, P-256 uncompressed (`0x04 ‖ X ‖ Y`) |

For a 30-byte app ID it seals to 133 bytes (178 characters).

- **Life:** 365 days, and **every mint re-seals it** with a new expiry under the current secret. A key that keeps minting never expires, so the app rarely makes a new App Attest key, as Apple asks.
- **One per install**, not one per account. The relay knows no accounts, so the install is App Attest's "user". More keys would cost more calls to Apple and raise Apple's count of keys per device, for nothing.
- The key ID App Attest uses is `SHA-256(public point)`, so it isn't stored.

## 5. The handle

A handle names one device's APNs token without showing it. A sender holds it; only the relay can open it.

**Layout v1** (purpose `handle`):

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | layout version, `0x01` |
| 1 | 4 | `expiresAt`, u32: the relay's clock plus the handle's life |
| 5 | 1 | APNs environment: `0` development (sandbox), `1` production |
| 6 | 1 + n | app ID, `str8`: `TEAMID.bundle.id` |
| 7 + n | 1 + t | APNs token, a `u8` length (1 to 255) then the bytes (32 today) |

The seal's own header (§ 2) carries the seal version and the key ID. For a 30-byte app ID and a 32-byte token, a handle is 100 bytes, or 134 characters.

- **Life:** 60 days. An app should renew well before then: at 20 days, say (§ 9). An instance that can end handles may give them a longer life (§ 21.4).
- **Every mint seals a fresh IV**, so two handles for the same token never match. An app that gives each sender its own handle keeps senders from matching their handles to learn that they reach the same device.
- **What makes the relay refuse a handle at push** (§ 8.3): not base64url, a seal refusal (§ 2), a bad layout, past `expiresAt`, an app ID no longer listed, or a handle that its app has ended (§ 21). Each answers `gone`, except `newer_version` and `unknown_key`, which answer `again`.

## 6. The relay's routes: challenge, attest, mint

### 6.1 What every route shares

- **The base** is the relay's mount, such as `https://push.example.com/apns`. Routes are `<base>/v1/<name>`.
- **Method:** `POST` only, `Content-Type: application/json`. Anything else is `405 method_not_allowed`.
- **Errors** are JSON: `{"error": "<code>"}`, with `"step"` added for `attestation_invalid` and `assertion_invalid` (the check that failed), and `"supported": [1]` for `unknown_version` (at an instance that serves v2 too, `[1, 2]`: § 20). An error never echoes a value from the request.
- **An unknown version** in the path (`<base>/v9/mint`) answers `404 unknown_version`, listing the versions the relay serves. Any other unknown path is `404 not_found`.

| Status | Code | Meaning |
|---|---|---|
| 400 | `bad_request` | Not JSON, a field missing or of the wrong type, client data that breaks § 6.4 |
| 401 | `challenge_invalid` | The challenge doesn't open |
| 401 | `challenge_expired` | Past its 120 seconds |
| 401 | `attestation_invalid` | One of § 6.3's checks failed (`step` names it) |
| 401 | `assertion_invalid` | One of § 6.5's checks failed |
| 401 | `attested_key_invalid` | The attested key doesn't open: its secret was dropped, or it was changed |
| 401 | `attested_key_expired` | Past its 365 days |
| 401 | `ticket_invalid`, `ticket_expired` | § 18's `handles` alone: the ticket doesn't open, or is past its hour |
| 403 | `app_not_allowed` | The app ID isn't listed, or the environment, the signing kind or this way to prove a token (`APP_PROOFS`, § 20) isn't allowed |
| 404 | `unknown_version`, `not_found` | |
| 405 | `method_not_allowed` | |
| 413 | `too_large`, `too_many_pairs` | Over § 9's limits |
| 500 | `internal` | |
| 503 | `unavailable` | The relay can't serve: a secret is missing, its configuration is invalid (§ 13), a challenge, attested key or ticket has a seal or layout version newer than it knows (§ 2), or its store fails (§ 22) |

**What the app does.** On `attest`, the attestation is made over one client data string, so it can't be reused with a new challenge. And as Apple documents App Attest, a key that has been attested can't be attested again, and an `attestKey` error other than `serverUnavailable` means a new key. **So on `attest`, every answer but `200` ends that key**, with one exception: while the challenge has time left, the app may send **the same body** again after no answer, a `5xx` or Cloudflare's `429` or 1027. The relay is stateless, so that works, and a `503` for a newer challenge may reach the newer version next time. Once the challenge has run out, the next try makes a new key.

| Answer | On `attest` | On `mint` |
|---|---|---|
| No answer (a network failure, a timeout) | Send the same body again, while the challenge has time left; then a new key at the next try | Send the same body again, while the challenge has time left |
| `500`, `503`, Cloudflare's `429` or 1027 | The same | Keep the attested key. After a `503`, try once more at once with a new challenge and assertion (it may reach a newer version); otherwise try at the next renewal |
| `challenge_invalid`, `challenge_expired` | Make a new App Attest key, then a new challenge and `attest`, once | A new challenge and a new assertion, once |
| `attestation_invalid` | A new key at the next renewal | n/a |
| `assertion_invalid` | n/a | Attest a new key, once |
| `attested_key_invalid`, `attested_key_expired` | n/a | Attest a new key |
| `app_not_allowed` | Stop asking until the app updates, or for 7 days, whichever comes first; then a new key | Stop asking until the app updates, or for 7 days, whichever comes first |
| `bad_request`, `404`, `405`, `413` | A new key at the next renewal: it's a bug. A `404 unknown_version` falls back to a version the relay lists (§ 10) | Keep the attested key; nothing until the next renewal. A `404 unknown_version` falls back the same way |

Cloudflare may answer on the relay's behalf in two cases: `429` from a per-address rate limiting rule (§ 9.1), and error 1027 when the daily request quota is spent on Workers Free (the route fails closed). A sender treats both as `again` for every pair (§ 8.2).

### 6.2 `challenge`

```
POST <base>/v1/challenge
(an empty body, or {})

200 {"challenge": "<68 characters>", "expiresAt": 1796151820}
```

It answers anyone. It costs a request from the daily quota and nothing else (§ 9).

- **The body** is at most 4 KB (`413 too_large`). A body that isn't empty must be a JSON object, else `400 bad_request`.
- **An empty body still sends `Content-Type: application/json`** (§ 6.1). Without it, the answer is `405 method_not_allowed`.

### 6.3 `attest`: a new App Attest key, and its first handles

The app makes an App Attest key, gets a challenge, builds client data (§ 6.4), and calls `attestKey(keyId, clientDataHash: SHA-256(clientData))`.

```
POST <base>/v1/attest
{"keyId": "<base64url, 32 bytes>", "attestation": "<base64url>", "clientData": "<the exact string the app hashed>"}

200 {
  "attestedKey": "<base64url>", "attestedKeyExpiresAt": 1827687700,
  "handles": ["<base64url>", "…"], "handleExpiresAt": 1798743700,
  "attestEnvironment": "production", "validationCategory": 4
}
```

`validationCategory` is `null` when the attestation carries none. The app keeps `attestedKey` and its key ID, and may keep the attestation's receipt (a later relay could use it to ask Apple for the fraud metric).

**The key ID has two encodings.** App Attest's `generateKey()` returns the key ID as standard base64 with padding, and `attestKey` and `generateAssertion` take that same string. The relay's `keyId` field is base64url with no padding (§ 1). So the app re-encodes the same 32 bytes for the relay, and keeps App Attest's own string for its App Attest calls. `vectors/attested-key.json` gives both.

**The relay's checks, in order:**

1. The body is at most 16 KB, and the three fields are strings.
2. Client data parses and passes § 6.4. Its challenge opens and is in date.
3. **The attestation**, as Apple's [Validating apps that connect to your server](https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server) says, with `clientDataHash = SHA-256(UTF-8 of clientData)`:
   1. `x5c` holds exactly two certificates. The intermediate is signed by Apple's App Attestation Root CA, which the relay pins in its code and never takes from a request. The leaf is signed by the intermediate. Names chain, both are in date at the relay's clock, the intermediate is a CA, and the leaf's key is P-256. A critical extension the relay doesn't know, in either certificate, refuses it ([RFC 5280 § 4.2](https://www.rfc-editor.org/rfc/rfc5280#section-4.2)).
   2. `nonce = SHA-256(authData ‖ clientDataHash)` equals the leaf's extension `1.2.840.113635.100.8.2`, read strictly as `30 24 a1 22 04 20 ‖ nonce`.
   3. `SHA-256(leaf public point)` equals `keyId`.
   4. `rpIdHash` equals `SHA-256` of a listed app ID. The relay tries each, so the request doesn't name its app.
   5. The counter is 0.
   6. The AAGUID is `appattestdevelop` (development) or `appattest` followed by seven `0x00` bytes (production). Development is refused unless allowed (§ 13).
   7. The credential ID equals `keyId`, and the COSE key in `authData` equals the leaf's key.
   8. The validation category, from the extensions map after the COSE key when present, is allowed (§ 13). Apple's values: `2` TestFlight, `3` development signing, `4` App Store, `5` enterprise or ad hoc; `0` and `7` to `9` are invalid. The map may follow the key without the extension-data flag set: read whatever follows the key as one CBOR item. The map's key is the text string `apple_validation_category_01`, and its value is a byte string of 4 bytes, the category as a little-endian `u32`. A map without that key counts as no category (`0`), which `ALLOW_NO_CATEGORY` governs, as does no map at all. A map that isn't one CBOR map, a value that isn't 4 bytes, or a category outside 1 to 255 or one of Apple's invalid values fails this step.
4. The relay seals the attested key (§ 4) and `handles` handles (§ 5) from client data's token and environment.

A failed check in step 3 answers `401 attestation_invalid` with `step` set to one of `x5c`, `nonce`, `keyId`, `rpIdHash`, `counter`, `aaguid`, `credentialId`, `coseKey`, `category`. An unlisted app or a refused environment or category is `403 app_not_allowed`. So an `rpIdHash` that matches no listed app is `403 app_not_allowed`, and step `rpIdHash` means only that `authData` is too short to hold one.

### 6.4 Client data

The app signs client data with App Attest, so the token and environment inside it can't be changed or swapped. It is a JSON object, sent as a string, and the relay hashes **the exact string it receives**: it never re-serialises it. It parses the string only to read its fields. (The order of the checks differs by route: `attest` reads client data first, to open its challenge, § 6.3; `mint` verifies the assertion first, § 6.5.)

```json
{"v":1,"challenge":"<the challenge string>","apnsToken":"<lowercase hex>","apnsEnvironment":"production","handles":20}
```

| Field | Rule |
|---|---|
| `v` | The number `1`. Any other value is `400 bad_request` |
| `challenge` | A challenge string from this relay, in date |
| `apnsToken` | Lowercase hex, 2 to 510 characters, even |
| `apnsEnvironment` | `"development"` (sandbox) or `"production"`: the app's own `aps-environment` |
| `handles` | An integer, 1 to 20: how many handles to seal for this token |

At most 2 KB. A string that breaks a rule is `400 bad_request`. The App Attest environment (§ 6.3, step 3.6) and the APNs environment are independent: a TestFlight build attests in production and pushes in production, and a development build may use either for App Attest.

**An app should always ask for 20 handles**, the most a mint seals, and keep only the ones it needs. Then the relay never learns how many senders a device hands handles to. The cost is an answer of about 2.8 KB and twenty AES seals. The relay accepts any count from 1 to 20. An app that needs more than 20 handles mints twice.

`vectors/challenge.json` gives client data that passes and each kind that is refused.

### 6.5 `mint`: new handles, with an attested key

```
POST <base>/v1/mint
{"attestedKey": "<base64url>", "assertion": "<base64url>", "clientData": "<the exact string the app hashed>"}

200 {
  "handles": ["<base64url>", "…"], "handleExpiresAt": 1798743700,
  "attestedKey": "<base64url, re-sealed>", "attestedKeyExpiresAt": 1827687700
}
```

The app builds client data with a fresh challenge and calls `generateAssertion(keyId, clientDataHash: SHA-256(clientData))`. It replaces its stored attested key with the one in the answer.

**The relay's checks, in order:**

1. The body is at most 4 KB, and the three fields are strings.
2. The attested key opens (else `401 attested_key_invalid`, or `503 unavailable` for `newer_version`) and is in date (else `401 attested_key_expired`). Its app ID is still listed, and its environment and category are still allowed (else `403 app_not_allowed`). `vectors/attested-key.json` gives each case.
3. **The assertion** (CBOR `{signature, authenticatorData}`):
   1. `nonce = SHA-256(authenticatorData ‖ SHA-256(UTF-8 of clientData))`.
   2. `signature` is DER ECDSA P-256 with SHA-256 over `nonce` (so `nonce` is hashed once more inside ECDSA), under the attested key's point.
   3. `rpIdHash`, the first 32 bytes of `authenticatorData`, equals `SHA-256(app ID)`.
   4. `authenticatorData` is at least 37 bytes; anything after the 37-byte header (Apple's extensions map) is allowed. The AT flag may be set with no credential.
   5. The counter (bytes 33 to 36) is read and **never compared**: there is nowhere to keep the last one.
   
   A failure is `401 assertion_invalid` with `step` set to `signature`, `rpIdHash` or `authenticatorData`.
4. Client data parses and passes § 6.4, and its challenge opens and is in date.
5. The relay seals the handles, and re-seals the attested key with `expiresAt` = now + 365 days under the current secret.

## 7. The APNs provider token

The relay signs Apple's provider token so that every isolate, everywhere, sends **the same bytes** for 20 minutes. Apple refuses a third distinct token on one HTTP/2 connection (`429 TooManyProviderTokenUpdates`) and then refuses everything on that connection, and the relay can't see or choose its connections.

- **Header:** exactly `{"alg":"ES256","kid":"<key ID>"}`, no spaces.
- **Claims:** exactly `{"iss":"<team ID>","iat":<iat>}`, no spaces, in that order.
- **`iat`** = `floor(now / 1200) × 1200`: the start of the current 20-minute window. The token is 0 to 20 minutes old, inside Apple's hour, and changes no more than once every 20 minutes.
- **Signature:** ECDSA P-256 with SHA-256 over `base64url(header) "." base64url(claims)`, with the nonce from [RFC 6979](https://www.rfc-editor.org/rfc/rfc6979) (deterministic), then **normalised to low S**: when `s > n/2`, the relay sends `n − s`. As the raw 64-byte `r ‖ s`.
- **Token:** `base64url(header) "." base64url(claims) "." base64url(signature)`.

**Why low S.** ES256 ([RFC 7518 § 3.4](https://www.rfc-editor.org/rfc/rfc7518#section-3.4)) doesn't ask for it, and Apple has almost certainly accepted high-S tokens: tokens signed with WebCrypto, which doesn't normalise, were accepted in testing. But it isn't proven, and a refusal would fail about half of all 20-minute windows. A low-S signature is valid ECDSA for every verifier, and normalising keeps the token deterministic, so nothing is lost. The relay is the only signer, so matching an un-normalised signer buys nothing.

`vectors/jwt.json` checks the signer's nonce against RFC 6979 § A.2.5 first (whose `s` is high, so run it before normalising), then gives a test key, a clock, the token, and a window whose raw signature is high-S, with the token the relay sends for it.

## 8. The relay's push route

### 8.1 The request

```
POST <base>/v1/push
{"pairs": [{"handle": "<base64url>", "blob": "<base64url>"}, …]}
```

Anyone may call it. A handle is the only authority it needs.

The request's own checks, in order, before any pair is opened:

1. A body over **512 KB**: `413 too_large`, before it is parsed.
2. Not JSON, no `pairs` array, or `pairs` empty: `400 bad_request`.
3. More than **100 pairs**: `413 too_many_pairs`.
4. A pair that isn't an object with a string `handle` and a string `blob`: `400 bad_request`.

100 pairs of 3,000-byte blobs make about 420 KB, so the body cap leaves room. `vectors/push.json` gives each refusal.

### 8.2 The answer

```
200 {"answers": ["accepted", "gone", "again", "refused", …], "retryAfter": 60}
```

`answers` has one entry per pair, in the request's order. A v1 relay answers only these four strings.

| Answer | Means | What a sender does |
|---|---|---|
| `accepted` | Apple took the push | Done |
| `gone` | The handle won't open and never will (its seal key was retired, or it was changed), has expired, was ended by its app (§ 21), names an app no longer listed, or Apple says the token is dead | Drops the handle: it will never work again |
| `again` | Not sent, or not known to be sent: the pair fell outside what the relay sends or opens in one request, its handle came from a newer relay (`newer_version`) or names a seal key the relay doesn't hold (`unknown_key`), the relay couldn't read its list of ended handles (§ 21), or Apple or the network failed in a way that isn't the handle's fault | Sends that pair again after `retryAfter` |
| `refused` | The blob can't be sent: not base64url, empty, over 3,000 bytes, or Apple refused the payload | Drops that blob and keeps the handle |

`retryAfter` is in seconds, the largest that applies to any `again`: `0` for a pair past the send window or past `MAX_OPEN` (§ 8.3), `60` for `newer_version`, for `unknown_key`, for a list that can't be read and after a transient failure, `1200` after Apple's `429 TooManyRequests`. With no `again`, it is `0`.

**`again` can follow a push that Apple took.** When the connection to Apple fails, or the relay's time to send runs out (§ 9), after the push went out, the relay never sees Apple's answer. The pair answers `again`, and sending it again can wake the device twice.

**Why a fourth answer.** A blob Apple refuses for its payload would be refused every time, so `again` would loop forever, and `gone` would drop a good handle for a sender's bug. The relay also checks the blob before it sends (base64url, 1 to 3,000 bytes), so Apple should never see a payload it refuses. `refused` covers both.

**What a sender does with the request as a whole.** These are recommendations: the relay can't see what a sender does.

- An answer that isn't JSON, or an `answers` array whose length isn't the request's number of pairs: `again` for every pair, with `retryAfter` 60.
- No connection, a timeout, a 5xx (including Cloudflare's error 1102 when a request runs out of CPU), Cloudflare's 429 or 1027: `again` for every pair, with `retryAfter` 60.
- `404 unknown_version` or `404 not_found`: the relay doesn't serve this route version, or the sender has the wrong base. Send nothing more, and keep every handle: a `404` is never `gone`. Check the relay's versions before the next batch (§ 10).
- `400`, `405` or `413`: the sender's bug. Drop the batch and keep the handles.
- Any answer string it doesn't know: `again`.
- **Wait at least 60 seconds** for an answer before giving up on a request. The relay ends its sends to Apple within 30 seconds, so an answer comes well inside that, and the pushes Apple is known to have taken aren't sent again.
- **Cap the re-sends** of an `again` pair (three is plenty), then drop the blob.
- **Send one request at a time**, at least 1 second apart, so a sender stays under a per-address limit (§ 9.1).

### 8.3 What the relay does, in order

1. **Pairs past `MAX_OPEN`** (§ 13; by position, from 0) answer `again` and are never opened. A Worker can't measure its own CPU time, so a fixed count is how the relay stays inside its CPU limit. The default, 100, opens every pair.
2. **Each other pair, in order:**
   1. Open the handle (§ 5; a keyed one, § 14.2, opens the same way). `newer_version` or `unknown_key`: `again`. Any other refusal: `gone`. Either way nothing is sent. (The seal version byte and the key ID are read before the tag, so anyone can forge a handle that answers `again` forever: one with a newer version, or one that names a key ID the relay doesn't hold. Nothing is sent for it, and nothing about any device is learned from it. In a sender's list, it costs only that sender's own sends.)
   2. Check the blob: strict base64url, 1 to 3,000 bytes. Otherwise `refused`, and nothing is sent.

   At an instance that can end handles, every handle of this step is opened first, and one look at the list comes before the first blob is checked (§ 21.3). At any other, there is no list and no such look.
3. **The send window** is the first `SEND_BUDGET` pairs (§ 13) that passed step 2, **by position**. Every pair that passed step 2 after the window answers `again`, duplicates included.
4. **Dedupe inside the window.** The key is the handle's (APNs environment, app ID, token). The first pair in the window with a key stands for it, and every later pair in the window with that key gets the same answer. A duplicate's own blob is never sent.
5. **Send** one push per distinct key in the window, in order of first appearance.
6. **Map Apple's answers:**

| Apple | Answer |
|---|---|
| `200` | `accepted` |
| `410` (any reason: `Unregistered`, `ExpiredToken`) | `gone` |
| `400 BadDeviceToken`, `DeviceTokenNotForTopic`, `MissingDeviceToken` | `gone`: the token is dead or belongs to another app or environment. Apple answers a wrong environment exactly like a bad token |
| `413 PayloadTooLarge`, `400 PayloadEmpty` | `refused` |
| `429 TooManyRequests` | `again`, `retryAfter` 1200 |
| any other `400`, `403` (the provider token), `404`, `405`, `429 TooManyProviderTokenUpdates`, `500`, `503`, a network error, a refused stream, the subrequest cap | `again`, `retryAfter` 60 |

7. **Answer**, and forget the request.

**Why the window is by position.** A pair's answer then depends only on its own position, its own handle and blob, and, inside the window, on the pair that stood for its key. So no answer says which pairs past the window share a device. Had the relay counted distinct keys instead, a duplicate past the budget would answer `accepted` while every new key answered `again`, and a sender could learn which of its handles share a device. The cost: a device whose duplicate falls past the window gets a second push when the sender sends that pair again. That is within Apple's two or three an hour.

**What it can't hide.** Inside the window, a duplicate takes its first pair's answer, so Apple's answers for one token reach every handle for that device together: a `410` when the app is deleted, a `429 TooManyRequests`, a `BadDeviceToken`. A sender that watched for handles that always fail together, and go `gone` in the same batch, could guess over time that they share a device. That needs rare events, and mostly comes once the device is gone. The only remedy would be to send every duplicate's blob, which undoes dedupe. So the promise is only this: the relay's answers never say which handles share a device (§ 11).

If a request runs past the CPU limit anyway, Cloudflare ends it (error 1102). A sender counts that as `again` for every pair, which is safe.

`410` arrives slowly. Apple accepted pushes to a deleted app's token for at least 12 minutes after the uninstall, so a dead handle costs a few wasted pushes before it is `gone`. The handle's expiry is the backstop.

Apple closes a connection after about 33 error answers in a row (`GOAWAY`), refusing the streams still in flight. Those are `again`, and safe to send again.

### 8.4 What the relay sends to Apple

For each push:

```
POST https://api.push.apple.com/3/device/<token, lowercase hex>        (production)
POST https://api.sandbox.push.apple.com/3/device/<token, lowercase hex> (development)
authorization: bearer <the provider token, § 7>
apns-push-type: background
apns-priority: 5
apns-topic: <the app ID's bundle part: everything after the first ".">
apns-expiration: <now + 3600>
content-type: application/json

{"aps":{"content-available":1},"v":1,"blob":"<the blob, base64url>"}
```

The body is exactly that, with no spaces. `v` is the payload's version (§ 10). A 3,000-byte blob makes a 4,047-byte payload, inside Apple's 4,096. There is no `apns-collapse-id` and no `apns-id`.

Apple doesn't dedupe: the same token twice in one request woke the app twice. The relay's dedupe (step 4) is needed.

## 9. Limits

| Limit | Value | Why |
|---|---|---|
| Challenge life | 120 s | Long enough for a slow phone; short enough that a replay is cheap |
| Handle life | 60 days. Up to 365 at an instance that can end handles (`HANDLE_DAYS`, § 21.4) | A stolen handle wakes one device, with pushes it ignores, until then |
| App renews handles at | 20 days, a recommendation: a third of the handle's life | About two thirds of the handle's life is still in hand when a renewal fails, for a phone that is off for a while |
| Attested key life | 365 days, renewed at every mint | Rare new keys, as Apple asks |
| Previous seal secret held | 65 days after a rotation | The handle life plus 5 days, whatever that life is |
| Handles per attest or mint | 1 to 20; an app should always ask for 20 | A fixed count hides how many an app uses (§ 6.4) |
| Client data | 2 KB | |
| Request bodies | `challenge` 4 KB, `attest` 16 KB, `mint` 4 KB, `push` 512 KB | An attestation is about 6 KB, about 4 KB of it the receipt. 100 pairs of 3,000-byte blobs are about 420 KB |
| Pairs per push request | 100 | |
| Pairs opened per push request (`MAX_OPEN`) | 100 (configurable) | Meant to fit Workers Free's 10 ms of CPU; lower it if it doesn't |
| Send window per push request (`SEND_BUDGET`) | 48 on Workers Free (configurable) | 50 subrequests per invocation on Free, less two spare. Up to 10,000 on Paid |
| Blob size | 1 to 3,000 bytes | 3,000 bytes keep the APNs payload under 4,096 |
| At v2 (§ 15): a `push` body | 1,048,576 bytes | 100 notifications of Apple's 4,096 bytes, escaped as JSON strings, with room left |
| At v2: notifications per push request | 100 | `MAX_OPEN` and `SEND_BUDGET` hold as at v1 |
| At v2: a payload | 5,120 bytes | Apple's most, for VoIP. Apple holds the others to 4,096 |
| At v2: a signature's time | 300 s either way of the relay's clock | Short enough that a replay is cheap; long enough for a clock that is off |
| At v2: `prove`, `handles` and `end` bodies (§ 18, § 21) | 4 KB | A ticket with 20 keys is about 1,000 characters |
| Ticket life (§ 18) | 3,600 s | Time to try `handles` again after a failure |
| Tickets sent to one token | 3 in each minute of the clock | Without it, a stranger who knows a token could send that device any number of alerts |
| Time for one call to the store (§ 22) | 5 s, then it counts as failed | A push still answers well inside the 60 s that a sender waits |
| Time to send a ticket, after the answer | 10 s | Within what a host allows after an answer |
| Time the relay spends sending | 30 s per request | A sender that waits 60 s for an answer (§ 8.2) gets one |

### 9.1 Limits for an address, and for a token

**An address is counted in front of the relay, never by it.** The relay doesn't read the caller's address, and keeps nothing about it. On Cloudflare the front is a rate limiting rule, below. On a server of one's own, it is the reverse proxy, or the program that hands requests to the relay. An instance needs no such limit for v1's sake, but **one that allows § 18's proof must have it**, for its whole path: the relay can't tell whether it is there.

**A token is counted by the relay, for `prove` alone** (§ 18.4), in its store. No other route counts anything.

On Cloudflare, an instance can add a WAF rate limiting rule for its zone, which acts before the Worker runs, so a blocked request doesn't count toward the Worker's daily quota. For example: path starts with the mount (`/apns/`), counted by address, **20 requests per 10 seconds**, block for 10 seconds. On the Free plan, 10 seconds is the only period and the only block time.

- A sender that sends its requests one at a time, at least 1 second apart (§ 8.2), makes at most 10 requests in any 10 seconds and stays under that limit. If it is blocked anyway, it waits 60 seconds and counts a re-send.
- An app makes two requests per renewal (a challenge and a mint), so many phones behind one carrier address are fine.
- An app that uses § 18's proof makes two requests for each try as well: `prove` and `handles`.
- It doesn't stop a flood from many addresses. Such a flood can spend the daily quota on Workers Free and stop pushes for everyone until the reset; nothing leaks. Workers Paid has no daily cap.

## 10. Versions

| Part | Where its version is | Who reads it |
|---|---|---|
| The relay's routes | the path, `<base>/v1/…` | the relay |
| The seal | byte 0 of every sealed value | the relay |
| Each sealed layout (challenge, attested key, handle, ticket) | byte 0 of its plaintext | the relay |
| Client data | its `v` field | the relay |
| The push request and answer | the route's version | the relay, a sender |
| The APNs payload | its `v` field | the app |
| The blob | not the relay's: its format is between the app and its senders | the app, a sender |
| The provider token | Apple's format | Apple |
| What a sender signs at v2 (§ 15.2) | its first line | the relay |
| The sealed payload (§ 17) | its first byte | the app |
| The push that carries a ticket (§ 18.3) | the `v` in its `proof` | the app |
| A handle's fingerprint, and the key of a count (§ 21, § 18.4) | the label in it | the relay |

**How a newer part meets an older one:**

- **An old app, a newer relay.** The relay keeps serving every route version that a supported app release still uses. It reads every seal and layout version it ever wrote for at least one handle life (60 days, or the instance's own, § 21.4) after it stops writing it, and attested keys for their full 365 days, or until the apps re-attest.
- **A newer sealed value, an older relay** (a rollback, or two versions serving at once). A seal or layout version byte higher than the relay knows is `newer_version` (§ 2): `again` at push, `503 unavailable` at `attest`, `mint`, `handles` and `end`. Nothing is deleted, and the deployment rules of § 2.2 keep it from happening. A keyed handle (§ 14.2) is such a value at a relay from before it. A relay refuses a handle over 774 characters by its header alone, so a layout whose handles can be longer takes a new seal version as well as its own: with the layout version alone, such a handle would be dead at the older relay.
- **A new app, an old relay.** The app calls its newest route version. A `404 unknown_version` lists what the relay serves, and the app uses the newest it also speaks. If none, it mints nothing.
- **A newer sender, an old relay.** A sender uses the relay's newest route version it speaks. A relay version it doesn't speak is a `404`: it sends nothing and keeps its handles (§ 8.2).
- **A push answer a sender doesn't know.** A v1 relay answers only `accepted`, `gone`, `again` and `refused`. A sender treats any other string as `again` (§ 8.2).
- **An APNs payload the app doesn't know.** The app ignores what it can't read.
- **Who refuses, and with what:** the relay refuses an unknown route with `404 unknown_version`, unknown client data with `400 bad_request`, an unknown sealed value as that value's refusal (`challenge_invalid`, `attested_key_invalid`, `ticket_invalid`, or `gone` for a handle; a handle under a key ID it doesn't hold answers `again`, § 2), and a newer one with `503 unavailable` or `again`. No part ever guesses at a version it doesn't know.

## 11. What the relay sees, keeps and logs

- **It sees:** at a mint, the APNs token, the App Attest objects, and the caller's address; at a push, each handle's contents once opened (the token, the app ID, the environment), the blobs, the number of pairs, and the caller's address. Cloudflare adds the address in `cf-connecting-ip`, `x-real-ip` and `cf-ipcountry`.
- **It doesn't learn how many senders a device uses**, when the app always asks for 20 handles (§ 6.4).
- **The most sensitive thing it could learn.** At each push, the relay opens the handle and sees the device's APNs token, in a request from the sender's address. If it logged them, it could build a map of which senders reach each device, and how often. The relay is built never to keep or log either, and that promise is the only protection. The relay receives no sender ID. Oblivious HTTP ([RFC 9458](https://www.rfc-editor.org/rfc/rfc9458)), with a separate relay in front, is a possible later step that would hide a sender's address from this relay. It is named here as a possibility, not a promise.
- **It can't read a blob** encrypted to a key only the app holds. The relay checks a blob's encoding and size, and never looks inside it, whoever sealed it.
- **It keeps nothing.** No storage of any kind: no KV, D1, Durable Objects, R2, Cache API or Analytics Engine binding. Every value it needs later, it seals and hands back. **Two parts of v2 are exceptions, each off until an instance turns it on:** § 18's proof keeps a count for a minute, and ending a handle keeps a fingerprint and a date. § 19 says exactly what they keep. An instance that turns on neither has no store.
- **It logs nothing** about a token, a handle, a blob or an address. It writes nothing per request to the console. An error answers a code and never echoes the request. An instance's Wrangler file turns Cloudflare's logs off: `observability.enabled: false` with `logs.enabled: false`, `logs.invocation_logs: false`, `traces.enabled: false` and `issues.enabled: false`; `logpush: false`; no `tail_consumers` and no `streaming_tail_consumers`; `workers_dev: false`, `preview_urls: false`. A live tail (`wrangler tail`) by someone with access to the account can still watch requests while it runs; nothing is stored.
- **What Cloudflare keeps.** Cloudflare's analytics keep a sample of the requests to the relay's path for up to 31 days, with each request's address, path and user agent, and Security Events record each request a rate limiting rule blocks. Neither holds a request's body, so neither holds a token, a handle or a blob. Where an instance has a store, its host's backups may keep what the store has deleted (§ 19).
- **It doesn't say which handles share a device.** The relay's answers never say which handles share a device (§ 8.3). Failures that come together for every handle on one device, such as a `410` once the app is deleted, could let a sender guess it over time.
- **Its route fails closed** at the daily limit, so a request is never passed through to another Worker on the same hostname.
- **What it can't prevent:**
  - A request replayed inside a challenge's 120 seconds gets a second handle for the same device. The signature covers the token, so it can't name another device: the worst case is a wasted push.
  - A device whose OS has been modified can sign for any token it names. App Attest's fraud metric would hint at it, and a stateless relay doesn't fetch it. The worst case is the same.
  - A stolen handle wakes one device until it expires, or until the app ends it at an instance that allows that (§ 21), with pushes the app can't open and ignores.

§ 19 says what the v2 route changes here.

## 12. Test vectors

`vectors/` holds every byte layout and every crypto step, as JSON. `gen/` makes them:

```sh
cd gen
npm ci
node make-vectors.ts check    # rebuilds every file in memory, compares byte for byte, exits 1 on any difference
node make-vectors.ts write    # rewrites them
```

It needs Node 24 or later, and `@noble/curves` (2.4.0, pinned). Before it writes or checks anything, it reproduces RFC 6979 § A.2.5 (P-256, SHA-256, "sample"), and it round-trips and refuses every case below.

**Every key, secret, IV, nonce and blob** is the first bytes of SHA-256 of a label written in `gen/make-vectors.ts`. They exist only for these vectors. The app ID is made up (`ABCDE12345.com.example.pushapp`). The relay's clock is 1796151700 throughout.

| File | What it holds |
|---|---|
| `seal.json` | The two test secrets (key IDs 1 and 2), the AES key each derives for each purpose, and one seal with its AAD. § 13's check on the two seal settings through a rotation: before, the two-step middle state (a copy under the same key ID), after, and the refusals (the same key ID with another secret, key ID 0, a short secret, no current secret) |
| `handle.json` | A handle's fields, layout and sealed bytes, under the current and the previous key. Each case gives its refusal and its push answer. Refusals: expired, a key ID the relay doesn't hold (`again`), a retired key ID, the right key ID with the wrong secret, a changed ciphertext bit, a changed key-ID byte, a newer seal version (`again`), seal version 0, a newer layout version (`again`), layout version 0, an environment byte of 2, a token length of 0, a trailing byte, a challenge offered as a handle, too short, not base64url, an app no longer listed, and the previous key's handle after the rotation, before its key ID is listed as retired (`again`) and after (`gone`) |
| `challenge.json` | A challenge's nonce, layout and string, the clock at which it is refused, and client data with its `clientDataHash`. Client data cases: valid ones, then `v` 2 or a string, uppercase, odd-length or empty hex, `handles` 0, 21, 2.5 or a string, an unknown environment, over 2 KB, not JSON, an array, a handle as the challenge, a challenge that isn't base64url, an expired challenge, a newer challenge layout and seal version (`503`), and seal version 0 |
| `attested-key.json` | An attested key's fields, layout and seal, its key ID in both encodings, and its re-seal at a later mint. Cases under a stated policy: App Store, TestFlight and no category accepted; expired, an unlisted app, development signing, enterprise, App Attest's development environment, a dropped key ID, a changed byte, seal version 0, and a newer layout or seal version (`503`) refused. The P-256 point stands in for an App Attest key |
| `jwt.json` | RFC 6979's own check, a test APNs key (`.p8`, scalar and public key), the window's `iat`, the token, the next window's token, and a window whose raw signature is high-S, with its raw and normalised tokens |
| `push.json` | Three push requests, each with its `SEND_BUDGET` and `MAX_OPEN`, Apple's stub answers, the requests the relay must make to Apple (URL, headers, body), and the answer. The blob is 481 opaque bytes. **A mixed batch** (window 5): a duplicate inside the window, an expired handle, an oversize, empty, standard-base64 and padded blob, the previous key, Apple's `410` and `503`, pairs past the window, a duplicate of a sent device past the window (`again`), a changed handle, a key ID the relay doesn't hold (`again`), a retired key ID, an unlisted app, and a newer seal and layout version (`again`). **Apple's answers:** one pair per row of § 8.3's table, then a duplicate inside the window whose first pair Apple answered `again`. **The window and `MAX_OPEN`:** an expired handle past the window (`gone`) and past `MAX_OPEN` (`again`), and `retryAfter` 0. Then the request's own refusals: not JSON, no or empty `pairs`, a non-string or missing field, 101 pairs, and a body over 512 KB |
| `v2.json` | The v2 route (§ 14 to § 20). A keyed handle's fields, layout and seal, and its refusals. Client data v2 with each kind of sender key that is refused, and each that gives a `null`. `attest` and `mint` at v2: what each seals for its client data, with a mint at each version by the other's attested key, and one with senders' keys that aren't good. The text a sender signs, and its signature. A sealed payload with its keys, and three that don't open. Push requests, each with its settings, Apple's stub answers, the requests the relay must make to Apple, and the answer: notifications passed on as given, signatures, the order of the checks, what a background push may hold, `SEALED_ONLY`, the form of a notification, Apple's answers with each one's `retryAfter`, handles this relay can't open yet, the window and `MAX_OPEN`, and `onePerDevice`. Then the request's own refusals. `inWords` tells of one case that some JSON readers couldn't load |
| `proof.json` | § 18's proof. The key and AAD of the purpose `ticket`; a ticket's fields, layout and seal, and each kind that `handles` refuses: expired, changed, too new, sealed for another purpose, a wrong layout, and an app that may no longer use the proof. A ticket with a sender's key that isn't good, which gives a `null` in its place. `prove` with its bodies, its calls to the store, its answers, and the push that carries the ticket, byte for byte: for the third push in a minute and the fourth, for each of Apple's answers, and when the store fails. The key of a count. The settings `APP_PROOFS` and `PROOF_ALERT` |
| `ended.json` | § 21's end of a handle. The fingerprint and the day until which it is kept. `end` with its bodies, its calls to the store and its answers: a good one, a wrong token, dead handles, handles this relay can't open yet, and when the store fails. A batch at `/v1/push` and one at `/v2/push` with ended handles in them, with the one look at the list, and both again when the list can't be read. What an instance with `VERSIONS` `1` answers. The settings `ENDED_HANDLES` and `HANDLE_DAYS` |

**What isn't here:** App Attest attestations can't be made without a device and Apple, nor real assertions: `v2.json`'s are by a stand-in key. The relay's tests use Apple's public sample attestation and public assertion fixtures, and drive the routes end to end with a stand-in for Apple's certificate authority.

## 13. The relay's configuration

| Setting | Kind | What it is |
|---|---|---|
| `APP_IDS` | variable | The app IDs it mints and pushes for, `TEAMID.bundle.id`, comma-separated |
| `SEAL_KEY_CURRENT` | secret | `<key ID>:<base64 secret>`, at least 32 random bytes |
| `SEAL_KEY_PREVIOUS` | secret, optional | The same, during a rotation (§ 2.1) |
| `SEAL_KEYS_RETIRED` | variable, optional | The key IDs of seal keys that are gone for good, comma-separated: each an integer from 1 to 255. A handle under one answers `gone`, not `again` (§ 2.1). Unset, there are none |
| `APNS_KEY` | secret | The APNs `.p8` (PKCS#8), its base64 body. Line breaks and other white space are ignored, so a wrapped body works |
| `APNS_KEY_ID` | secret or variable | The APNs key's ID: 10 characters, uppercase letters and digits. It isn't secret, but it is set beside the key |
| `APNS_TEAM_ID` | variable | The team the APNs key belongs to: 10 characters, uppercase letters and digits |
| `ALLOW_DEVELOPMENT` | variable | `true` accepts App Attest's development environment and validation category 3. Default `false`. Off for a store build's instance once its development is done |
| `ALLOWED_CATEGORIES` | variable | Validation categories accepted, comma-separated: each an integer from 1 to 255, never `0` or `7` to `9`. Default `2,4` (TestFlight, App Store), plus `3` with `ALLOW_DEVELOPMENT`. List `5` (enterprise, ad hoc) only for an app distributed that way |
| `ALLOW_NO_CATEGORY` | variable | `true` accepts an attestation with no validation category (older iOS versions; § 6.3, step 3.8). Default `true` |
| `SEND_BUDGET` | variable | The send window: pairs sent per request (§ 8.3). Default 48 (Workers Free). Raise it on Paid |
| `MAX_OPEN` | variable | Pairs opened per request (§ 8.3). Default 100. Lower it if 100 doesn't fit the CPU limit |
| `BASE_PATH` | variable | The mount: `/` and a segment, repeated, with no trailing slash. Unset, the relay serves at the root |

**How the settings read:**

- **A flag** (`ALLOW_DEVELOPMENT`, `ALLOW_NO_CATEGORY`) is exactly `true` or `false`. Any other value fails the check below.
- **A count** (`SEND_BUDGET`, `MAX_OPEN`) is a positive integer, written without a sign or leading zeros.
- **A variable is read as text.** A Wrangler `vars` entry written as a JSON number or boolean (`48`, `true`) reads as its text (`"48"`, `"true"`), the same as the string.
- **`ALLOWED_CATEGORIES` and `ALLOW_DEVELOPMENT` are independent.** Listing `3` accepts category 3 on its own, with `ALLOW_DEVELOPMENT` off. `ALLOW_DEVELOPMENT` governs two things: App Attest's development environment (the AAGUID, § 6.3 step 3.6), which nothing else accepts, and category 3, which it adds to the list.
- **A request outside `BASE_PATH`** answers `404 not_found` (§ 6.1). At `push`, that is never read as `gone`: a sender keeps its handles (§ 8.2).

Only the account's owner sets the secrets. Whoever can deploy the relay holds the APNs key and the seal secrets.

**The relay checks its configuration** before it serves any request. If any check fails, every route answers `503 unavailable` and nothing is sealed, opened or sent, so a setting that fails the check never makes a handle answer `gone`. One that passes it still can: § 2.2 lists the three mistakes. The checks:

- `SEAL_KEY_CURRENT` is present, and each seal key has a key ID from 1 to 255 and a secret of at least 32 bytes.
- `SEAL_KEY_PREVIOUS`, when present, has a key ID different from the current one, or the same key ID **and** the same secret (the middle step of a two-step rotation, § 2.1). The same key ID with a different secret is refused: the relay couldn't tell which secret opens a value.
- `SEAL_KEYS_RETIRED`, when present, has its form, and names neither the current key's ID nor the previous one's. An empty value fails: leave the variable out when no key is retired.
- `APP_IDS` isn't empty, and each entry is `PREFIX.bundle.id` whose prefix is `APNS_TEAM_ID`. An APNs key pushes only to its own team's apps: Apple would answer every push for another team's app `TopicDisallowed`, which is `again` forever. An app whose App ID prefix isn't its Team ID (an old app's legacy prefix) is therefore not supported by this relay: App Attest's `rpIdHash` uses the prefix, and the relay has no way to know which team a legacy prefix belongs to.
- `APNS_KEY` parses as a P-256 key, `APNS_KEY_ID` and `APNS_TEAM_ID` have their form, and `SEND_BUDGET` and `MAX_OPEN` are positive integers.
- Each flag is `true` or `false`, `ALLOWED_CATEGORIES` has its form, and `BASE_PATH` has its form.

Removing an app from `APP_IDS` ends every handle for it, everywhere, at the first push (§ 2.2).

## The v2 route: Apple's notifications, passed on

**This route is in beta.** § 14 to § 22 describe it, and `vectors/v2.json`, `proof.json` and `ended.json` hold its vectors. The pre-release `v2.0.0-beta.1` serves it, and it hasn't been proven with Apple or on a device yet. **Until the release `v2.0.0`, anything in these sections may change, the bytes on the wire too, with no new version number.** What was made at a beta, a handle for one, may then have to be made again. Version 1 doesn't change. An older relay answers `404 unknown_version` at `<base>/v2/…`.

A relay from before § 18 and § 21 answers `404 not_found` at `prove`, `handles` and `end`, and ignores their settings: it takes no notice of a handle that was ended elsewhere.

The v2 route sends what Apple's own API takes: a sender gives Apple's headers and Apple's payload, with a handle in place of the device token, and gets Apple's answer. The relay adds the token and its provider token, and nothing else. What is sent is between a sender and its app.

An instance serves it only when its settings say so (§ 20). A new release of the relay never starts to take visible pushes by itself.

## 14. The v2 routes

`<base>/v2/challenge`, `attest`, `mint` and `push`, and, where an instance turns them on, `prove` and `handles` (§ 18) and `end` (§ 21). What every route shares is § 6.1.

`challenge` is v1's (§ 6.2). `attest` and `mint` are v1's (§ 6.3, § 6.5) with client data v2, and the same limits. An attested key from v1 mints at v2, and one from v2 at v1:

```json
{"v":2,"challenge":"…","apnsToken":"<lowercase hex>","apnsEnvironment":"production","senderKeys":["<base64url, 32 bytes>","…"]}
```

- `senderKeys` replaces `handles`: 1 to 20 Ed25519 public keys. The answer has one handle for each, in the same order.
- **A key that is no usable point gets `null` in its place,** and the others get their handles: one sender's bad key must not cost the other senders theirs (§ 14.3). That is a key that [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032) § 5.1.3 doesn't decode to a point of the curve, and one of the eight points of small order. Signatures that pass for such a point can be made without any private key, and libraries differ on whether they take them. For the app a `null` is that sender's fault: it hands out the other handles, and asks that sender for another key.
- **What an app can see by itself is `400 bad_request`** for the whole request: a key that isn't base64url (§ 1) of 32 bytes, with padding or with spare bits set too, and one that stands twice. So the app checks each key before it sends the list. It leaves out a key of the wrong form, and of two that are the same it keeps the one it had first. Then it tells the sender whose key it left out.
- **One key for each handle, never shared.** A sender makes a new key pair for each subscription and gives the app the public half. Two handles with one key would tell the relay that they have one sender.
- **An app should always send 20.** It fills up the list with keys that it makes and throws away, and discards their handles, so the relay never learns how many senders a device has.
- **A renewal may bring new keys,** and a sender should make a new pair for each one.

### 14.1 Where a sender keeps its keys

A sender needs two private keys for each subscription: one that signs (§ 15.2) and one that seals (§ 17). It may **derive both from one secret of its own,** with HKDF, from the key's use, the subscription's ID and a random value of 16 bytes or more, so that there is one thing to guard.

- **The random value is made anew for each renewal, and saved with it.** A renewal's number won't do: data restored from a backup goes back to an old number, and the next renewal would make a key pair that was used before.
- **Keep that secret apart from the data and its backups.** A copy of the data then holds handles that nobody can use.
- **When the data moves or is restored, the secret goes with it, by a way of its own.** The handles then go on working, on any host.
- **When the secret is lost,** every keyed handle is of no use, and the app can't open what the sender seals. The sender makes a new secret, and tells each app its new public keys the next time they speak. The app asks the relay for a new handle. Until then nothing visible arrives on that device.

### 14.2 The handle, layout 2

Purpose `handle`. § 5's layout with byte 0 as `0x02`, and 32 bytes more at the end: the sender's public key.

- **No handle is longer than 774 characters:** a keyed one with the longest app ID and token. A longer string is no handle, and the relay refuses it without decoding or opening it. Its header (§ 2) still counts, as for any string: a newer relay may make longer handles, so a newer seal version, or a key ID that the relay doesn't hold, is `again` at v1 and `try_again` at v2. Any other is dead. The layout version isn't read, since it is inside what the relay doesn't open. So **a layout whose handles can pass 774 characters takes a new seal version too** (§ 10), and the header tells it.
- A handle of layout 2 is a **keyed** handle, and one of layout 1 is **keyless**.
- **A keyless handle sends background pushes alone at v2.** Whoever holds one can push with it. Nothing shows, but it isn't harmless: Apple allows an app only a few background pushes, and keeps only one notification for an app while its device is offline, so a thief's push may push out an alert that waits.
- **A keyed handle works at `/v1/push` too,** with no signature. What v1 sends is silent, and a sender keeps a way back.
- **Reading comes before writing** (§ 2.2, § 10): a release that reads layout 2 is deployed before `VERSIONS` lets an instance write it. An older relay answers `again` for one.

### 14.3 The sender isn't trusted

This holds for both proofs, App Attest's and § 18's, and for ending a handle (§ 21).

- **It can't get a handle by itself.** One comes from an attestation, or from a ticket that only the device receives. The app asks the relay itself, at an address that the app holds. It never takes the relay's address from a sender: that sender would be given the token.
- **It can't turn a handle into a token.** No answer shows one. Only someone who already has the token can find out that it is a handle's, and it costs them the handle in all but one rare case (§ 21.2).
- **It can't show anything with a handle that was made for another sender.** That takes the other one's private key (§ 15.2). A handle alone is good for background pushes, as § 14.2 says.
- **It can't read a ticket,** and an app takes none that it didn't ask for (§ 18.3).
- **It can't end another sender's handle,** and it can't go on using its own once the app has ended it.

## 15. The push

### 15.1 The request

```
POST <base>/v2/push
{
  "notifications": [{
    "handle": "<base64url>",
    "headers": {"apns-push-type": "alert", "apns-priority": "10", "apns-collapse-id": "…"},
    "payload": "{\"aps\":{\"alert\":{\"body\":\"New message\"},\"mutable-content\":1},\"sealed\":\"…\"}",
    "signature": "<seconds>.<base64url, 64 bytes>"
  }],
  "onePerDevice": false
}
```

| Field | Rule |
|---|---|
| `handle` | A handle from this relay |
| `headers` | Apple's headers, each value a string: `apns-push-type`, which is required, and `apns-priority`, `apns-expiration`, `apns-collapse-id`, `apns-id` and `apns-topic`. Any other name is refused |
| `payload` | Apple's payload **as a string**. Apple gets these exact bytes. The relay never writes them anew |
| `signature` | Required for a keyed handle (§ 15.2). With a keyless one it is left out, and the relay doesn't look at what a string there says |
| `onePerDevice` | A boolean, optional (§ 15.4) |

- **A header's name** is written exactly as here, in lowercase. **Its value** is 1 or more characters from `0x20` to `0x7e`, with no space at either end. Else `bad_notification`.
- **`apns-topic`** left out is the handle's bundle ID. Given, it is that bundle ID, or begins with it and a dot, as some push types need. Any other is `bad_notification`. A background push takes only the bundle ID itself (below). `mdm` can't be sent, since its topic comes from a certificate and not from an app.
- **A header left out isn't sent,** and Apple's default holds. Apple's default priority is 10, which it calls an error for a background push: a sender gives `5` there.
- **The relay judges no value** beyond this section and § 20. Apple does.
- **What refuses the whole request,** before any handle is opened. The checks run in the order written:
  - `413 too_large`: a body over 1,048,576 bytes. `413 too_many`: more than 100 notifications.
  - `400 bad_request`: not JSON; no `notifications`, or an empty one; a notification without a string `handle`, an object `headers` with string values, and a string `payload`; a `signature` that is neither a string nor `null`; a `onePerDevice` that is neither a boolean nor `null`.
  - `null` in those last two is the same as left out.
  - A missing `apns-push-type` refuses only its own notification (`bad_notification`). With `onePerDevice` it is `400` for the request (§ 15.4).

**What a background push may hold.** At `apns-push-type: background`, `aps` is exactly `{"content-available":1}`: no alert, sound or badge. Anything may stand beside `aps`. And `apns-topic` is the bundle ID itself or left out, so that a background push never goes by another push type's topic. Else it is `not_allowed`. This holds for every handle and every instance, and it is what makes "background alone" mean that nothing shows. What stands beside `aps` says nothing of who sent it: an app trusts only what `sealed` opens to (§ 17).

**A payload that the relay checks has one form.** The relay sends the sender's bytes, and another reader may read an odd one otherwise: with two `aps` keys, one parser keeps the first and another the last. So where the relay judges what a payload holds (a background push, and every push under `SEALED_ONLY`, § 20), the string must be equal to `JSON.stringify(JSON.parse(payload))` as ECMAScript has it. That is compact JSON, with no repeated key and no escape that isn't needed. Nor may any string in it hold a lone surrogate, written as an escape, or any key U+0000: ECMAScript lets both pass, and another parser may cut or refuse them. Else it is `not_allowed`. The relay judges no other payload, and takes it in any form.

Two things to watch for in a sender:

- **Some JSON libraries escape more.** .NET's `System.Text.Json`, by default, writes `+`, `<`, `&`, `'` and every letter beyond ASCII as `\u…`, and even its most relaxed encoder still does so for an emoji. Every such push is refused. The sure way is to write a checked payload as a fixed string, in which only the base64url of `sealed` changes.
- **A key that is a whole number,** such as `"1"`, comes before all others in ECMAScript, wherever it stood. A sender uses no such key.

**The relay's checks, in order,** for each notification: `MAX_OPEN` by position, the handle (and whether it was ended, § 21.3), the form (`bad_notification`), the signature, the topic (`bad_notification`), what is allowed (`not_allowed`), and last the window (§ 15.4). The first that fails gives the result. The topic comes after the signature, so that a stolen keyed handle doesn't tell, by a guess at the topic, which app it is for.

### 15.2 The signature

Ed25519, with the private half of the handle's key, over the UTF-8 of:

```
blind-relay/push/v2
<seconds>
<handle>
<name>:<value>          one line for each header given, by name in ASCII order
                        (an empty line)
<payload>
```

Each line but the payload ends with one line feed, and the payload is the last thing. `<seconds>` is the sender's Unix time in decimal digits, with no sign, no leading zero and no fraction.

**How the relay checks it:** as RFC 8032 § 5.1.7, by the equation without the cofactor, with `S` below the group order and `R` compared as bytes. This is what WebCrypto does, but for one case: where `R` or the key is itself a point of small order, some versions refuse a signature that the equation takes (Node's does, and Cloudflare's doesn't). No real sender meets it, since a mint takes no such key (§ 14) and an honest `R` is never such a point. Some libraries use the equation with the cofactor, and take a signature that this rule refuses.

- **The window is 300 seconds** either way of the relay's clock, so one signature can be of use for up to 600: from a time 300 seconds ahead to 300 seconds behind. A sender whose clock is off reads the time in the answer's `Date` header.
- **A payload that isn't well-formed Unicode** (a lone surrogate) is `bad_notification`: its UTF-8 isn't what was signed.
- **A replay is possible inside the window.** The relay keeps nothing, so it can't know that it sent the same notification before. A replay carries the same words to the same device. § 17.3 says what an app does with one.
- **This key signs and does nothing else.** The key by which an app knows who sealed the words (§ 17) is another one, and never reaches the relay.

### 15.3 The answer

```
200 {"results": [
  {"status": 200, "apns-id": "…"},
  {"status": 410, "apns-id": "…", "reason": "Unregistered"},
  {"status": 429, "apns-id": "…", "reason": "TooManyRequests", "retryAfter": 1200},
  {"error": "try_again", "retryAfter": 0}
]}
```

One result for each notification, in the request's order. **`status` and `reason` are Apple's own words. `error` is the relay's,** and means that Apple gave no answer. `reason` is left out when Apple gave none that could be read: `status` alone then decides, as a reason that § 15.3's table doesn't name.

| `error` | Means | The sender |
|---|---|---|
| `handle_dead` | The handle won't open and never will, has expired, was ended by its app (§ 21), or names an app that is no longer listed | Drops the handle |
| `try_again` | Not sent, or not known to be sent: past the window (§ 15.4), a handle from a newer relay or under a seal key the relay doesn't hold, a list of ended handles that can't be read (§ 21), a failed connection, no time left, or a fault of the relay's own | Sends again after its `retryAfter` |
| `signature` | None on a keyed handle, a wrong one, or outside the 300 seconds | Keeps the handle, mends the fault |
| `not_allowed` | A push type that the instance doesn't take, any but `background` with a keyless handle, a background push that breaks § 15.1's rules for one, or a payload that `SEALED_ONLY` refuses | Keeps the handle, drops the notification |
| `bad_notification` | A header or topic that § 15.1 refuses, or a payload that is empty, isn't a JSON object, isn't well-formed Unicode, or is over 5,120 bytes | Keeps the handle, drops the notification |
| Any other word | A later relay's | As `try_again`. With no `retryAfter` beside it, after 60 seconds |

**`retryAfter`** stands on each result that the sender should send again, in seconds, and on no other. The answer as a whole has none, so one device's wait never holds up another's notification. On `try_again` it is 0 past the window or `MAX_OPEN`, and 60 otherwise. On Apple's answers it is the table's. An answer that refuses the whole request has v1's meaning (§ 6.1, § 8.2).

**What Apple's answer means for a handle.** Nothing but these ends one:

| Apple | The sender | `retryAfter` |
|---|---|---|
| `200` | Done | |
| `410` | Drops the handle | |
| `400 BadDeviceToken` | Drops the handle | |
| `400 DeviceTokenNotForTopic` | Drops the handle if it gave no `apns-topic`, or the bundle ID itself. If it gave another, the topic is the fault | |
| `400 IdleTimeout` | Keeps the handle. Sends again | 60 |
| Any other `400`, and `413` | Keeps the handle, drops the notification | |
| `403` | **Keeps the handle.** The instance's Apple key is at fault. Sends again | 60 |
| `429 TooManyRequests` | Keeps the handle. Waits, for that device | 1200 |
| Any other `429`, a `5xx`, and anything not in this table | Keeps the handle. Sends again | 60 |

- **Every re-send is signed anew,** since a signature is good for 300 seconds.
- **60 seconds after a `5xx` is this protocol's choice.** Apple advises 15 minutes. So a sender that gets the same answer again doubles its own wait each time, up to 15 minutes.
- **Three tries are plenty.** What a sender does with a request that failed as a whole is § 8.2's, read with `results` for `answers`.

**Apple's `timestamp` isn't passed on.** The same time on two handles would say that they are one device.

### 15.4 The window, and one push for each device

- **The window is § 8.3's, by position:** `MAX_OPEN` notifications are opened, and the first `SEND_BUDGET` that pass every check are sent. Every later one answers `try_again` with `retryAfter` 0. All of § 15.1's checks come before the window, the signature's too.
- **Without `onePerDevice`,** each notification in the window is sent. Two for one device both arrive.
- **With `"onePerDevice": true`,** § 8.3's step 4 holds: the first in the window for a device stands for the later ones, which get its answer and aren't sent. For background pushes only: any other push type in such a request, or none, is `400 bad_request` for the whole request, before any handle is opened, since dropping one would lose a message.
- **A sender puts notifications of one form in such a request:** the same headers, and payloads of one size. The first one's answer is the later ones' too, also when its own headers or payload are at fault. If Apple says `413` to an oversize first one, a good second one for that device gets `413` as well, and the sender drops both.
- **In that mode no result has an `apns-id`,** whether or not it stood for another. A repeated one would say that two handles are one device.

## 16. What links devices, and what doesn't

- The keys add no link. **A request does:** notifications sent together, or from one address, come from one sender, as at v1.
- **`apns-collapse-id` is in the clear.** The same value for five devices links them. A sender derives it for each subscription, for example as `HMAC-SHA256(a secret of that subscription, the message's own ID)` in base64url, and never uses the message's ID itself.
- **`apns-id`** is new for every notification, or left out.

## 17. The sealed payload

The relay takes no part in this, and can't promise it: a relay that sealed the words would have read them. It is the form that senders and apps are advised to use.

### 17.1 The form

`sealed` is the base64url of: a version byte, HPKE's `enc` (32 bytes), and the ciphertext with its tag.

Version `0x01` is HPKE ([RFC 9180](https://www.rfc-editor.org/rfc/rfc9180)) in **Auth** mode: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM, `info` the UTF-8 of `blind-relay/sealed/v1`, and the version byte as AAD. Auth mode proves to the app which sender sealed it. What it doesn't give: whoever has an app's private key can read everything sealed for it, earlier messages too, and can forge a message to that app from any sender whose public key they know. There is no forward secrecy. Another suite is another version byte, from `0x01` to `0x1f`. An app with a form of its own may keep it: only the first byte's range matters to a relay, and only under `SEALED_ONLY`.

### 17.2 What is inside

**An Apple payload again,** with two fields more:

```json
{"id":"<random, 16 bytes, base64url>","at":1796151820,"aps":{"alert":{"title":"…","body":"…"},"badge":3,"sound":"default","thread-id":"…"}}
```

- The app shows the inner `aps` in place of the outer one: title, words, sound, badge, thread and category.
- **The outer payload holds nothing of the message,** nor of the sender: fixed, general words, `mutable-content`, a sound if wanted, and `sealed`. No sender's name, tag or count goes there.
- **The outer alert must do by itself.** It is what a person sees when the app has no key yet, runs out of time, or can't open the words. So it says that something waits in the app, such as "New message", under the app's own name, and a tap on it opens the app. It never says that something failed. The badge then stays as it was until the app is opened.
- **A sender seals only for an app that has given it a key.** What an app without one gets is for the two to agree.
- **Pad** the JSON with spaces at its end to a multiple of 256 bytes, so that its size says little.
- **It fits:** 2,816 bytes inside make about 3,820 characters of `sealed`, which leaves about 270 bytes of Apple's 4,096 for the rest.

### 17.3 The app

- A notification service extension opens an alert. The app opens a background push itself.
- **An app with several senders tries each:** its own key for a subscription with that sender's public key, until one opens the words. The one that opens says who sent it. A miss costs two X25519 and a failed tag. So nothing in the clear needs to say which sender it is, and nothing should. An app ignores a background push that none of them opens.
- **The extension reads the keys where the app keeps them:** a keychain group or a folder that the two share, readable while the device is locked (after its first unlock), and never synced or restored to another device.
- **A repeat** (an `id` seen before) should make no sound. Apple can hold a replayed push for a device that is offline, up to its `apns-expiration`. So an app keeps each `id` for as long as its senders' longest expiration, or for 30 days when a sender gives none, and 10 minutes more for the signature's window (§ 15.2). An extension can't drop an alert without Apple's filtering entitlement, so it shows it quietly. With an `apns-collapse-id`, the repeat takes the first one's place.
- An `at` that is too old is the app's to judge.

## 18. A second proof of a token

App Attest doesn't exist for every app: a Mac app has none. An instance may allow another proof for the apps it names: the relay sends a sealed **ticket** to the token, and only the app behind that token can give it back.

```
app ──prove {token, keys, nonce}──▶ relay ──{nonce, ticket}──▶ Apple ──▶ the app
app ──handles {ticket}──▶ relay      (the app gets a handle for each key)
```

- **Which proof an app may use is set for each app** (`APP_PROOFS`, § 20): App Attest, this one, or both. Where no app may use this one, `prove` and `handles` are unknown routes: `404 not_found`.
- **It proves less than App Attest:** that the caller receives this token's pushes, not that it is a real copy of the app.
- **An app ID may stand for two apps.** A Mac app and an iPhone app can share a bundle ID, and naming it opens this weaker proof for the iPhone's too.
- **There is no attested key here.** Each renewal is a new proof. Taking this proof away from an app stops new handles, and ends none that it has.

### 18.1 `prove`

```
POST <base>/v2/prove
{
  "appId": "ABCDE12345.com.example.macapp",
  "apnsToken": "<lowercase hex>",
  "apnsEnvironment": "production",
  "senderKeys": ["<base64url, 32 bytes>", "…"],
  "nonce": "<base64url, 16 bytes>"
}

200 {}
```

`apnsToken` and `apnsEnvironment` are § 6.4's, and `senderKeys` is § 14's: an app sends 20 here too. `nonce` is 16 random bytes that the app makes anew for each `prove`.

**The relay's steps, in order:**

1. The body is at most 4 KB (`413 too_large`), and each field has its form (`400 bad_request`): `appId` a string, 1 to 20 `senderKeys` of 32 bytes, none twice, and a `nonce` of 16 bytes. An app can see by itself a key that isn't base64url (§ 1) of 32 bytes, and one that stands twice: it leaves such a key out before it calls, as § 14 says. Whether a key is a usable point is `handles`' to check, so that callers who have proved nothing can't make the relay do that work.
2. The app is in `APP_IDS` and may use this proof, else `403 app_not_allowed`.
3. The relay adds one to the token's count (§ 18.4). If the store fails, or the host can't let work go on after an answer (§ 22), it is `503 unavailable`, and nothing is sent.
4. **It answers `200 {}`.**
5. After the answer, and only if the count is 3 or less, it seals the ticket and sends it to the token, once, within 10 seconds. Whatever Apple says is dropped.

**The answer never tells anything about the token:** not whether Apple took the push, and not whether the count was over its limit. Either would tell whoever knows a token whether the app is still there. That is why the answer goes out first: its timing would tell the same.

### 18.2 The ticket

Sealed as § 2 says, for the purpose `ticket`. **Layout v1:**

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | layout version, `0x01` |
| 1 | 4 | `expiresAt`, u32: the relay's clock plus 3,600 seconds |
| 5 | 1 | APNs environment: `0` development (sandbox), `1` production |
| 6 | 1 + n | app ID, `str8` |
| 7 + n | 1 + t | APNs token, a `u8` length (1 to 255) then the bytes |
| 8 + n + t | 1 | `k`, the number of senders' keys, 1 to 20 |
| 9 + n + t | 32 × k | the keys, in `prove`'s order |

For a 30-byte app ID, a 32-byte token and 20 keys it seals to 741 bytes, or 988 characters. The longest is 1,586 characters.

- **It is a secret.** Whoever holds it gets the handles for the keys inside it, and for no others. It goes to the device through Apple, and never to the caller of `prove`.
- **Not single-use.** Given back twice within its hour, it gives two sets of handles for the same keys. So an app that got no answer from `handles` sends the same ticket again.
- **An app deletes it** once it has its handles.

### 18.3 The push that carries it

```
POST https://api.push.apple.com/3/device/<token>          (or the sandbox, as in § 8.4)
authorization: bearer <the provider token, § 7>
apns-push-type: alert
apns-priority: 10
apns-topic: <the app ID's bundle part>
apns-expiration: 0
apns-collapse-id: blind-relay-proof
content-type: application/json

{"aps":{"alert":<PROOF_ALERT>,"interruption-level":"passive","mutable-content":1},"proof":{"v":1,"nonce":"<the app's own>","ticket":"<base64url>"}}
```

The body is exactly that, with no spaces. It is under 3,000 bytes for the longest ticket and alert.

- **It is an alert, not a background push:** Apple holds those back too often for an app that waits for one. So the app asks for the permission to show notifications before it calls `prove`.
- **The alert is passive and has no sound,** and its words are the instance's own (`PROOF_ALERT`, § 20). The one collapse ID makes several of them show as one.
- **Apple tries it once and never stores it,** which is what `apns-expiration: 0` asks for. Apple stores one notification for an app while its device is offline, so a stored ticket, which any stranger with the token can cause, could push out an alert that waits. An app that waits for a ticket is online.
- **A stranger who knows a token can put these words in that device's list at any time,** up to 4,320 times a day. So they ask for nothing and report no fault.
- **`PUSH_TYPES`, `SEALED_ONLY` and `OUTER_ALERT` say nothing about this push.** They judge what senders send, and this is the relay's own. Naming an app in `APP_PROOFS` is what allows it.

**What the app does with it:**

- An app in front takes the ticket and shows nothing. An app's extension may take it when the app isn't in front, and keep it for the app.
- **The app takes a ticket only with the nonce of its last `prove`, and only while it waits for one.** Anyone who knows a token can call `prove` with keys of their own, and a sender can push a payload that looks like this one. Neither knows the nonce.
- **After a minute without a ticket it gives up** until its next try. It can't know why none came.

### 18.4 The count for a token

Without a limit, anyone who knows a token could send it one alert after another. So a token gets at most **3 tickets in each minute of the relay's clock**.

```
key    = HKDF-SHA256(ikm = the current seal secret, salt = "blind-relay/count/v1", info = "ticket", length = 32)
minute = floor(now / 60) × 60
count  = HMAC-SHA256(key, u32(minute) ‖ the token's bytes)
```

The store adds one to the number under `count`, gives it back, and may forget it from `minute + 60` on (§ 22).

- **It is exact:** the store gives no two requests the same number. As the minute is the clock's, up to 6 tickets can fall within any 60 seconds, across the end of one.
- **The name of a count shows no token,** and differs from minute to minute, so two counts of one token can't be told to be one token's without the seal secret.
- **A rotation of the seal secret starts the counts anew.** That is worth 3 more tickets, once.
- **A stranger who knows a token can use up its limit,** with three calls at the start of each minute, and the app's own ticket then doesn't come. For as long as the stranger goes on, the app gets no new handle by this proof. The handles it has work until they expire.
- **A token that somebody made up has a count of its own,** and the relay asks Apple about it. What holds back a flood of those is the limit for an address, in front of the relay (§ 9.1).

### 18.5 `handles`

```
POST <base>/v2/handles
{"ticket": "<base64url>"}

200 {"handles": ["<base64url>", null, "…"], "handleExpiresAt": 1798743700}
```

One entry for each of the ticket's keys, in order: a keyed handle, or `null` for a key that isn't good. It needs no store.

1. The body is at most 4 KB (`413 too_large`), and `ticket` is a string (`400 bad_request`).
2. The ticket opens for the purpose `ticket`. A `newer_version` is `503 unavailable`, and any other refusal of § 2, or a string that isn't base64url, is `401 ticket_invalid`. Past `expiresAt` it is `401 ticket_expired`.
3. Its app is still in `APP_IDS` and may still use this proof, else `403 app_not_allowed`.
4. The relay seals a handle for each key. **A key that is no usable point (§ 14) gets `null` in its place,** and the others get their handles: one sender's bad key must not cost the other senders theirs (§ 14.3).

**What the app does with an answer:**

| Answer | On `prove` | On `handles` |
|---|---|---|
| No answer, `500`, `503`, Cloudflare's `429` or 1027 | A new `prove` with a new nonce, after a minute at the earliest | The same ticket again, within its hour |
| `ticket_invalid`, `ticket_expired` | n/a | A new `prove`, once |
| `app_not_allowed` | Stop asking until the app updates, or for 7 days, whichever comes first | The same |
| A `null` in `handles` | n/a | That sender's fault. The app hands out the other handles, and asks that sender for another key |
| `400`, `405`, `413`, `404 not_found` | Nothing until the next renewal: it's a bug, or the instance doesn't allow this proof | The same |

A `404 unknown_version` is § 10's. In every case the app keeps the handles it has.

## 19. What the relay sees, at v2

What § 11 says, and also: each notification's headers, its outer payload, its size, the handle's public key and the signature. It logs and keeps none of it, but for what the table below names.

**Two exceptions to "keeps nothing".** Each is at an instance that turns its part on, and nowhere else:

| Part | What the store holds | Until |
|---|---|---|
| § 18's proof | A number, under a keyed hash of a token and a minute | The minute is over |
| Ending a handle (§ 21) | A fingerprint of an ended handle, and a day | That day: the first midnight, UTC, after the handle would have expired |

- **Never in the store:** a token, a handle, an app ID, a sender's key, an address, or the time of a request.
- **What is over is deleted** the next time that either part writes to the store. So the last entries can stay longer than the table says, when nobody ends a handle or asks for a ticket after them. They no longer do anything.
- **A host's backups keep more.** What the store has deleted stays in them for as long as they last, and they can show when each entry was written. Cloudflare's D1, for one, [always keeps such a history](https://developers.cloudflare.com/d1/reference/time-travel/): 30 days on Workers Paid, 7 on Free. An instance says so where it says what it keeps.
- **Whoever reads the store learns** how many handles were ended, the day on which each runs out, and how many tickets were asked for in a minute. Someone who also has a handle can tell whether it was ended.

`prove` also shows the relay what `mint` does, a token, an app ID, the senders' keys and the caller's address, with no proof yet that the caller has the app. `end` shows it a handle and its token again.

**The promise is narrower than v1's.** At v1 a blob is all there is. At v2 a sender can put plain words in the outer payload, and the relay and Apple could then read them. `SEALED_ONLY` narrows that. It doesn't rule it out: the relay can't know that `sealed` is sealed, and a collapse ID, an `apns-id` and the end of an `apns-topic` stay readable, and could carry words.

**The use of each version** can be read in what Cloudflare counts by path (§ 11), with nothing added at the relay. It counts requests, not notifications.

## 20. Settings

All of them leave an instance as it was at v1.

| Setting | Default | What it is |
|---|---|---|
| `VERSIONS` | `1` | The route versions served: `1`, or `1,2` |
| `PUSH_TYPES` | `background` | The push types taken at v2, comma-separated. `*` takes any, new ones of Apple's too |
| `SEALED_ONLY` | `false` | `true`: every payload at v2 holds what is below, and nothing more |
| `OUTER_ALERT` | none | The one outer `alert`, as compact JSON. Needed with `SEALED_ONLY` when `PUSH_TYPES` isn't `background` alone |
| `APP_PROOFS` | none | How each app may prove its token (§ 18): `<app ID>:<proof>`, comma-separated. The proof is `attest`, `push` (§ 18's) or `attest+push`. An app that isn't named here has `attest` |
| `PROOF_ALERT` | none | The `alert` of the push that carries a ticket, as compact JSON, such as `{"body":"Setting up notifications"}`. Needed when an app may use `push` |
| `ENDED_HANDLES` | `false` | `true`: an app can end a handle, and every push checks the list (§ 21) |
| `HANDLE_DAYS` | `60` | The life of a new handle, in days. Over 60 only with `ENDED_HANDLES` (§ 21.4) |

**An app whose proof is `push` alone** can't use App Attest at this instance: `attest` and `mint` answer `403 app_not_allowed` for it, at both versions: `attest` in § 6.3's step 3.4, as for an app that isn't listed, and `mint` in § 6.5's step 2.

**Their forms:**

- `VERSIONS` is `1` or `1,2`. `SEALED_ONLY` is a flag (§ 13).
- `PUSH_TYPES` is `*` alone, or one or more names of lowercase letters, with commas and no spaces.
- `OUTER_ALERT` is a JSON object equal to its own `JSON.stringify(JSON.parse(…))`. With so much as one space more, no checked payload could hold it. As in § 15.1, no string in it holds a lone surrogate, and no key U+0000.
- `APP_PROOFS` is one or more entries, with commas and no spaces. Each app ID in it is in `APP_IDS` too, and stands there once.
- `PROOF_ALERT` has `OUTER_ALERT`'s form, and is at most 1,024 bytes. At least one of `title`, `subtitle`, `body`, `title-loc-key`, `subtitle-loc-key` and `loc-key` in it is a string that isn't empty: without words, Apple runs no extension that could take the ticket.
- `ENDED_HANDLES` is a flag. `HANDLE_DAYS` is an integer from 60 to 365, with no sign or leading zero.
- A setting that is needed and missing is out of form.

**Under `SEALED_ONLY`:**

- Beside `aps` stands `sealed` or nothing. It is base64url of at least 50 bytes, whose first byte is from `0x01` to `0x1f`. Text rarely begins with such a byte, so most words put there by mistake are refused.
- At `background`, `aps` is as § 15.1 says. At any other push type it holds `alert`, equal to `OUTER_ALERT`, and may hold `"mutable-content":1` and `"sound":"default"`. Nothing else: the badge is inside.

**A setting that v2 alone reads** (`PUSH_TYPES`, `SEALED_ONLY`, `OUTER_ALERT`, `PROOF_ALERT`), when it is out of form, answers `503 unavailable` on the v2 routes alone, and `/v1` goes on. While `VERSIONS` is `1`, they answer `404 unknown_version` as before: the instance doesn't serve v2.

**A setting that both versions read** (`VERSIONS`, `APP_PROOFS`, `ENDED_HANDLES`, `HANDLE_DAYS`), when it is out of form, answers `503` on every route, as a v1 setting does (§ 13).

**`MAX_OPEN` at v2.** A signature costs more to check than a handle to open, and every check comes before the first push goes out, so a request that runs out of CPU sends nothing. Measure an instance's CPU for each request before raising `MAX_OPEN` where v2 is served.

## 21. Ending a handle

A handle works until it expires. At an instance with `ENDED_HANDLES` on, its app can end it early: when it no longer trusts a sender, or when a person signs out. The relay keeps a list of the handles that were ended, and every push checks it.

**An app ends each handle, not a sender.** A sender may hold several for one device: a renewal gives it a new one while the old one still works. So an app keeps every handle that it has handed out, until it expires, together with the token it was made for. One that it no longer has, it can't end. Handles that it kept to itself (§ 14) need no ending.

### 21.1 What the relay keeps

```
fingerprint = SHA-256(UTF-8 of "blind-relay/ended/v1" ‖ the handle's bytes)
until       = (floor(expiresAt / 86400) + 1) × 86400
```

The handle's bytes are what its base64url stands for: the whole sealed value (§ 2). A handle has one spelling (§ 1), and nobody can change it into another that opens, so it has one fingerprint. That holds through a rotation of the seal secret too.

`until` is the first midnight, UTC, after the handle expires. A whole day, and not the second, so that the list doesn't show which handles were made together. From then on the entry may be forgotten: the handle has expired by itself.

Only a handle that this relay made gets into the list, and only by someone who knows its token. So a stranger can't fill it.

### 21.2 `end`

```
POST <base>/v2/end
{"handle": "<base64url>", "apnsToken": "<lowercase hex>"}

200 {}
```

It takes a handle of either layout, from either version. Where `ENDED_HANDLES` is off, it is an unknown route: `404 not_found`.

1. The body is at most 4 KB (`413 too_large`), `handle` is a string, and `apnsToken` has § 6.4's form (`400 bad_request`).
2. The relay opens the handle. `newer_version` and `unknown_key` are `503 unavailable`: the handle may work again later, so the app must try again. **Any other handle that doesn't open, and one that has expired, is `200 {}`,** and nothing is kept. An app ID that is no longer listed changes nothing here: the app may be listed again.
3. If `apnsToken` is the handle's own token, the relay adds the fingerprint and `until` to its list. If it isn't, the relay looks the fingerprint up instead and drops what it finds, so that a store that fails altogether answers the same for both. When the call fails, it is `503 unavailable`.
4. `200 {}`. After an add, no request that then comes to a push route sends anything by that handle. One that looked at the list just before may still send.

**Why the token is asked for.** The app has it, and no sender does (§ 14.3). If a handle alone were enough, someone with a copy of a sender's data could end all of its handles at once, and its people would get no notifications until their apps next renewed. A sender that is done with a handle only has to drop it.

**What the answer doesn't say.** `200` comes for a handle that was just ended, for one that was ended before, for a dead one and for a wrong token. So the answer doesn't say that a token was wrong, and an app takes care to send the one that the handle was made for. Someone who holds a handle and guesses at its token can still find out that a guess was right: the handle is then dead at the next push. That ends the handle, and a token is too long to guess: they must have it already. In one case it costs no handle: while a store takes no new entries and still answers look-ups (a full disk, say), a right token gets `503` and a wrong one `200`. The time an answer takes can show a right token too, at the same cost: that request ends the handle. Whether a handle opens can show, in a `503` or in the time an answer takes. That is no news to whoever holds it: a push says the same.

**On a `503`, or no answer,** the app keeps the handle and tries again: after a minute, then at each start until it gets its `200`. Ending a handle twice changes nothing.

### 21.3 What a push does

**One look at the list for each request,** at `/v1/push` and `/v2/push` alike, whatever `VERSIONS` says. The relay opens the handles up to `MAX_OPEN`, and asks the store at once for all that opened. When none did, it doesn't ask. A handle that stands twice in a request may be asked about once or twice: no answer depends on it. This comes before every other check on a pair or notification (§ 8.3, § 15.1).

- **An ended handle answers as a dead one does:** `gone` at v1, `handle_dead` at v2. The sender drops it. It isn't told why, though one that remembers when it got the handle can guess, since the handle died early.
- **It takes no place in the window,** and doesn't stand for another handle of the same device, which is sent as if it stood alone.
- **It fails closed.** When the list can't be read, nothing in the request is sent. Each handle that opened answers `again` at v1, and `try_again` at v2, with a `retryAfter` of 60. The others answer as always. No sender drops a good handle for it.

### 21.4 A longer life

With a list, a stolen handle no longer has to be waited out, so an instance may make handles live longer: `HANDLE_DAYS`, up to 365. It helps an app that is opened rarely, whose handles would otherwise run out.

- **It holds for handles made from then on.** One that exists keeps the date sealed in it, also when the setting goes down again.
- **The previous seal secret is held for the longest life that a handle in use was made with, plus 5 days** (§ 2.1). At 365 days that is 370, and as the relay holds two secrets at most, the next planned rotation waits that long. An emergency rotation waits for nothing, as ever.
- **An app renews at a third of the life,** which it reads from `handleExpiresAt`.
- **`HANDLE_DAYS` over 60 without `ENDED_HANDLES` is out of form** (§ 20).

### 21.5 When the list is lost

**Ended handles work again until they expire,** if the store is emptied, if it is restored from an older copy (those ended since that copy), if `ENDED_HANDLES` is turned off, or if a release from before this section serves the instance. Turned on again with the same store, the list holds again. The same is lost if the relay's clock was ahead for a time: what the store forgot by that clock doesn't come back when the clock is right.

- The relay can't notice any of these. The operator can: after a loss, an emergency rotation (§ 2.1) ends every handle there is, and each app makes new ones.
- Two instances with the same seal secret open each other's handles, so they need one list between them.
- An app that wants more than the list's word also throws away its own key for that sender (§ 17.3). What the sender seals then doesn't open, though the outer alert would still show.

## 22. The store, and what a host gives the relay

**An instance that turns on neither § 18's proof nor `ENDED_HANDLES` has no store,** and needs none of this section.

The store holds two small tables, and does four things. This protocol names no product: a database of the host's or a file on a server will do, if it keeps the promises below.

| Call | It is given | It gives back | It promises |
|---|---|---|---|
| Look up | 1 to 100 fingerprints | Those that are in the list | It sees every entry whose adding was answered before, from anywhere. A copy that lags behind won't do |
| Add | A fingerprint and its `until` | Nothing | Once it answers, the entry stays until `until`. Adding one that is there changes nothing |
| Count | A count's name and its `until` | The number, this one included, from 1 | No two calls for one name get the same number, also when they come at once. One name always comes with the same `until` |
| Forget | The relay's clock | Nothing | Every entry and count whose `until` is that time or earlier goes, and no other |

A fingerprint and a count's name are 32 bytes each, and `until` is Unix seconds. No call needs another one to be part of the same transaction.

**Any call may take time, and may fail.** One that hasn't answered after 5 seconds counts as failed, and so does every call at a host that gives no store. The relay doesn't call again by itself. **An answer that isn't whole is a failed call too:** a look-up made in parts fails when one part does, and a count that isn't a whole number from 1 is no count.

| What fails | The relay answers | What may have happened anyway |
|---|---|---|
| Look up, at `/v1/push` | `again` with `retryAfter` 60, for each handle that opened | Nothing is sent |
| Look up, at `/v2/push` | `try_again` with `retryAfter` 60, for each handle that opened | Nothing is sent |
| Add, or its look-up, at `end` | `503 unavailable` | The handle may be ended. Asking again is safe |
| Count, at `prove` | `503 unavailable` | The count may have gone up. No ticket is sent |
| Forget | As if it had worked | What is over stays until the next time |

**The relay has the store forget** each time that `end` or `prove` has written to it, before or after the answer goes out: no answer depends on how that goes. A host may also do it by its own clock.

**A flood at `prove` can reach the pushes.** Each `prove` writes to the store, and where both parts are on, every push needs a look-up from it. If a flood makes the store slow, look-ups fail, and pushes wait for everyone. The two tables need nothing from each other, so a host may keep them in two stores. The limit for an address (§ 9.1) comes first.

**What else a host gives:** each request, the settings, a clock, random bytes, and a way to reach Apple over HTTP/2. For `prove` there is one thing more: **a way to finish work after the answer has gone out,** for at least 15 seconds. Without one, `prove` is `503 unavailable`. The relay never asks a host for the caller's address. Nothing here needs Cloudflare: where this text names it, another host does the same by its own means.
