# The relay protocol

Version 1. This document is the contract between the relay and the two kinds of client that call it:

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
purpose ∈ { "challenge", "attested-key", "handle" }
```

A secret is at least 32 random bytes.

The labels here and in the AAD below say `blind-relay`, the relay's first name. They are protocol constants: a relay that changed them could open no handle it sealed before.

**The layout:**

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | seal version, `0x01` |
| 1 | 1 | key ID, 1 to 255 |
| 2 | 12 | IV |
| 14 | n | ciphertext of the purpose's layout (§ 3 to § 5) |
| 14 + n | 16 | GCM tag |

**The AAD:** the UTF-8 of `"blind-relay/seal/v1/" + purpose`, then the two header bytes. So a value sealed for one purpose never opens as another, and a changed version or key ID fails the tag.

**Opening, in order:**

| Check | Refusal |
|---|---|
| At least 30 bytes | `too_short` |
| Byte 0 is `0x01` | `newer_version` when byte 0 is higher than any seal version the relay knows, else `unknown_version` |
| The relay holds a secret for byte 1 | `retired_key` when `SEAL_KEYS_RETIRED` (§ 13) lists byte 1, else `unknown_key` |
| AES-GCM opens with this purpose's key and AAD | `does_not_open` |
| The plaintext's byte 0 (its layout version) is `0x01` | `newer_version` when higher than any layout version the relay knows, else `bad_layout` |
| The plaintext parses as the purpose's layout, exactly | `bad_layout` |

How each route reports these is in § 6 and § 8. A route never says which check failed beyond its own error code.

**`newer_version` is not the holder's fault.** It means a relay that is older than the one that sealed the value: a rollback, or two versions serving at once. So no route treats it as a dead value: the push route answers `again` (§ 8.3), and `attest` and `mint` answer `503 unavailable` (§ 6.1).

**`unknown_key` doesn't end a handle.** The relay can't tell why it doesn't hold that key: a secret may be missing for a moment in a rotation, or an older set of secrets may have come back. So the push route answers `again`. Only the operator can say that a key is gone for good, by listing its ID (§ 2.1): that is `retired_key`, and the push route answers `gone`. A challenge or an attested key is refused the same under both (§ 6.1), since the app makes a new one.

Every other refusal is final.

**IVs are random**, so sealing the same value twice gives different bytes. The bound is per key, and each purpose has its own key: at 2³² seals under one purpose's key, the chance of an IV repeating reaches 2⁻³². Only the `challenge` key is driven by callers who haven't proved anything, and a repeated IV there could at worst let someone forge challenges, which only widens the replay window of § 11. The `handle` and `attested-key` keys seal only after App Attest. Rotate the secret long before any key nears the bound (§ 2.1).

### 2.1 Rotation

The relay holds a **current** secret and, during a rotation, a **previous** one. Each has its own key ID, chosen by the operator. Key ID 0 is never used. The one exception is the middle step of a two-step rotation (below): the previous secret may carry the current key ID while it is **the same secret**, so the relay still holds just one key.

- The current secret seals and opens. The previous one only opens.
- **To rotate:** the new secret becomes current with a new key ID, and the old current becomes previous.
- **Keep the previous secret for 65 days**: the handle's 60-day life plus 5 days. An app that renews its handles before they expire (at 20 days, § 9) has replaced them, and handed the new ones to its senders, by then. Every mint re-seals the app's attested key under the current secret (§ 6.5).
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

A deployment that changes the seal secrets, `SEAL_KEYS_RETIRED`, a layout or seal version, or `APP_IDS` goes to every request at once:

- **Never a gradual deployment** (two versions serving at once) for such a change. While it runs, the old version can't open what the new one sealed.
- **Never a rollback** past such a change. An older relay doesn't know a newer seal or layout version.

If either happens anyway, two answers keep handles from being dropped: the push route answers `again` for `newer_version` and for a key ID the relay doesn't hold (§ 2), and senders drop at most a few blobs. A rollback that brings back an older set of secrets still costs something: an app whose attested key is sealed under a secret the relay no longer holds has to attest a new one.

**Three mistakes are not covered**, in any deployment. Each one makes every handle it touches answer `gone` at the first push, and senders drop them for good:

- **An `APP_IDS` that drops an app**: every handle for that app.
- **A `SEAL_KEYS_RETIRED` that lists a key ID whose handles are still in use**, once the relay no longer holds that key: every handle under it.
- **A wrong secret under a key ID that handles in use carry**: a mistyped copy, the two secrets mixed up, or a key ID used again for a new secret. The relay can't tell this from a changed handle, because in both cases the tag fails. § 13's check finds it only when both settings carry the same key ID, as in the middle step of a two-step rotation (§ 2.1).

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
| 1 | 4 | `expiresAt`, u32: the relay's clock plus 60 days |
| 5 | 1 | APNs environment: `0` development (sandbox), `1` production |
| 6 | 1 + n | app ID, `str8`: `TEAMID.bundle.id` |
| 7 + n | 1 + t | APNs token, a `u8` length (1 to 255) then the bytes (32 today) |

The seal's own header (§ 2) carries the seal version and the key ID. For a 30-byte app ID and a 32-byte token, a handle is 100 bytes, or 134 characters.

- **Life:** 60 days. An app should renew well before then: at 20 days, say (§ 9).
- **Every mint seals a fresh IV**, so two handles for the same token never match. An app that gives each sender its own handle keeps senders from matching their handles to learn that they reach the same device.
- **What makes the relay refuse a handle at push** (§ 8.3): not base64url, a seal refusal (§ 2), a bad layout, past `expiresAt`, or an app ID no longer listed. Each answers `gone`, except `newer_version` and `unknown_key`, which answer `again`.

## 6. The relay's routes: challenge, attest, mint

### 6.1 What every route shares

- **The base** is the relay's mount, such as `https://push.example.com/apns`. Routes are `<base>/v1/<name>`.
- **Method:** `POST` only, `Content-Type: application/json`. Anything else is `405 method_not_allowed`.
- **Errors** are JSON: `{"error": "<code>"}`, with `"step"` added for `attestation_invalid` and `assertion_invalid` (the check that failed), and `"supported": [1]` for `unknown_version`. An error never echoes a value from the request.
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
| 403 | `app_not_allowed` | The app ID isn't listed, or the environment or signing kind isn't allowed |
| 404 | `unknown_version`, `not_found` | |
| 405 | `method_not_allowed` | |
| 413 | `too_large`, `too_many_pairs` | Over § 9's limits |
| 500 | `internal` | |
| 503 | `unavailable` | The relay can't serve: a secret is missing, its configuration is invalid (§ 13), or a challenge or attested key has a seal or layout version newer than it knows (§ 2) |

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
| `gone` | The handle won't open and never will (its seal key was retired, or it was changed), has expired, names an app no longer listed, or Apple says the token is dead | Drops the handle: it will never work again |
| `again` | Not sent, or not known to be sent: the pair fell outside what the relay sends or opens in one request, its handle came from a newer relay (`newer_version`) or names a seal key the relay doesn't hold (`unknown_key`), or Apple or the network failed in a way that isn't the handle's fault | Sends that pair again after `retryAfter` |
| `refused` | The blob can't be sent: not base64url, empty, over 3,000 bytes, or Apple refused the payload | Drops that blob and keeps the handle |

`retryAfter` is in seconds, the largest that applies to any `again`: `0` for a pair past the send window or past `MAX_OPEN` (§ 8.3), `60` for `newer_version`, for `unknown_key` and after a transient failure, `1200` after Apple's `429 TooManyRequests`. With no `again`, it is `0`.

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
   1. Open the handle (§ 5). `newer_version` or `unknown_key`: `again`. Any other refusal: `gone`. Either way nothing is sent. (The seal version byte and the key ID are read before the tag, so anyone can forge a handle that answers `again` forever: one with a newer version, or one that names a key ID the relay doesn't hold. Nothing is sent for it, and nothing about any device is learned from it. In a sender's list, it costs only that sender's own sends.)
   2. Check the blob: strict base64url, 1 to 3,000 bytes. Otherwise `refused`, and nothing is sent.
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
| Handle life | 60 days | A stolen handle wakes one device, with pushes it ignores, until then |
| App renews handles at | 20 days, a recommendation | About two thirds of the handle's life is still in hand when a renewal fails, for a phone that is off for a while |
| Attested key life | 365 days, renewed at every mint | Rare new keys, as Apple asks |
| Previous seal secret held | 65 days after a rotation | The handle life plus 5 days |
| Handles per attest or mint | 1 to 20; an app should always ask for 20 | A fixed count hides how many an app uses (§ 6.4) |
| Client data | 2 KB | |
| Request bodies | `challenge` 4 KB, `attest` 16 KB, `mint` 4 KB, `push` 512 KB | An attestation is about 6 KB, about 4 KB of it the receipt. 100 pairs of 3,000-byte blobs are about 420 KB |
| Pairs per push request | 100 | |
| Pairs opened per push request (`MAX_OPEN`) | 100 (configurable) | Meant to fit Workers Free's 10 ms of CPU; lower it if it doesn't |
| Send window per push request (`SEND_BUDGET`) | 48 on Workers Free (configurable) | 50 subrequests per invocation on Free, less two spare. Up to 10,000 on Paid |
| Blob size | 1 to 3,000 bytes | 3,000 bytes keep the APNs payload under 4,096 |
| Time the relay spends sending | 30 s per request | A sender that waits 60 s for an answer (§ 8.2) gets one |

### 9.1 Per-address limits at the relay

The relay keeps no counters. An instance can add a Cloudflare WAF rate limiting rule for its zone, which acts before the Worker runs, so a blocked request doesn't count toward the Worker's daily quota. For example: path starts with the mount (`/apns/`), counted by address, **20 requests per 10 seconds**, block for 10 seconds. On the Free plan, 10 seconds is the only period and the only block time.

- A sender that sends its requests one at a time, at least 1 second apart (§ 8.2), makes at most 10 requests in any 10 seconds and stays under that limit. If it is blocked anyway, it waits 60 seconds and counts a re-send.
- An app makes two requests per renewal (a challenge and a mint), so many phones behind one carrier address are fine.
- It doesn't stop a flood from many addresses. Such a flood can spend the daily quota on Workers Free and stop pushes for everyone until the reset; nothing leaks. Workers Paid has no daily cap.

## 10. Versions

| Part | Where its version is | Who reads it |
|---|---|---|
| The relay's routes | the path, `<base>/v1/…` | the relay |
| The seal | byte 0 of every sealed value | the relay |
| Each sealed layout (challenge, attested key, handle) | byte 0 of its plaintext | the relay |
| Client data | its `v` field | the relay |
| The push request and answer | the route's version | the relay, a sender |
| The APNs payload | its `v` field | the app |
| The blob | not the relay's: its format is between the app and its senders | the app, a sender |
| The provider token | Apple's format | Apple |

**How a newer part meets an older one:**

- **An old app, a newer relay.** The relay keeps serving every route version that a supported app release still uses. It reads every seal and layout version it ever wrote for at least one handle life (60 days) after it stops writing it, and attested keys for their full 365 days, or until the apps re-attest.
- **A newer sealed value, an older relay** (a rollback, or two versions serving at once). A seal or layout version byte higher than the relay knows is `newer_version` (§ 2): `again` at push, `503 unavailable` at `attest` and `mint`. Nothing is deleted, and the deployment rules of § 2.2 keep it from happening.
- **A new app, an old relay.** The app calls its newest route version. A `404 unknown_version` lists what the relay serves, and the app uses the newest it also speaks. If none, it mints nothing.
- **A newer sender, an old relay.** A sender uses the relay's newest route version it speaks. A relay version it doesn't speak is a `404`: it sends nothing and keeps its handles (§ 8.2).
- **A push answer a sender doesn't know.** A v1 relay answers only `accepted`, `gone`, `again` and `refused`. A sender treats any other string as `again` (§ 8.2).
- **An APNs payload the app doesn't know.** The app ignores what it can't read.
- **Who refuses, and with what:** the relay refuses an unknown route with `404 unknown_version`, unknown client data with `400 bad_request`, an unknown sealed value as that value's refusal (`challenge_invalid`, `attested_key_invalid`, or `gone` for a handle; a handle under a key ID it doesn't hold answers `again`, § 2), and a newer one with `503 unavailable` or `again`. No part ever guesses at a version it doesn't know.

## 11. What the relay sees, keeps and logs

- **It sees:** at a mint, the APNs token, the App Attest objects, and the caller's address; at a push, each handle's contents once opened (the token, the app ID, the environment), the blobs, the number of pairs, and the caller's address. Cloudflare adds the address in `cf-connecting-ip`, `x-real-ip` and `cf-ipcountry`.
- **It doesn't learn how many senders a device uses**, when the app always asks for 20 handles (§ 6.4).
- **The most sensitive thing it could learn.** At each push, the relay opens the handle and sees the device's APNs token, in a request from the sender's address. If it logged them, it could build a map of which senders reach each device, and how often. The relay is built never to keep or log either, and that promise is the only protection. The relay receives no sender ID. Oblivious HTTP ([RFC 9458](https://www.rfc-editor.org/rfc/rfc9458)), with a separate relay in front, is a possible later step that would hide a sender's address from this relay. It is named here as a possibility, not a promise.
- **It can't read a blob** encrypted to a key only the app holds. The relay checks a blob's encoding and size, and never looks inside it, whoever sealed it.
- **It keeps nothing.** No storage of any kind: no KV, D1, Durable Objects, R2, Cache API or Analytics Engine binding. Every value it needs later, it seals and hands back.
- **It logs nothing** about a token, a handle, a blob or an address. It writes nothing per request to the console. An error answers a code and never echoes the request. An instance's Wrangler file turns Cloudflare's logs off: `observability.enabled: false` with `logs.enabled: false`, `logs.invocation_logs: false`, `traces.enabled: false` and `issues.enabled: false`; `logpush: false`; no `tail_consumers` and no `streaming_tail_consumers`; `workers_dev: false`, `preview_urls: false`. A live tail (`wrangler tail`) by someone with access to the account can still watch requests while it runs; nothing is stored.
- **What Cloudflare keeps.** Cloudflare's analytics keep a sample of the requests to the relay's path for up to 31 days, with each request's address, path and user agent, and Security Events record each request a rate limiting rule blocks. Neither holds a request's body, so neither holds a token, a handle or a blob.
- **It doesn't say which handles share a device.** The relay's answers never say which handles share a device (§ 8.3). Failures that come together for every handle on one device, such as a `410` once the app is deleted, could let a sender guess it over time.
- **Its route fails closed** at the daily limit, so a request is never passed through to another Worker on the same hostname.
- **What it can't prevent:**
  - A request replayed inside a challenge's 120 seconds gets a second handle for the same device. The signature covers the token, so it can't name another device: the worst case is a wasted push.
  - A device whose OS has been modified can sign for any token it names. App Attest's fraud metric would hint at it, and a stateless relay doesn't fetch it. The worst case is the same.
  - A stolen handle wakes one device until it expires, with pushes the app can't open and ignores.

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

**What isn't here:** App Attest attestations and assertions can't be made without a device and Apple. The relay's tests use Apple's public sample attestation and public assertion fixtures, and drive the routes end to end with a stand-in for Apple's certificate authority.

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
