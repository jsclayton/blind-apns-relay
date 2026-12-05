# Public App Attest fixtures

Real App Attest attestations and an assertion, published by others, that `test/appattest.test.ts` checks
with the relay's verifier. None of them was made against this relay's challenge, so they test the
verifier, not the routes. The routes are tested end to end with a stand-in for Apple (`test/attest-kit.ts`).

Every leaf certificate here has expired, so each attestation is checked at a clock inside its leaf's life,
and refused at today's.

| File | Source | Licence | SHA-256 | App ID | Leaf valid | `clientDataHash` |
|---|---|---|---|---|---|---|
| `attestation-development.json` | [node-app-attest](https://github.com/uebelack/node-app-attest/blob/493d029e2d6a7e6bc8b4e4d032b01fb204b85c39/test/fixtures/attestation-development.json), unchanged | MIT | `77950c23…1fd8fac` | `V8H6LQ9448.io.uebelacker.AppAttestExample` | 2024-02-03 to 2025-01-08 | SHA-256 of the base64-decoded `challenge` |
| `attestation-production.json` | [node-app-attest](https://github.com/uebelack/node-app-attest/blob/493d029e2d6a7e6bc8b4e4d032b01fb204b85c39/test/fixtures/attestation-production.json), unchanged | MIT | `ee3fc122…642dbab35` | the same | 2024-02-06 to 2024-12-21 | the same |
| `assertion.json` | The assertion, public key and payload of node-app-attest's [`test/verifyAssertion.test.js`](https://github.com/uebelack/node-app-attest/blob/493d029e2d6a7e6bc8b4e4d032b01fb204b85c39/test/verifyAssertion.test.js), copied into JSON | MIT | | `V8H6LQ9448.io.uebelacker.AppAttestExample` | | SHA-256 of `clientData` |

`LICENSE-node-app-attest` is node-app-attest's MIT licence, which covers the files taken from it.

Neither attestation carries an extensions map, so the validation category is tested only with the
stand-in.
