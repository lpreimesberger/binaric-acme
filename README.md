# binaric-acme

RFC 8555 (ACME v2) building blocks for Binaric: canonical JWKs, ES384 JWS
signing with sealed keys, http-01 key authorizations, and the JSON payloads for
newAccount, newOrder and finalize. Everything is written as `.sexpr` RVSDG
graphs. The library does no network I/O. The caller POSTs the bodies it builds.

Requires `binaric` on PATH, `binaric-x509` (vendored here: `x509_csr_create_p384`
and its helpers), and `binaric-auth` / `binaric-json` (vendored here: the
base64url and JSON-escape helpers). Vendored files keep their upstream headers.

## Bundles

| Bundle | Effects | Roots |
| --- | --- | --- |
| `dist/binaric-acme-pure.bnr` | `[]` (all denied) | 8 |
| `dist/binaric-acme-crypto.bnr` | `["crypto"]` | 2 |

Pure roots: `acme_jwk_p384`, `acme_http01_key_auth`, `acme_jws_protected_jwk`,
`acme_jws_protected_kid`, `acme_jws_flattened_json`, `acme_new_account_payload`,
`acme_new_order_payload`, `acme_finalize_payload`.

Crypto roots: `acme_jwk_thumbprint_p384` (RFC 7638, SHA-256 thumbprint of the
canonical JWK), `acme_jws_sign_es384` (sealed `cap key:ecdsa_p384`, returns
`(cap, ok, jws_json, err)`).

Build and check:

```sh
binaric git init                 # once; creates .binaric/
binaric project import-dir lib   # resolve the call DAG into the store
binaric project check
binaric project test
binaric project build --all
binaric bundle inspect dist/binaric-acme-pure.bnr
binaric bundle inspect dist/binaric-acme-crypto.bnr
python3 test/oracle.py           # cross-checks + mock CA issuance (temp store deleted at exit)
```

## Policy

- **P-384 (ES384) only.** Let's Encrypt accepts P-256, P-384 and RSA and
  rejects P-521. Binaric's policy excludes P-256 and RSA-2048, so the library
  accepts P-384 only.
- **Keys stay sealed.** Account and leaf keys are `(cap key:ecdsa_p384)`
  handles, from `--key-slot` (`file://`, `software://`, `tpm2://`, or a
  KeyVault backend). The program never sees the scalar.
- **Strict RFC 7638 JWK:** `{"crv":"P-384","kty":"EC","x":"<b64u 48B>","y":"<b64u 48B>"}`,
  unpadded base64url (RFC 4648 §5), no whitespace, keys in lexicographic order.
- **POST-as-GET:** an empty payload encodes as `"payload":""`, never omitted and never `{}`.
- **http-01 tokens** must be non-empty and match `[A-Za-z0-9_-]+` (RFC 8555 §8.1),
  so `/.well-known/acme-challenge/<token>` can't be used for path traversal.
- **Identifiers** are strict DNS names: `[A-Za-z0-9.-]`, 1..253 bytes, no empty
  labels, labels up to 63 bytes. Wildcards are rejected because http-01 cannot
  issue them (RFC 8555 §8.4 requires dns-01).

## Public API

| Root | Signature | Result |
| --- | --- | --- |
| `acme_jwk_p384` | `(bytes pub97)` | `(bool ok, str jwk)` |
| `acme_jwk_thumbprint_p384` | `(bytes pub97)` (crypto target) | `(bool ok, str b64u_thumbprint)` |
| `acme_http01_key_auth` | `(str token, str thumb)` | `(bool ok, str "token.thumb")` |
| `acme_jws_protected_jwk` | `(str nonce, str url, str jwk)` | `str` (newAccount, revokeCert) |
| `acme_jws_protected_kid` | `(str nonce, str url, str kid)` | `str` (all later requests) |
| `acme_jws_flattened_json` | `(str prot_b64u, str pay_b64u, str sig_b64u)` | `str` |
| `acme_jws_sign_es384` | `(cap key:ecdsa_p384, str prot, str pay)` | `(cap, bool, str jws, i64 err)` |
| `acme_new_account_payload` | `(str email, bool terms)` | `str` (contact omitted when email is empty) |
| `acme_new_order_payload` | `(str domains_csv)` | `(bool ok, str json)` |
| `acme_finalize_payload` | `(bytes csr_der)` | `str` |

## HTTP usage

- Every ACME POST sends **`Content-Type: application/jose+json`** with the body
  from `acme_jws_flattened_json` (the JWS JSON object).
- Each request needs a fresh `nonce`. Take it from the `Replay-Nonce` header of
  the previous response, or from `HEAD <newNonce>` at the start.
- `url` in the protected header must equal the exact request URL.
- Use `acme_jws_protected_jwk` for newAccount (the JWK is the account identity).
  After a 201, `Location` is the account **kid**. Use `acme_jws_protected_kid`
  for everything else.
- POST-as-GET (fetching orders, authorizations and certificates) sends an empty payload `""`.

Directory URLs:

- Staging: `https://acme-staging-v02.api.letsencrypt.org/directory`
- Production: `https://acme-v02.api.letsencrypt.org/directory`
- Pebble (local test CA): `https://localhost:14000/dir`

Start with staging. Production has rate limits and issues publicly trusted certificates.

## End-to-end example

`examples/acme_flow.sexpr` builds a signed newAccount body from a sealed account key:

```sh
binaric key create --slot account --alg ecdsa_p384 --backend file:///secure/account.key
binaric run examples/acme_flow.sexpr --store .binaric \
  --key-slot account=file:///secure/account.key \
  account '<replay-nonce>' 'https://acme-staging-v02.api.letsencrypt.org/acme/new-acct' 'ops@example.test'
```

`examples/acme_sign_keyed.sexpr` signs any protected/payload pair with a sealed
key. `examples/acme_csr_keyed.sexpr` builds the DER CSR for the leaf key
(`binaric-x509`) and returns the leaf public key. `test/oracle.py` runs the
whole sequence: directory, newNonce, newAccount, newOrder, authorization fetch,
http-01 challenge, order poll, finalize, certificate download.

## Consuming the issued chain with bhttpd

The finalize step returns a PEM chain (leaf + issuer). The leaf key stays
sealed. Current bhttpd (`bhttpd/lib/worker_tls.sexpr`) serves TLS with
`tls_accept` and file-based `--tls-cert` / `--tls-key`. Sealed-key serving uses
`tls_accept_with_key`, which this repo does not change:

```
tls_accept_with_key(cap conn, cap key:ecdsa_p384, chain_pem bytes)
  -> (cap conn, cap key:ecdsa_p384, sum((cap tls)) | i64)
```

- `chain_pem` is the certificate chain from the ACME certificate download. The
  leaf public key must match the sealed key, otherwise the call returns 22.
- TLS 1.3 only, WebPKI interop only (`cnsa-2.0` rejects `ecdsa_p384`).
- Order `tls_close/2` before `conn_close/2` with `seq`, as bhttpd already does
  for `tls_accept`.

## Published packages

The library ships as two signed packages in one catalog published at
<https://lpreimesberger.github.io/binaric-acme>. Trust keys are committed in
[`keys/`](keys/).

| package | effects | bundle id |
| --- | --- | --- |
| `binaric-acme-pure` | none (pure) | `4ea0189dd5a377fb62f4f6f237012265e40b3f9008051a61361e067ee7fab3ca` |
| `binaric-acme-crypto` | `crypto` | `ab2bee31836d514293fb5021cf55de407c6201ecaf265f6784d984e0d692f0fa` |

Both records are `seq` 1, license `MIT`, author fingerprint
`d330227ca04ca3303d74d0ba31b67f207725f0b8c671b6077db85fb6a218e023`.

```sh
binaric pkg search --index https://lpreimesberger.github.io/binaric-acme \
  --trust keys/catalog.bpub.json
```

## Verification

`test/oracle.py` (67 checks, all pass against the current sources):

- acme_jwk_p384 and acme_jwk_thumbprint_p384 against Python `hashlib.sha256` and RFC 7638 canonical JSON (5 random keys).
- acme_jws_sign_es384 for newAccount (jwk), newOrder (kid) and POST-as-GET (`""`). Each signature is verified with `cryptography`'s ECDSA(SHA384) verifier, and raw length is 96.
- Negatives: `../etc/passwd`, empty token, `/` in token, 96-byte pubkey, non-0x04 prefix, empty domain list, empty entry, whitespace, wildcard, empty label.
- Full issuance against a local mock RFC 8555 CA. It verifies JWS signatures and nonces, recomputes the key authorization itself, runs `openssl req -inform DER -verify` on the CSR, issues the certificate with openssl, and checks that the certificate public key equals the sealed leaf key and `openssl verify` chains to the CA.

**Not done:** no run against Let's Encrypt staging, Pebble or production. The
test harness uses a local mock, so it did not touch the network or a real domain.

## Layout

```
lib/       public roots and internal helpers (SPDX MIT header)
examples/  acme_flow, acme_sign_keyed, acme_csr_keyed
test/      test_sign_roundtrip.sexpr (wrapper), oracle.py (harness)
binaric.json, LICENSE, FEEDBACK.md, .gitignore, .binaric/ (store)
```

`dist/` and `*.bkey.json` are gitignored.
