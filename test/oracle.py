# Copyright (c) 2026 Creative Artistic Technology Camp
# SPDX-License-Identifier: MIT
"""Cross-check harness for binaric-acme (test tooling, not part of the library).

1. Builds a temporary Binaric store from lib/ and test/ and deletes it at exit.
2. Cross-checks acme_jwk_p384 / acme_jwk_thumbprint_p384 against Python
   (RFC 7638 canonical JSON + hashlib.sha256).
3. Cross-checks acme_jws_sign_es384 (newAccount with jwk, newOrder with kid,
   POST-as-GET with an empty payload) by verifying each signature with
   cryptography's ECDSA(SHA384) verifier, and checks len(raw_sig) == 96.
4. Negative tests: traversal token, 96-byte pubkey, empty domain list.
5. Runs a full RFC 8555 issuance against a local mock CA. The client signs
   every request with a sealed file-backed P-384 key through Binaric. The mock
   verifies every JWS signature, checks nonces and URLs, recomputes the
   http-01 key authorization itself, runs `openssl req -verify` on the CSR,
   and issues the certificate with openssl. The script then checks that the
   certificate's public key equals the sealed leaf key's public key.

Run from the repository root:  python3 test/oracle.py
"""

import base64
import hashlib
import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import traceback
import urllib.error
import urllib.request

from cryptography import x509 as cx509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.exceptions import InvalidSignature

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAILS = []
COUNT = [0]
DOMAINS = ["example.test", "alt.example.test"]
CN = DOMAINS[0]
CSV = ",".join(DOMAINS)
CA_CN = "binaric-acme test CA"


def check(cond, label):
    COUNT[0] += 1
    print(("PASS " if cond else "FAIL ") + label)
    if not cond:
        FAILS.append(label)


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64u_dec(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def canonical_jwk(pub97):
    x, y = pub97[1:49], pub97[49:97]
    return '{"crv":"P-384","kty":"EC","x":"%s","y":"%s"}' % (b64u(x), b64u(y))


def pub_from_jwk(jwk):
    x = int.from_bytes(b64u_dec(jwk["x"]), "big")
    y = int.from_bytes(b64u_dec(jwk["y"]), "big")
    return ec.EllipticCurvePublicNumbers(x, y, ec.SECP384R1()).public_key()


# ---- Binaric invocation helpers -------------------------------------------

RX_TOKEN = re.compile(
    r'Cap\([^)]*\)|Bool\((?:true|false)\)|Str\("(?:[^"\\]|\\.)*"\)|'
    r'Bytes\(\[[0-9, ]*\]\)|I64\(-?\d+\)'
)


def rust_unescape(s):
    out, i = [], 0
    while i < len(s):
        c = s[i]
        if c == "\\":
            n = s[i + 1]
            if n == "u":
                j = s.index("}", i)
                out.append(chr(int(s[i + 3:j], 16)))
                i = j + 1
                continue
            out.append({"n": "\n", "r": "\r", "t": "\t", "0": "\0"}.get(n, n))
            i += 2
            continue
        out.append(c)
        i += 1
    return "".join(out)


def parse_tokens(tokens):
    vals = []
    for t in tokens:
        if t.startswith("Str("):
            vals.append(rust_unescape(t[5:-2]))
        elif t.startswith("Bool("):
            vals.append(t[5:-1] == "true")
        elif t.startswith("Bytes("):
            vals.append(bytes(int(x) for x in t[7:-2].split(",") if x.strip()))
        elif t.startswith("I64("):
            vals.append(int(t[4:-1]))
        else:
            vals.append(t)
    return vals


def store_run(store, name, *args):
    """Pure or keyless root via `binaric store run`; returns parsed results."""
    r = subprocess.run(
        ["binaric", "store", "run", name, "--store", store, "--fuel", "unlimited", "--", *args],
        capture_output=True, text=True,
    )
    if r.returncode != 0:
        raise RuntimeError("store run %s failed: %s" % (name, r.stderr))
    return parse_tokens(json.loads(r.stdout)["results"])


def file_run(store, program, args, slot=None, keyfile=None):
    """Run a .sexpr program with an optional file:// keystore slot; returns results."""
    cmd = ["binaric", "run", program, "--store", store, "--fuel", "unlimited"]
    if slot:
        cmd += ["--key-slot", "%s=file://%s" % (slot, keyfile)]
    cmd += ["--", *args]
    r = subprocess.run(cmd, capture_output=True, text=True)
    line = next((l for l in r.stderr.splitlines() if l.startswith("results=[")), None)
    if r.returncode != 0 or line is None:
        raise RuntimeError("binaric run %s failed: %s" % (program, r.stderr))
    return parse_tokens(RX_TOKEN.findall(line))


def new_p384_keypair():
    pk = ec.generate_private_key(ec.SECP384R1())
    pub = pk.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    return pk, pub


# ---- Section 1: JWK and thumbprint ----------------------------------------

def check_jwk_and_thumbprint(store):
    for i in range(5):
        _, pub = new_p384_keypair()
        ok, jwk = store_run(store, "acme_jwk_p384", "0x" + pub.hex())
        exp = canonical_jwk(pub)
        check(ok and jwk == exp, "acme_jwk_p384 matches RFC 7638 canonical JSON (key %d)" % i)
        ok2, tp = store_run(store, "acme_jwk_thumbprint_p384", "0x" + pub.hex())
        exp_tp = b64u(hashlib.sha256(exp.encode()).digest())
        check(ok2 and tp == exp_tp, "acme_jwk_thumbprint_p384 == b64u(sha256(jwk)) (key %d)" % i)

    _, pub = new_p384_keypair()
    ok, _ = store_run(store, "acme_jwk_p384", "0x" + pub[:96].hex())
    check(not ok, "acme_jwk_p384 rejects 96-byte pubkey")
    ok, _ = store_run(store, "acme_jwk_p384", "0x" + ("04" + "00" * 96))
    check(ok, "acme_jwk_p384 accepts 0x04-prefixed 97-byte point (format check only)")
    bad = bytearray(pub)
    bad[0] = 0x02
    ok, _ = store_run(store, "acme_jwk_p384", "0x" + bytes(bad).hex())
    check(not ok, "acme_jwk_p384 rejects non-0x04 leading byte")


# ---- Section 2: JWS signing cross-check -----------------------------------

def verify_jws(jws_json, expect_prot, expect_pay, pub97):
    doc = json.loads(jws_json)
    check(set(doc) == {"protected", "payload", "signature"}, "JWS has exactly protected/payload/signature")
    check(doc["protected"] == b64u(expect_prot.encode()), "protected == b64u(expected protected JSON)")
    check(doc["payload"] == b64u(expect_pay.encode()) if expect_pay else doc["payload"] == "",
          "payload == b64u(expected payload) (empty stays \"\")")
    sig = b64u_dec(doc["signature"])
    check(len(sig) == 96, "raw ES384 signature is 96 bytes (got %d)" % len(sig))
    der = encode_dss_signature(int.from_bytes(sig[:48], "big"), int.from_bytes(sig[48:], "big"))
    signing_input = (doc["protected"] + "." + doc["payload"]).encode()
    pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), pub97)
    try:
        pub.verify(der, signing_input, ec.ECDSA(hashes.SHA384()))
        good = True
    except InvalidSignature:
        good = False
    check(good, "independent ECDSA-SHA384 verify of signing input succeeds")


def check_signing(store, sign_prog):
    nonce, url = "n-0Ab_9", "https://acme.example.test/acme/new-acct"
    pk, pub = new_p384_keypair()
    jwk = canonical_jwk(pub)

    # newAccount: protected carries the JWK
    prot_js = store_run(store, "acme_jws_protected_jwk", nonce, url, jwk)[0]
    exp_prot = '{"alg":"ES384","jwk":' + jwk + ',"nonce":"' + nonce + '","url":"' + url + '"}'
    check(prot_js == exp_prot, "acme_jws_protected_jwk exact JSON layout")
    pay_js = store_run(store, "acme_new_account_payload", "ops@example.test", "true")[0]
    check(pay_js == '{"termsOfServiceAgreed":true,"contact":["mailto:ops@example.test"]}',
          "acme_new_account_payload exact JSON (with contact)")
    pay_nc = store_run(store, "acme_new_account_payload", "", "false")[0]
    check(pay_nc == '{"termsOfServiceAgreed":false}', "acme_new_account_payload omits contact when email empty")
    r = file_run(store, os.path.join(REPO, "test/test_sign_roundtrip.sexpr"), [prot_js, pay_js])
    check(r[1] is True, "newAccount: test wrapper signs successfully")
    verify_jws(r[2], prot_js, pay_js, r[3])

    # newOrder: protected carries kid
    kid = "https://acme.example.test/acme/acct/7"
    order_url = "https://acme.example.test/acme/new-order"
    prot_kid = store_run(store, "acme_jws_protected_kid", nonce, order_url, kid)[0]
    exp_kid = '{"alg":"ES384","kid":"' + kid + '",' + '"nonce":"' + nonce + '","url":"' + order_url + '"}'
    check(prot_kid == exp_kid, "acme_jws_protected_kid exact JSON layout")
    _, order_pay = store_run(store, "acme_new_order_payload", CSV)
    exp_order = '{"identifiers":[{"type":"dns","value":"example.test"},{"type":"dns","value":"alt.example.test"}]}'
    check(order_pay == exp_order, "acme_new_order_payload exact JSON for two names")
    r = file_run(store, os.path.join(REPO, "test/test_sign_roundtrip.sexpr"), [prot_kid, order_pay])
    check(r[1] is True, "newOrder: test wrapper signs successfully")
    verify_jws(r[2], prot_kid, order_pay, r[3])

    # POST-as-GET: empty payload must encode as "payload":""
    r = file_run(store, os.path.join(REPO, "test/test_sign_roundtrip.sexpr"), [prot_kid, ""])
    check(r[1] is True, "POST-as-GET: test wrapper signs an empty payload")
    check('"payload":""' in r[2], "POST-as-GET JWS contains \"payload\":\"\" literally")
    verify_jws(r[2], prot_kid, "", r[3])


# ---- Section 3: negative tests --------------------------------------------

def check_negatives(store):
    ok, _ = store_run(store, "acme_http01_key_auth", "../etc/passwd", "abc")
    check(not ok, "http-01: token ../etc/passwd rejected")
    ok, _ = store_run(store, "acme_http01_key_auth", "", "abc")
    check(not ok, "http-01: empty token rejected")
    ok, _ = store_run(store, "acme_http01_key_auth", "tok/evil", "abc")
    check(not ok, "http-01: token with '/' rejected")
    ok, ka = store_run(store, "acme_http01_key_auth", "tok_1-A", "thumb")
    check(ok and ka == "tok_1-A.thumb", "http-01: valid token yields token.thumbprint")
    ok, _ = store_run(store, "acme_new_order_payload", "")
    check(not ok, "newOrder: empty domain list rejected")
    ok, _ = store_run(store, "acme_new_order_payload", "a.test,,b.test")
    check(not ok, "newOrder: empty entry rejected")
    ok, _ = store_run(store, "acme_new_order_payload", "example .test")
    check(not ok, "newOrder: whitespace in name rejected")
    ok, _ = store_run(store, "acme_new_order_payload", "*.example.test")
    check(not ok, "newOrder: wildcard rejected (http-01 cannot issue wildcards)")
    ok, _ = store_run(store, "acme_new_order_payload", "a..b.test")
    check(not ok, "newOrder: empty label rejected")


# ---- Section 4: mock RFC 8555 CA and full issuance -------------------------

class MockState:
    def __init__(self, T, base, chall_base, chall_tokens):
        self.T = T
        self.base = base
        self.chall_base = chall_base
        self.chall_tokens = chall_tokens  # shared with the client challenge server
        self.nonces = set()
        self.accounts = {}
        self.orders = {}
        self.authzs = {}
        self.challs = {}
        self.certs = {}
        self.lock = threading.Lock()
        self.ca_pem = os.path.join(T, "ca.pem")
        self.ca_key = os.path.join(T, "ca.key")
        self.serial = os.path.join(T, "ca.srl")
        self.errors = []

    def fresh_nonce(self):
        with self.lock:
            n = b64u(os.urandom(18))
            self.nonces.add(n)
            return n


def problem(code, typ, detail):
    return code, {"type": "urn:ietf:params:acme:error:" + typ, "detail": detail}


class MockHandler(http.server.BaseHTTPRequestHandler):
    server_version = "mock-rfc8555/1"

    def log_message(self, *args):
        pass

    @property
    def st(self):
        return self.server.st

    def reply(self, code, obj=None, raw=None, ctype="application/json", headers=None):
        body = raw if raw is not None else json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Replay-Nonce", self.st.fresh_nonce())
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_HEAD(self):
        if self.path == "/new-nonce":
            return self.reply(200, raw=b"")
        self.reply(404, {"type": "urn:ietf:params:acme:error:malformed", "detail": "no"})

    def do_GET(self):
        if self.path == "/directory":
            b = self.st.base
            return self.reply(200, {
                "newNonce": b + "/new-nonce", "newAccount": b + "/new-acct",
                "newOrder": b + "/new-order", "meta": {"termsOfService": b + "/tos"},
            })
        if self.path == "/new-nonce":
            return self.reply(200, raw=b"")
        self.reply(404, {"type": "urn:ietf:params:acme:error:malformed", "detail": "no"})

    def do_POST(self):
        st = self.st
        n = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(n)
        if self.headers.get("Content-Type", "").split(";")[0] != "application/jose+json":
            return self.reply(*problem(415, "malformed", "Content-Type must be application/jose+json"))
        try:
            jws = json.loads(raw)
            protected = json.loads(b64u_dec(jws["protected"]))
            payload_b64 = jws["payload"]
            sig = b64u_dec(jws["signature"])
        except Exception as e:  # noqa: BLE001
            return self.reply(*problem(400, "malformed", "bad JWS: %s" % e))
        url = st.base + self.path
        if protected.get("alg") != "ES384":
            return self.reply(*problem(400, "badSignatureAlgorithm", "alg must be ES384"))
        if protected.get("url") != url:
            return self.reply(*problem(401, "unauthorized", "url mismatch"))
        nonce = protected.get("nonce")
        with st.lock:
            if nonce not in st.nonces:
                return self.reply(*problem(400, "badNonce", "unknown or reused nonce"))
            st.nonces.discard(nonce)
        if "jwk" in protected:
            jwk = protected["jwk"]
            if set(jwk) != {"crv", "kty", "x", "y"} or jwk["crv"] != "P-384" or jwk["kty"] != "EC":
                return self.reply(*problem(400, "badPublicKey", "jwk must be P-384 EC"))
            pub = pub_from_jwk(jwk)
            acct_jwk = jwk
        elif "kid" in protected:
            acct = st.accounts.get(protected["kid"])
            if acct is None:
                return self.reply(*problem(401, "accountDoesNotExist", "unknown kid"))
            acct_jwk = acct["jwk"]
            pub = pub_from_jwk(acct_jwk)
        else:
            return self.reply(*problem(400, "malformed", "need jwk or kid"))
        if len(sig) != 96:
            return self.reply(*problem(400, "badSignatureAlgorithm", "signature must be 96 bytes"))
        der = encode_dss_signature(int.from_bytes(sig[:48], "big"), int.from_bytes(sig[48:], "big"))
        signing_input = (jws["protected"] + "." + payload_b64).encode()
        try:
            pub.verify(der, signing_input, ec.ECDSA(hashes.SHA384()))
        except InvalidSignature:
            return self.reply(*problem(401, "unauthorized", "bad JWS signature"))
        payload = b64u_dec(payload_b64) if payload_b64 else b""
        path = self.path
        try:
            return self.route(path, protected, payload, acct_jwk)
        except Exception as e:  # noqa: BLE001
            st.errors.append(traceback.format_exc())
            return self.reply(*problem(500, "serverInternal", str(e)))

    def route(self, path, protected, payload, acct_jwk):
        st = self.st
        b = st.base
        if path == "/new-acct":
            if "jwk" not in protected:
                return self.reply(*problem(400, "malformed", "newAccount needs jwk"))
            req = json.loads(payload)
            if req.get("termsOfServiceAgreed") is not True:
                return self.reply(*problem(400, "malformed", "terms not agreed"))
            kid = b + "/acct/%d" % (len(st.accounts) + 1)
            st.accounts[kid] = {"jwk": acct_jwk, "contact": req.get("contact", [])}
            return self.reply(201, {"status": "valid", "contact": req.get("contact", [])},
                              headers={"Location": kid})

        kid = protected.get("kid")
        if kid is None or kid not in st.accounts:
            return self.reply(*problem(401, "accountDoesNotExist", "kid required"))

        if path == "/new-order":
            req = json.loads(payload)
            idents = req.get("identifiers", [])
            if not idents or any(i.get("type") != "dns" for i in idents):
                return self.reply(*problem(400, "malformed", "identifiers"))
            oid = len(st.orders) + 1
            authz_urls, finalize = [], b + "/order/%d/finalize" % oid
            for i in idents:
                aid = len(st.authzs) + 1
                tok = b64u(os.urandom(24))
                st.authzs[aid] = {"value": i["value"], "status": "pending", "token": tok,
                                  "kid": kid, "chall": len(st.challs) + 1}
                st.challs[st.authzs[aid]["chall"]] = {"authz": aid, "status": "pending"}
                st.chall_tokens[tok] = None
                authz_urls.append(b + "/authz/%d" % aid)
            st.orders[oid] = {"identifiers": idents, "authz": [int(u.rsplit("/", 1)[1]) for u in authz_urls],
                              "status": "pending", "finalize": finalize, "kid": kid, "cert": None}
            body = {"status": "pending", "identifiers": idents,
                    "authorizations": authz_urls, "finalize": finalize}
            return self.reply(201, body, headers={"Location": b + "/order/%d" % oid})

        parts = path.strip("/").split("/")
        if parts[0] == "authz" and len(parts) == 2:
            if payload:
                return self.reply(*problem(400, "malformed", "authz fetch must be POST-as-GET"))
            a = st.authzs[int(parts[1])]
            ch = st.challs[a["chall"]]
            return self.reply(200, {
                "identifier": {"type": "dns", "value": a["value"]},
                "status": a["status"],
                "challenges": [{"type": "http-01", "url": b + "/chall/%d" % a["chall"],
                                "token": a["token"], "status": ch["status"]}],
            })

        if parts[0] == "chall" and len(parts) == 2:
            cid = int(parts[1])
            ch = st.challs[cid]
            a = st.authzs[ch["authz"]]
            if a["kid"] != kid:
                return self.reply(*problem(403, "unauthorized", "not your challenge"))
            ok = self.validate_http01(a["token"], acct_jwk)
            ch["status"] = "valid" if ok else "invalid"
            a["status"] = "valid" if ok else "invalid"
            for o in st.orders.values():
                if ch["authz"] in o["authz"]:
                    if all(st.authzs[x]["status"] == "valid" for x in o["authz"]):
                        o["status"] = "ready"
            return self.reply(200, {"type": "http-01", "url": b + "/chall/%d" % cid,
                                    "status": ch["status"], "token": a["token"]})

        if parts[0] == "order" and len(parts) == 2:
            if payload:
                return self.reply(*problem(400, "malformed", "order fetch must be POST-as-GET"))
            return self.reply(200, self.order_obj(int(parts[1])))

        if parts[0] == "order" and len(parts) == 3 and parts[2] == "finalize":
            oid = int(parts[1])
            o = st.orders[oid]
            if o["status"] != "ready":
                return self.reply(*problem(403, "orderNotReady", "order not ready"))
            req = json.loads(payload)
            csr_der = b64u_dec(req["csr"])
            return self.finalize(oid, o, csr_der)

        if parts[0] == "cert" and len(parts) == 2:
            pem = st.certs[int(parts[1])]
            return self.reply(200, raw=pem, ctype="application/pem-certificate-chain")

        self.reply(*problem(404, "malformed", "no route " + path))

    def order_obj(self, oid):
        o = self.st.orders[oid]
        body = {"status": o["status"], "identifiers": o["identifiers"],
                "authorizations": [self.st.base + "/authz/%d" % x for x in o["authz"]],
                "finalize": o["finalize"]}
        if o["cert"]:
            body["certificate"] = o["cert"]
        return body

    def validate_http01(self, token, acct_jwk):
        """Fetch the client's challenge response and compare with an independently computed key_auth."""
        if not re.fullmatch(r"[A-Za-z0-9_-]+", token):
            return False
        canon = '{"crv":"P-384","kty":"EC","x":"%s","y":"%s"}' % (acct_jwk["x"], acct_jwk["y"])
        thumb = b64u(hashlib.sha256(canon.encode()).digest())
        expected = token + "." + thumb
        url = self.st.chall_base + "/.well-known/acme-challenge/" + token
        try:
            with urllib.request.urlopen(url, timeout=5) as resp:
                got = resp.read().decode()
        except Exception:  # noqa: BLE001
            return False
        return got == expected

    def finalize(self, oid, o, csr_der):
        st = self.st
        T = st.T
        csr_der_path = os.path.join(T, "order%d.csr.der" % oid)
        with open(csr_der_path, "wb") as f:
            f.write(csr_der)
        ver = subprocess.run(["openssl", "req", "-inform", "DER", "-in", csr_der_path, "-verify", "-noout"],
                             capture_output=True, text=True)
        if ver.returncode != 0 or "verify OK" not in (ver.stdout + ver.stderr):
            return self.reply(*problem(400, "badCSR", "openssl req -verify failed: " + ver.stderr))
        text = subprocess.run(["openssl", "req", "-inform", "DER", "-in", csr_der_path, "-noout", "-text"],
                              capture_output=True, text=True).stdout
        for ident in o["identifiers"]:
            if ("DNS:" + ident["value"]) not in text:
                return self.reply(*problem(400, "badCSR", "CSR lacks SAN " + ident["value"]))
        ext = os.path.join(T, "order%d.ext" % oid)
        with open(ext, "w") as f:
            f.write("basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                    "extendedKeyUsage=serverAuth\nsubjectAltName=" +
                    ",".join("DNS:" + i["value"] for i in o["identifiers"]) + "\n")
        leaf = os.path.join(T, "order%d.leaf.pem" % oid)
        iss = subprocess.run(
            ["openssl", "x509", "-req", "-inform", "DER", "-in", csr_der_path,
             "-CA", st.ca_pem, "-CAkey", st.ca_key, "-CAserial", st.serial, "-CAcreateserial",
             "-days", "30", "-sha384", "-extfile", ext, "-out", leaf],
            capture_output=True, text=True)
        if iss.returncode != 0:
            return self.reply(*problem(500, "serverInternal", "openssl x509 failed: " + iss.stderr))
        with open(leaf, "rb") as f:
            leaf_pem = f.read()
        with open(st.ca_pem, "rb") as f:
            chain = leaf_pem + f.read()
        cid = len(st.certs) + 1
        st.certs[cid] = chain
        o["cert"] = st.base + "/cert/%d" % cid
        o["status"] = "valid"
        body = self.order_obj(oid)
        return self.reply(200, body, headers={"Location": st.base + "/order/%d" % oid})


class ChallengeHandler(http.server.BaseHTTPRequestHandler):
    server_version = "client-chall/1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        prefix = "/.well-known/acme-challenge/"
        tok = self.path[len(prefix):] if self.path.startswith(prefix) else None
        body = self.server.tokens.get(tok)
        if body is None:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class Client:
    def __init__(self, T, store, acct_key, leaf_key, base, chall_tokens):
        self.T, self.store = T, store
        self.acct_key, self.leaf_key = acct_key, leaf_key
        self.base = base
        self.chall_tokens = chall_tokens
        self.nonce = None
        self.kid = None
        self.account_pub = None

    def _send(self, url, jws):
        req = urllib.request.Request(url, data=jws.encode(), method="POST",
                                     headers={"Content-Type": "application/jose+json"})
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                code, body, hdrs = resp.status, resp.read(), resp.headers
        except urllib.error.HTTPError as e:
            code, body, hdrs = e.code, e.read(), e.headers
        self.nonce = hdrs.get("Replay-Nonce")
        ctype = hdrs.get("Content-Type", "")
        if ctype.startswith("application/json"):
            body = json.loads(body)
        return code, body, hdrs

    def _sign_kid(self, url, pay):
        prot = store_run(self.store, "acme_jws_protected_kid", self.nonce, url, self.kid)[0]
        r = file_run(self.store, os.path.join(REPO, "examples/acme_sign_keyed.sexpr"),
                     ["account", prot, pay], slot="account", keyfile=self.acct_key)
        assert r[1] is True, "keyed sign failed"
        self.account_pub = r[3]
        return r[2]

    def kid_post(self, url, pay):
        return self._send(url, self._sign_kid(url, pay))

    def new_account(self, url, email):
        r = file_run(self.store, os.path.join(REPO, "examples/acme_flow.sexpr"),
                     ["account", self.nonce, url, email], slot="account", keyfile=self.acct_key)
        assert r[1] is True, "acme_flow newAccount build failed"
        code, body, hdrs = self._send(url, r[2])
        self.kid = hdrs.get("Location")
        return code, body


def run_issuance(T, store, acct_key, leaf_key, state_holder):
    chall_tokens = {}
    chall_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), ChallengeHandler)
    chall_srv.tokens = chall_tokens
    chall_base = "http://127.0.0.1:%d" % chall_srv.server_address[1]
    mock_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockHandler)
    base = "http://127.0.0.1:%d" % mock_srv.server_address[1]
    mock_srv.st = MockState(T, base, chall_base, chall_tokens)
    state_holder.append(mock_srv.st)
    threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in (chall_srv, mock_srv)]
    for t in threads:
        t.start()
    try:
        # CA
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:secp384r1",
                        "-nodes", "-keyout", mock_srv.st.ca_key, "-out", mock_srv.st.ca_pem, "-days", "30",
                        "-subj", "/CN=" + CA_CN,
                        "-addext", "basicConstraints=critical,CA:TRUE",
                        "-addext", "keyUsage=critical,keyCertSign,cRLSign"],
                       check=True, capture_output=True)

        c = Client(T, store, acct_key, leaf_key, base, chall_tokens)
        d = json.loads(urllib.request.urlopen(base + "/directory").read())
        check("newOrder" in d and "newAccount" in d, "mock directory lists newNonce/newAccount/newOrder")
        req = urllib.request.Request(d["newNonce"], method="HEAD")
        c.nonce = urllib.request.urlopen(req).headers["Replay-Nonce"]

        code, _ = c.new_account(d["newAccount"], "ops@example.test")
        check(code == 201 and c.kid, "newAccount accepted (201) and kid returned")

        pay = store_run(store, "acme_new_order_payload", CSV)[1]
        code, order, hdrs = c._send(d["newOrder"], c._sign_kid(d["newOrder"], pay))
        order_url = hdrs.get("Location")
        check(code == 201 and order_url, "newOrder accepted (201) with Location")

        for authz_url in order["authorizations"]:
            code, authz, _ = c._send(authz_url, c._sign_kid(authz_url, ""))
            check(code == 200, "POST-as-GET authz fetch returns 200")
            ch = next(x for x in authz["challenges"] if x["type"] == "http-01")
            ok, thumb = store_run(store, "acme_jwk_thumbprint_p384", "0x" + c.account_pub.hex())
            check(ok, "thumbprint computed through Binaric")
            ok, key_auth = store_run(store, "acme_http01_key_auth", ch["token"], thumb)
            check(ok, "http-01 key authorization built through Binaric")
            chall_tokens[ch["token"]] = key_auth
            code, chal, _ = c._send(ch["url"], c._sign_kid(ch["url"], "{}"))
            check(code == 200 and chal.get("status") == "valid",
                  "challenge %s validated by mock (independent key_auth check)" % ch["token"][:6])

        order_now = None
        for _ in range(5):
            _, order_now, _ = c._send(order_url, c._sign_kid(order_url, ""))
            if order_now.get("status") == "ready":
                break
        check(order_now and order_now.get("status") == "ready", "order became ready")

        # results: [KeyStore, Bool ok, Bytes csr_der, Bytes leaf_pub97]
        r = file_run(store, os.path.join(REPO, "examples/acme_csr_keyed.sexpr"),
                     ["leaf", CN, CSV], slot="leaf", keyfile=leaf_key)
        csr_ok, csr_der, leaf_pub = r[1], r[2], r[3]
        check(csr_ok is True and len(csr_der) > 0 and len(leaf_pub) == 97,
              "CSR built by binaric-x509 with sealed leaf key (97-byte pub returned)")
        csr_path = os.path.join(T, "leaf.csr.der")
        with open(csr_path, "wb") as f:
            f.write(csr_der)
        vr = subprocess.run(["openssl", "req", "-inform", "DER", "-in", csr_path, "-verify", "-noout"],
                            capture_output=True, text=True)
        check("verify OK" in (vr.stdout + vr.stderr), "openssl req -verify accepts the Binaric CSR")

        fin = store_run(store, "acme_finalize_payload", "0x" + csr_der.hex())[0]
        check(fin == '{"csr":"' + b64u(csr_der) + '"}', "acme_finalize_payload exact JSON")
        code, fin_order, _ = c._send(order_now["finalize"], c._sign_kid(order_now["finalize"], fin))
        check(code == 200 and fin_order.get("status") == "valid", "finalize accepted; order valid")
        cert_url = fin_order.get("certificate")
        code, pem, _ = c._send(cert_url, c._sign_kid(cert_url, ""))
        check(code == 200 and isinstance(pem, bytes), "certificate chain downloaded (POST-as-GET)")
        if isinstance(pem, bytes) and pem:
            chain_path = os.path.join(T, "chain.pem")
            with open(chain_path, "wb") as f:
                f.write(pem)
            certs = pem.split(b"-----END CERTIFICATE-----")
            leaf_pem = certs[0] + b"-----END CERTIFICATE-----\n"
            leaf_cert = cx509.load_pem_x509_certificate(leaf_pem)
            cert_pub = leaf_cert.public_key().public_bytes(
                serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
            check(cert_pub == leaf_pub, "issued certificate public key == sealed leaf key public key")
            san = leaf_cert.extensions.get_extension_for_class(cx509.SubjectAlternativeName).value
            check(sorted(san.get_values_for_type(cx509.DNSName)) == sorted(DOMAINS),
                  "certificate SAN == requested identifiers")
            leaf_file = os.path.join(T, "chain_leaf.pem")
            with open(leaf_file, "wb") as f:
                f.write(leaf_pem)
            v = subprocess.run(["openssl", "verify", "-CAfile", mock_srv.st.ca_pem, leaf_file],
                               capture_output=True, text=True)
            check(v.returncode == 0 and "OK" in v.stdout, "openssl verify: leaf chains to mock CA")
        check(not mock_srv.st.errors, "mock server raised no internal errors")
    finally:
        for s in (mock_srv, chall_srv):
            s.shutdown()
            s.server_close()


def main():
    if shutil.which("binaric") is None:
        print("binaric not on PATH", file=sys.stderr)
        return 2
    T = tempfile.mkdtemp(prefix="binaric-acme-oracle-")
    try:
        store = os.path.join(T, "store")
        for d in ("lib", "test"):
            subprocess.run(["binaric", "project", "import-dir", os.path.join(REPO, d), "--store", store],
                           check=True, capture_output=True)
        acct_key = os.path.join(T, "account.key")
        leaf_key = os.path.join(T, "leaf.key")
        for slot, path in (("account", acct_key), ("leaf", leaf_key)):
            subprocess.run(["binaric", "key", "create", "--slot", slot, "--alg", "ecdsa_p384",
                            "--backend", "file://" + path], check=True, capture_output=True)

        print("== 1. JWK and RFC 7638 thumbprint")
        check_jwk_and_thumbprint(store)
        print("== 2. ES384 JWS signing cross-check")
        check_signing(store, None)
        print("== 3. Negative tests")
        check_negatives(store)
        print("== 4. Full issuance against mock RFC 8555 CA")
        holder = []
        try:
            run_issuance(T, store, acct_key, leaf_key, holder)
        except Exception:  # noqa: BLE001
            traceback.print_exc()
            check(False, "issuance flow completed without exception")
    finally:
        shutil.rmtree(T, ignore_errors=True)
        print("temp store and keys deleted: %s" % (not os.path.exists(T)))

    print("\n%d checks, %d failed" % (COUNT[0], len(FAILS)))
    for f in FAILS:
        print("  FAILED:", f)
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
