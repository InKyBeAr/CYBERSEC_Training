# JWT Auth Bypass — Labs 3–6 (PortSwigger)
Date: 30–31 Dec 2026

---

## Lab 3: Weak Signing Key (HS256)

**What happened:** The application signs session JWTs with HS256 using a short,
guessable secret.

**How found:** Captured a valid session JWT, then cracked the HMAC secret
offline using hashcat (no requests sent to the server):
```
hashcat -m 16500 -a 0 token.txt jwt.secrets.list
```
Recovered secret: `secret1`.

**Exploit:** Used Burp's JWT Editor to load the cracked secret as a symmetric
key, changed the payload's `sub` claim to `administrator`, and re-signed the
token. The forged token was accepted by the server.

**Impact:** Full authentication bypass — gained administrator access and
deleted another user's account via `/admin`, without ever knowing the real
admin credentials.

**Fix:** Use a long, high-entropy, randomly generated secret for HS256 (or
switch to asymmetric signing, e.g. RS256, so the verification key never
needs to be a secret shared across systems).

---

## Lab 4: JWK Header Injection

**What happened:** The application accepts a `jwk` parameter embedded directly
in the JWT header and uses whatever public key it contains to verify the
token's signature, instead of checking against its own trusted keyset.

**How found:** Noted the server used RS256 (asymmetric), which makes
key-embedding attacks possible — unlike HS256, where the same key both signs
and verifies.

**Exploit:** Generated a new RSA key pair in Burp's JWT Editor, edited the
payload's `sub` claim to `administrator`, and used the "Embedded JWK" attack
option to sign the token and automatically embed the matching public key in
the header.

**Impact:** Full authentication bypass — the server trusted a signing key
supplied entirely by the attacker.

**Fix:** Never trust a key supplied inside the token itself. Only verify
against a server-side, pre-registered keyset.

---

## Lab 5: JKU Header Injection

**What happened:** The application fetches its verification key from a URL
given in the JWT's `jku` header field, without restricting which hosts it
will fetch from.

**How found:** Same RS256 context as Lab 4, but the server expected to
*fetch* a JWK Set from a URL rather than trusting an embedded key directly.

**Exploit:**
1. Generated a new RSA key pair (`kid: lab5`).
2. Hosted a JWK Set containing the public key on PortSwigger's exploit server:
   `https://<exploit-id>.exploit-server.net/jwks.json`
3. Edited the token header to add:
   ```json
   "jku": "https://<exploit-id>.exploit-server.net/jwks.json"
   ```
4. Signed the token (payload `sub:administrator`) with the matching private
   key, keeping `kid` set to `lab5` so it matched the hosted key.
5. Server fetched the attacker-controlled JWK Set and trusted the forged
   token.

**Impact:** Full authentication bypass via an unrestricted key-fetch (SSRF-
adjacent trust issue).

**Fix:** Restrict `jku` to an allowlist of trusted, first-party hosts. Never
follow an arbitrary URL supplied in a token.

---

## Lab 6: `kid` Header Path Traversal

**What happened:** The application uses the `kid` header value to load the
signing key directly from the filesystem (e.g. `read_file("/app/keys/" +
kid)`), without sanitizing it.

**How found:** Token used HS256 with a `kid` set to what looked like a
UUID — a candidate for a filesystem/database lookup rather than a trusted
keyset reference.

**Exploit:**
1. Changed the payload's `sub` claim to `administrator`.
2. Set the header's `kid` to a path traversal string pointing at `/dev/null`
   (always empty):
   ```json
   "kid": "../../../../../../../../../../dev/null"
   ```
3. Created a symmetric key in JWT Editor with an **empty secret** (matching
   what the server would read from `/dev/null`).
4. Signed the token with that empty-secret key, keeping the custom `kid`
   value intact ("Don't modify header" option), and sent it to `/admin`.

**Impact:** Full authentication bypass — turned a path traversal primitive
into a known, attacker-chosen signing key.

**Fix:** Never derive file paths from user-controlled input. Validate `kid`
against a strict allowlist of known key IDs (or avoid filesystem-based key
lookups by `kid` entirely).

---

## Common theme across all four

Every one of these bugs comes down to the same root mistake: **trusting
something the token itself claims about how it should be verified** — a
weak-but-known secret, an embedded key, a pointer to a key, or a path to a
key file. A correctly
implemented JWT verifier should only use keys/secrets it already owns and
trusts, never anything supplied by the token.

## Tools used
- Burp Suite (Repeater, JWT Editor extension)
- hashcat (`-m 16500`, straight wordlist attack)
- Browser DevTools (manual cookie injection)
