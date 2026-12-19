# Day — 19 Dec 2026

## Offense: Access control (PortSwigger Apprentice, full set)

1. Unprotected admin functionality — found admin path via robots.txt
2. Unprotected admin functionality, unpredictable URL — same technique
3. User role controlled by request parameter — flipped `Admin=false` → `true`
   cookie on a request to /admin, granted admin access
4. User ID controlled by request parameter (IDOR) — changed `id=wiener` to
   `id=carlos` on /my-account, accessed another user's account directly
5. IDOR with password disclosure — same trick, but the response body leaked
   a hidden `password` field in plaintext HTML; used leaked admin password
   to log in and delete another user via the admin panel
6. IDOR with data leakage in a redirect — sensitive data exposed in the
   response body before a redirect fired; Burp shows this even though a
   browser following the redirect normally would miss it

Key lesson: broken access control usually isn't about defeating a security
mechanism — it's about finding places where there IS no check at all
(trusting a client-side cookie, trusting a URL parameter, or leaking data
in a response the server assumed nobody would inspect directly).

ATT&CK: T1190 (exploit public-facing app)
