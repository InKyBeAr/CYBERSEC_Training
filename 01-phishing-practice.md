# Practice case: credential phishing (simulated data)

What happened: priya.n received a phishing email from a lookalike domain
(micros0ft-secure.example) and clicked its password link. The attacker
then signed in to her account.

Evidence (15 Dec 2026):
- 09:14 email delivered, SPF/DKIM/DMARC pass (attacker's own domain)
- 09:21 GET /login 200
- 09:22 POST /login 302 (credentials likely submitted)
- 09:31 successful sign-in from 198.51.100.77, new country, MFA approved

Verdict: True positive, account compromised
ATT&CK: T1566.002 (phishing link), T1078 (valid accounts)

Actions recommended:
1. Disable account, revoke sessions, reset password
2. Block sender domain, URL and IP; remove the email from all mailboxes
3. Check inbox rules, new MFA devices, sent mail and file downloads
4. Find other recipients and clickers
5. Escalate to L2
