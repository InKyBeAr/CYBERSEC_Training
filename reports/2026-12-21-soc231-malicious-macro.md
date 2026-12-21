# Practice case: Malicious macro (malware alert, LetsDefend SOC231)

## What happened
Jayne (host "Jayne", 172.16.17.198) received a phishing email from
jake.admin@cybercommunity.info ("February Membership Fee"), which was
delivered (not blocked by the mail gateway). It contained
edit1-invoice.docm, a macro-enabled Word document. Jayne opened it,
the macro executed, and it attempted to pull a second-stage payload.

## Evidence
- Email: jake.admin@cybercommunity.info -> jayne@letsdefend.io,
  Action: Allowed, 2024-02-28 10:42:23
- Network: powershell.exe requested
  http://www.greyhathacker.net/tools/messbox.exe -> HTTP 404 (failed)
- Proxy/Firewall: suspicious port-80 connection to 92.204.221.16
  shortly after, consistent with a beacon/callback attempt
- Endpoint process tree (WINWORD.EXE -> powershell.exe) was not
  directly viewable on this platform tier (redirected to Log
  Management); parentage inferred from ATT&CK tags (T1059.001) and
  the PowerShell network request, not confirmed via process logs

## Verdict
True positive. Macro executed and PowerShell attempted to pull a
second-stage payload. The download itself failed (404), so the final
payload never landed — but execution and a C2 attempt both occurred.

## ATT&CK mapping
T1566.001 (phishing attachment), T1204.002 (user execution),
T1059.001 (PowerShell), T1105 (ingress tool transfer - attempted),
T1071 (application layer protocol - C2 attempt)

## Actions taken / recommended
1. Isolate host Jayne as a precaution, even though the payload didn't
   land — the macro did execute, so further activity can't be ruled out
2. Searched mailbox-wide for other emails with the same attachment/
   sender — none found
3. Block the sender domain, the malicious URL/domain, and 92.204.221.16
4. Tighten egress filtering — firewall currently permits outbound
   traffic for this kind of request; should be restricted or proxied
5. Escalate to L2 for full endpoint forensics (process tree wasn't
   accessible at L1 tier here)
