# Triage runbook: failed logons followed by a success

1. **Source:** internal or external? Known (allowlist, scanner) or unknown? Check reputation and recent history.
2. **Target:** which account was targeted: admin, service or normal user? Which host?
3. **Success:** was there a success from the same source after the failures? If yes, treat it as a possible compromise.
4. **After the success:** look for special privileges (4672), new processes (4688), discovery commands, new accounts and group changes.
5. **Contain:** block the source, disable or reset the account, end its sessions.
6. **Escalate and document:** ticket, timeline, what was ruled out.
7. **Follow up:** is account lockout enabled? Is MFA required? Should remote desktop be exposed to the internet at all? Update the risk register.

Query for step 4: see `queries/spl.md` (Step 8) and `queries/kql.md`.
