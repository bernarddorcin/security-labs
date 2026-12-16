# Detection catalog: Lab 04 (brute force)

All data is simulated (fictional Lab Corp). Both detections are written in SPL and KQL. Last validated: Dec 15, 2026, in Splunk Enterprise and Azure Data Explorer.

| ID | Detection | MITRE ATT&CK | Data source | Severity |
|---|---|---|---|---|
| LC-005 | Burst: 10+ failed logons from one source in 5 minutes | T1110.001 Password Guessing | Windows Security 4625 | Medium |
| LC-006 | Success after burst: 10+ failures and 1+ success, same source and account, in 10 minutes | T1110.001, T1078 Valid Accounts | Windows Security 4625 and 4624 | High |

## LC-005 Burst

- **Logic:** count 4625 events per source IP in 5-minute buckets; alert at 10 or more.
- **Alert settings (Splunk):** every 5 minutes over the last 15 minutes, trigger when results > 0, throttle per `Source_Network_Address` for 60 minutes.
- **Queries:** [SPL](queries/spl.md) · [KQL](queries/kql.md)
- **Known false positives:** a vulnerability scanner (handled with an allowlist that has an owner and an expiry); local typos at workstations (`127.0.0.1` excluded from the tuned rule); many users behind one shared outbound IP could look like a burst.
- **Tests:** 198.51.100.45 with 14 failures alerts; 198.51.100.47 with exactly 10 alerts; 198.51.100.46 with 9 does not. All pass in both tools.
- **Known gaps:** a burst split across two 5-minute buckets can be missed; slow guessing over hours stays under the threshold.

## LC-006 Success after burst

- **Logic:** per source IP and account in 10-minute buckets, count failures (4625) and successes (4624); alert at 10 or more failures and at least 1 success.
- **Alert settings (Splunk):** every 5 minutes over the last 15 minutes, trigger when results > 0, throttle per `Source_Network_Address` for 60 minutes.
- **Queries:** [SPL](queries/spl.md) · [KQL](queries/kql.md)
- **Known false positives:** a real user who retypes a password many times and then gets in (for example with a stale saved credential). Check that the source is internal and the account is normal before escalating.
- **Tests:** 198.51.100.45 on `labadmin` alerts (14 failures, 1 success); 198.51.100.47 with failures only does not; 203.0.113.101 with 3 typos and many normal successes does not. All pass in both tools. The alert fired about 3 minutes after the replayed attack in Splunk.
- **Known gaps:** a success that lands in the next 10-minute bucket is missed.

## ATT&CK coverage (validated only)

| Technique | Status |
|---|---|
| T1110.001 Password Guessing | **Detected** (LC-005, LC-006), tested in two tools |
| T1078 Valid Accounts | **Partly detected**: LC-006 flags a success after a burst, nothing else about valid-account misuse |
| T1110.003 Password Spraying | **Not covered** (planned) |
| T1021.001 Remote Desktop Protocol | **Not covered**: used as context in the scenario, no RDP-specific rule yet |

Technique IDs are labels for what each rule was tested against, not a claim of broad coverage.
