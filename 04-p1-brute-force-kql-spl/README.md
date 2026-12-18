# Brute-force detection in SPL and KQL

**A failed logon is noise. A burst of failures followed by a success can mean someone got in.**

I built two detection rules that catch a password-guessing attack and tell it apart from typos and scanners. I tested and tuned them in Splunk and in Azure Data Explorer (KQL), and wrote the triage steps for what to do when one fires.

All data is **simulated** (fictional company "Lab Corp", documentation IP ranges). Built with Splunk SPL (I hold the Splunk Core Certified Power User certification) and KQL.

| Result | |
|---|---|
| Tests passed | **4 of 4** (positive, negative, below threshold, at threshold) |
| Query languages | **SPL and KQL**, same rules, same answers |
| Alert noise after tuning | **18 rows down to 4** (Splunk, 30 days) |
| Time from attack to alert | **about 3 minutes** in the replay (injected 15:56, alert fired 16:00) |
| Validated | Dec 15, 2026. Tuning counts are from before that day's test replay |

---

## What happened

On Dec 1 at 2:14 AM (Eastern), a host outside Lab Corp (`198.51.100.45`) failed to log in to the remote desktop jump server `LC-JUMP01` as `labadmin` **14 times in under a minute**, then succeeded. Within about three minutes that account was granted special privileges and ran discovery commands: `whoami /all`, `net group "Domain Admins" /domain`, `nltest /dclist` and `net user labadmin /domain`.

| | |
|---|---|
| **The actor** | An outside host guessing the password of an admin account |
| **The technique** | MITRE ATT&CK T1110.001 Password Guessing, then T1078 Valid Accounts |
| **The evidence** | Windows Security events 4625 (failed logon) and 4624 (successful logon), then 4672 and 4688 for what happened next |

## Why a simple count fails

A plain "5 or more failures in a day" rule points at the wrong place. In the 30-day data the **loudest source was not the attacker**:

| Source | Failures | What it is |
|---|---|---|
| 127.0.0.1 | 90 | Local logon typos at workstations |
| 198.51.100.45 | 70 | The attacker: the Dec 1 attack, plus my replays on Dec 14 and Dec 15 |
| 203.0.113.250 | 24 | A known vulnerability scanner, with an owner |
| 198.51.100.47 | 10 | A second burst, no success |
| 198.51.100.46 | 9 | One failure under the threshold |
| 203.0.113.101 | 3 | A user's typos |

The attack was not the biggest number. It was a **burst, fast, followed by a success**. So the rules look at time and at what happens next.

## Design choices and why

| Choice | Why |
|---|---|
| Count per **source IP in a 5-minute window**, threshold 10 | The attack took under a minute. A daily count hides it, and 5 minutes is short enough to catch it and long enough to ignore a few typos. |
| Add a **success check** (10+ failures and a success, same source and account, 10-minute window) | Failures alone are noise. A success after a burst is the case that means someone may have got in, so it gets High severity. |
| Alerts run **every 5 minutes over the last 15** | Alerts only see events that have already arrived. The extra look-back means a slightly late event is still caught, and the 60-minute throttle stops the same source alerting again and again. |
| Tune with an **allowlist that has an owner and an expiry**, and exclude local typos | The scanner is expected, but an allowlist with no owner or end date is a hole. Expiry forces someone to review it. |
| Same logic in **SPL and KQL** | Teams run both. Writing both shows the logic is about the attack, not the tool. |
| Test against **four known cases**, then **replay the attack** | "The query returned rows" is not proof. Crafted cases show what should and should not alert, and the replay shows the scheduled alert really fires. |

---

## The evidence

Each row is the same step in Splunk (left) and Azure Data Explorer (right). Splunk shows local time (US Eastern); Azure Data Explorer shows UTC, so 2:14 AM Eastern appears as 7:14 AM. The Splunk data includes my replay of the attack on Dec 14 and the live 30-day window, so a few Splunk numbers are higher than the fixed KQL copy.

### 1. Is the data there?
*Look for:* both event IDs return counts. In KQL: 16,317 successful and 139 failed logons in 30 days.

| Splunk | Azure Data Explorer |
|---|---|
| ![Splunk event counts](screenshots/01-event-counts.png) | ![KQL event counts](screenshots/kql-01-event-counts.png) |

### 2. Baseline: who is failing most?
*Look for:* 127.0.0.1 is first by a wide margin, and it is only typos. Splunk 90, KQL 79 (the Splunk number includes more recent activity).

| Splunk | Azure Data Explorer |
|---|---|
| ![Splunk baseline](screenshots/02-baseline-failures-by-source.png) | ![KQL baseline](screenshots/kql-02-baseline-failures-by-source.png) |

### 3. Burst rule: 10 or more failures in 5 minutes
*Look for:* in KQL only two sources qualify: `198.51.100.45` (14 on `labadmin`) and `198.51.100.47` (10 on `administrator`), both against `LC-JUMP01`. Splunk shows five windows (all-time, including the two Dec 15 replay windows): `198.51.100.45` in four (Dec 1 at 14, Dec 14 at 14, and two Dec 15 windows at 18 and 19 from the replays) and `198.51.100.47` once (Dec 3 at 10).

| Splunk | Azure Data Explorer |
|---|---|
| ![Splunk burst rule](screenshots/03-burst-rule-5min-window.png) | ![KQL burst rule](screenshots/kql-03-burst-rule-5min-window.png) |

### 4. Success after failures
*Look for:* one source and account, `198.51.100.45` on `labadmin`, with 14 failures and 1 success. Splunk shows three windows (all-time, including the Dec 15 replay): Dec 1 (14 failures, 1 success), Dec 14 (14 failures, 1 success), and Dec 15 (37 failures, 2 successes, from the second replay). This is the High-severity case.

| Splunk | Azure Data Explorer |
|---|---|
| ![Splunk success after failures](screenshots/04-success-after-failures.png) | ![KQL success after failures](screenshots/kql-04-success-after-failures.png) |

### 5. Alerts that actually fire
Two scheduled alerts run every 5 minutes over the last 15 minutes. I replayed the attack with the data generator and the success-after-burst alert fired about 3 minutes later. A second injection on Dec 15 fired both alerts again (Burst at 16:05, Success after Burst at 16:00). A third injection on Dec 16 at 10:17 fired both at 10:25 (Burst and Success after Burst), and the Burst alert had not repeated by 10:42.

| Alert | Rule | Severity | Throttle |
|---|---|---|---|
| Brute Force: Burst | 10+ failures in 5 min | Medium | per source IP, 60 min |
| Brute Force: Success after Burst | 10+ failures and 1+ success in 10 min | High | per source IP, 60 min |

*Look for:* the injection command, the saved alert query, then the entries on the Triggered Alerts page.

| Replay the attack | The alert query | Alert fired |
|---|---|---|
| ![Replay](screenshots/06-inject-brute-force-test-attack.png) | ![Burst alert query](screenshots/05-burst-alert-query-last-15m.png) | ![Alert fired](screenshots/07-alert-success-after-burst-fired.png) |

![Triggered alerts](screenshots/13-triggered-alerts.png)

![Alerts enabled, every 5 minutes](screenshots/14-alerts-list-enabled.png)

Azure Data Explorer does not run scheduled alerts, so for KQL I replayed the success-after-burst rule at the attack time (7:20 UTC on Dec 1, 15-minute look-back). It returns the one row it should. The alert-ready KQL is in [queries/kql.md](queries/kql.md), written for Microsoft Sentinel scheduled analytics rules. I did not deploy it.

![KQL alert replay](screenshots/kql-05-alert-replay.png)

### 6. Test table: does it alert only when it should?
The four cases are already planted in the data.

| Test | Source and account | Expected | Actual | Result |
|---|---|---|---|---|
| Positive: burst then success | 198.51.100.45, `labadmin` | Both rules alert | 14 failures in 5 min, success: both alert | Pass |
| Negative: 3 typos over 14 min, then success | 203.0.113.101, `a.reid` | No alert | Max 1 failure in 5 min: no alert | Pass |
| Below threshold | 198.51.100.46, `administrator` | No alert | 9 failures: no alert | Pass |
| At threshold, no success | 198.51.100.47, `administrator` | Burst alert only | 10 failures: burst alerts, success rule does not | Pass |

*Look for:* the Burst_Rule and Success_Rule columns match the Expected column on every row. In Splunk the positive row shows more than 14 failures, because the replays added events for that source.

| Splunk | Azure Data Explorer |
|---|---|
| ![Splunk test table](screenshots/08-test-table-results.png) | ![KQL test table](screenshots/kql-06-test-table-results.png) |

### 7. Tuning: how much noise did it remove?
The naive rule (5+ failures from one source in a day) is dominated by local typos and the scanner. Splunk naive rule: 18 rows. After the allowlist and the local exclusion: 4 rows. In KQL (no replay): 16 rows down to 3.

| Rule | Splunk rows (30 days) | KQL rows |
|---|---|---|
| Naive daily count | 18 | 16 |
| Daily count plus allowlist | 4 | 3 |
| 10 failures in 5 minutes | 3 | 2 |
| 10 failures plus a success | 2 | 1 |

| Splunk: before | Splunk: after | KQL: before | KQL: after |
|---|---|---|---|
| ![Naive rule](screenshots/09-tuning-naive-rule.png) | ![Final rule](screenshots/09b-tuning-final-rule.png) | ![KQL naive](screenshots/kql-09-tuning-naive.png) | ![KQL allowlist](screenshots/kql-07-tuning-allowlist.png) |

### 8. Triage: what did the account do next?
*Look for:* after the success, `labadmin` was granted special privileges (4672) and ran four discovery commands within about three minutes. The later PowerShell `setspn` command belongs to a separate scenario in the data set. Full steps are in [runbook.md](runbook.md).

| Splunk | Azure Data Explorer |
|---|---|
| ![Splunk what happened next](screenshots/10-runbook-what-happened-next.png) | ![KQL what happened next](screenshots/kql-08-runbook-what-happened-next.png) |

---

## Detections in this lab

The two detections, with their data source, known false positives, test and last-validated date, are in [detections.md](detections.md).

## What it misses

- A 5-minute bucket can split a burst across two buckets and miss it. A sliding window (`streamstats` or `transaction`) closes the gap.
- Slow guessing spread over hours stays under the threshold. A longer-window rule is needed.
- Guessing spread across many source IPs is not caught. That is a password spray, which needs a rule grouped by account.
- An allowlisted or local source can still be abused, so the allowlist needs an owner, an expiry and a review.
- The success rule uses a 10-minute bucket, so a success that falls into the next bucket is missed.
- Simulated data: IPs are documentation ranges and there is no real geolocation.

## What I would change next

1. Add a sliding-window version of the success rule.
2. Add a 24-hour low-and-slow rule.
3. Add a password-spray rule (one source, many accounts).
4. Add a geolocation or identity-provider check before the alert fires.
5. Deploy the KQL version as a Sentinel scheduled analytics rule.

## Related controls

- NIST CSF 2.0 **DE.CM** (continuous monitoring)
- NIST SP 800-53 **AC-7** (unsuccessful logon attempts), **AU-6** (audit record review, analysis and reporting), **SI-4** (system monitoring)
- SOC 2 **CC7** (system operations: detecting and monitoring security events)

## Files

- [`detections.md`](detections.md): the detection catalog (logic, ATT&CK, false positives, tests)
- [`queries/spl.md`](queries/spl.md) and [`queries/kql.md`](queries/kql.md): every query
- [`test-table.md`](test-table.md): the test table
- [`runbook.md`](runbook.md): the triage runbook
- `screenshots/`: evidence
