# KQL queries (Azure Data Explorer, table `SecurityEvent`)

Fields: `EventID`, `IpAddress`, `TargetUserName`, `Computer`. Times are UTC.
The simulated data ends on Dec 13, so use `ago(30d)` or wider, not short windows.

Status: validated in Azure Data Explorer on Dec 15, 2026.

## Step 1: confirm the data
```
SecurityEvent
| where TimeGenerated > ago(30d) and EventID in (4624, 4625)
| summarize count() by EventID
```

## Step 2: baseline
```
SecurityEvent
| where TimeGenerated > ago(30d) and EventID == 4625
| summarize Failures = count() by IpAddress
| sort by Failures desc
```

## Step 3: burst rule, 10+ failures in 5 minutes
```
SecurityEvent
| where TimeGenerated > ago(30d) and EventID == 4625
| summarize Failures = count(), Accounts = make_set(TargetUserName), Hosts = make_set(Computer),
            FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated)
    by IpAddress, bin(TimeGenerated, 5m)
| where Failures >= 10
```

## Step 4: success after failures, 10-minute window
```
SecurityEvent
| where TimeGenerated > ago(30d) and EventID in (4624, 4625)
| summarize Failures = countif(EventID == 4625), Successes = countif(EventID == 4624)
    by IpAddress, TargetUserName, bin(TimeGenerated, 10m)
| where Failures >= 10 and Successes >= 1
```

## Step 5: alert versions (Microsoft Sentinel scheduled query rules, not deployed)
Burst:
```
SecurityEvent
| where TimeGenerated > ago(15m) and EventID == 4625
| summarize Failures = count(), Accounts = make_set(TargetUserName), Hosts = make_set(Computer),
            FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated)
    by IpAddress, bin(TimeGenerated, 5m)
| where Failures >= 10
```
Success after burst:
```
SecurityEvent
| where TimeGenerated > ago(15m) and EventID in (4624, 4625)
| summarize Failures = countif(EventID == 4625), Successes = countif(EventID == 4624)
    by IpAddress, TargetUserName, bin(TimeGenerated, 10m)
| where Failures >= 10 and Successes >= 1
```
Settings: run every 5 minutes, look back 15 minutes, alert when results are greater than 0, severity Medium for the burst and High for the success, suppress for 60 minutes, map IpAddress to an IP entity and TargetUserName to an Account entity.

To show what the rule would have caught on this fixed data set, replay it at the moment after the attack:
```
let AlertTime = datetime(2026-12-01 07:20:00);
SecurityEvent
| where TimeGenerated between (AlertTime - 15m .. AlertTime) and EventID in (4624, 4625)
| summarize Failures = countif(EventID == 4625), Successes = countif(EventID == 4624)
    by IpAddress, TargetUserName, bin(TimeGenerated, 10m)
| where Failures >= 10 and Successes >= 1
```

## Step 6: test table
```
SecurityEvent
| where TimeGenerated > ago(60d) and EventID in (4624, 4625)
| where IpAddress in ("198.51.100.45", "198.51.100.46", "198.51.100.47", "203.0.113.101")
| summarize Failures = countif(EventID == 4625), Successes = countif(EventID == 4624)
    by IpAddress, TargetUserName, bin(TimeGenerated, 5m)
| summarize MaxFailsIn5m = max(Failures), TotalFailures = sum(Failures), Successes = sum(Successes)
    by IpAddress, TargetUserName
| where TotalFailures > 0
| extend Burst_Rule = iff(MaxFailsIn5m >= 10, "ALERT", "no alert"),
         Success_Rule = iff(TotalFailures >= 10 and Successes >= 1, "ALERT", "no alert")
| sort by IpAddress asc
```

## Step 7: tuning, naive rule first
```
SecurityEvent
| where TimeGenerated > ago(30d) and EventID == 4625
| summarize Failures = count() by IpAddress, bin(TimeGenerated, 1d)
| where Failures >= 5
| count
```

## Step 7: tuning with an allowlist
```
let Allowlist = datatable(IpAddress:string, Owner:string, Expires:datetime)
[ "203.0.113.250", "m.cole", datetime(2027-06-30) ];
SecurityEvent
| where TimeGenerated > ago(30d) and EventID == 4625 and IpAddress != "127.0.0.1"
| join kind=leftanti (Allowlist | where Expires > now()) on IpAddress
| summarize Failures = count() by IpAddress, bin(TimeGenerated, 1d)
| where Failures >= 5
```

## Step 8: what did the account do next
```
SecurityEvent
| where TimeGenerated between (datetime(2026-12-01 07:14:00) .. datetime(2026-12-01 07:45:00))
| where Computer startswith "LC-JUMP01" and EventID in (4672, 4688)
| where SubjectUserName == "labadmin" or TargetUserName == "labadmin"
| project TimeGenerated, EventID, CommandLine
| sort by TimeGenerated asc
```

## Alerting note
Azure Data Explorer does not run scheduled alerts. In Microsoft Sentinel these would be scheduled analytics rules.
