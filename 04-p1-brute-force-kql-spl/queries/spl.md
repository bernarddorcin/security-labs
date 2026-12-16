# SPL queries (Splunk, `index=wineventlog`)

Fields: `EventCode`, `Source_Network_Address`, `user`, `host`.

## Step 1: confirm the data
```
index=wineventlog (EventCode=4624 OR EventCode=4625) earliest=-30d
| stats count BY EventCode
```

## Step 2: baseline, failures by source
```
index=wineventlog EventCode=4625 earliest=-30d
| stats count AS Failures BY Source_Network_Address
| sort - Failures
```

## Step 3: burst rule, 10+ failures in 5 minutes
```
index=wineventlog EventCode=4625 earliest=-30d
| bin _time span=5m
| stats count AS Failures, values(user) AS Accounts, values(host) AS Hosts,
        min(_time) AS FirstSeen, max(_time) AS LastSeen
  BY Source_Network_Address, _time
| where Failures>=10
| convert ctime(FirstSeen) ctime(LastSeen)
```

## Step 4: success after failures, 10-minute window
```
index=wineventlog (EventCode=4624 OR EventCode=4625) earliest=-30d
| bin _time span=10m
| stats count(eval(EventCode=4625)) AS Failures, count(eval(EventCode=4624)) AS Successes
  BY Source_Network_Address, user, _time
| where Failures>=10 AND Successes>=1
```

## Step 5: alert versions
Use the same queries with `earliest=-15m`. Schedule `*/5 * * * *`, trigger once per result, throttle on `Source_Network_Address` for 60 minutes, action Add to Triggered Alerts.

## Step 6: test table
```
index=wineventlog (EventCode=4624 OR EventCode=4625) earliest=-30d
  Source_Network_Address IN ("198.51.100.45","198.51.100.46","198.51.100.47","203.0.113.101")
| bin _time span=5m
| stats count(eval(EventCode=4625)) AS Failures count(eval(EventCode=4624)) AS Successes BY Source_Network_Address user _time
| stats max(Failures) AS MaxFailsIn5m sum(Failures) AS TotalFailures sum(Successes) AS Successes BY Source_Network_Address user
| where TotalFailures>0
| eval Burst_Rule=if(MaxFailsIn5m>=10,"ALERT","no alert")
| eval Success_Rule=if(TotalFailures>=10 AND Successes>=1,"ALERT","no alert")
| sort Source_Network_Address
```

## Step 7: tuning
Naive rule:
```
index=wineventlog EventCode=4625 earliest=-30d
| bin _time span=1d
| stats count AS Failures BY Source_Network_Address _time
| where Failures>=5
```
With allowlist (owner and expiry) and local typos excluded:
```
index=wineventlog EventCode=4625 earliest=-30d Source_Network_Address!="127.0.0.1"
| lookup labcorp_known_scanners src_ip AS Source_Network_Address OUTPUT owner expires
| where isnull(owner) OR strptime(expires,"%Y-%m-%d")<now()
| bin _time span=1d
| stats count AS Failures BY Source_Network_Address _time
| where Failures>=5
```

## Step 8: what did the account do next
```
index=wineventlog host=LC-JUMP01 user=labadmin (EventCode=4672 OR EventCode=4688)
earliest="12/01/2026:02:14:00" latest="12/01/2026:02:45:00"
| table _time EventCode user New_Process_Name Process_Command_Line
| sort _time
```
