# 12 Weeks of Security Labs

Hands-on security labs built at home and documented the way I'd document work on the job: the setup, the detection logic in **SPL and KQL**, the evidence, and what I'd tune next.

All data is from my own lab. Names use the fictional company **Lab Corp**; IP addresses use documentation ranges (203.0.113.0/24, 198.51.100.0/24). No real hostnames, emails, keys or tokens.

**Start here:** [Lab 01 write-up](01-splunk-home-siem/) · [all detections](#detections-so-far) · walkthrough videos are linked in each lab as they're published.

## The lab

```mermaid
flowchart LR
    SRV["Windows Server 2025<br/>Sysmon + audit policy"] -->|Universal Forwarder| SPL
    UBU["Ubuntu Server 24.04<br/>/var/log/auth.log"] -->|Universal Forwarder| SPL
    SPL["Splunk Enterprise<br/>wineventlog · sysmon · linux"] --> DET["Detections LC-001 to LC-004<br/>scheduled alerts + triage dashboard"]
    DET --> TRI["Triage<br/>ticket notes · containment · tuning"]
```

VMware Workstation, both VMs on an isolated NAT network with static IPs. Lab 04 runs on a separate simulated Lab Corp data set (Splunk and Azure Data Explorer). Microsoft Sentinel and Defender XDR labs are planned.

## Labs

| # | Lab | Skills shown | Status |
| --- | --- | --- | --- |
| 01 | [Splunk home SIEM](01-splunk-home-siem/) | Splunk Universal Forwarder, Sysmon, Windows and Linux logs, SPL detections, alerts, dashboard | In progress |
| 04 | [Brute-force detection in SPL and KQL](04-p1-brute-force-kql-spl/) | Burst and success-after-burst rules, scheduled alerts, test table, tuning, runbook, on simulated Lab Corp data | Done |
| 10 | Splunk depth | streamstats, lookups, tstats, Enterprise Security basics | Next |
| 05 | New admin in a privileged group | Events 4720/4728/4732, joins, tuning, SPL and KQL | Planned |
| 07 | Suspicious PowerShell incident | Sentinel and Defender triage, response actions, runbook | Planned |
| V1 | Vulnerability scan and prioritization | Scan, risk-rank findings, remediation SLAs | Planned |
| GRC | Control evidence package | Map detections to NIST CSF and SOC 2, audit evidence sample | Planned |

## Detections so far

| ID | Detection | MITRE ATT&CK | SPL | KQL |
| --- | --- | --- | --- | --- |
| LC-001 | Brute force / password spray | T1110.001, T1110.003 | [spl](01-splunk-home-siem/detections/spl/LC-001_bruteforce_spray.spl) | [kql](01-splunk-home-siem/detections/kql/LC-001_bruteforce_spray.kql) |
| LC-002 | Encoded / download-cradle PowerShell | T1059.001, T1027 | [spl](01-splunk-home-siem/detections/spl/LC-002_encoded_powershell.spl) | [kql](01-splunk-home-siem/detections/kql/LC-002_encoded_powershell.kql) |
| LC-003 | New local administrator | T1136.001, T1098 | [spl](01-splunk-home-siem/detections/spl/LC-003_new_local_admin.spl) | [kql](01-splunk-home-siem/detections/kql/LC-003_new_local_admin.kql) |
| LC-004 | SSH brute force (Linux) | T1110.001 | [spl](01-splunk-home-siem/detections/spl/LC-004_ssh_bruteforce.spl) | [kql](01-splunk-home-siem/detections/kql/LC-004_ssh_bruteforce.kql) |
| LC-005 | Burst: 10+ failed logons in 5 minutes | T1110.001 | [spl](04-p1-brute-force-kql-spl/queries/spl.md) | [kql](04-p1-brute-force-kql-spl/queries/kql.md) |
| LC-006 | Success after burst | T1110.001, T1078 | [spl](04-p1-brute-force-kql-spl/queries/spl.md) | [kql](04-p1-brute-force-kql-spl/queries/kql.md) |

## ATT&CK coverage (validated only)

| Technique | Status | Lab |
| --- | --- | --- |
| T1110.001 Password Guessing | Detected, tested in SPL and KQL | [04](04-p1-brute-force-kql-spl/detections.md) |
| T1078 Valid Accounts | Partly (success after burst) | [04](04-p1-brute-force-kql-spl/detections.md) |
| T1110.003 Password Spraying | Not covered yet | planned |
| T1021.001 Remote Desktop Protocol | Not covered yet | planned |

Technique IDs are labels for what each rule was tested against, not a claim of broad coverage.

## About me

Bernard Dorcin, cybersecurity engineer working where detection and GRC meet: investigating and tuning SIEM alerts across client environments, writing tested detections in SPL and KQL, with a healthcare and public-sector GRC background (HIPAA, NIST 800-53). Splunk Core Certified Power User, CompTIA Security+ CE. [LinkedIn](https://www.linkedin.com/in/bernard-dorcin/) · [GitHub profile](https://github.com/bernarddorcin)
