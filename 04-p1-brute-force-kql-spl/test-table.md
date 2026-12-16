# Test table

| Test | Source and account | Expected | Actual | Result |
|---|---|---|---|---|
| Positive | 198.51.100.45, `labadmin` | Both rules alert | 14 failures in 5 min and 1+ success: both alert | Pass |
| Negative: 3 typos over 14 min, then success | 203.0.113.101, `a.reid` | No alert | Max 1 failure in 5 min: no alert | Pass |
| Below threshold | 198.51.100.46, `administrator` | No alert | 9 failures: no alert | Pass |
| At threshold, no success | 198.51.100.47, `administrator` | Burst alert only | 10 failures: burst alerts, success rule does not | Pass |

The positive row shows 28 failures and 2 successes in the full result because I replayed the attack once.
