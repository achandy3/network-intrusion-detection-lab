# Investigation 04 | Repeated ICMP activity

[Overview](../README.md) · [Evidence index](../screenshots/README.md) · [Rules](../rules/local.rules)

**November 16, 2026.** I wanted to distinguish an individual echo request from a burst of requests. I kept SID `1000002` for individual requests and added SID `1000003` for frequency.

## How the filter behaves

The [new signature](../screenshots/33_repeated_icmp_corrected_rule.png) selects ICMP type 8. Its `detection_filter` tracks each source separately, with a count of five and a ten-second window. In a fresh window containing eight qualifying requests from one source, the first five build the count. Requests six through eight can each generate an alert.

| Test | Observation |
|---|---|
| [Draft](../screenshots/troubleshooting/04_repeated_icmp_rule_seconds_typo.png) | I spotted the singular keyword `second` and changed it to `seconds`. |
| [Validation](../screenshots/34_repeated_icmp_rule_validation.png) | Suricata loaded 53,435 rules with zero failures. |
| Controlled burst | I sent eight requests and recorded three matching entries for SID 1000003 in fast.log. The count itself was not captured in a screenshot. |
| [Structured record](../screenshots/35_repeated_icmp_alert_json_fields.png) | One EVE alert at 00:21:13 as logged shows SID 1000003, type 8, code 0 and action `allowed`. |

The observed count agrees with the threshold. A routine diagnostic burst can satisfy the same condition, so I would check the source, destination and maintenance context before escalating. I saved a [third recovery point](../screenshots/36_virtualbox_three_recovery_snapshots.png) after testing.
