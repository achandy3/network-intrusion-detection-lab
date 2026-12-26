# Investigation 05 | Rapid TCP SYN activity

[Overview](../README.md) · [Evidence index](../screenshots/README.md) · [Rules](../rules/local.rules)

**Finding.** On November 18, 2026, at 22:21 as logged, Suricata recorded **17 alerts across six destination ports** for SID `1000004`. All 17 were TCP alerts on the host-only interface `enp0s8`. They shared one source and destination address pair and contained six distinct flow IDs.

The timing, interface and destination ports are consistent with the authorized Windows-to-Ubuntu test. The records establish that the rule fired. They do not establish which process sent each packet, whether a given SYN was a retransmission, or whether any activity was malicious.

## What the rule measures

The Windows host attempted connections to eight ports on its isolated Ubuntu guest. A temporary HTTP service on port 8080 provided a known reachable destination. The operator reported a successful HTTP response. The Windows test independently recorded the port as open.

```suricata
alert tcp any any -> any any (msg:"LAB Rapid TCP SYN Activity Detected"; flags:S; detection_filter:track by_src,count 5,seconds 10; sid:1000004; rev:1;)
```

Suricata 7.0.3 loaded 53,436 rules with zero failures during validation. This signature tracks matching SYN packets by source. After the initial five matches within ten seconds, further qualifying packets can generate alerts, including packets for a destination port already seen. A burst on one port can therefore trigger this rule. The rule has no requirement for multiple distinct ports.

## From 36 log entries to 17 alerts

The cumulative `fast.log` search for the signature message returned 36 lines. Grouping by minute separated 19 at 22:10 from 17 at 22:21. The analysis below covers only the later minute. The 19 earlier entries remain outside this finding.

| Destination port | Windows connection result | SID 1000004 alerts at 22:21 |
|---:|---|---:|
| 8080 | Open | 0 |
| 8081 | Closed or unavailable | 0 |
| 8082 | Closed or unavailable | 2 |
| 8083 | Closed or unavailable | 3 |
| 8084 | Closed or unavailable | 3 |
| 8085 | Closed or unavailable | 3 |
| 8086 | Closed or unavailable | 3 |
| 8087 | Closed or unavailable | 3 |
| **Total** | **8 ports tested** | **17** |

Every matching alert had a valid destination port. The Windows results show attempts on 8080 and 8081 even though neither port appears in the alert set. The threshold is one possible explanation. The available summaries do not identify the exact packet that crossed it.

## Why the first search found 50 lines

A text search counted every line in the rotated EVE log containing `2026-11-18T22:21` anywhere. The structured review used the top-level event timestamp to decide which minute each record belonged to.

| Where the minute appeared | Lines |
|---|---:|
| Event timestamp in the target minute | 34 |
| Event timestamp outside the minute, with a matching flow start or end time | 16 |
| Other text matches outside the minute | 0 |
| Skipped lines containing the target minute | 0 |
| **All matching lines** | **50** |

Of the 34 timestamped events, 17 were alerts for SID `1000004`. That agrees with the minute count from `fast.log`. Both outputs came from the same IDS. Their agreement confirms the count, while attribution still depends on the other evidence.

Three lines across the whole rotated file could not be parsed as timestamped records. None contained the target minute string. Their contents remain unclassified.

## What six flow IDs tell us

All 17 alerts had flow IDs. At least one flow ID appeared more than once, so counting alerts as separate connections would overstate the evidence. The aggregate counts alone cannot establish a one-to-one mapping of flow IDs to ports. Confirming retransmissions would require packet-level evidence or equivalent telemetry for those specific connections.

**Disposition.** The historical detection and port correlation are complete. The activity is consistent with the controlled lab exercise. No malicious intent or blocking action is established by this analysis.

## Evidence and method

| Evidence | Observation |
|---|---|
| [37](../screenshots/37_tcp_syn_rule_added_unvalidated.png) / [38](../screenshots/38_tcp_syn_rule_config_test_passed.png) | Local rule and successful configuration validation |
| [39](../screenshots/39_tcp_port_probe_results_redacted.png) | Windows connection outcomes for all eight ports |
| [40](../screenshots/40_tcp_syn_alert_cumulative_count.png) / [41](../screenshots/41_tcp_syn_alerts_by_minute.png) | Cumulative message count and minute breakdown |
| [42](../screenshots/42_tcp_syn_alerts_by_port.png) | EVE destination-port totals from `sid1000004.py` |
| [43](../screenshots/43_eve_timestamp_and_flow_checks.png) | Timestamp, interface, address-pair and flow-ID checks from `check05.py` |

Both read-only scripts examined the same rotated EVE log, `eve.json.1`. The alert filter required the recorded minute, event type `alert` and numeric signature ID `1000004`. The second script counted address pairs and flow IDs locally without printing their values. The incident window describes the historical capture, independent of the VM's current network and service status.

![EVE minute reconciliation and flow counts](../screenshots/43_eve_timestamp_and_flow_checks.png)

### Reviewing the method

The [port counter](../scripts/sid1000004.py) groups qualifying alerts by destination port. The [cross-check](../scripts/check05.py) distinguishes the event timestamp from nested times. Each script reads the fixed rotated log on Ubuntu and may ask for permission to read that file. Neither script generates traffic. The original log stays private, so the public record supports review of the method and output without a full replay.

### Suricata references

- [Detection filter behavior](https://docs.suricata.io/en/suricata-7.0.12/rules/thresholding.html)
- [EVE event timestamps and flow correlation](https://docs.suricata.io/en/suricata-7.0.14/output/eve/eve-json-format.html)
