# Investigation 01 | Detecting a normal HTTP request

[Overview](../README.md) · [Evidence index](../screenshots/README.md) · [Rules](../rules/local.rules)

**November 13, 2026.** I used a benign request to check the path from rule loading to a structured IDS alert. Suricata recorded SID `1000001` on `enp0s3` and the HTTP request succeeded.

## A rule that failed before it fired

A physical line break split the signature. Suricata reported a missing SID and missing rule options. I corrected the rule, kept it on one line and ran the configuration test. The result was **53,433 rules loaded and zero failures**. A clean configuration test showed that the sensor could load the rule. I still needed a live match.

| Check | Evidence |
|---|---|
| Initial recovery point and running service | [01](../screenshots/01_vm_snapshot.png) / [02](../screenshots/02_suricata_running.png) |
| Parser error, inspection and repair | [T01](../screenshots/troubleshooting/01_rule_parse_error.png) / [T02](../screenshots/troubleshooting/02_newline_troubleshooting.png) / [T03](../screenshots/troubleshooting/03_corrected_one_line_rule.png) |
| Corrected rule and validation | [06](../screenshots/06_custom_detection_rule.png) / [03](../screenshots/03_rules_loaded.png) |
| Hostname observation and field selection | [04](../screenshots/04_http_traffic.png) / [05](../screenshots/05_network_investigation.png) |

## Reading the event

I sent a HEAD request with curl to `example.com`. The rule searches for that string in the HTTP host field on an established connection to the server. It does not require HEAD specifically. The content match can also match a longer hostname containing the same string.

| Source | Observation |
|---|---|
| [Response and fast.log](../screenshots/07_alert_triggered.png) | HTTP 200 OK and the custom alert message |
| [EVE alert](../screenshots/08_alert_json_details.png) | 16:53:49.461366 at UTC-06:00, HEAD, HTTP/1.1, status 200, severity 3, action `allowed` |
| [Flow counters](../screenshots/09_alert_json_flow.png) | Four packets and 311 bytes toward the server, three packets and 490 bytes toward the client |

The signature correctly identified the chosen hostname during normal traffic. The severity value alone says nothing about the sender's intent. The [packet capture in Investigation 02](02_tcpdump_http_capture.md) came from a later request with a different client port.
