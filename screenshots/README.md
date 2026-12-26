# Screenshot index

[Project overview](../README.md) · [SHA-256 manifest](../evidence_manifest.json)

Open a number for the original-resolution excerpt. Crops and solid masks hide private details. Evidence 06 and T03 show the same source in two contexts. Counts refer to files. The manifest covers these published copies only.

## HTTP detection

| File | What to look for |
|---|---|
| [01](01_vm_snapshot.png) | Clean Ubuntu recovery point |
| [02](02_suricata_running.png) | Suricata service running |
| [03](03_rules_loaded.png) | HTTP rule validation / 53,433 loaded, zero failures |
| [04](04_http_traffic.png) | HTTP hostname in the event log |
| [05](05_network_investigation.png) | Field selection for the HTTP lookup, values withheld |
| [06](06_custom_detection_rule.png) | Corrected HTTP rule on one physical line |
| [07](07_alert_triggered.png) | HTTP 200 and the matching fast.log message |
| [08](08_alert_json_details.png) | EVE alert with method, status, action and SID |
| [09](09_alert_json_flow.png) | Directional packet and byte totals |

## TCP and HTTP analysis

| File | What to look for |
|---|---|
| [10](10_tcpdump_capture_summary.png) | tcpdump capture and kernel drop counts |
| [11](11_tcpdump_http_packets.png) | Decoded TCP flags and HTTP summary |
| [12](12_suricata_configured_snapshot.png) | Recovery point after the first alert |
| [13](13_wireshark_packet_overview.png) | All eleven packets in Wireshark |
| [14](14_wireshark_tcp_syn_flags.png) | Client SYN flag |
| [15](15_wireshark_tcp_syn_ack_flags.png) | Server SYN and ACK flags |
| [16](16_wireshark_http_head_selected.png) | Frame 4, TCP destination and segment length |
| [17](17_wireshark_http_headers.png) | HEAD request and public example hostname |
| [18](18_wireshark_http_200_response.png) | Response status and elapsed time since frame 4 |
| [19](19_wireshark_tcp_client_fin_ack.png) | Client FIN and ACK flags |
| [20](20_wireshark_tcp_server_fin_ack.png) | Server FIN and ACK flags |
| [21](21_wireshark_follow_tcp_stream.png) | Follow TCP Stream summary, 391 bytes in one turn |

## Host-only ICMP

| File | What to look for |
|---|---|
| [22](22_virtualbox_host_only_network.png) | VirtualBox host-only network |
| [23](23_virtualbox_adapter2_host_only.png) | Second adapter attached to the host-only network |
| [24](24_virtualbox_adapter2_cable_connected.png) | Virtual cable connected |
| [25](25_ubuntu_host_only_interface_up.png) | Ubuntu interface link state |
| [26](26_suricata_hostonly_interface_config.png) | AF_PACKET capture interface |
| [27](27_suricata_hostonly_config_test_passed.png) | Host-only configuration validation |
| [28](28_custom_icmp_detection_rule.png) | ICMP echo request signature |
| [29](29_icmp_rule_config_test_passed.png) | ICMP rule validation / 53,434 loaded, zero failures |
| [30](30_icmp_alert_json_fields.png) | One ICMP alert with type, code and action |
| [31](31_wireshark_icmp_echo_request.png) | Four echo request and reply pairs |
| [32](32_wireshark_icmp_echo_reply.png) | First echo reply and its link to frame 1 |

## Repeated ICMP

| File | What to look for |
|---|---|
| [33](33_repeated_icmp_corrected_rule.png) | Corrected ICMP frequency rule |
| [34](34_repeated_icmp_rule_validation.png) | Frequency rule validation / 53,435 loaded, zero failures |
| [35](35_repeated_icmp_alert_json_fields.png) | One repeated ICMP alert |
| [36](36_virtualbox_three_recovery_snapshots.png) | Snapshot tree after three rules |

## TCP SYN activity

| File | What to look for |
|---|---|
| [37](37_tcp_syn_rule_added_unvalidated.png) | Fourth rule before configuration testing |
| [38](38_tcp_syn_rule_config_test_passed.png) | TCP rule validation / 53,436 loaded, zero failures |
| [39](39_tcp_port_probe_results_redacted.png) | Eight Windows connection outcomes |
| [40](40_tcp_syn_alert_cumulative_count.png) | Cumulative message count |
| [41](41_tcp_syn_alerts_by_minute.png) | Message counts grouped by minute |
| [42](42_tcp_syn_alerts_by_port.png) | TCP alerts grouped by destination port |
| [43](43_eve_timestamp_and_flow_checks.png) | Event timestamps, interface and distinct flow counts |

## December recovery check

| File | What to look for |
|---|---|
| [44](44_icmp_recovery_timestamps.png) | December recheck of the last four ICMP alert timestamps |

## Troubleshooting

| File | What to look for |
|---|---|
| [T01](troubleshooting/01_rule_parse_error.png) | Parser errors after a line break |
| [T02](troubleshooting/02_newline_troubleshooting.png) | HTTP rule text during troubleshooting |
| [T03](troubleshooting/03_corrected_one_line_rule.png) | One-line HTTP rule after correction, same source as 06 |
| [T04](troubleshooting/04_repeated_icmp_rule_seconds_typo.png) | Original repeated ICMP rule with the seconds keyword misspelled |
