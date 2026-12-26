# Network Intrusion Detection & Traffic Analysis Lab

I wrote four Suricata rules and checked what each alert meant against traffic I generated in my lab. The most useful result came from a mismatch between the number of ports I tested and the number of alerts I found.

**[Start with Investigation 05](investigations/05_tcp_syn_activity.md)** · [Local rules](rules/local.rules) · [Screenshot index](screenshots/README.md) · [Evidence manifest](evidence_manifest.json)

## Eight tested ports and 36 log entries

A search for my TCP SYN rule returned **36 entries**. I grouped them by time and found two separate minutes, with 19 entries at 22:10 and 17 at 22:21. I used the event timestamp in Suricata's rotated JSON log to isolate the second minute on November 18, 2026.

![Terminal summary showing two alerts on port 8082 and three each on ports 8083 through 8087](screenshots/42_tcp_syn_alerts_by_port.png)

The 17 alerts covered six destination ports. [Windows recorded results for eight ports](screenshots/39_tcp_port_probe_results_redacted.png), including a successful connection to 8080. No alert for that port appeared in the selected minute. The rule counts qualifying SYN packets per source, so an alert tally cannot tell me how many ports were open or how many distinct connections succeeded.

## Investigations

| Report | Question | Result |
|---|---|---|
| [01 · HTTP detection](investigations/01_http_example_com.md) | Can I detect a benign HEAD request? | SID 1000001 fired. EVE recorded HTTP 200 and an allowed action. |
| [02 · TCP lifecycle](investigations/02_tcpdump_http_capture.md) | What does a successful exchange look like? | 11 packets from handshake through shutdown, with 391 application bytes. |
| [03 · ICMP detection](investigations/03_host_only_icmp_detection.md) | Can the sensor see host-only traffic? | Four reported request alerts. A separate capture shows four request/reply pairs. |
| [04 · Repeated ICMP](investigations/04_repeated_icmp_activity.md) | How does a per-source filter change alert volume? | Eight requests and three reported threshold alerts. One EVE example is preserved. |
| [05 · TCP SYN activity](investigations/05_tcp_syn_activity.md) | How many ports appear in the later alert window? | 17 alerts across six ports and six distinct flow IDs. Packet attribution remains unresolved. |

## Lab setup

I ran Suricata 7.0.3 in IDS mode on an Ubuntu 24.04 LTS VirtualBox guest. The Windows host originally ran Windows 10 and later moved to Windows 11. I captured traffic with tcpdump, reviewed packets in Wireshark and used Python 3 to summarize EVE records.

| Traffic path | Scope |
|---|---|
| Guest NAT, `enp0s3` | Ordinary HTTP requests to the public example domain during the initial baseline |
| VirtualBox host-only, `enp0s8` | Controlled ICMP and TCP exercises between my Windows host and Ubuntu guest |

The local signatures use broad address selectors. The monitored interface and the traffic I generated defined the lab scope. These rules are exercises in interpreting alerts. A match alone establishes neither malicious intent nor a blocking action.

## Inspect the analysis

The [port summary](scripts/sid1000004.py) and [record checks](scripts/check05.py) read one historical log and print aggregate results. The [method and limits](investigations/05_tcp_syn_activity.md) explain how I separated 50 text matches from 34 events and 17 alerts. A reader can follow the results through [the screenshots](screenshots/README.md) without access to the VM.

The evidence set contains 44 main screenshots and four troubleshooting screenshots. I cropped or masked identifiers and packet bytes in the public copies. Raw captures, full logs, VM files and personal paths are excluded. The [manifest](evidence_manifest.json) records a SHA-256 digest for each screenshot.
