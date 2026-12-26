# Investigation 02 | Following one HTTP exchange in Wireshark

[Overview](../README.md) · [Evidence index](../screenshots/README.md) · [Rules](../rules/local.rules)

**November 13, 2026.** I captured TCP port 80 traffic on the guest with tcpdump and transferred the PCAP through a VirtualBox shared folder for Wireshark analysis on Windows. The [capture summary](../screenshots/10_tcpdump_capture_summary.png) recorded 11 packets captured, 11 received by the filter and zero kernel drops. I compared the [tcpdump readback](../screenshots/11_tcpdump_http_packets.png) with the packet list.

![Eleven frames covering connection setup, HEAD, response and teardown](../screenshots/13_wireshark_packet_overview.png)

| Frames | Interpretation | Evidence |
|---|---|---|
| 1 to 3 | Client SYN (0x002), server SYN/ACK (0x012), client ACK establish the connection. | [14](../screenshots/14_wireshark_tcp_syn_flags.png) / [15](../screenshots/15_wireshark_tcp_syn_ack_flags.png) / [13](../screenshots/13_wireshark_packet_overview.png) |
| 4 and 5 | The client sends a 75-byte HEAD request for the example host. The server acknowledges it. | [16](../screenshots/16_wireshark_http_head_selected.png) / [17](../screenshots/17_wireshark_http_headers.png) |
| 6 and 7 | The server returns HTTP 200 OK after 23.145 ms. The client acknowledges the 316-byte response. | [18](../screenshots/18_wireshark_http_200_response.png) / [11](../screenshots/11_tcpdump_http_packets.png) |
| 8 to 11 | The client and server each send FIN/ACK (0x011). The peer acknowledges each FIN. | [19](../screenshots/19_wireshark_tcp_client_fin_ack.png) / [20](../screenshots/20_wireshark_tcp_server_fin_ack.png) / [13](../screenshots/13_wireshark_packet_overview.png) |

## Checking the byte count

[Follow TCP Stream](../screenshots/21_wireshark_follow_tcp_stream.png) showed one client data packet, one server data packet and one turn. The two payload lengths sum to **391 bytes**. The remaining packets handled TCP setup, acknowledgments and shutdown. Because this was a HEAD request, the response carried headers without a page body.

This capture illustrates a separate successful exchange. Its client port differed from the earlier alert, so I kept the two records separate. I saved a [recovery point](../screenshots/12_suricata_configured_snapshot.png) after the initial configuration and capture work.
