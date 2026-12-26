# Investigation 03 | ICMP echo requests on the host-only interface

[Overview](../README.md) · [Evidence index](../screenshots/README.md) · [Rules](../rules/local.rules)

**November 15, 2026.** I moved the ICMP exercise to the VirtualBox host-only network. My Windows host sent four pings to the Ubuntu guest. I recorded four matching alerts in `fast.log` for SID `1000002`. The saved EVE excerpt documents one of those matches.

## Establishing visibility

| Check | Evidence |
|---|---|
| Host-only network, Adapter 2 and connected virtual cable | [22](../screenshots/22_virtualbox_host_only_network.png) / [23](../screenshots/23_virtualbox_adapter2_host_only.png) / [24](../screenshots/24_virtualbox_adapter2_cable_connected.png) |
| Guest link state and AF_PACKET interface selection | [25](../screenshots/25_ubuntu_host_only_interface_up.png) / [26](../screenshots/26_suricata_hostonly_interface_config.png) |
| Successful configuration test before adding the ICMP rule | [27](../screenshots/27_suricata_hostonly_config_test_passed.png) |
| Echo request rule and validation with 53,434 loaded and zero failures | [28](../screenshots/28_custom_icmp_detection_rule.png) / [29](../screenshots/29_icmp_rule_config_test_passed.png) |

I selected `enp0s8` for capture. The [EVE excerpt](../screenshots/30_icmp_alert_json_fields.png) shows ICMP type 8, code 0, SID `1000002` and action `allowed`. The rule selects requests, so an ordinary reply should not add another match.

## Checking the packet direction

During a separate four-ping capture, tcpdump recorded eight packets and reported zero kernel drops. Wireshark pairs frames 1 and 2, 3 and 4, 5 and 6, and 7 and 8.

![Wireshark listing four echo request and reply pairs with both address columns obscured](../screenshots/31_wireshark_icmp_echo_request.png)

The [first reply](../screenshots/32_wireshark_icmp_echo_reply.png) is type 0, code 0. It references frame 1 and shares its identifier and sequence number. Wireshark measured 0.022 ms between those frames. This explains why four successful pings can yield eight packets while the request rule matches only four times.

## December 25 recovery check

After the Windows upgrade, I restored host-only connectivity and checked the sensor again. The [last four SID 1000002 timestamps](../screenshots/44_icmp_recovery_timestamps.png) span 23:36:58 to 23:37:01 on December 25. They are consistent with the connectivity check. The excerpt shows four recent entries and does not establish a lifetime total. It is separate from the November exercise.
