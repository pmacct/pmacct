# Collecting BGP metrics with pmacct

Pmacct can export BGP updates and withdrawals received from a BGP or BMP (BGP Monitoring Protocol) peer (bmp_daemon_msglog, bgp_daemon_msglog) or dump the collected BGP RIB in regular intervals (bmp_table_dump,bgp_table_dump) from a BGP router.

This documents describes, dependent if they are collected through BGP or BMP, which metrics are collected with sample configurations for Apache Kafka export.

---
## BGP collected local RIB metrics

### pmacct example configuration
~~~~
bgp_daemon: true
bgp_daemon_ip: 192.0.2.1
bgp_daemon_port: 179
bgp_daemon_max_peers: 255
!
bgp_daemon_msglog_kafka_broker_host: kafka.example.com
bgp_daemon_msglog_kafka_broker_port: 9093
bgp_daemon_msglog_kafka_topic: topic.name.example.com
bgp_daemon_msglog_kafka_config_file: /etc/pmacct/librdkafka.conf
!
bgp_table_dump_kafka_broker_host: kafka.example.com
bgp_table_dump_kafka_broker_port: 9093
bgp_table_dump_kafka_topic: topic.name.example.com
bgp_table_dump_kafka_config_file: /etc/pmacct/librdkafka.conf
bgp_table_dump_refresh_time: 60
~~~~

### BGP metric description

Title | Description
:----- | :-----------
`seq` | pmacct sequence number. Uniquely identifies each metric.
`log_type` | pmacct log type. One of "update", "withdraw", "delete" or "end-of-rib"
`timestamp` | pmacct time stamp of data collection
`peer_ip_src` | IP address of BGP router which peers to pmacct
`peer_tcp_port` | TCP port of BGP router which peers to pmacct
`event_type` | pmacct event type. Can be either "log" for msglog or "dump" for table_dump.
`afi` | BGP Address Family Indicator (RFC 4760 -  Multiprotocol Extensions for BGP-4)
`safi` | BGP Subsequent Address Family Identifier (RFC 4760 -  Multiprotocol Extensions for BGP-4)
`ip_prefix` | BGP Prefix
`bgp_nexthop` | BGP next hop
`as_path` | BGP AS path
`comms` | BGP standard community string
`ecomms` | BGP extended community string
`origin` | BGP origin attribute
`local_pref` | BGP local preference
`rd` | BGP Route Distinguisher
`rd_origin` | BGP Route Distinguisher origin. It can be either of "bgp" or "flow".
`label` | BGP MPLS VPN label
`as_path_id` | BGP ADD-Path attribute (https://tools.ietf.org/html/rfc7911#section-3)
`aigp` | BGP AIGP attribute (https://tools.ietf.org/html/rfc7311#section-3)
`psid_li` | BGP Prefix-SID Label Index attribute (https://tools.ietf.org/html/rfc8669#section-3.1)
`writer_id` | pmacct process name and id

### Example BGP metrics
In case of table dump. Each batch of metric will start with "log_init" and end with "log_close" event_type meta data. This meta data includes the time of the data collection, the peering IP address and TCP port and which pmacct process name and id exported the metrics.
~~~~
{
  "seq": 1161,
  "timestamp": "2020-06-13 14:11:38.515220",
  "peer_ip_src": "192.0.2.2",
  "peer_tcp_port": 25344,
  "event_type": "log_init",
  "writer_id": "pmacct-bgp01c/4852"
}
{
  "seq": 1162,
  "log_type": "update",
  "timestamp": "2020-06-13 14:11:39.092808",
  "peer_ip_src": "192.0.2.2",
  "peer_tcp_port": 25344,
  "event_type": "log",
  "afi": 2,
  "safi": 128,
  "ip_prefix": "2001:db8::/32",
  "bgp_nexthop": "203.0.113.1",
  "as_path": "64496 64497",
  "comms": "64496:1 64497:2 64498:3",
  "ecomms": "RT:64496:100",
  "origin": "i",
  "local_pref": 0,
  "rd": "0:64499:1",
  "rd_origin": "bgp",
  "label": "25",
  "writer_id": "pmacct-bgp01c/4857"
}
{
  "seq": 1163,
  "timestamp": "2020-06-13 14:11:39.627806",
  "peer_ip_src": "192.0.2.2",
  "peer_tcp_port": 31402,
  "event_type": "log_close",
  "writer_id": "pmacct-bgp01c/4857"
}
~~~~

---
## BMP collected adjacent RIB in metrics

### pmacct example configuration
~~~~
bmp_daemon_ip: 192.0.2.1
bmp_daemon_port: 1790
bmp_daemon_max_peers: 255
bmp_daemon_msglog_kafka_broker_host: kafka.example.com
bmp_daemon_msglog_kafka_broker_port: 9093
bmp_daemon_msglog_kafka_topic: topic.name.example.com
bmp_daemon_msglog_kafka_config_file: /etc/pmacct/librdkafka.conf
~~~~

### BMP message type 0, route monitoring metrics
Title | Description
:----- | :-----------
`seq` | pmacct sequence number. Uniquely identifies each metric.
`log_type` | pmacct log type. One of "update", "withdraw", "delete" or "end-of-rib" 
`timestamp` | time stamp when data was generated on router
`timestamp_arrival` | time stamp of BMP data export
`bmp_router` | IP address of BMP router which peers to pmacct
`bmp_router_port` | TCP port of BMP router which peers to pmacct
`event_type` | pmacct event type. Can be either "log" for msglog or "dump" for table_dump.
`bmp_msg_type` | "route_monitoring" for BMP message type 0
`path_status` | BMP path-marking status https://tools.ietf.org/html/draft-cppy-grow-bmp-path-marking-tlv#section-2.1
`reason_code` | BMP path-marking reason_code https://tools.ietf.org/html/draft-cppy-grow-bmp-path-marking-tlv#section-2.1
`is_in` | Boolean, if present and true it indicates data from Local-RIB
`is_out` | Boolean, if present and true it indicates data from Adj-Rib-Out
`is_post` | Boolean, if present and true it indicates post-policy data (in conjunction with is_in, is_out) 
`peer_ip` | BGP peer IP address where BGP metrics are received from
`afi` | BGP Address Family Indicator (RFC 4760 -  Multiprotocol Extensions for BGP-4)
`safi` | BGP Subsequent Address Family Identifier (RFC 4760 -  Multiprotocol Extensions for BGP-4)
`ip_prefix` | BGP Prefix
`bgp_nexthop` | BGP next hop
`as_path` | BGP AS path
`comms` | BGP standard community string
`ecomms` | BGP extended community string
`origin` | BGP origin attribute
`local_pref` | BGP local preference
`rd` | BGP Route Distinguisher
`rd_origin` | BGP Route Distinguisher origin. It can be either of "bgp", "bmp" or "flow".
`label` | BGP MPLS VPN label
`as_path_id` | BGP ADD-Path attribute (https://tools.ietf.org/html/rfc7911#section-3)
`aigp` | BGP AIGP attribute (https://tools.ietf.org/html/rfc7311#section-3)
`psid_li` | BGP Prefix-SID Label Index attribute (https://tools.ietf.org/html/rfc8669#section-3.1)

~~~~
{
  "seq": 67938379,
  "log_type": "update",
  "timestamp": "2020-12-17T11:54:54.000000+01:00",
  "timestamp_arrival": "2020-12-17T11:54:55.000000",
  "is_post": 1,
  "is_in": 1,
  "rd": "0:64499:82",
  "rd_origin": "bmp",
  "path_status": [
    "Non-selected",
    "Backup"
  ],
  "reason_code": "0x0014",
  "peer_ip": "192.0.32.154",
  "is_post": 0,
  "is_out": 1,
  "peer_ip": "198.51.100.72",
  "peer_tcp_port": 0,
  "event_type": "log",
  "afi": 1,
  "safi": 1,
  "ip_prefix": "203.0.113.82/32",
  "bgp_nexthop": "192.0.32.154",
  "as_path": "65000 65539",
  "comms": "64496:299 64496:1001 64496:1033 64497:3 64499:81",
  "ecomms": "SoO:64497:63",
  "origin": "i",
  "local_pref": 0,
  "timestamp_arrival": "2020-12-17T11:54:56.005522+01:00",
  "bmp_router": "192.0.2.72",
  "bmp_router_port": 52306,
  "bmp_msg_type": "route_monitor",
  "writer_id": "ietfint_nfacctd-bmp01_c/1958020"
}
~~~~

### BMP message type 1, statistics report
Title | Description
:----- | :-----------
`seq` | pmacct sequence number. Uniquely identifies each metric.
`timestamp` | time stamp of BMP data export
`timestamp_arrival` | pmacct time stamp of data collection
`is_loc` | Boolean, if present and true it indicates data from Loc-Rib
`is_filtered` | Boolean, if present and true it indicates filtered data (in conjunction with is_loc)
`bmp_router` | IP address of BMP router which peers to pmacct
`bmp_router_port` | TCP port of BMP router which peers to pmacct
`event_type` | pmacct event type. Can be either "log" for msglog or "dump" for table_dump.
`bmp_msg_type` | "stats" for BMP message type 1
`peer_ip` | BGP peer IP address where BGP metrics are received from
`peer_asn` | BGP peer BGP AS number
`peer_type` | Type of BGP peer (https://www.iana.org/assignments/bmp-parameters/bmp-parameters.xhtml#peer-types)
`rd` | BGP peer Route Distinguisher (https://tools.ietf.org/html/rfc7854#section-4.2)
`rd_origin` | BGP peer Route Distinguisher origin. It will be set to "bmp".
`bgp_id` | BGP router ID of remote peer
`counter_type` | Statistics type field code (https://www.iana.org/assignments/bmp-parameters/bmp-parameters.xhtml#statistics-types)
`counter_type_str` | Statistics description
`counter_value` | Statistics counter value

~~~~
{
  "event_type": "log",
  "seq": 18271,
  "timestamp": "2020-12-17T11:53:37.539446+01:00",
  "timestamp_arrival": "2020-12-17T11:53:37.669796+01:00",
  "is_filtered": 0,
  "is_in": 1,
  "bmp_router": "192.0.2.2",
  "bmp_router_port": 45047,
  "bmp_msg_type": "stats",
  "peer_ip": "203.0.113.1",
  "peer_asn": 60633,
  "peer_type": 0,
  "rd": "0:64499:2",
  "rd_origin": "bmp",
  "bgp_id": "192.0.2.2",
  "counter_type": 0,
  "counter_type_str": "Number of prefixes rejected by inbound policy",
  "counter_value": 0
}
~~~~

### BMP message type 2, peer down
Title | Description
:----- | :-----------
`seq` | pmacct sequence number. Uniquely identifies each metric.
`timestamp` | time stamp of BMP data export
`timestamp_arrival` | pmacct time stamp of data collection
`bmp_router` | IP address of BMP router which peers to pmacct
`bmp_router_port` | TCP port of BMP router which peers to pmacct
`event_type` | pmacct event type. Can be either "log" for msglog or "dump" for table_dump.
`bmp_msg_type` | "peer_down" for BMP message type 2
`peer_ip` | BGP peer IP address where BGP metrics are received from
`peer_asn` | BGP peer BGP AS number
`peer_type` | Type of BGP peer (https://www.iana.org/assignments/bmp-parameters/bmp-parameters.xhtml#peer-types)
`peer_type_str` | type of BGP peer description
`rd` | BGP peer Route Distinguisher (https://tools.ietf.org/html/rfc7854#section-4.2)
`rd_origin` | BGP peer Route Distinguisher origin. It will be set to "bmp".
`reason_type` | Reason type why BGP went down  (https://www.iana.org/assignments/bmp-parameters/bmp-parameters.xhtml#peer-down-reason-codes)
`reason_str` | Reason description why BGP went down

~~~~
{
  "event_type": "log",
  "seq": 18696,
  "timestamp": "2020-12-17T11:53:37.539446+01:00",
  "timestamp_arrival": "2020-12-17T11:53:37.669796+01:00",
  "bmp_router": "192.0.2.2",
  "bmp_router_port": 45047,
  "bmp_msg_type": "peer_down",
  "peer_ip": "203.0.113.3",
  "peer_asn": 64496,
  "peer_type": 0,
  "peer_type_str": "Global Instance Peer",
  "rd": "0:64499:2",
  "rd_origin": "bmp",
  "reason_type": 1,
  "reason_str": "The local system closed the session"
}
~~~~

### BMP message type 3, peer up
Title | Description
:----- | :-----------
`seq` | pmacct sequence number. Uniquely identifies each metric.
`timestamp` | time stamp of BMP data export
`timestamp_arrival` | pmacct time stamp of data collection
`is_in` | Boolean, if present and true it indicates data from Adj-Rib-In
`is_post` | Boolean, if present and true it indicates post-policy data (in conjunction with is_in, is_out)
`bmp_router` | IP address of BMP router which peers to pmacct
`bmp_router_port` | TCP port of BMP router which peers to pmacct
`event_type` | pmacct event type. Can be either "log" for msglog or "dump" for table_dump.
`bmp_msg_type` | "peer_up" for BMP message type 3
`peer_ip` | BGP peer IP address where BGP metrics are received from
`peer_asn` | BGP peer BGP AS number
`local_as` | Local BGP AS number
`peer_type` | Type of BGP peer (https://www.iana.org/assignments/bmp-parameters/bmp-parameters.xhtml#peer-types)
`peer_type_str` | type of BGP peer description
`rd` | BGP peer Route Distinguisher (https://tools.ietf.org/html/rfc7854#section-4.2)
`rd_origin` | BGP peer Route Distinguisher origin. It will be set to "bmp".
`bgp_id` | BGP router ID of remote peer from BGP open message
`local_port` | BGP peer local TCP port
`remote_port` | BGP peer remote TCP port
`local_ip` | BGP peer local IP address

~~~~
{
  "event_type": "log",
  "seq": 10,
  "timestamp": "2020-12-17T11:53:37.539446+01:00",
  "timestamp_arrival": "2020-12-17T11:53:37.669796+01:00",
  "is_post": 1,
  "is_in": 1,
  "bmp_router": "192.0.2.2",
  "bmp_router_port": 45047,
  "bmp_msg_type": "peer_up",
  "peer_ip": "203.0.113.2",
  "peer_asn": 64496,
  "local_as": 64500,
  "peer_type": 0,
  "peer_type_str": "Global Instance Peer",
  "rd": "0:64499:2",
  "rd_origin": "bmp",
  "bgp_id": "192.0.2.2",
  "local_port": 26354,
  "remote_port": 179,
  "local_ip": "203.0.113.1"
}
~~~~

### BMP message type 4, initiation
Title | Description
:----- | :-----------
`seq` | pmacct sequence number. Uniquely identifies each metric.
`timestamp` | unsupported - zeroed out
`timestamp_arrival` | pmacct time stamp of data collection
`bmp_router` | IP address of BMP router which peers to pmacct
`bmp_router_port` | TCP port of BMP router which peers to pmacct
`event_type` | pmacct event type. Can be either "log" for msglog or "dump" for table_dump.
`bmp_msg_type` | "init" for BMP message type 4
`bmp_init_info_sysdescr` | BGP software version of router peering to pmacct
`bmp_init_info_sysname` | BGP hostname of router peering to pmacct
`writer_id` | pmacct process name and id
 
~~~~
{
  "event_type": "log",
  "seq": 9,
  "timestamp": "0000-00-00 00:00:00.000000",
  "timestamp_arrival": "2020-12-17T11:53:37.669796+01:00",
  "bmp_router": "192.0.2.2",
  "bmp_router_port": 17677,
  "bmp_msg_type": "init",
  "bmp_init_info_sysdescr": "6.5.2",
  "bmp_init_info_sysname": "bgprouter.example.com",
  "writer_id": "daisy62bmp01c/9254"
}
~~~~

### BMP message type 5, termination
Title | Description
:----- | :-----------
`seq` | pmacct sequence number. Uniquely identifies each metric.
`timestamp` | unsupported - zeroed out
`timestamp_arrival` | pmacct time stamp of data collection
`bmp_router` | IP address of BMP router which peers to pmacct
`bmp_router_port` | TCP port of BMP router which peers to pmacct
`event_type` | pmacct event type. Can be either "log" for msglog or "dump" for table_dump.
`bmp_msg_type` | "term" for BMP message type 5
`bmp_term_info_reason` | BMP termination reason
`writer_id` | pmacct process name and id
 
~~~~
{
  "event_type": "log",
  "seq": 6432,
  "timestamp": "0000-00-00 00:00:00.000000",
  "timestamp_arrival": "2020-12-17T11:53:37.669796+01:00",
  "bmp_router": "192.0.2.52",
  "bmp_router_port": 60720,
  "bmp_msg_type": "term",
  "bmp_term_info_reason": "Session administratively closed"
}
~~~~

### EVPN monitoring notes

For BGP and BMP route-monitoring metrics with `afi=25` and `safi=70`,
EVPN fields are exported when available. The decoded route types are RT1
(Ethernet A-D), RT2 (MAC/IP advertisement), RT3 (Inclusive Multicast),
RT4 (Ethernet Segment), RT5 (IP Prefix), RT6 (Selective Multicast
Ethernet Tag), RT7 (Multicast Membership Report Synchronization) and
RT8 (Multicast Leave Synchronization). Output is JSON only and it can
go to file, RabbitMQ/AMQP or Apache Kafka.

Title | Description
:----- | :-----------
`evpn_route_type` | EVPN route type (for AFI=25, SAFI=70; route types 1-8)
`evpn_rd` | EVPN Route Distinguisher encoded in NLRI
`evpn_esi` | EVPN Ethernet Segment Identifier
`evpn_eth_tag` | EVPN Ethernet Tag ID
`evpn_mac_len` | EVPN MAC address length (bits)
`evpn_mac` | EVPN MAC address
`evpn_ip_len` | EVPN IP address length (bits)
`evpn_ip` | EVPN IP address
`evpn_prefix` | EVPN RT5 IP prefix
`evpn_gw_ip` | EVPN RT5 gateway IP
`evpn_originator_ip` | EVPN originator/router IP (route-type dependent)
`evpn_label` | EVPN label value
`evpn_mcast_src` | EVPN multicast source address (route types 6-8; `*` means wildcard)
`evpn_mcast_grp` | EVPN multicast group address (route types 6-8; `*` means wildcard)
`evpn_mc_flags` | EVPN multicast flags (route types 6-8)
`evpn_mc_max_resp_time` | EVPN maximum response time (route type 8)

* **RT1:** `evpn_route_type`, `evpn_rd`, `evpn_esi`, `evpn_eth_tag`, `evpn_label`
* **RT2:** `evpn_route_type`, `evpn_rd`, `evpn_esi`, `evpn_eth_tag`, `evpn_mac_len`, `evpn_mac`, `evpn_ip_len`, `evpn_ip`, `evpn_label`
* **RT3:** `evpn_route_type`, `evpn_rd`, `evpn_eth_tag`, `evpn_ip_len`, `evpn_originator_ip`
* **RT4:** `evpn_route_type`, `evpn_rd`, `evpn_esi`, `evpn_ip_len`, `evpn_originator_ip`
* **RT5:** `evpn_route_type`, `evpn_rd`, `evpn_esi`, `evpn_eth_tag`, `evpn_prefix`, `evpn_gw_ip`, `evpn_label`
* **RT6:** `evpn_route_type`, `evpn_rd`, `evpn_eth_tag`, `evpn_ip_len`, `evpn_originator_ip`, `evpn_mcast_src`, `evpn_mcast_grp`, `evpn_mc_flags`
* **RT7:** `evpn_route_type`, `evpn_rd`, `evpn_esi`, `evpn_eth_tag`, `evpn_ip_len`, `evpn_originator_ip`, `evpn_mcast_src`, `evpn_mcast_grp`, `evpn_mc_flags`
* **RT8:** same as RT7, plus `evpn_mc_max_resp_time`

Decoded EVPN routes are additionally stored in a dedicated EVPN
RIB included in periodic BGP and BMP dumps and removed from the
EVPN RIB when withdrawn or when the peer is deleted. Unsupported
or malformed routes are not stored.

### BGP-LS monitoring notes

For BGP and BMP route-monitoring metrics with `afi=16388` (BGP-LS,
RFC 7752/RFC 9552) and `safi=71` (BGP-LS) or `safi=72` (BGP-LS-VPN),
BGP-LS NLRIs and the BGP-LS attribute (path attribute 29) are decoded
and exported. Output is JSON only and it can go to file, RabbitMQ/
AMQP or Apache Kafka. 

Supported NLRI types are 1 (Node), 2 (Link), 3 (IPv4 Topology Prefix)
and 4 (IPv6 Topology Prefix). Supported Protocol-IDs are IS-IS Level 1,
IS-IS Level 2, OSPFv2, Direct, Static and OSPFv3 (OSPF is untested).

Title | Description
:----- | :-----------
`log_type` | "update", "withdraw" or "delete" (`log` events only; not present in `dump` events)
`nlri_type` | BGP-LS NLRI type name: "Node", "Link", "IPv4 Topology Prefix" or "IPv6 Topology Prefix". Numeric if the type is unknown.
`proto` | BGP-LS Protocol-ID name, ie. "IS-IS Level 2". Numeric if the ID is unknown.
`rd` | Route Distinguisher, only printed for `safi=72` (see limitations below)
`local_asn`, `remote_asn` | Autonomous System Number from the Local/Remote Node Descriptors. `remote_*` is present for Link NLRIs only.
`local_confed_asn`, `remote_confed_asn` | BGP Confederation Member ASN, only printed when non-zero
`local_bgp_ls_id`, `remote_bgp_ls_id` | BGP-LS Identifier from the Node Descriptors
`local_igp_rtr_id`, `remote_igp_rtr_id` | IGP Router-ID, printed for IS-IS only as System-ID (`xxxx.xxxx.xxxx`); a 7-octet value (pseudonode) gets a `-xx` suffix
`pseudonode` | String "true" when an IS-IS Router-ID is a pseudonode. It is not prefixed with `local`/`remote`.
`local_addr_v4`, `neigh_addr_v4` | Link NLRI: IPv4 interface and neighbor address
`local_addr_v6`, `neigh_addr_v6` | Link NLRI: IPv6 interface and neighbor address
`multi_topology_id` | Link and Topology Prefix NLRIs: Multi-Topology ID TLV as hex string (not interpreted), only if present
`ip_reach` | Topology Prefix NLRIs: IP Reachability Information as `prefix/length`

* **Node (1):** `local_*` node descriptors, plus node attributes.
* **Link (2):** `local_*` and `remote_*` node descriptors, `local_addr_*`, `neigh_addr_*`, `multi_topology_id`, plus link attributes.
* **IPv4/IPv6 Topology Prefix (3, 4):** `local_*` node descriptors, `multi_topology_id`, `ip_reach`, plus prefix attributes.

#### BGP-LS attribute fields

Title | TLV | Description
:----- | :----- | :-----------
`attr_node_flags` | 1024 | Node Flag Bits, hex
`attr_node_name` | 1026 | Node name
`attr_isis_area_id` | 1027 | IS-IS Area ID(s), array of hex strings
`attr_v4_rid_local`, `attr_v6_rid_local` | 1028, 1029 | IPv4/IPv6 Router-ID of the local node
`attr_v4_rid_remote`, `attr_v6_rid_remote` | 1030, 1031 | IPv4/IPv6 Router-ID of the remote node
`attr_node_msd` | 266 | Node MSD, array of 4-hex-digit strings (MSD type, MSD value)
`attr_link_msd` | 267 | Link MSD, same format as `attr_node_msd`
`attr_multi_topology_id` | 263 | Multi-Topology ID(s), hex string
`ll_lr_id` | 258 | Link Local/Remote Identifiers, array of hex strings
`attr_admin_group` | 1088 | Administrative group (color), hex
`attr_ext_admin_groups` | 1173 | Extended Administrative Groups, array of hex strings (one per 32-bit word)
`attr_max_bw` | 1089 | Maximum link bandwidth, bits per second
`attr_max_resv_bw` | 1090 | Maximum reservable bandwidth, bits per second
`attr_unresv_bw` | 1091 | Unreserved bandwidth, array of values (one per priority), bits per second
`attr_te_df_metric` | 1092 | TE default metric
`attr_igp_metric` | 1095 | IGP metric (1 octet: IS-IS narrow, 6 bits; 2 octets: OSPF; 3 octets: IS-IS wide)
`attr_srlg` | 1096 | Shared Risk Link Groups, array of hex strings
`attr_link_name` | 1098 | Link name
`attr_prefix_metric` | 1155 | Prefix metric
`attr_sr_capabilities` | 1034 | see SR/SRv6 fields below
`attr_srv6_capabilities` | 1038 | see SR/SRv6 fields below
`attr_adj_sid` | 1099 | see SR/SRv6 fields below
`attr_endx_sid` | 1106 | see SR/SRv6 fields below
`attr_pfx_sid` | 1158 | see SR/SRv6 fields below
`attr_srv6_endp_behavior` | 1250 | see SR/SRv6 fields below
`attr_srv6_sid_structure` | 1252 | see SR/SRv6 fields below

Some TLVs expand into several keys instead of a single `attr_*` key:

Title | Source TLV | Description
:----- | :----- | :-----------
`adj_sid_flags`, `adj_sid_weight` | 1099 | Adjacency-SID flags (hex) and weight
`adj_sid_label` / `adj_sid_index` | 1099 | SID as MPLS label (TLV length 7) or as index (length 8)
`pfx_sid_flags`, `pfx_sid_alg` | 1158 | Prefix-SID flags (hex) and algorithm
`pfx_sid_label` / `pfx_sid_index` | 1158 | SID as MPLS label (TLV length 7) or as index (length 8)
`endx_sid_behavior`, `endx_sid_flags`, `endx_sid_alg`, `endx_sid_weight`, `endx_sid` | 1106 | SRv6 End.X SID: endpoint behavior code point, flags (hex), algorithm, weight and SID (IPv6 address)
`end_sid_structure` | 1106 | Nested object with the SRv6 SID Structure sub-TLV, if present in the End.X SID TLV
`end_sid_tlv_<type>` | 1106 | Hex dump of any other End.X SID sub-TLV
`sr_cap_flags`, `sr_cap_ranges` | 1034 | SR Capabilities flags (hex) and array of `{range_size, label_base}` or `{range_size, index_base}`
`srv6_cap_flags`, `srv6_sid_structure_support` | 1038 | SRv6 Capabilities flags (hex); `srv6_sid_structure_support` is `true` when the 0x8000 flag is set
`srv6_endp_behavior`, `srv6_endp_behavior_name` | 1250 | Endpoint behavior code point and its name (End, End.X, End.T, End.DX2, End.DX2S, End.DT2U, End.DT2M, End.DX6, End.DX4, End.DT6, End.DT4, End.DT46), "Reserved/Unknown" otherwise
`srv6_sid_locator_block_len`, `srv6_sid_locator_node_len`, `srv6_sid_function_len`, `srv6_sid_argument_len`, `srv6_sid_total_len`, `srv6_sid_valid` | 1252 | SRv6 SID Structure lengths (bits), their sum, and whether the sum fits in 128 bits (`srv6_sid_error` is added otherwise)

Any attribute TLV without a decoder is exported as a hex string, bytes
separated by dashes, under the key `attr_<tlv_type>`. 

#### BGP-LS examples

Node NLRI:
~~~~
{
  "seq": 45,
  "log_type": "update",
  "timestamp": "2026-12-24 14:22:00.626813",
  "event_type": "log",
  "afi": 16388,
  "safi": 71,
  "peer_ip_src": "192.0.2.2",
  "nlri_type": "Node",
  "proto": "IS-IS Level 2",
  "local_asn": 64496,
  "local_bgp_ls_id": 0,
  "local_igp_rtr_id": "0051.0100.0015",
  "attr_node_name": "rtr-a.example.net",
  "attr_isis_area_id": [
    "000001"
  ],
  "attr_v4_rid_local": "198.51.100.15"
}
~~~~

Link NLRI:
~~~~
{
  "seq": 44,
  "log_type": "update",
  "timestamp": "2026-12-24 14:22:00.626787",
  "event_type": "log",
  "afi": 16388,
  "safi": 71,
  "peer_ip_src": "192.0.2.2",
  "nlri_type": "Link",
  "proto": "IS-IS Level 2",
  "local_asn": 64496,
  "local_bgp_ls_id": 0,
  "local_igp_rtr_id": "0051.0100.0065",
  "remote_asn": 64496,
  "remote_bgp_ls_id": 0,
  "remote_igp_rtr_id": "0051.0100.0014",
  "local_addr_v4": "203.0.113.81",
  "neigh_addr_v4": "203.0.113.80",
  "ll_lr_id": [
    "0x58",
    "0x0"
  ],
  "attr_v4_rid_local": "198.51.100.65",
  "attr_v4_rid_remote": "198.51.100.14",
  "attr_admin_group": "0x0",
  "attr_max_bw": 10000000000,
  "attr_max_resv_bw": 0,
  "attr_unresv_bw": [
    0, 0, 0, 0, 0, 0, 0, 0
  ],
  "attr_te_df_metric": 10,
  "attr_igp_metric": 10,
  "attr_1122": "04-04-00-00-10-00-00-00-00-00-00-00-04-44-00-04-FF-FF-FF-FF",
  "attr_ext_admin_groups": [
    "0x0", "0x0", "0x0", "0x0", "0x0", "0x0", "0x0", "0x0"
  ]
}
~~~~

IPv4 Topology Prefix NLRI:
~~~~
{
  "seq": 43,
  "log_type": "update",
  "timestamp": "2026-12-24 14:22:00.626770",
  "event_type": "log",
  "afi": 16388,
  "safi": 71,
  "peer_ip_src": "192.0.2.2",
  "nlri_type": "IPv4 Topology Prefix",
  "proto": "IS-IS Level 2",
  "local_asn": 64496,
  "local_bgp_ls_id": 0,
  "local_igp_rtr_id": "0051.0100.0009",
  "ip_reach": "198.51.100.9/32",
  "attr_prefix_metric": 0,
  "attr_1170": "20",
  "attr_1171": "C6-33-64-09"
}
~~~~

#### BGP-LS log and dump lifecycle

* **update** and **withdraw**: logged as NLRIs are received in MP_REACH_NLRI and MP_UNREACH_NLRI. A withdraw for an NLRI that was never stored raises a warning.
* **delete**: logged for each stored NLRI of a BGP peer when the peer is closed, with the last stored attributes.
* **dump**: with `bgp_table_dump_*`/`bmp_table_dump_*`, each stored NLRI of a peer is exported with `event_type` "dump" and no `log_type`, inside the usual dump_init/dump_close batch.

Malformed NLRIs (length checks, trailing bytes) are logged as warnings
and the remaining BGP-LS NLRIs of that UPDATE are discarded. Unknown
NLRI and Node Descriptor TLVs are skipped.

#### BGP-LS limitations

* The OSPF Area-ID (TLV 514), OSPF Route Type (264) and OSPF Router-ID descriptors are not decoded; IGP Router-ID is printed for IS-IS only.
* `rd` is only printed for `safi=72` and the RD of the NLRI is not parsed yet, so it carries an all-zero value.
* The BGP-LS Instance Identifier of the NLRI is skipped; `*_bgp_ls_id` is the Node Descriptor's BGP-LS Identifier.

Topology Prefix NLRIs (types 3 and 4) are additionally stored in a
dedicated IGP RIB (IPv4 and IPv6 unicast tables) which is used to
resolve flow source and destination addresses to the longest-matching
IGP prefix. They are removed when withdrawn or when the peer is deleted.
