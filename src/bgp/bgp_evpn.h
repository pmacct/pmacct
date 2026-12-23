/*
    pmacct (Promiscuous mode IP Accounting package)
    pmacct is Copyright (C) 2003-2026 by Paolo Lucente
*/

/*
    This program is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 2 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with this program; if not, write to the Free Software
    Foundation, Inc., 59 Temple Place - Suite 330, Boston, MA 02111-1307, USA.
*/

#ifndef BGP_EVPN_H
#define BGP_EVPN_H

struct bgp_evpn_data
{
  u_int8_t route_type;
  char rd[SHORTSHORTBUFLEN];
  char esi[32];
  u_int32_t eth_tag;
  u_int8_t mac_len;
  char mac[18];        /* "xx:xx:xx:xx:xx:xx" */
  u_int8_t ip_len;
  char ip[INET6_ADDRSTRLEN];
  char prefix[INET6_ADDRSTRLEN + 5];
  char gw_ip[INET6_ADDRSTRLEN];
  char originator_ip[INET6_ADDRSTRLEN];
  char label[SHORTSHORTBUFLEN];
};

extern cdada_map_t *bgp_evpn_rib_map;
extern void bgp_evpn_init(void);
extern void bgp_evpn_info_print(struct bgp_peer *, u_int64_t *, bgp_tag_t *);
extern void bgp_evpn_info_delete(struct bgp_peer *);
extern int bgp_evpn_nlri_parse(struct bgp_msg_data *, struct bgp_attr *, struct bgp_attr_extra *, struct bgp_nlri *, int);
extern int bgp_attr_parse_pmsi_tunnel(struct bgp_peer *, u_int16_t, struct bgp_attr *, char *, u_char);
extern int bgp_attr_parse_tunnel_encap(struct bgp_peer *, u_int16_t, struct bgp_attr *, char *, u_char);
#ifdef WITH_JANSSON
extern void bgp_evpn_log_attrs_json(json_t *, struct bgp_attr *);
extern void bgp_evpn_log_route_json(json_t *, struct bgp_info *);
#endif

#endif
