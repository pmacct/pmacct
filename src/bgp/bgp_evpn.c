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

/* includes */
#include "pmacct.h"
#include <stdarg.h>
#include "bgp.h"

static int evpn_parse_rd_to_str(const u_char *rd_ptr, char *rd_str, size_t rd_str_len)
{
  rd_t rd;
  u_int32_t tmp32;
  u_int16_t tmp16;
  struct rd_ip *rdi;
  struct rd_as *rda;
  struct rd_as4 *rda4;

  if (!rd_ptr || !rd_str || !rd_str_len) return ERR;

  memset(&rd, 0, sizeof(rd));
  memcpy(&rd.type, rd_ptr, 2);
  rd.type = ntohs(rd.type);

  switch (rd.type) {
  case RD_TYPE_AS:
    rda = (struct rd_as *) &rd;
    memcpy(&tmp16, rd_ptr + 2, 2);
    memcpy(&tmp32, rd_ptr + 4, 4);
    rda->as = ntohs(tmp16);
    rda->val = ntohl(tmp32);
    break;
  case RD_TYPE_IP:
    rdi = (struct rd_ip *) &rd;
    memcpy(&rdi->ip.s_addr, rd_ptr + 2, 4);
    memcpy(&tmp16, rd_ptr + 6, 2);
    rdi->val = ntohs(tmp16);
    break;
  case RD_TYPE_AS4:
    rda4 = (struct rd_as4 *) &rd;
    memcpy(&tmp32, rd_ptr + 2, 4);
    memcpy(&tmp16, rd_ptr + 6, 2);
    rda4->as = ntohl(tmp32);
    rda4->val = ntohs(tmp16);
    break;
  default:
    return ERR;
  }

  bgp_rd_origin_set(&rd, RD_ORIGIN_BGP);
  bgp_rd2str(rd_str, &rd);
  return SUCCESS;
}

static void evpn_esi_to_str(const u_char *esi_ptr, char *esi_str, size_t esi_str_len)
{
  if (!esi_ptr || !esi_str || esi_str_len < 30) return;

  snprintf(esi_str, esi_str_len, "%02x:%02x:%02x:%02x:%02x:%02x:%02x:%02x:%02x:%02x",
           esi_ptr[0], esi_ptr[1], esi_ptr[2], esi_ptr[3], esi_ptr[4],
           esi_ptr[5], esi_ptr[6], esi_ptr[7], esi_ptr[8], esi_ptr[9]);
}

static int evpn_addr_to_str(const u_char *addr_ptr, u_int8_t addr_len_bits, char *dst, size_t dst_len)
{
  if (!addr_ptr || !dst || !dst_len) return ERR;

  if (addr_len_bits == 32) {
    struct in_addr ip4;
    memcpy(&ip4, addr_ptr, sizeof(ip4));
    if (!inet_ntop(AF_INET, &ip4, dst, dst_len)) return ERR;
    return SUCCESS;
  }
  else if (addr_len_bits == 128) {
    struct in6_addr ip6;
    memcpy(&ip6, addr_ptr, sizeof(ip6));
    if (!inet_ntop(AF_INET6, &ip6, dst, dst_len)) return ERR;
    return SUCCESS;
  }

  return ERR;
}

/* RFC 6514 PMSI Tunnel attribute (optional transitive, type 22) */
int
bgp_attr_parse_pmsi_tunnel(struct bgp_peer *peer, u_int16_t len, struct bgp_attr *attr, char *ptr, u_int8_t flag)
{
  u_char *p = (u_char *) ptr;
  u_int16_t id_len;
  size_t i;

  (void) peer;
  (void) flag;

  if (len < 5)
    return ERR;

  if (attr->pmsi_tunnel_id_raw) {
    free(attr->pmsi_tunnel_id_raw);
    attr->pmsi_tunnel_id_raw = NULL;
  }

  free(attr->pmsi_tunnel_id);
  attr->pmsi_tunnel_id = NULL;
  memset(attr->pmsi_label, 0, sizeof(attr->pmsi_label));
  attr->pmsi_flags = p[0];
  attr->pmsi_tunnel_type = p[1];
  memcpy(attr->pmsi_label, p + 2, 3);

  id_len = (u_int16_t) (len - 5);
  attr->pmsi_tunnel_id_len = (id_len > 255 ? 255 : (u_int8_t) id_len);

  if (id_len == 4 || id_len == 16) {
    int af = (id_len == 4 ? AF_INET : AF_INET6);
    char tunnel_id[INET6_ADDRSTRLEN];

    if (!inet_ntop(af, p + 5, tunnel_id, sizeof(tunnel_id)))
      return ERR;
    attr->pmsi_tunnel_id = strdup(tunnel_id);
    if (!attr->pmsi_tunnel_id) {
      Log(LOG_ERR, "ERROR ( %s/core/BGP ): strdup() failed (PMSI tunnel ID). Exiting ..\n", config.name);
      exit_gracefully(1);
    }
  }
  else if (id_len > 0) {
    size_t cap = id_len;
    size_t off = 0;

    if (cap > 4096)
      cap = 4096;

    attr->pmsi_tunnel_id_raw = malloc(3 + (cap * 2) + 1);
    if (!attr->pmsi_tunnel_id_raw) {
      Log(LOG_ERR, "ERROR ( %s/core/BGP ): malloc() failed (PMSI tunnel ID). Exiting ..\n", config.name);
      exit_gracefully(1);
    }

    memcpy(attr->pmsi_tunnel_id_raw, "0x", 2);
    off = 2;
    for (i = 0; i < cap; i++) {
      snprintf(attr->pmsi_tunnel_id_raw + off, 3, "%02x", p[5 + i]);
      off += 2;
    }
    attr->pmsi_tunnel_id_raw[off] = '\0';
  }

  return SUCCESS;
}

/* RFC 9012 BGP Tunnel Encapsulation attribute (optional transitive, type 23) */
#define BGP_TUNNEL_ENCAP_SUB_EGRESS	6
#define BGP_TUNNEL_ENCAP_SUB_ENCAP	1

#define BGP_TUNNEL_BUF_SZ		4096

static const char *
bgp_tunnel_type_name(u_int16_t t)
{
  switch (t) {
  case 1: return "L2TPv3";
  case 2: return "GRE";
  case 3: return "Transmit";
  case 8: return "VXLAN";
  case 9: return "NVGRE";
  case 11: return "MPLS-in-GRE";
  default: return "tunnel";
  }
}

static void
bgp_tunnel_encap_append(char *buf, size_t buf_sz, size_t *pos, const char *fmt, ...)
{
  va_list ap;
  int n;

  if (*pos >= buf_sz - 1)
    return;

  va_start(ap, fmt);
  n = vsnprintf(buf + *pos, buf_sz - *pos, fmt, ap);
  va_end(ap);

  if (n > 0 && (size_t) n < buf_sz - *pos)
    *pos += (size_t) n;
}

static void
bgp_tunnel_encap_append_hex(char *buf, size_t buf_sz, size_t *pos, const u_char *p, u_int16_t plen)
{
  u_int16_t i;

  for (i = 0; i < plen && *pos + 3 < buf_sz; i++) {
    bgp_tunnel_encap_append(buf, buf_sz, pos, "%02x", p[i]);
  }
}

static void
bgp_tunnel_encap_vxlan_nvgre(char *buf, size_t buf_sz, size_t *pos, const u_char *sp, u_int16_t slen)
{
  u_int8_t fl;
  unsigned V, M;
  u_int32_t vni;

  if (slen < 12) {
    bgp_tunnel_encap_append(buf, buf_sz, pos, "encap=0x");
    bgp_tunnel_encap_append_hex(buf, buf_sz, pos, sp, slen);
    return;
  }

  fl = sp[0];
  V = (fl >> 7) & 1;
  M = (fl >> 6) & 1;
  vni = ((u_int32_t) sp[1] << 16) | ((u_int32_t) sp[2] << 8) | (u_int32_t) sp[3];

  bgp_tunnel_encap_append(buf, buf_sz, pos, "encap(");
  if (V)
    bgp_tunnel_encap_append(buf, buf_sz, pos, "vni=%u", vni);
  if (M) {
    bgp_tunnel_encap_append(buf, buf_sz, pos, "%sdmac=%02x:%02x:%02x:%02x:%02x:%02x",
			    V ? "," : "",
			    sp[4], sp[5], sp[6], sp[7], sp[8], sp[9]);
  }
  bgp_tunnel_encap_append(buf, buf_sz, pos, ")");
}

static void
bgp_tunnel_encap_egress(char *buf, size_t buf_sz, size_t *pos, const u_char *sp, u_int16_t slen)
{
  char addr[INET6_ADDRSTRLEN];
  u_int16_t afi;

  if (slen == 6) {
    bgp_tunnel_encap_append(buf, buf_sz, pos, "egress=nexthop");
    return;
  }

  if (slen < 10) goto hex_dump;

  afi = ntohs(*(u_int16_t *) (sp + 4));

  if (afi == 1 && slen >= 10) {
    struct in_addr a;

    memcpy(&a.s_addr, sp + 6, sizeof(a.s_addr));
    if (inet_ntop(AF_INET, &a, addr, sizeof(addr)))
      bgp_tunnel_encap_append(buf, buf_sz, pos, "egress=%s", addr);
    return;
  }

  if (afi == 2 && slen >= 22) {
    struct in6_addr a6;

    memcpy(&a6, sp + 6, 16);
    if (inet_ntop(AF_INET6, &a6, addr, sizeof(addr)))
      bgp_tunnel_encap_append(buf, buf_sz, pos, "egress=%s", addr);
    return;
  }

hex_dump:
  bgp_tunnel_encap_append(buf, buf_sz, pos, "egress=0x");
  bgp_tunnel_encap_append_hex(buf, buf_sz, pos, sp, slen);
}

int
bgp_attr_parse_tunnel_encap(struct bgp_peer *peer, u_int16_t len, struct bgp_attr *attr, char *ptr, u_int8_t flag)
{
  u_char *p = (u_char *) ptr;
  u_int16_t rem = len;
  char buf[BGP_TUNNEL_BUF_SZ];
  size_t pos = 0;
  int first_tlv = 1;

  (void) peer;
  (void) flag;

  if (attr->tunnel_encap) {
    free(attr->tunnel_encap);
    attr->tunnel_encap = NULL;
  }

  buf[0] = '\0';

  while (rem >= 4) {
    u_int16_t tunnel_type = ntohs(*(u_int16_t *) p);
    u_int16_t tlv_len;
    u_char *val;
    u_int16_t srem;
    u_char *sp;

    p += 2;
    rem -= 2;
    tlv_len = ntohs(*(u_int16_t *) p);
    p += 2;
    rem -= 2;

    if (tlv_len > rem)
      break;

    val = p;

    if (!first_tlv && pos < BGP_TUNNEL_BUF_SZ - 2)
      bgp_tunnel_encap_append(buf, BGP_TUNNEL_BUF_SZ, &pos, " ");
    first_tlv = 0;

    bgp_tunnel_encap_append(buf, BGP_TUNNEL_BUF_SZ, &pos, "TLV%u(%s)", tunnel_type, bgp_tunnel_type_name(tunnel_type));

    /* Sub-TLVs (RFC 9012 §2) */
    sp = val;
    srem = tlv_len;

    while (srem >= 2) {
      u_int8_t stype = sp[0];
      u_int16_t slen;
      u_int16_t hdr;
      u_char *sub_val;

      if (stype <= 127) {
	if (srem < 2)
	  break;
	slen = sp[1];
	hdr = 2;
      }
      else {
	if (srem < 3)
	  break;
	slen = ((u_int16_t) sp[1] << 8) | sp[2];
	hdr = 3;
      }

      if ((u_int32_t) hdr + (u_int32_t) slen > srem)
	break;

      sub_val = sp + hdr;

      bgp_tunnel_encap_append(buf, BGP_TUNNEL_BUF_SZ, &pos, "{");

      if (stype == BGP_TUNNEL_ENCAP_SUB_EGRESS)
	bgp_tunnel_encap_egress(buf, BGP_TUNNEL_BUF_SZ, &pos, sub_val, slen);
      else if (stype == BGP_TUNNEL_ENCAP_SUB_ENCAP) {
	if (tunnel_type == 8 || tunnel_type == 9)
	  bgp_tunnel_encap_vxlan_nvgre(buf, BGP_TUNNEL_BUF_SZ, &pos, sub_val, slen);
	else {
	  bgp_tunnel_encap_append(buf, BGP_TUNNEL_BUF_SZ, &pos, "encap=0x");
	  bgp_tunnel_encap_append_hex(buf, BGP_TUNNEL_BUF_SZ, &pos, sub_val, slen);
	}
      }
      else {
	bgp_tunnel_encap_append(buf, BGP_TUNNEL_BUF_SZ, &pos, "sub%u=0x", stype);
	bgp_tunnel_encap_append_hex(buf, BGP_TUNNEL_BUF_SZ, &pos, sub_val, slen);
      }

      bgp_tunnel_encap_append(buf, BGP_TUNNEL_BUF_SZ, &pos, "}");

      srem -= hdr + slen;
      sp += hdr + slen;
    }

    p += tlv_len;
    rem -= tlv_len;
  }

  if (pos > 0) {
    attr->tunnel_encap = strdup(buf);
    if (!attr->tunnel_encap) {
      Log(LOG_ERR, "ERROR ( %s/core/BGP ): strdup() failed (tunnel encapsulation). Exiting ..\n", config.name);
      exit_gracefully(1);
    }
  }

  return SUCCESS;
}

int bgp_evpn_nlri_parse(struct bgp_msg_data *bmd, struct bgp_attr *attr,
                        struct bgp_attr_extra *attr_extra, struct bgp_nlri *info, int type)
{
  struct bgp_peer *peer = bmd->peer;
  struct bgp_misc_structs *bms = NULL;
  char bgp_peer_str[INET6_ADDRSTRLEN];
  u_char *pnt, *lim;
  u_int32_t tmp32;
  int psize = 0, end, idx;

  if (!peer || !(bms = bgp_select_misc_db(peer->type))) {
    bmd->nlri_count = ERR;
    return ERR;
  }

  pnt = info->nlri;
  lim = pnt + info->length;
  end = info->length;
  for (idx = 0; pnt < lim; pnt += psize, end -= psize, idx++) {
    u_int8_t route_type = 0, route_len = 0;
    u_int8_t *route_ptr = NULL;
    int route_bytes = 0;
    int evpn_has_path_id = FALSE;

    attr_extra->path_id = 0;
    if (!attr_extra->evpn) {
      attr_extra->evpn = calloc(1, sizeof(*attr_extra->evpn));
      if (!attr_extra->evpn) {
        Log(LOG_ERR, "ERROR ( %s/%s ): calloc() failed (EVPN metadata). Exiting ..\n",
            config.name, bms->log_str);
        exit_gracefully(1);
      }
    }
    else {
      memset(attr_extra->evpn, 0, sizeof(*attr_extra->evpn));
    }

    if (end < 2) goto exit_fail_lane;

    /*
       EVPN may carry ADD-PATH IDs. Some peers/sessions can expose
       capability-state mismatches in BMP contexts, so first parse
       without path-id and then fall back to with path-id if needed.
    */
    route_type = pnt[0];
    route_len = pnt[1];
    /* EVPN route_len is encoded in octets (not bits). */
    route_bytes = route_len;

    if ((route_type < 1 || route_type > 5 || route_bytes > (end - 2)) && end >= 6) {
      u_int8_t rt2 = pnt[4];
      u_int8_t rl2 = pnt[5];
      int rb2 = rl2;

      if (rt2 >= 1 && rt2 <= 5 && rb2 <= (end - 6)) {
        evpn_has_path_id = TRUE;
        memcpy(&attr_extra->path_id, pnt, 4);
        attr_extra->path_id = ntohl(attr_extra->path_id);
        pnt += 4;
        end -= 4;

        route_type = pnt[0];
        route_len = pnt[1];
        route_bytes = route_len;
      }
    }
    else if (bgp_peer_add_paths_on_wire(bmd, info->afi, info->safi) && end >= 6) {
      /*
         Capability says ADD-PATH; consume path-id when route header
         still validates afterwards.
      */
      u_int8_t rt2 = pnt[4];
      u_int8_t rl2 = pnt[5];
      int rb2 = rl2;

      if (rt2 >= 1 && rt2 <= 5 && rb2 <= (end - 6)) {
        evpn_has_path_id = TRUE;
        memcpy(&attr_extra->path_id, pnt, 4);
        attr_extra->path_id = ntohl(attr_extra->path_id);
        pnt += 4;
        end -= 4;

        route_type = pnt[0];
        route_len = pnt[1];
        route_bytes = route_len;
      }
    }

    if (route_bytes > (end - 2)) goto exit_fail_lane;
    route_ptr = pnt + 2;
    psize = route_bytes + 2; /* route_type + route_len + route payload */
    attr_extra->evpn->route_type = route_type;
    /* Parse route-type specific fields for BGP and BMP msglog. */
    if (route_bytes >= 8) {
      (void) evpn_parse_rd_to_str(route_ptr, attr_extra->evpn->rd, sizeof(attr_extra->evpn->rd));
    }

    if (route_type == 1) { /* Ethernet Auto-Discovery Route */
      if (route_bytes >= 8 + 10 + 4 + 3) {
        evpn_esi_to_str(route_ptr + 8, attr_extra->evpn->esi, sizeof(attr_extra->evpn->esi));
        memcpy(&tmp32, route_ptr + 18, 4);
        attr_extra->evpn->eth_tag = ntohl(tmp32);
        bgp_label2str(attr_extra->evpn->label, route_ptr + 22);
      }
    }
    else if (route_type == 2) { /* MAC/IP Advertisement Route */
      if (route_bytes >= 8 + 10 + 4 + 1 + 1) {
        int off = 8 + 10 + 4; /* RD + ESI + Ethernet Tag */
        u_int8_t mac_len = route_ptr[off];
        int mac_bytes = mac_len / 8;
        u_int8_t ip_len = 0;
        int ip_bytes = 0;
        int labels_off = 0;

        evpn_esi_to_str(route_ptr + 8, attr_extra->evpn->esi, sizeof(attr_extra->evpn->esi));
        memcpy(&tmp32, route_ptr + 18, 4);
        attr_extra->evpn->eth_tag = ntohl(tmp32);
        attr_extra->evpn->mac_len = mac_len;

        if (mac_len == 48 &&
            (off + 1 + mac_bytes + 1) <= route_bytes) {
          u_int8_t *mac_ptr = route_ptr + off + 1;
          ip_len = route_ptr[off + 1 + mac_bytes];
          ip_bytes = ip_len / 8;
          attr_extra->evpn->ip_len = ip_len;

          snprintf(attr_extra->evpn->mac, sizeof(attr_extra->evpn->mac),
                   "%02x:%02x:%02x:%02x:%02x:%02x",
                   mac_ptr[0], mac_ptr[1], mac_ptr[2], mac_ptr[3], mac_ptr[4], mac_ptr[5]);

          if (((ip_len == 32) || (ip_len == 128)) && ip_len % 8 == 0 &&
              (off + 1 + mac_bytes + 1 + ip_bytes) <= route_bytes) {
            (void) evpn_addr_to_str(route_ptr + off + 1 + mac_bytes + 1, ip_len, attr_extra->evpn->ip,
                                    sizeof(attr_extra->evpn->ip));
          }

          labels_off = off + 1 + mac_bytes + 1 + ip_bytes;
          if ((labels_off + 3) <= route_bytes) {
            bgp_label2str(attr_extra->evpn->label, route_ptr + labels_off);
          }
        }
      }
    }
    else if (route_type == 3) { /* Inclusive Multicast Ethernet Tag Route */
      if (route_bytes >= 8 + 4 + 1) {
        u_int8_t ip_len = route_ptr[12];
        int ip_bytes = ip_len / 8;
        memcpy(&tmp32, route_ptr + 8, 4);
        attr_extra->evpn->eth_tag = ntohl(tmp32);
        attr_extra->evpn->ip_len = ip_len;

        if (((ip_len == 32) || (ip_len == 128)) && ip_len % 8 == 0 &&
            (13 + ip_bytes) <= route_bytes) {
          (void) evpn_addr_to_str(route_ptr + 13, ip_len, attr_extra->evpn->originator_ip,
                                  sizeof(attr_extra->evpn->originator_ip));
        }
      }
    }
    else if (route_type == 4) { /* Ethernet Segment Route */
      if (route_bytes >= 8 + 10 + 1) {
        u_int8_t ip_len = route_ptr[18];
        int ip_bytes = ip_len / 8;
        evpn_esi_to_str(route_ptr + 8, attr_extra->evpn->esi, sizeof(attr_extra->evpn->esi));
        attr_extra->evpn->ip_len = ip_len;

        if (((ip_len == 32) || (ip_len == 128)) && ip_len % 8 == 0 &&
            (19 + ip_bytes) <= route_bytes) {
          (void) evpn_addr_to_str(route_ptr + 19, ip_len, attr_extra->evpn->originator_ip,
                                  sizeof(attr_extra->evpn->originator_ip));
        }
      }
    }
    else if (route_type == 5) { /* IP Prefix Route */
      if (route_bytes >= 8 + 10 + 4 + 1) {
        int off = 8 + 10 + 4;
        u_int8_t prefix_len = route_ptr[off];
        int rem = route_bytes - (off + 1);
        int addr_bytes = 0;

        evpn_esi_to_str(route_ptr + 8, attr_extra->evpn->esi, sizeof(attr_extra->evpn->esi));
        memcpy(&tmp32, route_ptr + 18, 4);
        attr_extra->evpn->eth_tag = ntohl(tmp32);

        if (rem == 4 + 4 + 3 && prefix_len <= 32) addr_bytes = 4;
        else if (rem == 16 + 16 + 3 && prefix_len <= 128) addr_bytes = 16;
        if (addr_bytes) {
          char prefix_ip[INET6_ADDRSTRLEN];

          memset(prefix_ip, 0, sizeof(prefix_ip));
          inet_ntop(addr_bytes == 4 ? AF_INET : AF_INET6,
                    route_ptr + off + 1, prefix_ip, sizeof(prefix_ip));

          snprintf(attr_extra->evpn->prefix, sizeof(attr_extra->evpn->prefix), "%s/%u",
                   prefix_ip, prefix_len);

          (void) evpn_addr_to_str(route_ptr + off + 1 + addr_bytes, addr_bytes * 8,
                                  attr_extra->evpn->gw_ip, sizeof(attr_extra->evpn->gw_ip));
          bgp_label2str(attr_extra->evpn->label, route_ptr + off + 1 + 2 * addr_bytes);
        }
      }
    }

    if (config.debug) {
      bgp_peer_print(peer, bgp_peer_str, INET6_ADDRSTRLEN);
      Log(LOG_DEBUG,
          "DEBUG ( %s/%s ): [%s] parsed EVPN NLRI route_type=%u route_len=%u%s%s%s%s\n",
          config.name, bms->log_str, bgp_peer_str, route_type, route_len,
          attr_extra->evpn->mac[0] ? " mac=" : "", attr_extra->evpn->mac[0] ? attr_extra->evpn->mac : "",
          attr_extra->evpn->ip[0] ? " ip=" : "", attr_extra->evpn->ip[0] ? attr_extra->evpn->ip : "");
      if (evpn_has_path_id) {
        Log(LOG_DEBUG, "DEBUG ( %s/%s ): [%s] EVPN ADD-PATH path_id=%u\n",
            config.name, bms->log_str, bgp_peer_str, attr_extra->path_id);
      }
    }

    /*
       Avoid unsupported AFI indexing paths until EVPN RIB storage is implemented.
       For now, emit EVPN records via msglog only.
    */
    if (bms->msglog_backend_methods) {
      struct bgp_info ri_local;
      char event_type[] = "log";

      memset(&ri_local, 0, sizeof(struct bgp_info));
      ri_local.peer = peer;

      if (attr) {
        ri_local.attr = bgp_attr_intern(peer, attr);
      }

      ri_local.attr_extra = bgp_attr_extra_new(&ri_local);
      if (ri_local.attr_extra) {
        memcpy(ri_local.attr_extra, attr_extra, sizeof(struct bgp_attr_extra));
        ri_local.attr_extra->evpn = malloc(sizeof(*attr_extra->evpn));
        if (!ri_local.attr_extra->evpn) {
          Log(LOG_ERR, "ERROR ( %s/%s ): malloc() failed (EVPN metadata copy). Exiting ..\n",
              config.name, bms->log_str);
          exit_gracefully(1);
        }
        memcpy(ri_local.attr_extra->evpn, attr_extra->evpn, sizeof(*attr_extra->evpn));
      }
      if (bms->bgp_extra_data_process)
        (*bms->bgp_extra_data_process)(&bmd->extra, &ri_local, idx, type);

      bgp_peer_log_msg(NULL, &ri_local, info->afi, info->safi, bms->tag, event_type,
                       bms->msglog_output, NULL,
                       (attr ? BGP_LOG_TYPE_UPDATE : BGP_LOG_TYPE_WITHDRAW));

      if (ri_local.attr_extra) {
        bgp_attr_extra_free(peer, &ri_local.attr_extra);
      }
      if (bms->bgp_extra_data_free)
        (*bms->bgp_extra_data_free)(&ri_local.bmed);

      if (ri_local.attr) {
        bgp_attr_unintern(peer, ri_local.attr);
      }
    }

    if (bmd->nlri_count >= 0) bmd->nlri_count++;
  }

  return SUCCESS;

exit_fail_lane:
  bgp_peer_print(peer, bgp_peer_str, INET6_ADDRSTRLEN);
  Log(LOG_DEBUG, "DEBUG ( %s/%s ): [%s] bgp_evpn_nlri_parse() dropped NLRI/message: afi=%u safi=%u type=%d nlri_idx=%d psize=%d end=%d remaining=%ld path_id=%u\n",
      config.name, bms->log_str, bgp_peer_str, info->afi, info->safi, type, idx, psize, end,
      (long)(lim - pnt), attr_extra->path_id);
  bmd->nlri_count = ERR;
  return ERR;
}

#ifdef WITH_JANSSON
void bgp_evpn_log_attrs_json(json_t *obj, struct bgp_attr *attr)
{
  if (attr->tunnel_encap)
    json_object_set_new_nocheck(obj, "tunnel_encap", json_string(attr->tunnel_encap));

  if (attr->pmsi_tunnel_type || attr->pmsi_flags || attr->pmsi_tunnel_id_len) {
    char pmsi_label_str[SHORTSHORTBUFLEN];

    json_object_set_new_nocheck(obj, "pmsi_flags", json_integer((json_int_t)attr->pmsi_flags));
    json_object_set_new_nocheck(obj, "pmsi_tunnel_type", json_integer((json_int_t)attr->pmsi_tunnel_type));
    bgp_label2str(pmsi_label_str, attr->pmsi_label);
    json_object_set_new_nocheck(obj, "pmsi_label", json_string(pmsi_label_str));
    if (attr->pmsi_tunnel_id) {
      json_object_set_new_nocheck(obj, "pmsi_tunnel_id", json_string(attr->pmsi_tunnel_id));
    }
    else if (attr->pmsi_tunnel_id_raw) {
      json_object_set_new_nocheck(obj, "pmsi_tunnel_id_raw", json_string(attr->pmsi_tunnel_id_raw));
    }
  }
}

void bgp_evpn_log_route_json(json_t *obj, struct bgp_info *ri)
{
  if (ri && ri->attr_extra && ri->attr_extra->evpn &&
      ri->attr_extra->evpn->route_type) {
    struct bgp_evpn_data *evpn = ri->attr_extra->evpn;

    json_object_set_new_nocheck(obj, "evpn_route_type", json_integer((json_int_t)evpn->route_type));

    if (evpn->rd[0]) {
      json_object_set_new_nocheck(obj, "evpn_rd", json_string(evpn->rd));
    }

    if (evpn->esi[0]) {
      json_object_set_new_nocheck(obj, "evpn_esi", json_string(evpn->esi));
    }

    if (evpn->eth_tag) {
      json_object_set_new_nocheck(obj, "evpn_eth_tag", json_integer((json_int_t)evpn->eth_tag));
    }

    if (evpn->mac_len) {
      json_object_set_new_nocheck(obj, "evpn_mac_len", json_integer((json_int_t)evpn->mac_len));
    }

    if (evpn->mac[0]) {
      json_object_set_new_nocheck(obj, "evpn_mac", json_string(evpn->mac));
    }

    if (evpn->ip_len) {
      json_object_set_new_nocheck(obj, "evpn_ip_len", json_integer((json_int_t)evpn->ip_len));
    }

    if (evpn->ip[0]) {
      json_object_set_new_nocheck(obj, "evpn_ip", json_string(evpn->ip));
    }

    if (evpn->prefix[0]) {
      json_object_set_new_nocheck(obj, "evpn_prefix", json_string(evpn->prefix));
    }

    if (evpn->gw_ip[0]) {
      json_object_set_new_nocheck(obj, "evpn_gw_ip", json_string(evpn->gw_ip));
    }

    if (evpn->originator_ip[0]) {
      json_object_set_new_nocheck(obj, "evpn_originator_ip", json_string(evpn->originator_ip));
    }

    if (evpn->label[0]) {
      json_object_set_new_nocheck(obj, "evpn_label", json_string(evpn->label));
    }
  }

}
#endif
