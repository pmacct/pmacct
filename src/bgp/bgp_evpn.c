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
#include "bgp.h"

cdada_map_t *bgp_evpn_rib_map = NULL;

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

/*
   RFC 9251 multicast route types: 6 (SMET), 7 (Membership Report Synch) and
   8 (Leave Synch). Layouts, following the RD (already decoded):
   6: ETag, SrcLen, Src, GrpLen, Grp, OrigLen, Orig, Flags
   7: ESI, ETag, SrcLen, Src, GrpLen, Grp, OrigLen, Orig, Flags
   8: ESI, ETag, SrcLen, Src, GrpLen, Grp, OrigLen, Orig, Reserved(4), MaxRespTime, Flags
   Source and group length can be 0 (wildcard), 32 or 128 bits; originator 32 or 128.
*/
static int evpn_parse_mcast_addr(const u_char *p, int len, int *off, int allow_wildcard, char *dst, size_t dst_len)
{
  u_int8_t addr_len_bits;
  int addr_bytes;

  if (*off + 1 > len) return ERR;
  addr_len_bits = p[*off];
  (*off)++;

  if (addr_len_bits == 0 && allow_wildcard) {
    snprintf(dst, dst_len, "*");
    return SUCCESS;
  }

  if (addr_len_bits != 32 && addr_len_bits != 128) return ERR;

  addr_bytes = addr_len_bits / 8;
  if (*off + addr_bytes > len) return ERR;

  if (evpn_addr_to_str(p + *off, addr_len_bits, dst, dst_len) == ERR) return ERR;
  *off += addr_bytes;

  return SUCCESS;
}

static int evpn_parse_mcast(const u_char *p, int len, u_int8_t route_type, struct bgp_evpn_data *evpn)
{
  u_int32_t tmp32;
  int off = 8; /* RD */

  if (route_type == 7 || route_type == 8) {
    if (off + 10 > len) return ERR;
    evpn_esi_to_str(p + off, evpn->esi, sizeof(evpn->esi));
    off += 10;
  }

  if (off + 4 > len) return ERR;
  memcpy(&tmp32, p + off, 4);
  evpn->eth_tag = ntohl(tmp32);
  off += 4;

  if (evpn_parse_mcast_addr(p, len, &off, TRUE, evpn->mcast_src, sizeof(evpn->mcast_src)) == ERR) return ERR;
  if (evpn_parse_mcast_addr(p, len, &off, TRUE, evpn->mcast_grp, sizeof(evpn->mcast_grp)) == ERR) return ERR;

  /* mandatory, so no wildcard; the length byte gives the address family */
  if (off < len) evpn->ip_len = p[off];
  if (evpn_parse_mcast_addr(p, len, &off, FALSE, evpn->originator_ip, sizeof(evpn->originator_ip)) == ERR) return ERR;

  if (route_type == 8) {
    if (off + 4 + 1 > len) return ERR;
    off += 4; /* Reserved */
    evpn->mc_max_resp_time = p[off];
    off++;
  }

  if (off + 1 > len) return ERR;
  evpn->mc_flags = p[off];
  off++;

  /* the NLRI must be consumed exactly */
  return (off == len) ? SUCCESS : ERR;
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

void bgp_evpn_init(void)
{
  bgp_evpn_rib_map = cdada_map_create(struct bgp_evpn_rib_key);
  if (!bgp_evpn_rib_map) {
    Log(LOG_ERR, "ERROR ( %s/core/BGP ): Unable to allocate bgp_evpn_rib_map (key size %zu bytes, cdada max is 256). Exiting ..\n",
        config.name, sizeof(struct bgp_evpn_rib_key));
    exit_gracefully(1);
  }
}

/* Validates an address length byte (in bits) at offset off of the NLRI payload and returns the offset past the address or ERR */
static int bgp_evpn_rib_key_addr_end(const u_char *p, int n, int off, int allow_wildcard)
{
  int bits, bytes;

  if (off + 1 > n) return ERR;
  bits = p[off];

  if (bits == 0 && allow_wildcard) return off + 1;
  if (bits != 32 && bits != 128) return ERR;

  bytes = bits / 8;
  if (off + 1 + bytes > n) return ERR;

  return off + 1 + bytes;
}

/*
   Builds the RIB key for a decoded EVPN route out of the raw NLRI payload (p, n),
   keeping only the fields that are part of the route key for the given route
   type (RFC 7432 for types 1-4, RFC 9136 for type 5, RFC 9251 for types 6-8), so
   that updates changing non-key attributes (ie. label, GW IP address, flags)
   replace the existing entry instead of creating a new one.
   The key is a binary prefix of the NLRI, ie.
   for type 2: RD, ESI, Ethernet Tag, MAC length and MAC, IP length and IP.
   Returns ERR if the route type is not handled or the route was not decoded.
*/
static int bgp_evpn_rib_key_build(struct bgp_evpn_rib_key *key, struct bgp_peer *peer,
                                  struct bgp_attr_extra *attr_extra, const u_char *p, int n)
{
  struct bgp_evpn_data *evpn = attr_extra->evpn;
  int off, end = ERR;

  /* zeroing first: the key is compared as raw bytes by the map */
  memset(key, 0, sizeof(*key));
  key->peer = peer;
  key->path_id = attr_extra->path_id;
  key->route_type = evpn->route_type;

  if (!p || !evpn->rd[0]) return ERR;

  switch (evpn->route_type) {
  case 1: /* Ethernet A-D: RD(8), ESI(10), Ethernet Tag(4); the label is excluded */
    if (n < 8 + 10 + 4 + 3) return ERR;
    end = 8 + 10 + 4;
    break;
  case 2: /* MAC/IP: RD, ESI, Ethernet Tag, MAC length + MAC, IP length + IP; the labels are excluded */
    if (n < 8 + 10 + 4 + 1 + 1) return ERR;
    off = 8 + 10 + 4;
    if (p[off] != 0 && p[off] != 48) return ERR;
    off += 1 + (p[off] / 8);
    end = bgp_evpn_rib_key_addr_end(p, n, off, TRUE);
    break;
  case 3: /* Inclusive Multicast: RD, Ethernet Tag, Originator IP length + IP */
    if (n < 8 + 4 + 1) return ERR;
    end = bgp_evpn_rib_key_addr_end(p, n, 8 + 4, FALSE);
    break;
  case 4: /* Ethernet Segment: RD, ESI, Originator IP length + IP */
    if (n < 8 + 10 + 1) return ERR;
    end = bgp_evpn_rib_key_addr_end(p, n, 8 + 10, FALSE);
    break;
  case 5: { /* IP Prefix: RD, Ethernet Tag, IP prefix length + IP prefix (RFC 9136, 3.1); ESI, GW IP and label are excluded */
    int rem, addr_bytes;

    if (n < 8 + 10 + 4 + 1) return ERR;
    rem = n - (8 + 10 + 4 + 1);
    addr_bytes = (rem == 4 + 4 + 3) ? 4 : ((rem == 16 + 16 + 3) ? 16 : 0);
    if (!addr_bytes) return ERR;

    memcpy(key->data, p, 8);                       /* RD */
    memcpy(key->data + 8, p + 8 + 10, 4);          /* Ethernet Tag */
    key->data[12] = p[8 + 10 + 4];                 /* IP prefix length */
    memcpy(key->data + 13, p + 8 + 10 + 4 + 1, addr_bytes);

    return SUCCESS;
  }
  case 6: /* SMET: RD, Ethernet Tag, Source, Group, Originator (Flags excluded, RFC 9251) */
  case 7: /* Membership Report Synch: as 6, plus ESI */
  case 8: /* Leave Synch: as 7 (Reserved, Max Response Time, Flags excluded) */
    if (!evpn->mcast_grp[0]) return ERR; /* not decoded */
    off = (evpn->route_type == 6) ? (8 + 4) : (8 + 10 + 4);
    if (n < off) return ERR;
    off = bgp_evpn_rib_key_addr_end(p, n, off, TRUE); /* source, can be a wildcard */
    if (off == ERR) return ERR;
    off = bgp_evpn_rib_key_addr_end(p, n, off, TRUE); /* group, can be a wildcard */
    if (off == ERR) return ERR;
    end = bgp_evpn_rib_key_addr_end(p, n, off, FALSE); /* originator */
    break;
  default:
    return ERR;
  }

  if (end == ERR || end > (int) sizeof(key->data)) return ERR;
  memcpy(key->data, p, end);

  return SUCCESS;
}

static void bgp_evpn_rib_val_free(struct bgp_peer *peer, struct bgp_evpn_rib_val *val)
{
  struct bgp_misc_structs *bms = bgp_select_misc_db(peer->type);

  if (!val) return;

  if (val->attr) bgp_attr_unintern(peer, val->attr);
  if (val->attr_extra) bgp_attr_extra_free(peer, &val->attr_extra);
  if (bms && bms->bgp_extra_data_free) (*bms->bgp_extra_data_free)(&val->bmed);

  free(val);
}

static void bgp_evpn_rib_update(struct bgp_msg_data *bmd, struct bgp_attr *attr,
                                struct bgp_attr_extra *attr_extra, int idx, int type,
                                const u_char *route_ptr, int route_bytes)
{
  struct bgp_peer *peer = bmd->peer;
  struct bgp_misc_structs *bms = bgp_select_misc_db(peer->type);
  struct bgp_evpn_rib_key key;
  struct bgp_evpn_rib_val *val = NULL, *val_prev = NULL;
  char bgp_peer_str[INET6_ADDRSTRLEN];
  int ret;

  if (!bms || bms->skip_rib || !bgp_evpn_rib_map || !attr_extra || !attr_extra->evpn) return;

  if (bgp_evpn_rib_key_build(&key, peer, attr_extra, route_ptr, route_bytes) == ERR) {
    /* unknown route type or route not decoded: do not store it in the RIB */
    if (config.debug) {
      bgp_peer_print(peer, bgp_peer_str, INET6_ADDRSTRLEN);
      Log(LOG_DEBUG, "DEBUG ( %s/%s ): [%s] EVPN route_type=%u not stored in RIB (unsupported or not decoded)\n",
          config.name, bms->log_str, bgp_peer_str, attr_extra->evpn->route_type);
    }
    return;
  }

  if (attr) {
    struct bgp_info ri_tmp;

    val = calloc(1, sizeof(*val));
    if (!val) goto malloc_fail;

    val->attr = bgp_attr_intern(peer, attr);

    val->attr_extra = malloc(sizeof(struct bgp_attr_extra));
    if (!val->attr_extra) goto malloc_fail;
    memcpy(val->attr_extra, attr_extra, sizeof(struct bgp_attr_extra));

    /* BGP-LS pointer refers to the packet buffer: do not retain it */
    val->attr_extra->ls.ptr = NULL;
    val->attr_extra->ls.len = 0;

    val->attr_extra->evpn = malloc(sizeof(*attr_extra->evpn));
    if (!val->attr_extra->evpn) goto malloc_fail;
    memcpy(val->attr_extra->evpn, attr_extra->evpn, sizeof(*attr_extra->evpn));

    if (bms->bgp_extra_data_process) {
      memset(&ri_tmp, 0, sizeof(ri_tmp));
      ri_tmp.peer = peer;
      (*bms->bgp_extra_data_process)(&bmd->extra, &ri_tmp, idx, type);
      val->bmed = ri_tmp.bmed;
    }

    ret = cdada_map_insert_replace(bgp_evpn_rib_map, &key, val, (void **) &val_prev);
    if (ret != CDADA_SUCCESS) {
      bgp_peer_print(peer, bgp_peer_str, INET6_ADDRSTRLEN);
      Log(LOG_WARNING, "WARN ( %s/%s ): [%s] EVPN RIB InsertReplace failed\n", config.name, bms->log_str, bgp_peer_str);
      bgp_evpn_rib_val_free(peer, val);
    }
    else if (val_prev) {
      bgp_evpn_rib_val_free(peer, val_prev);
    }
  }
  else {
    ret = cdada_map_find(bgp_evpn_rib_map, &key, (void **) &val);
    if (ret == CDADA_SUCCESS && val) {
      cdada_map_erase(bgp_evpn_rib_map, &key);
      bgp_evpn_rib_val_free(peer, val);
    }
  }

  return;

malloc_fail:
  Log(LOG_ERR, "ERROR ( %s/%s ): malloc() failed (EVPN RIB entry). Exiting ..\n", config.name, bms->log_str);
  exit_gracefully(1);
}

static void bgp_evpn_rib_trav_print_cb(const cdada_map_t *m, const void *k, void *v, void *o)
{
  struct bgp_evpn_rib_trav_print *trav = o;
  const struct bgp_evpn_rib_key *key = k;
  struct bgp_evpn_rib_val *val = v;

  if (!host_addr_cmp(&trav->peer->addr, &key->peer->addr)) {
    struct bgp_info ri_local;
    char event_type[] = "dump";

    memset(&ri_local, 0, sizeof(ri_local));
    ri_local.peer = key->peer;
    ri_local.attr = val->attr;
    ri_local.attr_extra = val->attr_extra;
    ri_local.bmed = val->bmed;

    bgp_peer_log_msg(NULL, &ri_local, AFI_L2VPN, SAFI_EVPN, trav->tag, event_type,
                     config.bgp_table_dump_output, NULL, BGP_LOG_TYPE_MISC);
    (*trav->num_entries)++;
  }
}

static void bgp_evpn_rib_trav_del_cb(const cdada_map_t *m, const void *k, void *v, void *o)
{
  struct bgp_evpn_rib_trav_del *trav = o;
  const struct bgp_evpn_rib_key *key = k;

  if (!host_addr_cmp(&trav->peer->addr, &key->peer->addr)) {
    cdada_list_push_back(trav->list_del, key);
  }
}

void bgp_evpn_info_print(struct bgp_peer *peer, u_int64_t *num_entries, bgp_tag_t *tag)
{
  struct bgp_evpn_rib_trav_print trav;

  if (!peer || !num_entries || !bgp_evpn_rib_map || cdada_map_empty(bgp_evpn_rib_map)) return;

  trav.peer = peer;
  trav.tag = tag;
  trav.num_entries = num_entries;

  cdada_map_traverse(bgp_evpn_rib_map, bgp_evpn_rib_trav_print_cb, &trav);
}

void bgp_evpn_info_delete(struct bgp_peer *peer)
{
  struct bgp_misc_structs *bms;
  struct bgp_evpn_rib_trav_del trav;
  struct bgp_evpn_rib_key key;

  if (!peer || !bgp_evpn_rib_map || cdada_map_empty(bgp_evpn_rib_map)) return;

  bms = bgp_select_misc_db(peer->type);
  if (!bms) return;

  trav.peer = peer;
  trav.list_del = cdada_list_create(struct bgp_evpn_rib_key);
  if (!trav.list_del) return;

  cdada_map_traverse(bgp_evpn_rib_map, bgp_evpn_rib_trav_del_cb, &trav);

  while (cdada_list_first(trav.list_del, &key) == CDADA_SUCCESS) {
    struct bgp_evpn_rib_val *val = NULL;

    if (cdada_map_find(bgp_evpn_rib_map, &key, (void **) &val) == CDADA_SUCCESS && val) {
      if (bms->msglog_backend_methods) {
        struct bgp_info ri_local;
        char event_type[] = "log";

        memset(&ri_local, 0, sizeof(ri_local));
        ri_local.peer = key.peer;
        ri_local.attr = val->attr;
        ri_local.attr_extra = val->attr_extra;
        ri_local.bmed = val->bmed;

        bgp_peer_log_msg(NULL, &ri_local, AFI_L2VPN, SAFI_EVPN, bms->tag, event_type,
                         bms->msglog_output, NULL, BGP_LOG_TYPE_DELETE);
      }

      cdada_map_erase(bgp_evpn_rib_map, &key);
      bgp_evpn_rib_val_free(peer, val);
    }

    cdada_list_pop_front(trav.list_del);
  }

  cdada_list_destroy(trav.list_del);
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

    if ((route_type < 1 || route_type > BGP_EVPN_RT_MAX || route_bytes > (end - 2)) && end >= 6) {
      u_int8_t rt2 = pnt[4];
      u_int8_t rl2 = pnt[5];
      int rb2 = rl2;

      if (rt2 >= 1 && rt2 <= BGP_EVPN_RT_MAX && rb2 <= (end - 6)) {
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

      if (rt2 >= 1 && rt2 <= BGP_EVPN_RT_MAX && rb2 <= (end - 6)) {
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
    else if (route_type >= 6 && route_type <= BGP_EVPN_RT_MAX) { /* RFC 9251 multicast routes */
      if (evpn_parse_mcast(route_ptr, route_bytes, route_type, attr_extra->evpn) == ERR) {
        /* leave the route undecoded: it is not stored in the RIB */
        u_int8_t rt = attr_extra->evpn->route_type;
        char rd[SHORTSHORTBUFLEN];

        memcpy(rd, attr_extra->evpn->rd, sizeof(rd));
        memset(attr_extra->evpn, 0, sizeof(*attr_extra->evpn));
        attr_extra->evpn->route_type = rt;
        memcpy(attr_extra->evpn->rd, rd, sizeof(rd));

        if (config.debug) {
          bgp_peer_print(peer, bgp_peer_str, INET6_ADDRSTRLEN);
          Log(LOG_DEBUG, "DEBUG ( %s/%s ): [%s] malformed EVPN route_type=%u route_len=%u\n",
              config.name, bms->log_str, bgp_peer_str, route_type, route_len);
        }
      }
    }
    else if (config.debug) {
      bgp_peer_print(peer, bgp_peer_str, INET6_ADDRSTRLEN);
      Log(LOG_DEBUG, "DEBUG ( %s/%s ): [%s] unsupported EVPN route_type=%u route_len=%u, not decoded\n",
          config.name, bms->log_str, bgp_peer_str, route_type, route_len);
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
       EVPN routes are kept in a dedicated map (not in the AFI/SAFI indexed
       RIB tables) so that they can be dumped at regular intervals.
    */
    bgp_evpn_rib_update(bmd, attr, attr_extra, idx, type, route_ptr, route_bytes);

    /* real-time logging */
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

    if (evpn->route_type >= 6 && evpn->route_type <= BGP_EVPN_RT_MAX && evpn->mcast_grp[0]) {
      json_object_set_new_nocheck(obj, "evpn_mcast_src", json_string(evpn->mcast_src));
      json_object_set_new_nocheck(obj, "evpn_mcast_grp", json_string(evpn->mcast_grp));
      json_object_set_new_nocheck(obj, "evpn_mc_flags", json_integer((json_int_t)evpn->mc_flags));

      if (evpn->route_type == 8) {
        json_object_set_new_nocheck(obj, "evpn_mc_max_resp_time", json_integer((json_int_t)evpn->mc_max_resp_time));
      }
    }
  }

}
#endif
