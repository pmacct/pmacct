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
#include "pmacct-data.h"
#include "bgp.h"
#include "bgp_ls-data.h"

#if defined WITH_RABBITMQ
#include "amqp_common.h"
#endif
#ifdef WITH_KAFKA
#include "kafka_common.h"
#endif
#ifdef WITH_AVRO
#include "plugin_cmn_avro.h"
#endif

struct bgp_rt_structs *bgp_ls_routing_db = NULL;

void bgp_ls_init(void)
{
  int ret, idx;
  afi_t afi;
  safi_t safi = SAFI_UNICAST;

  bgp_ls_nlri_tlv_map = cdada_map_create(u_int16_t); /* sizeof type */
  if (!bgp_ls_nlri_tlv_map) {
    Log(LOG_ERR, "ERROR ( %s/core/BGP ): Unable to allocate bgp_ls_nlri_tlv_map. Exiting.\n", config.name);
    exit_gracefully(1);
  }

  for (idx = 0; bgp_ls_nlri_tlv_list[idx].hdlr; idx++) {
    ret = cdada_map_insert(bgp_ls_nlri_tlv_map, &bgp_ls_nlri_tlv_list[idx].type, (void *) &bgp_ls_nlri_tlv_list[idx].hdlr);
    if (ret != CDADA_SUCCESS) {
      Log(LOG_ERR, "ERROR ( %s/core/BGP ): Unable to insert in bgp_ls_nlri_tlv_map. Exiting.\n", config.name);
      exit_gracefully(1);
    }
  }

  bgp_ls_nd_tlv_map = cdada_map_create(u_int16_t); /* sizeof type */
  if (!bgp_ls_nd_tlv_map) {
    Log(LOG_ERR, "ERROR ( %s/core/BGP ): Unable to allocate bgp_ls_nd_tlv_map. Exiting.\n", config.name);
    exit_gracefully(1);
  }

  for (idx = 0; bgp_ls_nd_tlv_list[idx].hdlr; idx++) {
    ret = cdada_map_insert(bgp_ls_nd_tlv_map, &bgp_ls_nd_tlv_list[idx].type, (void *) &bgp_ls_nd_tlv_list[idx].hdlr);
    if (ret != CDADA_SUCCESS) {
      Log(LOG_ERR, "ERROR ( %s/core/BGP ): Unable to insert in bgp_ls_nd_tlv_map. Exiting.\n", config.name);
      exit_gracefully(1);
    } 
  }

  bgp_ls_attr_tlv_print_map = cdada_map_create(u_int16_t); /* sizeof type */
  if (!bgp_ls_attr_tlv_print_map) {
    Log(LOG_ERR, "ERROR ( %s/core/BGP ): Unable to allocate bgp_ls_attr_tlv_print_map. Exiting.\n", config.name);
    exit_gracefully(1);
  }

  for (idx = 0; bgp_ls_attr_tlv_print_list[idx].hdlr; idx++) {
    ret = cdada_map_insert(bgp_ls_attr_tlv_print_map, &bgp_ls_attr_tlv_print_list[idx].type, (void *) &bgp_ls_attr_tlv_print_list[idx]);
    if (ret != CDADA_SUCCESS) {
      Log(LOG_ERR, "ERROR ( %s/core/BGP ): Unable to insert in bgp_ls_attr_tlv_print_map. Exiting.\n", config.name);
      exit_gracefully(1);
    }
  }

  bgp_ls_nlri_map = cdada_map_create(struct bgp_ls_nlri);
  if (!bgp_ls_nlri_map) {
    Log(LOG_ERR, "ERROR ( %s/core/BGP ): Unable to allocate bgp_ls_nlri_map. Exiting.\n", config.name);
    exit_gracefully(1);
  }

  bgp_ls_routing_db = &inter_domain_routing_dbs[FUNC_TYPE_BGP_LS];
  memset(bgp_ls_routing_db, 0, sizeof(struct bgp_rt_structs));

  for (afi = AFI_IP; afi <= AFI_IP6; afi++) {
    bgp_ls_routing_db->rib[afi][safi] = bgp_table_init(afi, safi);
  }
}

int bgp_ls_nlri_parse(struct bgp_msg_data *bmd, struct bgp_attr *attr, struct bgp_attr_extra *attr_extra, struct bgp_nlri *info, int type)
{
  struct bgp_misc_structs *bms;
  struct bgp_peer *peer = bmd->peer;
  struct bgp_ls_nlri blsn;

  char bgp_peer_str[INET6_ADDRSTRLEN];
  u_char *pnt;
  int rem_len, rem_nlri_len, ret, idx, log_type = 0;
  u_int16_t tmp16, nlri_len, tlv_type = 0, tlv_len;

  /* RIB vars */
  struct bgp_node *route = NULL;
  struct bgp_info *ri = NULL, *new = NULL;
  struct prefix pfx;
  int pfx_size;
  u_int32_t modulo = 0;
  afi_t afi;
  safi_t safi;

  if (!peer) goto exit_fail_lane;

  bms = bgp_select_misc_db(peer->type);

  if (!bms) goto exit_fail_lane;

  pnt = info->nlri;
  rem_len = info->length;

  /* parse NLRIs, make sure can read Type and Length */
  for (idx = 0; rem_len >= 4; rem_len -= nlri_len, idx++) {
    /* NLRI-scoped state: blsn is the map key and carries a union, hence it
       must not inherit anything from the previous NLRI of the same message */
    memset(&blsn, 0, sizeof(blsn));
    blsn.safi = info->safi;
    blsn.peer = peer;
    route = NULL;
    ri = NULL;

    memcpy(&tmp16, pnt, 2);
    blsn.type = ntohs(tmp16);
    pnt += 2; rem_len -= 2;

    memcpy(&tmp16, pnt, 2);
    nlri_len = rem_nlri_len = ntohs(tmp16);
    pnt += 2; rem_len -= 2;

    if (nlri_len > rem_len || nlri_len < 9) {
      bgp_peer_print(peer, bgp_peer_str, INET6_ADDRSTRLEN);
      Log(LOG_WARNING, "WARN ( %s/%s/BGP ): [%s] BGP-LS malformed NLRI type %u: length %u, available %d (minimum 9)\n",
          config.name, config.type, bgp_peer_str, blsn.type, nlri_len, rem_len);
      goto exit_fail_lane;
    }

    tlv_type = 0;

    if (nlri_len >= 9) {
      blsn.proto = (*pnt); pnt++; rem_nlri_len--;

      /* skip identifier */
      pnt += 8; rem_nlri_len -= 8;
    }

    for (; rem_nlri_len >= 4; rem_nlri_len -= tlv_len, pnt += tlv_len) {
      bgp_ls_nlri_tlv_hdlr *tlv_hdlr = NULL;

      memcpy(&tmp16, pnt, 2);
      tlv_type = ntohs(tmp16);
      pnt += 2; rem_nlri_len -= 2;

      memcpy(&tmp16, pnt, 2);
      tlv_len = ntohs(tmp16);
      pnt += 2; rem_nlri_len -= 2;

      if (tlv_len > rem_nlri_len) {
        bgp_peer_print(peer, bgp_peer_str, INET6_ADDRSTRLEN);
        Log(LOG_WARNING, "WARN ( %s/%s/BGP ): [%s] BGP-LS malformed NLRI type %u TLV %u: length %u exceeds available %d\n",
            config.name, config.type, bgp_peer_str, blsn.type, tlv_type, tlv_len, rem_nlri_len);
        goto exit_fail_lane;
      }

      ret = cdada_map_find(bgp_ls_nlri_tlv_map, &tlv_type, (void **) &tlv_hdlr);
      if (ret == CDADA_SUCCESS && tlv_hdlr) {
	ret = (*tlv_hdlr)(pnt, tlv_len, &blsn);
	if (ret == ERR) {
	  bgp_peer_print(peer, bgp_peer_str, INET6_ADDRSTRLEN);
          Log(LOG_DEBUG, "DEBUG ( %s/%s/BGP ): [%s] BGP-LS Malformed TLV %u\n", config.name, config.type, bgp_peer_str, tlv_type);
	  goto exit_fail_lane;
	}
      }
      else {
	bgp_peer_print(peer, bgp_peer_str, INET6_ADDRSTRLEN);
        Log(LOG_DEBUG, "DEBUG ( %s/%s/BGP ): [%s] BGP-LS Unknown TLV %u\n", config.name, config.type, bgp_peer_str, tlv_type);
      }
    }

    if (rem_nlri_len) {
      bgp_peer_print(peer, bgp_peer_str, INET6_ADDRSTRLEN);
      Log(LOG_WARNING, "WARN ( %s/%s/BGP ): [%s] BGP-LS malformed NLRI type %u: %d trailing bytes\n",
          config.name, config.type, bgp_peer_str, blsn.type, rem_nlri_len);
      goto exit_fail_lane;
    }

    if (tlv_type == BGP_LS_IP_REACH) {
      if (!bms->skip_rib) {
        pfx.family = blsn.nlri.topo_pfx.p.pdesc.addr.family;
        pfx.prefixlen = blsn.nlri.topo_pfx.p.pdesc.mask.len;
        pfx_size = ((blsn.nlri.topo_pfx.p.pdesc.mask.len + 7) / 8);
	memcpy(&pfx.u.prefix, &blsn.nlri.topo_pfx.p.pdesc.addr.address, pfx_size);
        afi = family2afi(pfx.family);
        safi = SAFI_UNICAST;

        route = bgp_node_get(peer, bgp_ls_routing_db->rib[afi][safi], &pfx);
        for (ri = route->info[modulo]; ri; ri = ri->next) {
	  if (ri->peer == peer) {
	    break;
	  }
        }
      }
    }

    if (type == BGP_NLRI_UPDATE) {
      void *attr_aux = NULL;
      struct bgp_attr_ls *attr_hdr = NULL, *attr_hdr_prev = NULL;

      if (!bms->skip_rib) {
        if (attr_extra) {
          attr_hdr = malloc(sizeof(struct bgp_attr_ls));
          if (attr_extra->ls.len) {
	    attr_aux = malloc(attr_extra->ls.len);
	  }

          if (!attr_hdr || (attr_extra->ls.len && !attr_aux)) {
            if (attr_aux) {
              free(attr_aux);
	    }
            if (attr_hdr) {
              free(attr_hdr);
	      attr_hdr = NULL;
	    }
            if (tlv_type == BGP_LS_IP_REACH) {
              bgp_unlock_node(peer, route);
	    }
            goto exit_fail_lane;
          }

          if (attr_hdr) {
	    if (attr_aux) {
	      memcpy(attr_aux, attr_extra->ls.ptr, attr_extra->ls.len);
	    }
	    attr_hdr->ptr = attr_aux;
	    attr_hdr->len = attr_extra->ls.len;

	    ret = cdada_map_insert_replace(bgp_ls_nlri_map, &blsn, attr_hdr, (void **) &attr_hdr_prev);
	    if (ret != CDADA_SUCCESS) {
	      bgp_peer_print(peer, bgp_peer_str, INET6_ADDRSTRLEN);
	      Log(LOG_WARNING, "WARN ( %s/%s/BGP ): [%s] BGP-LS failed NLRI Insert/Replace\n", config.name, config.type, bgp_peer_str);
	      if (attr_aux) {
		free(attr_aux);
	      }
              free(attr_hdr);
	    }
	    else {
	      if (attr_hdr_prev) {
	        free(attr_hdr_prev->ptr);
	        free(attr_hdr_prev);
	      }
	    }
 	  }
        }

        if (tlv_type == BGP_LS_IP_REACH) {
	  /* New info */
	  if (!ri) {
	    new = bgp_info_new(peer);

	    if (new) {
	      new->peer = peer;
	      bgp_info_add(peer, route, new, modulo);
	    }
	    else {
	      bgp_unlock_node(peer, route);
	      goto exit_fail_lane;
	    }
	  }

	  bgp_unlock_node(peer, route);
        }

        log_type = BGP_LOG_TYPE_UPDATE;
      }
    }
    else if (type == BGP_NLRI_WITHDRAW) {
      struct bgp_attr_ls *blsa = NULL;

      if (!bms->skip_rib) {
        ret = cdada_map_find(bgp_ls_nlri_map, &blsn, (void **) &blsa);
        if (ret == CDADA_SUCCESS && blsa) {
          cdada_map_erase(bgp_ls_nlri_map, &blsn);
          free(blsa->ptr);
	  free(blsa);
        }
        else {
	  bgp_peer_print(peer, bgp_peer_str, INET6_ADDRSTRLEN);
          Log(LOG_WARNING, "WARN ( %s/%s/BGP ): [%s] BGP-LS failed NLRI Withdraw\n", config.name, config.type, bgp_peer_str);
        }

        if (tlv_type == BGP_LS_IP_REACH) {
	  /* Withdraw specified route from routing table. */
	  if (ri) {
	    bgp_info_delete(peer, route, ri, modulo);
	  }

	  bgp_unlock_node(peer, route);
        }
      }

      log_type = BGP_LOG_TYPE_WITHDRAW;
    }

    if (bms->msglog_backend_methods) {
      char event_type[] = "log";

      bgp_ls_log_msg(&blsn, (attr_extra ? &attr_extra->ls : NULL), AFI_BGP_LS, blsn.safi, bms->tag, event_type, bms->msglog_output, NULL, log_type);
    }
  }

  if (rem_len) {
    bgp_peer_print(peer, bgp_peer_str, INET6_ADDRSTRLEN);
    Log(LOG_WARNING, "WARN ( %s/%s/BGP ): [%s] BGP-LS malformed NLRI header: %d trailing bytes\n",
        config.name, config.type, bgp_peer_str, rem_len);
    goto exit_fail_lane;
  }

  return SUCCESS;

exit_fail_lane:
  bmd->nlri_count = ERR;
  return ERR;
}

void bgp_ls_peer_info_print(const cdada_map_t *m, const void *k, void *v, void *o)
{
  struct bgp_ls_nlri_map_trav_print *blsnmtp = o;
  struct bgp_ls_nlri *blsn = (void *) k;
  struct bgp_attr_ls *blsa = (void *) v;
  struct bgp_misc_structs *bms = bgp_select_misc_db(blsnmtp->peer->type);

  if (!host_addr_cmp(&blsnmtp->peer->addr, &blsn->peer->addr)) {
    char event_type[] = "dump";

    bgp_ls_log_msg(blsn, blsa, AFI_BGP_LS, blsn->safi, bms->tag, event_type, config.bgp_table_dump_output, NULL, BGP_LOG_TYPE_MISC);
    (*blsnmtp->num_entries)++;
  }
}

void bgp_ls_peer_info_delete(const cdada_map_t *m, const void *k, void *v, void *o)
{
  struct bgp_ls_nlri_map_trav_del *blsnmtd = o;
  struct bgp_ls_nlri *blsn = (void *) k;

  if (!host_addr_cmp(&blsnmtd->peer->addr, &blsn->peer->addr)) {
    cdada_list_push_back(blsnmtd->list_del, &blsn);
  }
}

void bgp_ls_info_print(struct bgp_peer *peer, u_int64_t *num_entries)
{
  if (peer) {
    if (!cdada_map_empty(bgp_ls_nlri_map)) {
      struct bgp_ls_nlri_map_trav_print blsnmtp;

      blsnmtp.peer = peer;
      blsnmtp.num_entries = num_entries;
      cdada_map_traverse(bgp_ls_nlri_map, bgp_ls_peer_info_print, &blsnmtp);
    }
  }
}

void bgp_ls_info_delete(struct bgp_peer *peer)
{
  int ret;

  if (peer) {
    struct bgp_misc_structs *bms = bgp_select_misc_db(peer->type);

    if (!cdada_map_empty(bgp_ls_nlri_map)) {
      struct bgp_ls_nlri_map_trav_del blsnmtd;
      struct bgp_ls_nlri *blsn = NULL;
      
      blsnmtd.peer = peer;
      blsnmtd.list_del = cdada_list_create(struct bgp_ls_nlri *);

      cdada_map_traverse(bgp_ls_nlri_map, bgp_ls_peer_info_delete, &blsnmtd);

      while (cdada_list_first(blsnmtd.list_del, &blsn) == CDADA_SUCCESS) {
	struct bgp_attr_ls *blsa = NULL;

	ret = cdada_map_find(bgp_ls_nlri_map, blsn, (void **) &blsa);
	if (ret == CDADA_SUCCESS && blsa) {
	  if (bms->msglog_backend_methods) {
	    char event_type[] = "log";

	    bgp_ls_log_msg(blsn, blsa, AFI_BGP_LS, blsn->safi, bms->tag, event_type, bms->msglog_output, NULL, BGP_LOG_TYPE_DELETE);
          }

	  cdada_map_erase(bgp_ls_nlri_map, blsn); 
	  free(blsa->ptr);
	  free(blsa);
        }
	else {
	  char bgp_peer_str[INET6_ADDRSTRLEN];

	  bgp_peer_print(peer, bgp_peer_str, INET6_ADDRSTRLEN);
	  Log(LOG_WARNING, "WARN ( %s/%s/BGP ): [%s] BGP-LS failed NLRI delete\n", config.name, config.type, bgp_peer_str);
	}

	cdada_list_pop_front(blsnmtd.list_del);
      }

      cdada_list_destroy(blsnmtd.list_del);
    }

    if (bgp_ls_routing_db) {
      struct bgp_table *table;
      afi_t afi;
      safi_t safi = SAFI_UNICAST;

      for (afi = AFI_IP; afi <= AFI_IP6; afi++) {
	table = bgp_ls_routing_db->rib[afi][safi];
	bgp_table_info_delete(peer, table, afi, safi);
      }
    }
  }
}

int bgp_ls_nlri_tlv_local_nd_handler(u_char *pnt, int len, struct bgp_ls_nlri *blsn)
{
  char bgp_peer_str[INET6_ADDRSTRLEN];
  u_int16_t tlv_type, tlv_len, tmp16;
  struct bgp_ls_node_desc *blnd = NULL;
  int ret = SUCCESS;

  if (!pnt || !len || !blsn) {
    return ERR;
  }

  switch (blsn->type) {
  case BGP_LS_NLRI_NODE:
    blnd = &blsn->nlri.node.n.ndesc;
    break;
  case BGP_LS_NLRI_LINK:
    blnd = &blsn->nlri.link.l.loc_ndesc;
    break;
  case BGP_LS_NLRI_V4_TOPO_PFX:
  case BGP_LS_NLRI_V6_TOPO_PFX:
    blnd = &blsn->nlri.topo_pfx.p.ndesc;
    break;
  default:
    return ERR;
  };

  for (; len >= 4; len -= tlv_len, pnt += tlv_len) {
    bgp_ls_nd_tlv_hdlr *tlv_hdlr = NULL;

    memcpy(&tmp16, pnt, 2);
    tlv_type = ntohs(tmp16);
    pnt += 2; len -= 2;

    memcpy(&tmp16, pnt, 2);
    tlv_len = ntohs(tmp16);
    pnt += 2; len -= 2;

    if (tlv_len > len) {
      bgp_peer_print(blsn->peer, bgp_peer_str, INET6_ADDRSTRLEN);
      Log(LOG_WARNING, "WARN ( %s/%s/BGP ): [%s] BGP-LS malformed ND Sub-TLV %u: length %u exceeds available %d\n",
          config.name, config.type, bgp_peer_str, tlv_type, tlv_len, len);
      return ERR;
    }

    ret = cdada_map_find(bgp_ls_nd_tlv_map, &tlv_type, (void **) &tlv_hdlr);
    if (ret == CDADA_SUCCESS && tlv_hdlr) {
      ret = (*tlv_hdlr)(pnt, tlv_len, blnd);
      if (ret == ERR) {
	bgp_peer_print(blsn->peer, bgp_peer_str, INET6_ADDRSTRLEN);
	Log(LOG_WARNING, "WARN ( %s/%s/BGP ): [%s] BGP-LS Issue parsing ND Sub-TLV %u\n", config.name, config.type, bgp_peer_str, tlv_type);
      }
    }
    else {
      bgp_peer_print(blsn->peer, bgp_peer_str, INET6_ADDRSTRLEN);
      Log(LOG_DEBUG, "DEBUG ( %s/%s/BGP ): [%s] BGP-LS Unknown ND Sub-TLV %u\n", config.name, config.type, bgp_peer_str, tlv_type);
      ret = SUCCESS;
    }
  }

  if (len) {
    bgp_peer_print(blsn->peer, bgp_peer_str, INET6_ADDRSTRLEN);
    Log(LOG_WARNING, "WARN ( %s/%s/BGP ): [%s] BGP-LS malformed ND Sub-TLV: %d trailing bytes\n",
        config.name, config.type, bgp_peer_str, len);
    return ERR;
  }

  return ret;
}

int bgp_ls_nlri_tlv_remote_nd_handler(u_char *pnt, int len, struct bgp_ls_nlri *blsn)
{
  char bgp_peer_str[INET6_ADDRSTRLEN];
  u_int16_t tlv_type, tlv_len, tmp16;
  struct bgp_ls_node_desc *blnd = NULL;
  int ret = SUCCESS;

  if (!pnt || !len || !blsn) {
    return ERR;
  }

  blnd = &blsn->nlri.link.l.rem_ndesc;

  for (; len >= 4; len -= tlv_len, pnt += tlv_len) {
    bgp_ls_nd_tlv_hdlr *tlv_hdlr = NULL;

    memcpy(&tmp16, pnt, 2);
    tlv_type = ntohs(tmp16);
    pnt += 2; len -= 2;

    memcpy(&tmp16, pnt, 2);
    tlv_len = ntohs(tmp16);
    pnt += 2; len -= 2;

    if (tlv_len > len) {
      bgp_peer_print(blsn->peer, bgp_peer_str, INET6_ADDRSTRLEN);
      Log(LOG_WARNING, "WARN ( %s/%s/BGP ): [%s] BGP-LS malformed Remote ND Sub-TLV %u: length %u exceeds available %d\n",
          config.name, config.type, bgp_peer_str, tlv_type, tlv_len, len);
      return ERR;
    }

    ret = cdada_map_find(bgp_ls_nd_tlv_map, &tlv_type, (void **) &tlv_hdlr);
    if (ret == CDADA_SUCCESS && tlv_hdlr) {
      ret = (*tlv_hdlr)(pnt, tlv_len, blnd);
      if (ret == ERR) {
        bgp_peer_print(blsn->peer, bgp_peer_str, INET6_ADDRSTRLEN);
        Log(LOG_WARNING, "WARN ( %s/%s/BGP ): [%s] BGP-LS Issue parsing Remote ND Sub-TLV %u\n", config.name, config.type, bgp_peer_str, tlv_type);
      }
    }
    else {
      bgp_peer_print(blsn->peer, bgp_peer_str, INET6_ADDRSTRLEN);
      Log(LOG_DEBUG, "DEBUG ( %s/%s/BGP ): [%s] BGP-LS Unknown Remote ND Sub-TLV %u\n", config.name, config.type, bgp_peer_str, tlv_type);

      ret = SUCCESS;
    }
  }

  if (len) {
    bgp_peer_print(blsn->peer, bgp_peer_str, INET6_ADDRSTRLEN);
    Log(LOG_WARNING, "WARN ( %s/%s/BGP ): [%s] BGP-LS malformed Remote ND Sub-TLV: %d trailing bytes\n",
        config.name, config.type, bgp_peer_str, len);
    return ERR;
  }

  return ret;
}

int bgp_ls_nlri_tlv_v4_addr_if_handler(u_char *pnt, int len, struct bgp_ls_nlri *blsn)
{
  int ret = SUCCESS;

  if (!pnt || !len || !blsn) {
    return ERR;
  }

  if (len == 4) {
    blsn->nlri.link.l.ldesc.local_addr_v4.family = AF_INET;
    memcpy(&blsn->nlri.link.l.ldesc.local_addr_v4.address.ipv4, pnt, 4);
  }
  else {
    char bgp_peer_str[INET6_ADDRSTRLEN];

    bgp_peer_print(blsn->peer, bgp_peer_str, INET6_ADDRSTRLEN);
    Log(LOG_WARNING, "WARN ( %s/%s/BGP ): [%s] BGP-LS Wrong Length TLV %u\n", config.name, config.type, bgp_peer_str, BGP_LS_V4_ADDR_IF);

    ret = ERR;
  }

  return ret;
}

int bgp_ls_nlri_tlv_v4_addr_neigh_handler(u_char *pnt, int len, struct bgp_ls_nlri *blsn)
{
  int ret = SUCCESS;

  if (!pnt || !len || !blsn) {
    return ERR;
  }

  if (len == 4) {
    blsn->nlri.link.l.ldesc.neigh_addr_v4.family = AF_INET;
    memcpy(&blsn->nlri.link.l.ldesc.neigh_addr_v4.address.ipv4, pnt, 4);
  }
  else {
    char bgp_peer_str[INET6_ADDRSTRLEN];

    bgp_peer_print(blsn->peer, bgp_peer_str, INET6_ADDRSTRLEN);
    Log(LOG_WARNING, "WARN ( %s/%s/BGP ): [%s] BGP-LS Wrong Length TLV %u\n", config.name, config.type, bgp_peer_str, BGP_LS_V4_ADDR_NEIGHBOR);

    ret = ERR;
  }

  return ret;
}

int bgp_ls_nlri_tlv_v6_addr_if_handler(u_char *pnt, int len, struct bgp_ls_nlri *blsn)
{
  int ret = SUCCESS;

  if (!pnt || !len || !blsn) {
    return ERR;
  }

  if (len == 16) {
    blsn->nlri.link.l.ldesc.local_addr_v6.family = AF_INET6;
    memcpy(&blsn->nlri.link.l.ldesc.local_addr_v6.address.ipv6, pnt, 16);
  }
  else {
    char bgp_peer_str[INET6_ADDRSTRLEN];

    bgp_peer_print(blsn->peer, bgp_peer_str, INET6_ADDRSTRLEN);
    Log(LOG_WARNING, "WARN ( %s/%s/BGP ): [%s] BGP-LS Wrong Length TLV %u\n", config.name, config.type, bgp_peer_str, BGP_LS_V6_ADDR_IF);

    ret = ERR;
  }

  return ret;
}

int bgp_ls_nlri_tlv_v6_addr_neigh_handler(u_char *pnt, int len, struct bgp_ls_nlri *blsn)
{
  int ret = SUCCESS;

  if (!pnt || !len || !blsn) {
    return ERR;
  }

  if (len == 16) {
    blsn->nlri.link.l.ldesc.neigh_addr_v6.family = AF_INET6;
    memcpy(&blsn->nlri.link.l.ldesc.neigh_addr_v6.address.ipv6, pnt, 16);
  }
  else {
    char bgp_peer_str[INET6_ADDRSTRLEN];

    bgp_peer_print(blsn->peer, bgp_peer_str, INET6_ADDRSTRLEN);
    Log(LOG_WARNING, "WARN ( %s/%s/BGP ): [%s] BGP-LS Wrong Length TLV %u\n", config.name, config.type, bgp_peer_str, BGP_LS_V6_ADDR_NEIGHBOR);

    ret = ERR;
  }

  return ret;
}

int bgp_ls_nlri_tlv_mt_id_handler(u_char *pnt, int len, struct bgp_ls_nlri *blsn)
{
  struct bgp_ls_mt_id *mt_id = NULL;
  char bgp_peer_str[INET6_ADDRSTRLEN];
  
  if (!pnt || !len || !blsn) {
    return ERR;
  }
  
  /*
   * RFC 7752, Section 3.2.1.5:
   *   Length = 2*n, where n is the number of MT-IDs.
   */
  if ((len % 2) || len > BGP_LS_MT_ID_MAX_LEN) {
    bgp_peer_print(blsn->peer, bgp_peer_str, INET6_ADDRSTRLEN);
    Log(LOG_WARNING, "WARN ( %s/%s/BGP ): [%s] BGP-LS Wrong Length TLV %u\n",
        config.name, config.type, bgp_peer_str, BGP_LS_MULTI_TOPO_ID);
    return ERR;
  }
  
  switch (blsn->type) {
  case BGP_LS_NLRI_LINK:
    mt_id = &blsn->nlri.link.l.ldesc.mt_id;
    break;
  case BGP_LS_NLRI_V4_TOPO_PFX:
  case BGP_LS_NLRI_V6_TOPO_PFX:
    mt_id = &blsn->nlri.topo_pfx.p.pdesc.mt_id;
    break;
  default:
    return ERR;
  };
  
  memcpy(mt_id->id, pnt, len);
  mt_id->len = len;
  
  return SUCCESS;
}

int bgp_ls_nlri_tlv_ip_reach_handler(u_char *pnt, int len, struct bgp_ls_nlri *blsn)
{
  struct bgp_misc_structs *bms;
  int ret = SUCCESS, pfx_size;
  u_int8_t pfx_len;

  if (!pnt || !len || !blsn) {
    return ERR;
  }

  if (!blsn->peer) {
    return ERR;
  }

  bms = bgp_select_misc_db(blsn->peer->type);

  if (!bms) {
    return ERR;
  }

  memcpy(&pfx_len, pnt, 1);
  pnt++; len--;

  pfx_size = ((pfx_len + 7) / 8);
  if (pfx_size > len) {
    char bgp_peer_str[INET6_ADDRSTRLEN];

    bgp_peer_print(blsn->peer, bgp_peer_str, INET6_ADDRSTRLEN);
    Log(LOG_WARNING, "WARN ( %s/%s/BGP ): [%s] BGP-LS Wrong Length TLV %u\n", config.name, config.type, bgp_peer_str, BGP_LS_IP_REACH);

    ret = ERR;
  }

  if (!ret) {
    /* IPv4 */
    if (blsn->type == 3 && pfx_size <= 4) {
      blsn->nlri.topo_pfx.p.pdesc.addr.family = AF_INET;
      memcpy(&blsn->nlri.topo_pfx.p.pdesc.addr.address.ipv4, pnt, pfx_size);

      blsn->nlri.topo_pfx.p.pdesc.mask.family = AF_INET;
      blsn->nlri.topo_pfx.p.pdesc.mask.len = pfx_len;
    }
    /* IPv6 */
    else if (blsn->type == 4 && pfx_size <= 16) {
      blsn->nlri.topo_pfx.p.pdesc.addr.family = AF_INET6;
      memcpy(&blsn->nlri.topo_pfx.p.pdesc.addr.address.ipv6, pnt, pfx_size);

      blsn->nlri.topo_pfx.p.pdesc.mask.family = AF_INET6;
      blsn->nlri.topo_pfx.p.pdesc.mask.len = pfx_len;
    }
    else {
      char bgp_peer_str[INET6_ADDRSTRLEN];

      bgp_peer_print(blsn->peer, bgp_peer_str, INET6_ADDRSTRLEN);
      Log(LOG_WARNING, "WARN ( %s/%s/BGP ): [%s] BGP-LS Wrong Length (pfx_size) TLV %u\n", config.name, config.type, bgp_peer_str, BGP_LS_IP_REACH);

      ret = ERR;
    }
  }

  return ret;
}

int bgp_ls_nd_tlv_as_handler(u_char *pnt, int len, struct bgp_ls_node_desc *blnd)
{
  int ret = SUCCESS;
  u_int32_t tmp32;

  if (!pnt || !len || !blnd) {
    return ERR;
  }

  if (len == 4) {
    memcpy(&tmp32, pnt, 4);
    blnd->asn = ntohl(tmp32);
  }
  else {
    ret = ERR;
  }

  return ret;
}

int bgp_ls_nd_tlv_id_handler(u_char *pnt, int len, struct bgp_ls_node_desc *blnd)
{
  int ret = SUCCESS;
  u_int32_t tmp32;

  if (!pnt || !len || !blnd) {
    return ERR;
  }

  if (len == 4) {
    memcpy(&tmp32, pnt, 4);
    blnd->bgp_ls_id = ntohl(tmp32);
  }
  else {
    ret = ERR;
  }

  return ret;
}

int bgp_ls_nd_tlv_router_id_handler(u_char *pnt, int len, struct bgp_ls_node_desc *blnd)
{
  int ret = SUCCESS;

  if (!pnt || !len || !blnd) {
    return ERR;
  }

  if (len <= 8) {
    memcpy(blnd->igp_rtr_id.id, pnt, len);
    blnd->igp_rtr_id.len = len;
  }
  else {
    ret = ERR;
  }

  return ret;
}

int bgp_ls_nd_tlv_confed_member_handler(u_char *pnt, int len, struct bgp_ls_node_desc *blnd)
{
  int ret = SUCCESS;
  u_int32_t tmp32;

  if (!pnt || !len || !blnd) {
    return ERR;
  }

  if (len == 4) {
    memcpy(&tmp32, pnt, 4);
    blnd->confed_asn = ntohl(tmp32);
  }
  else {
    ret = ERR;
  }

  return ret;
}

int bgp_ls_attr_tlv_unknown_handler(u_char *pnt, u_int16_t len, u_int16_t type, int output, void *void_obj)
{
  if (!pnt || !len || !type || !void_obj) {
    return ERR;
  }
 
  if (output == PRINT_OUTPUT_JSON) {
#ifdef WITH_JANSSON
    json_t *obj = void_obj;
    char key[32], *value = NULL;

    value = malloc((size_t) len * 3 + 1);
    if (value) {
      memset(key, 0, sizeof(key));
      memset(value, 0, (size_t) len * 3 + 1);

      snprintf(key, sizeof(key), "attr_%d", type);
      serialize_hex((u_char *)pnt, (u_char *)value, len);
      json_object_set_new_nocheck(obj, key, json_string(value));

      free(value);
    } 
#endif
  }

  return SUCCESS;
}

int bgp_ls_log_msg(struct bgp_ls_nlri *blsn, struct bgp_attr_ls *blsa,
		afi_t afi, safi_t safi, bgp_tag_t *tag, char *event_type,
		int output, char **output_data, int log_type)
{
  struct bgp_misc_structs *bms;
  struct bgp_peer *peer;
  int ret = 0, amqp_ret = 0, kafka_ret = 0, etype = BGP_LOGDUMP_ET_NONE;

  if (!blsn->peer || !event_type) return ERR; /* missing required parameters */
  if (!blsn->peer->log && !output_data) return ERR; /* missing any output method */

  peer = blsn->peer;

  /* Validate */
  if (blsa && blsa->ptr && blsa->len) {
    u_char *attr_pnt = blsa->ptr;
    int attr_rem = blsa->len;
    u_int16_t attr_type, attr_len, tmp16;
    char bgp_peer_str[INET6_ADDRSTRLEN];

    while (attr_rem >= 4) {
      memcpy(&tmp16, attr_pnt, 2);
      attr_type = ntohs(tmp16);
      memcpy(&tmp16, attr_pnt + 2, 2);
      attr_len = ntohs(tmp16);
      attr_pnt += 4;
      attr_rem -= 4;

      if (attr_len > attr_rem) {
        bgp_peer_print(peer, bgp_peer_str, INET6_ADDRSTRLEN);
        Log(LOG_WARNING, "WARN ( %s/%s/BGP ): [%s] BGP-LS malformed Attribute TLV %u: length %u exceeds available %d\n",
            config.name, config.type, bgp_peer_str, attr_type, attr_len, attr_rem);
        return ERR;
      }
      attr_pnt += attr_len;
      attr_rem -= attr_len;
    }

    if (attr_rem) {
      bgp_peer_print(peer, bgp_peer_str, INET6_ADDRSTRLEN);
      Log(LOG_WARNING, "WARN ( %s/%s/BGP ): [%s] BGP-LS malformed Attribute TLV header: %d trailing bytes\n",
          config.name, config.type, bgp_peer_str, attr_rem);
      return ERR;
    }
  }

  bms = bgp_select_misc_db(peer->type);
  if (!bms) return ERR;

  if (!strcmp(event_type, "dump")) etype = BGP_LOGDUMP_ET_DUMP;
  else if (!strcmp(event_type, "log")) etype = BGP_LOGDUMP_ET_LOG;

  if ((bms->msglog_amqp_routing_key && etype == BGP_LOGDUMP_ET_LOG) ||
      (bms->dump_amqp_routing_key && etype == BGP_LOGDUMP_ET_DUMP)) {
#ifdef WITH_RABBITMQ
    p_amqp_set_routing_key(peer->log->amqp_host, peer->log->filename);
#endif
  }

  if ((bms->msglog_kafka_topic && etype == BGP_LOGDUMP_ET_LOG) ||
      (bms->dump_kafka_topic && etype == BGP_LOGDUMP_ET_DUMP)) {
#ifdef WITH_KAFKA
    p_kafka_set_topic(peer->log->kafka_host, peer->log->filename);

    if (bms->msglog_kafka_partition_key && etype == BGP_LOGDUMP_ET_LOG) {
      p_kafka_set_key(peer->log->kafka_host, peer->log->partition_key, strlen(peer->log->partition_key));
    }
#endif
  }

  // XXX: tag handling

  if (output == PRINT_OUTPUT_JSON) {
#ifdef WITH_JANSSON
    char ip_address[INET6_ADDRSTRLEN], ip_addr_mask[INET6_ADDRSTRLEN + 1 + 3], log_type_str[SUPERSHORTBUFLEN];
    char bgp_peer_str[INET6_ADDRSTRLEN];
    json_t *obj = json_object();

    if (etype == BGP_LOGDUMP_ET_LOG) {
      json_object_set_new_nocheck(obj, "seq", json_integer((json_int_t) bgp_peer_log_seq_get(&bms->log_seq)));
      bgp_peer_log_seq_increment(&bms->log_seq);

      switch (log_type) {
      case BGP_LOG_TYPE_UPDATE:
	json_object_set_new_nocheck(obj, "log_type", json_string("update"));
	break;
      case BGP_LOG_TYPE_WITHDRAW:
	json_object_set_new_nocheck(obj, "log_type", json_string("withdraw"));
	break;
      case BGP_LOG_TYPE_DELETE:
	json_object_set_new_nocheck(obj, "log_type", json_string("delete"));
	break;
      default:
	snprintf(log_type_str, SUPERSHORTBUFLEN, "%d", log_type);
	json_object_set_new_nocheck(obj, "log_type", json_string(log_type_str));
	break;
      }
    }
    else if (etype == BGP_LOGDUMP_ET_DUMP) {
      json_object_set_new_nocheck(obj, "seq", json_integer((json_int_t) bgp_peer_log_seq_get(&bms->log_seq)));
    }

    if (etype == BGP_LOGDUMP_ET_LOG) {
      json_object_set_new_nocheck(obj, "timestamp", json_string(bms->log_tstamp_str));
    }
    else if (etype == BGP_LOGDUMP_ET_DUMP) {
      json_object_set_new_nocheck(obj, "timestamp", json_string(bms->dump.tstamp_str));
    }

    json_object_set_new_nocheck(obj, "event_type", json_string(event_type));
    json_object_set_new_nocheck(obj, "afi", json_integer((json_int_t)afi));
    json_object_set_new_nocheck(obj, "safi", json_integer((json_int_t)safi));

    addr_to_str(ip_address, &peer->addr);
    json_object_set_new_nocheck(obj, bms->peer_str, json_string(ip_address));

    if (blsn->type <= BGP_LS_NLRI_MAX) {
      json_object_set_new_nocheck(obj, "nlri_type", json_string(bgp_ls_nlri_type[blsn->type]));
    } 
    else {
      json_object_set_new_nocheck(obj, "nlri_type", json_integer(blsn->type));
    }

    if (blsn->proto <= BGP_LS_PROTO_MAX) {
      json_object_set_new_nocheck(obj, "proto", json_string(bgp_ls_protocol_id[blsn->proto]));
    }
    else {
      json_object_set_new_nocheck(obj, "proto", json_integer(blsn->proto));
    }

    if (safi == SAFI_LS_VPN) {
      char rd_str[SHORTSHORTBUFLEN];

      bgp_rd2str(rd_str, &blsn->rd);
      json_object_set_new_nocheck(obj, "rd", json_string(rd_str));
    }

    switch (blsn->type) {
    case BGP_LS_NLRI_NODE:
      bgp_ls_log_node_desc(obj, &blsn->nlri.node.n.ndesc, blsn->proto, "local", output);
      break;
    case BGP_LS_NLRI_LINK:
      bgp_ls_log_node_desc(obj, &blsn->nlri.link.l.loc_ndesc, blsn->proto, "local", output);
      bgp_ls_log_node_desc(obj, &blsn->nlri.link.l.rem_ndesc, blsn->proto, "remote", output);

      bgp_ls_mt_id_print(obj, "multi_topology_id", &blsn->nlri.link.l.ldesc.mt_id, output);

      if (blsn->nlri.link.l.ldesc.local_addr_v4.family) {
        addr_to_str(ip_address, &blsn->nlri.link.l.ldesc.local_addr_v4);
        json_object_set_new_nocheck(obj, "local_addr_v4", json_string(ip_address));
      }

      if (blsn->nlri.link.l.ldesc.neigh_addr_v4.family) {
        addr_to_str(ip_address, &blsn->nlri.link.l.ldesc.neigh_addr_v4);
        json_object_set_new_nocheck(obj, "neigh_addr_v4", json_string(ip_address));
      }

      if (blsn->nlri.link.l.ldesc.local_addr_v6.family) {
        addr_to_str(ip_address, &blsn->nlri.link.l.ldesc.local_addr_v6);
        json_object_set_new_nocheck(obj, "local_addr_v6", json_string(ip_address));
      }
    
      if (blsn->nlri.link.l.ldesc.neigh_addr_v6.family) {
        addr_to_str(ip_address, &blsn->nlri.link.l.ldesc.neigh_addr_v6);
        json_object_set_new_nocheck(obj, "neigh_addr_v6", json_string(ip_address));
      }

      break;
    case BGP_LS_NLRI_V4_TOPO_PFX:
    case BGP_LS_NLRI_V6_TOPO_PFX:
      bgp_ls_log_node_desc(obj, &blsn->nlri.topo_pfx.p.ndesc, blsn->proto, "local", output);

      bgp_ls_mt_id_print(obj, "multi_topology_id", &blsn->nlri.topo_pfx.p.pdesc.mt_id, output);

      addr_mask_to_str(ip_addr_mask, sizeof(ip_addr_mask), &blsn->nlri.topo_pfx.p.pdesc.addr, &blsn->nlri.topo_pfx.p.pdesc.mask); 
      json_object_set_new_nocheck(obj, "ip_reach", json_string(ip_addr_mask));

      break;
    }

    if (blsa && blsa->ptr && blsa->len) {
      u_char *pnt = blsa->ptr;
      u_int16_t rem_len = blsa->len, tlv_type, tlv_len, tmp16;

      for (; rem_len >= 4; rem_len -= tlv_len, pnt += tlv_len) {
	struct bgp_ls_attr_tlv_print_list_entry *blsatple = NULL;

	memcpy(&tmp16, pnt, 2);
	tlv_type = ntohs(tmp16);
	pnt += 2; rem_len -= 2;

	memcpy(&tmp16, pnt, 2);
	tlv_len = ntohs(tmp16);
	pnt += 2; rem_len -= 2;

	ret = cdada_map_find(bgp_ls_attr_tlv_print_map, &tlv_type, (void **) &blsatple);
	if (ret == CDADA_SUCCESS && blsatple && blsatple->hdlr) {
	  ret = (*blsatple->hdlr)(pnt, tlv_len, blsatple->keystr, blsatple->flags, output, obj);
	  if (ret == ERR) { 
	    bgp_peer_print(peer, bgp_peer_str, INET6_ADDRSTRLEN);
	    Log(LOG_WARNING, "WARN ( %s/%s/BGP ): [%s] BGP-LS Issue parsing Attribute TLV %u\n", config.name, config.type, bgp_peer_str, tlv_type);
	  }
	}
	else {
	  bgp_peer_print(peer, bgp_peer_str, INET6_ADDRSTRLEN);
	  Log(LOG_DEBUG, "DEBUG ( %s/%s/BGP ): [%s] BGP-LS Unknown Attribute TLV %u\n", config.name, config.type, bgp_peer_str, tlv_type);
	  ret = bgp_ls_attr_tlv_unknown_handler(pnt, tlv_len, tlv_type, output, obj);
	}
      }
    }

    if ((bms->msglog_file && etype == BGP_LOGDUMP_ET_LOG) ||
	(bms->dump_file && etype == BGP_LOGDUMP_ET_DUMP)) {
      write_and_free_json(peer->log->fd, obj);
    }

    if (output_data && etype == BGP_LOGDUMP_ET_LG) {
      (*output_data) = compose_json_str(obj);
    }

    if ((bms->msglog_amqp_routing_key && etype == BGP_LOGDUMP_ET_LOG) ||
	(bms->dump_amqp_routing_key && etype == BGP_LOGDUMP_ET_DUMP)) {
      add_writer_name_and_pid_json(obj, &bms->writer_id_tokens);
#ifdef WITH_RABBITMQ
      amqp_ret = write_and_free_json_amqp(peer->log->amqp_host, obj);
      p_amqp_unset_routing_key(peer->log->amqp_host);
#endif
    }

    if ((bms->msglog_kafka_topic && etype == BGP_LOGDUMP_ET_LOG) ||
	(bms->dump_kafka_topic && etype == BGP_LOGDUMP_ET_DUMP)) {
      add_writer_name_and_pid_json(obj, &bms->writer_id_tokens);
#ifdef WITH_KAFKA
      kafka_ret = write_and_free_json_kafka(peer->log->kafka_host, obj);
      p_kafka_unset_topic(peer->log->kafka_host);
#endif
    }
#endif
  }
  // XXX: Apache Avro handling

  return (ret | amqp_ret | kafka_ret);
}

void bgp_ls_log_node_desc(void *void_obj, struct bgp_ls_node_desc *blsnd, u_int8_t proto, char *in_prefix, int output)
{
  if (output == PRINT_OUTPUT_JSON) {
#ifdef WITH_JANSSON
    json_t *obj = void_obj;
    char key_str[32];
    char empty_prefix[] = "", *prefix;

    if (!in_prefix) {
      prefix = empty_prefix;
    }
    else {
      prefix = in_prefix;
    }

    /* Leave room for the longest suffix, "_confed_asn", and NUL. */
    if (strlen(prefix) > sizeof(key_str) - sizeof("_confed_asn")) {
      return;
    }

    strcpy(key_str, prefix); strcat(key_str, "_asn");
    json_object_set_new_nocheck(obj, key_str, json_integer(blsnd->asn));

    if (blsnd->confed_asn) {
      strcpy(key_str, prefix); strcat(key_str, "_confed_asn");
      json_object_set_new_nocheck(obj, key_str, json_integer(blsnd->confed_asn));
    }

    strcpy(key_str, prefix); strcat(key_str, "_bgp_ls_id");
    json_object_set_new_nocheck(obj, key_str, json_integer(blsnd->bgp_ls_id));

    if (proto == BGP_LS_PROTO_ISIS_L1 || proto == BGP_LS_PROTO_ISIS_L2) {
      char sys_id[BGP_LS_ISIS_SYS_ID_LEN * 3 + 4 /* pseudonode */];

      memset(sys_id, 0, sizeof(sys_id));
      bgp_ls_isis_sysid_print(sys_id, blsnd->igp_rtr_id.id);
      if (blsnd->igp_rtr_id.len == 7) {
        sprintf(&sys_id[strlen(sys_id)], "-%02x", (unsigned char)blsnd->igp_rtr_id.id[6]);
        json_object_set_new_nocheck(obj, "pseudonode", json_string("true"));
      }
 
      strcpy(key_str, prefix); strcat(key_str, "_igp_rtr_id");
      json_object_set_new_nocheck(obj, key_str, json_string(sys_id));
    }
#endif
  }
}

void bgp_ls_isis_sysid_print(char *to, char *from)
{
  int i = 0;

  if (!from || !to) return;

  while (i < BGP_LS_ISIS_SYS_ID_LEN - 1) {
    if (i & 1) {
      sprintf (to, "%02x.", (unsigned char)*(from + i));
      to += 3;
    }
    else {
      sprintf (to, "%02x", (unsigned char)*(from + i));
      to += 2;
    }

    i++;
  }

  sprintf (to, "%02x", *(from + (BGP_LS_ISIS_SYS_ID_LEN - 1)));
  to += 2;
  *(to) = '\0';
}

void bgp_ls_isis_areaid_print(char *to, char *from, int len)
{
  int i;

  for (i = 0, to[0] = '\0'; i < len; ++i) {
    char tmp[4];

    snprintf(tmp, sizeof(tmp), "%02x", from[i]);
    strcat(to, tmp);
  }
}

int bgp_ls_attr_tlv_adj_sid_print(u_char *pnt, u_int16_t len, char *key, u_int8_t flags, int output, void *voidobj)
{
  if (!pnt || !key || !voidobj || (len != 7 && len != 8)) {
    return ERR;
  }

  if (output == PRINT_OUTPUT_JSON) {
#ifdef WITH_JANSSON
    json_t *obj = voidobj;
    u_int8_t adj_flags = pnt[0];
    u_int8_t weight = pnt[1];
    u_int32_t sid_value;

    /* Flags */
    char flags_hex[8];
    snprintf(flags_hex, sizeof(flags_hex), "0x%02x", adj_flags);
    json_object_set_new_nocheck(obj, "adj_sid_flags", json_string(flags_hex));

    /* Weight */
    json_object_set_new_nocheck(obj, "adj_sid_weight", json_integer(weight));

    /* SID/Label - distinguish by length */
    if (len == 7) {
      /* 3-octet label (20-bit value) */
      sid_value = ((u_int32_t)pnt[4] << 16) | ((u_int32_t)pnt[5] << 8) | pnt[6];
      json_object_set_new_nocheck(obj, "adj_sid_label", json_integer(sid_value));
    }
    else if (len == 8) {
      /* 4-octet index */
     sid_value = ((u_int32_t)pnt[4] << 24) | ((u_int32_t)pnt[5] << 16) | ((u_int32_t)pnt[6] << 8) | pnt[7];
     json_object_set_new_nocheck(obj, "adj_sid_index", json_integer(sid_value));
    }
#endif
  }

  return SUCCESS;
}

int bgp_ls_attr_tlv_prefix_sid_print(u_char *pnt, u_int16_t len, char *key, u_int8_t flags, int output, void *voidobj)
{
  if (!pnt || !key || !voidobj || (len != 7 && len != 8)) {
    return ERR;
  }

  if (output == PRINT_OUTPUT_JSON) {
#ifdef WITH_JANSSON
    json_t *obj = voidobj;
    u_int8_t pfx_flags = pnt[0];
    u_int8_t algorithm = pnt[1];
    u_int32_t sid_value;

    /* Flags */
    char flags_hex[8];
    snprintf(flags_hex, sizeof(flags_hex), "0x%02x", pfx_flags);
    json_object_set_new_nocheck(obj, "pfx_sid_flags", json_string(flags_hex));

    /* Algorithm */
    json_object_set_new_nocheck(obj, "pfx_sid_alg", json_integer(algorithm));

    /* SID/Label - distinguish by length */
    if (len == 7) {
      /* 3-octet label (20-bit value) */
      sid_value = ((u_int32_t)pnt[4] << 16) | ((u_int32_t)pnt[5] << 8) | pnt[6];
      json_object_set_new_nocheck(obj, "pfx_sid_label", json_integer(sid_value));
    }
    else if (len == 8) {
      /* 4-octet index */
      sid_value = ((u_int32_t)pnt[4] << 24) | ((u_int32_t)pnt[5] << 16) |
      ((u_int32_t)pnt[6] << 8) | pnt[7];
      json_object_set_new_nocheck(obj, "pfx_sid_index", json_integer(sid_value));
    }
#endif
  }

  return SUCCESS;
}

int bgp_ls_attr_tlv_endx_sid_print(u_char *pnt, u_int16_t len, char *key, u_int8_t flags, int output, void *voidobj)
{
  if (!pnt || !key || !voidobj || len < 22) {
    return ERR;
  }

  if (output == PRINT_OUTPUT_JSON) {
#ifdef WITH_JANSSON
    json_t *obj = voidobj;
    u_int16_t endpoint_behavior = ntohs(*(u_int16_t *)pnt);
    u_int8_t endx_flags = pnt[2];
    u_int8_t algorithm = pnt[3];
    u_int8_t weight = pnt[4];
    char sid_str[INET6_ADDRSTRLEN];
    struct in6_addr sid6;
  
    /* Endpoint Behavior */
    json_object_set_new_nocheck(obj, "endx_sid_behavior", json_integer(endpoint_behavior));
  
    /* Flags */
    char flags_hex[8];
    snprintf(flags_hex, sizeof(flags_hex), "0x%02x", endx_flags);
    json_object_set_new_nocheck(obj, "endx_sid_flags", json_string(flags_hex));
  
    /* Algorithm */
    json_object_set_new_nocheck(obj, "endx_sid_alg", json_integer(algorithm));
  
    /* Weight */
    json_object_set_new_nocheck(obj, "endx_sid_weight", json_integer(weight));
  
    /* SRv6 SID (16 octets at offset 6) */
    memcpy(&sid6, pnt + 6, 16);
    inet_ntop(AF_INET6, &sid6, sid_str, INET6_ADDRSTRLEN);
    json_object_set_new_nocheck(obj, "endx_sid", json_string(sid_str));
  
    /* Optional sub-TLVs start after the fixed 22-byte End.X SID part */
    if (len > 22) {
      u_char *sub_pnt = pnt + 22;
      u_int16_t sub_rem = len - 22;

      while (sub_rem >= 4) {
        u_int16_t sub_tlv_type, sub_tlv_len, tmp16;

        memcpy(&tmp16, sub_pnt, 2);
        sub_tlv_type = ntohs(tmp16);

        memcpy(&tmp16, sub_pnt + 2, 2);
        sub_tlv_len = ntohs(tmp16);

        sub_pnt += 4;
        sub_rem -= 4;

        if (sub_tlv_len > sub_rem) {
          break;
        }

        if (sub_tlv_type == BGP_LS_ATTR_SRV6_SID_STRUCTURE) {
          json_t *sid_structure = json_object();

          if (sid_structure) {
            if (bgp_ls_attr_tlv_srv6_sid_structure_print(sub_pnt,
                                                          sub_tlv_len,
                                                          "srv6_sid_structure",
                                                          0,
                                                          output,
                                                          sid_structure) == SUCCESS) {
              json_object_set_new_nocheck(obj, "end_sid_structure",
                                          sid_structure);
            }
            else {
              json_decref(sid_structure);
            }
          }
        }
        else {
          char sub_key[32];
          char *sub_value;

          snprintf(sub_key, sizeof(sub_key), "end_sid_tlv_%u",
                   sub_tlv_type);

          sub_value = malloc((size_t) sub_tlv_len * 3 + 1);
          if (sub_value) {
            memset(sub_value, 0, (size_t) sub_tlv_len * 3 + 1);
            serialize_hex(sub_pnt, (u_char *) sub_value, sub_tlv_len);
            json_object_set_new_nocheck(obj, sub_key, json_string(sub_value));
            free(sub_value);
          }
        }

        sub_pnt += sub_tlv_len;
        sub_rem -= sub_tlv_len;
      }
    }
#endif
  }
  
  return SUCCESS;
}

int bgp_ls_attr_tlv_srv6_endpoint_behavior_print(u_char *pnt, u_int16_t len, char *key, u_int8_t flags, int output, void *voidobj)
{
  if (!pnt || !key || !voidobj || len != 4) {
    return ERR;
  }
  
  if (output == PRINT_OUTPUT_JSON) {
#ifdef WITH_JANSSON
    json_t *obj = voidobj;
    u_int16_t endpoint_behavior = ntohs(*(u_int16_t *)pnt);

    json_object_set_new_nocheck(obj, "srv6_endp_behavior", json_integer(endpoint_behavior));
  
    /* Common behavior code points from RFC 8986 */
    switch (endpoint_behavior) {
    case 0:
      json_object_set_new_nocheck(obj, "srv6_endp_behavior_name", json_string("End (Endpoint)"));
      break;
    case 1:
      json_object_set_new_nocheck(obj, "srv6_endp_behavior_name", json_string("End.X (Endpoint with Layer-3 cross-connect)"));
      break;
    case 2:
      json_object_set_new_nocheck(obj, "srv6_endp_behavior_name", json_string("End.T (Endpoint with specific IPv6 table lookup)"));
      break;
    case 3:
      json_object_set_new_nocheck(obj, "srv6_endp_behavior_name", json_string("End.DX2 (Endpoint with Layer-2 cross-connect)"));
      break;
    case 4:
      json_object_set_new_nocheck(obj, "srv6_endp_behavior_name", json_string("End.DX2S (Endpoint with specific Layer-2 service)"));
      break;
    case 5:
      json_object_set_new_nocheck(obj, "srv6_endp_behavior_name", json_string("End.DT2U (Endpoint with decapsulation and specific IPv6 table lookup)"));
      break;
    case 6:
      json_object_set_new_nocheck(obj, "srv6_endp_behavior_name", json_string("End.DT2M (Endpoint with decapsulation and specific multicast table lookup)"));
      break;
    case 10:
      json_object_set_new_nocheck(obj, "srv6_endp_behavior_name", json_string("End.DX6 (Endpoint with IPv6 cross-connect)"));
      break;
    case 11:
      json_object_set_new_nocheck(obj, "srv6_endp_behavior_name", json_string("End.DX4 (Endpoint with IPv4 cross-connect)"));
      break;
    case 12:
      json_object_set_new_nocheck(obj, "srv6_endp_behavior_name", json_string("End.DT6 (Endpoint with decapsulation and specific IPv6 table lookup)"));
      break;
    case 13:
      json_object_set_new_nocheck(obj, "srv6_endp_behavior_name", json_string("End.DT4 (Endpoint with decapsulation and specific IPv4 table lookup)"));
      break;
    case 14:
      json_object_set_new_nocheck(obj, "srv6_endp_behavior_name", json_string("End.DT46 (Endpoint with decapsulation and specific IPv4/IPv6 table lookup)"));
      break;
    default:
      json_object_set_new_nocheck(obj, "srv6_endp_behavior_name", json_string("Reserved/Unknown"));
      break;
    }
#endif
  }
  
  return SUCCESS;
}

int bgp_ls_attr_tlv_srv6_sid_structure_print(u_char *pnt, u_int16_t len, char *key, u_int8_t flags, int output, void *voidobj)
{
  if (!pnt || !key || !voidobj || len != 4) {
    return ERR;
  }
  
  if (output == PRINT_OUTPUT_JSON) {
#ifdef WITH_JANSSON
    json_t *obj = voidobj;
    u_int8_t lb_len = pnt[0];
    u_int8_t ln_len = pnt[1];
    u_int8_t func_len = pnt[2];
    u_int8_t arg_len = pnt[3];
    u_int8_t total_len = lb_len + ln_len + func_len + arg_len;
  
    json_object_set_new_nocheck(obj, "srv6_sid_locator_block_len", json_integer(lb_len));
    json_object_set_new_nocheck(obj, "srv6_sid_locator_node_len", json_integer(ln_len));
    json_object_set_new_nocheck(obj, "srv6_sid_function_len", json_integer(func_len));
    json_object_set_new_nocheck(obj, "srv6_sid_argument_len", json_integer(arg_len));
    json_object_set_new_nocheck(obj, "srv6_sid_total_len", json_integer(total_len));
  
    /* Validate structure */
    if (total_len > 128) {
      json_object_set_new_nocheck(obj, "srv6_sid_valid", json_false());
      json_object_set_new_nocheck(obj, "srv6_sid_error", json_string("Total length exceeds 128 bits"));
    }
    else {
      json_object_set_new_nocheck(obj, "srv6_sid_valid", json_true());
    }
#endif
  }
  
  return SUCCESS;
}

int bgp_ls_attr_tlv_string_print(u_char *pnt, u_int16_t len, char *key, u_int8_t flags, int output, void *void_obj)
{
  if (!pnt || !key || !output || !void_obj) {
    return ERR;
  };

  if (len) {
    if (output == PRINT_OUTPUT_JSON) { 
#ifdef WITH_JANSSON
      json_t *obj = void_obj;
      char *null_term_str = NULL;

      null_term_str = malloc(len + 1);
      if (null_term_str) {
	memcpy(null_term_str, pnt, len);
	null_term_str[len] = '\0';

	json_object_set_new_nocheck(obj, key, json_string(null_term_str));
	free(null_term_str);
      }
      else {
	return ERR;
      }
#endif
    }
  }

  return SUCCESS;
}

int bgp_ls_attr_tlv_mt_id_print(u_char *pnt, u_int16_t len, char *key, u_int8_t flags, int output, void *void_obj)
{
  if (!pnt || !len || !key || !output || !void_obj) {
    return ERR;
  }
  
  if (len % 2) {
    return ERR;
  }
  
  if (output == PRINT_OUTPUT_JSON) {
#ifdef WITH_JANSSON
    json_t *obj = void_obj;
    char *value = NULL;
  
    value = malloc((size_t) len * 3 + 1);
    if (!value) {
      return ERR;
    }
  
    memset(value, 0, (size_t) len * 3 + 1);
    serialize_hex(pnt, (u_char *) value, len);
    json_object_set_new_nocheck(obj, key, json_string(value));
    free(value);
#endif
  }
  
  return SUCCESS;
}
  
void bgp_ls_mt_id_print(void *void_obj, char *key, struct bgp_ls_mt_id *mt_id, int output)
{
  if (!void_obj || !key || !mt_id || !mt_id->len) {
    return;
  }
  
  if (output == PRINT_OUTPUT_JSON) {
#ifdef WITH_JANSSON
    json_t *obj = void_obj;
    /* 3 chars per octet ("xx-") plus the terminating NUL */
    char value[BGP_LS_MT_ID_MAX_LEN * 3 + 1];
    u_int16_t len = mt_id->len;

    if (len > BGP_LS_MT_ID_MAX_LEN) {
      len = BGP_LS_MT_ID_MAX_LEN;
    }

    memset(value, 0, sizeof(value));
    serialize_hex(mt_id->id, (u_char *) value, len);
    json_object_set_new_nocheck(obj, key, json_string(value));
#endif
  }
}

int bgp_ls_attr_tlv_sr_capabilities_print(u_char *pnt, u_int16_t len, char *key, u_int8_t flags, int output, void *voidobj)
{
  if (!pnt || !key || !voidobj || len < 2) {
    return ERR;
  }

  if (output == PRINT_OUTPUT_JSON) {
#ifdef WITH_JANSSON
    json_t *obj = voidobj;
    json_t *ranges_array;
    u_char *ptr = pnt;
    u_int16_t remlen = len;
    u_int8_t capflags;
    char flags_hex[8];

    ranges_array = json_array();
    if (!ranges_array) {
      return ERR;
    }

    /* Flags (1 octet) + Reserved (1 octet) */
    capflags = *ptr;
    ptr += 2;
    remlen -= 2;

    /*
     * Each SR Capability range is:
     *   Range Size (3 octets)
     *   SID/Label Sub-TLV:
     *     Type (1 octet), currently 1
     *     Length (2 octets): 3 for an MPLS label, 4 for an SRv6/SR index
     *     Value (3 or 4 octets)
     */
    while (remlen >= 6) {
      json_t *range_obj;
      u_int32_t range_size;
      u_int32_t sid_base;
      u_int16_t sub_tlv_len;

      range_size = ((u_int32_t) ptr[0] << 16) |
                   ((u_int32_t) ptr[1] << 8) |
                   (u_int32_t) ptr[2];

      ptr += 3;
      remlen -= 3;

      /* Need at least the Sub-TLV header */
      if (remlen < 3 || ptr[0] != 1) {
        break;
      }

      sub_tlv_len = ntohs(*((u_int16_t *) (ptr + 1)));

      if (sub_tlv_len != 3 && sub_tlv_len != 4) {
        break;
      }

      /* Need the Sub-TLV header plus its value */
      if (remlen < (u_int16_t) (3 + sub_tlv_len)) {
        break;
      }

      range_obj = json_object();
      if (!range_obj) {
        json_decref(ranges_array);
        return ERR;
      }

      if (sub_tlv_len == 3) {
        sid_base = ((u_int32_t) ptr[3] << 16) |
                   ((u_int32_t) ptr[4] << 8) |
                   (u_int32_t) ptr[5];

        json_object_set_new_nocheck(range_obj, "label_base",
                                    json_integer((json_int_t) sid_base));
      }
      else {
        sid_base = ((u_int32_t) ptr[3] << 24) |
                   ((u_int32_t) ptr[4] << 16) |
                   ((u_int32_t) ptr[5] << 8) |
                   (u_int32_t) ptr[6];

        json_object_set_new_nocheck(range_obj, "index_base",
                                    json_integer((json_int_t) sid_base));
      }

      json_object_set_new_nocheck(range_obj, "range_size",
                                  json_integer((json_int_t) range_size));

      if (json_array_append_new(ranges_array, range_obj) != 0) {
        json_decref(range_obj);
        json_decref(ranges_array);
        return ERR;
      }

      ptr += 3 + sub_tlv_len;
      remlen -= 3 + sub_tlv_len;
    }

    snprintf(flags_hex, sizeof(flags_hex), "0x%02x", capflags);
    json_object_set_new_nocheck(obj, "sr_cap_flags", json_string(flags_hex));
    json_object_set_new_nocheck(obj, "sr_cap_ranges", ranges_array);
#endif
  }

  return SUCCESS;
}

int bgp_ls_attr_tlv_srv6_capabilities_print(u_char *pnt, u_int16_t len, char *key, u_int8_t flags, int output, void *voidobj)
{
  if (!pnt || !key || !voidobj || len != 4) {
    return ERR;
  }

  if (output == PRINT_OUTPUT_JSON) {
#ifdef WITH_JANSSON
    json_t *obj = voidobj;
    u_int16_t cap_flags = ntohs(*(u_int16_t *)pnt);
    char flags_hex[8];

    snprintf(flags_hex, sizeof(flags_hex), "0x%04x", cap_flags);

    json_object_set_new_nocheck(obj, "srv6_cap_flags", json_string(flags_hex));

    /* Individual flag bits can be decoded here as RFC 9514 defines them */
    /* Bit 0: SRv6 SID Structure TLV support */
    if (cap_flags & 0x8000) {
      json_object_set_new_nocheck(obj, "srv6_sid_structure_support", json_true());
    }
#endif
  }

  return SUCCESS;
}

int bgp_ls_attr_tlv_ip_print(u_char *pnt, u_int16_t len, char *key, u_int8_t flags, int output, void *void_obj)
{
  if (!pnt || !key || !output || !void_obj) {
    return ERR;
  };

  if (output == PRINT_OUTPUT_JSON) {
#ifdef WITH_JANSSON
    json_t *obj = void_obj;
    char ip_str[INET6_ADDRSTRLEN];
    struct host_addr ip;

    if (len == 4) {
      ip.family = AF_INET;
      memcpy(&ip.address.ipv4, pnt, 4);
    }
    else if (len == 16) {
      ip.family = AF_INET6;
      memcpy(&ip.address.ipv6, pnt, 16);
    }
    else {
      return ERR;
    }

    addr_to_str(ip_str, &ip);
    json_object_set_new_nocheck(obj, key, json_string(ip_str));
#endif
  }

  return SUCCESS;
}

int bgp_ls_attr_tlv_int32_print(u_char *pnt, u_int16_t len, char *key, u_int8_t flags, int output, void *void_obj)
{
  if (!pnt || !key || !output || !void_obj) {
    return ERR;
  }; 

  if (len % 4) {
    return ERR;
  }

  if (output == PRINT_OUTPUT_JSON) {
#ifdef WITH_JANSSON
    json_t *obj = void_obj;
    json_t *l1 = NULL, *tmp64_json = NULL;
    u_int32_t tmp32 = 0;
    u_int64_t tmp64 = 0;

    if (flags & BGP_LS_PRINT_ARRAY) {
      l1 = json_object_get(obj, key);
      if (!l1) {
        l1 = json_array();
        json_object_set_new_nocheck(obj, key, l1);
      }
    }

    for (; len; pnt += 4, len -=4) {
      memcpy(&tmp32, pnt, 4);
      tmp32 = ntohl(tmp32);

      if (flags & BGP_LS_PRINT_IEEE_TO_BITS) {
	tmp64 = convertIEEEFloatToUnsignedInt(tmp32);
	tmp64 *= 8;
      }
      else {
	tmp64 = tmp32;
      }

      if (!(flags & BGP_LS_PRINT_HEX)) {
	tmp64_json = json_integer(tmp64);
      }
      else {
	char hex[16];

	snprintf(hex, sizeof(hex), "0x%" PRIx64, tmp64);
	tmp64_json = json_string(hex);
      }

      if (flags & BGP_LS_PRINT_ARRAY) {
	json_array_append_new(l1, tmp64_json);
      }
      else {
	json_object_set_new_nocheck(obj, key, tmp64_json);
      }
    }
#endif
  }

  return SUCCESS;
}

int bgp_ls_attr_tlv_int8_print(u_char *pnt, u_int16_t len, char *key, u_int8_t flags, int output, void *void_obj)
{
  if (!pnt || !key || !output || !void_obj) {
    return ERR;
  }; 

  if (output == PRINT_OUTPUT_JSON) {
#ifdef WITH_JANSSON
    json_t *obj = void_obj;
    json_t *l1 = NULL, *tmp8_json = NULL;
    u_int8_t tmp8 = 0;

    if (flags & BGP_LS_PRINT_ARRAY) {
      l1 = json_object_get(obj, key);
      if (!l1) {
        l1 = json_array();
        json_object_set_new_nocheck(obj, key, l1);
      }
    }

    for (; len; pnt++, len--) {
      memcpy(&tmp8, pnt, 1);

      if (!(flags & BGP_LS_PRINT_HEX)) {
	tmp8_json = json_integer(tmp8);
      }
      else {
	char hex[10];

	sprintf(hex, "0x%x", tmp8);
	tmp8_json = json_string(hex);
      }

      if (flags & BGP_LS_PRINT_ARRAY) {
	json_array_append_new(l1, tmp8_json);
      }
      else {
        json_object_set_new_nocheck(obj, key, tmp8_json);
      }
    }
#endif
  }

  return SUCCESS;
}

int bgp_ls_attr_tlv_isis_areaid_print(u_char *pnt, u_int16_t len, char *key, u_int8_t flags, int output, void *void_obj)
{
  if (!pnt || !key || !output || !void_obj) {
    return ERR;
  };  
        
  if (output == PRINT_OUTPUT_JSON) {
#ifdef WITH_JANSSON
    json_t *obj = void_obj;
    json_t *l1 = NULL;
    char *area_id;

    /* Two hex digits per octet, plus the terminating NUL. */
    area_id = malloc(2 * (size_t)len + 1);
    if (!area_id) {
      return ERR;
    }

    l1 = json_object_get(obj, key);
    if (!l1) {
      l1 = json_array();
      json_object_set_new_nocheck(obj, key, l1); 
    }

    bgp_ls_isis_areaid_print(area_id, (char *)pnt, len);
    json_array_append_new(l1, json_string(area_id));

    free(area_id);
#endif
  }

  return SUCCESS;
}

int bgp_ls_attr_tlv_igp_metric_print(u_char *pnt, u_int16_t len, char *key, u_int8_t flags, int output, void *void_obj)
{
  if (!pnt || !key || !output || !void_obj) {
    return ERR;
  };  
        
  if (output == PRINT_OUTPUT_JSON) {
#ifdef WITH_JANSSON
    json_t *obj = void_obj;
    u_int32_t tmp32 = 0;

    switch (len) {
    case 1:
      tmp32 = (u_int8_t) pnt[0] & 0x3F;
      break;
    case 2:
      tmp32 = ((u_int32_t) pnt[0] << 8) | (u_int32_t) pnt[1];
      break;
    case 3:
      tmp32 = ((u_int32_t) pnt[0] << 16) | ((u_int32_t) pnt[1] << 8) | (u_int32_t) pnt[2];
      break;
    default:
      return ERR;
    }

    json_object_set_new_nocheck(obj, key, json_integer(tmp32));
#endif
  }

  return SUCCESS;
}

int bgp_ls_attr_tlv_msd_print(u_char *pnt, u_int16_t len, char *key, u_int8_t flags, int output, void *void_obj)
{     
  if (!pnt || !key || !output || !void_obj) {
    return ERR;
  };  

  if (len % 2) {
    return ERR;
  }
     
  if (output == PRINT_OUTPUT_JSON) {
#ifdef WITH_JANSSON
    json_t *obj = void_obj;
    json_t *l1 = NULL;

    l1 = json_object_get(obj, key);
    if (!l1) {
      l1 = json_array();
      json_object_set_new_nocheck(obj, key, l1);
    }

    for (; len; pnt += 2, len -= 2) {
      char hex[10];

      sprintf(hex, "%02x%02x", pnt[0], pnt[1]);
      json_array_append_new(l1, json_string(hex));
    }
#endif
  }
  
  return SUCCESS;
}

int bgp_lookup_node_match_cmp_bgp_ls(struct bgp_info *info, struct node_match_cmp_term2 *nmct2)
{
  /* No extra checks beyond prefix match */
  return FALSE;
}

void bgp_ls_srcdst_lookup(struct packet_ptrs *pptrs, int type)
{
  struct bgp_misc_structs *bms;

  struct in_addr pref4;
  struct in6_addr pref6;
  safi_t safi = SAFI_UNICAST;

  struct bgp_node *result = NULL;
  struct bgp_info *info = NULL;

  pptrs->igp_src = NULL;
  pptrs->igp_dst = NULL;
  pptrs->igp_src_info = NULL;
  pptrs->igp_dst_info = NULL;

  bms = bgp_select_misc_db(type);
  if (!bms) return;

  if (pptrs->l3_proto == ETHERTYPE_IP) {
    if (!pptrs->igp_src) {
      memcpy(&pref4, &((struct pm_iphdr *)pptrs->iph_ptr)->ip_src, sizeof(struct in_addr));
      bgp_node_match_ipv4(bgp_ls_routing_db->rib[AFI_IP][safi],
			  &pref4, (struct bgp_peer *) pptrs->bgp_peer,
			  bms->route_info_modulo,
			  bgp_lookup_node_match_cmp_bgp_ls, NULL, bms->bnv,
			  &result, &info);

      if (result) {
        pptrs->igp_src = (char *) &result->p;
        pptrs->igp_src_info = (char *) result->info;
        if (result->p.prefixlen > pptrs->lm_mask_src) {
          pptrs->lm_mask_src = result->p.prefixlen;
          pptrs->lm_method_src = NF_NET_IGP;
        }
      }
    }

    if (!pptrs->igp_dst) {
      memcpy(&pref4, &((struct pm_iphdr *)pptrs->iph_ptr)->ip_dst, sizeof(struct in_addr));
      bgp_node_match_ipv4(bgp_ls_routing_db->rib[AFI_IP][safi],
			  &pref4, (struct bgp_peer *) pptrs->bgp_peer,
			  bms->route_info_modulo,
			  bgp_lookup_node_match_cmp_bgp_ls, NULL, bms->bnv,
			  &result, &info);

      if (result) {
        pptrs->igp_dst = (char *) &result->p;
        pptrs->igp_dst_info = (char *) result->info;
        if (result->p.prefixlen > pptrs->lm_mask_dst) {
          pptrs->lm_mask_dst = result->p.prefixlen;
          pptrs->lm_method_dst = NF_NET_IGP;
        }
      }
    }
  }
  else if (pptrs->l3_proto == ETHERTYPE_IPV6) {
    if (!pptrs->igp_src) {
      memcpy(&pref6, &((struct ip6_hdr *)pptrs->iph_ptr)->ip6_src, sizeof(struct in6_addr));
      bgp_node_match_ipv6(bgp_ls_routing_db->rib[AFI_IP6][safi],
			  &pref6, (struct bgp_peer *) pptrs->bgp_peer,
			  bms->route_info_modulo,
			  bgp_lookup_node_match_cmp_bgp_ls, NULL, bms->bnv,
			  &result, &info);

      if (result) {
        pptrs->igp_src = (char *) &result->p;
        pptrs->igp_src_info = (char *) result->info;
        if (result->p.prefixlen > pptrs->lm_mask_src) {
          pptrs->lm_mask_src = result->p.prefixlen;
          pptrs->lm_method_src = NF_NET_IGP;
        }
      }
    }

    if (!pptrs->igp_dst) {
      memcpy(&pref6, &((struct ip6_hdr *)pptrs->iph_ptr)->ip6_dst, sizeof(struct in6_addr));
      bgp_node_match_ipv6(bgp_ls_routing_db->rib[AFI_IP6][safi],
			  &pref6, (struct bgp_peer *) pptrs->bgp_peer,
			  bms->route_info_modulo,
			  bgp_lookup_node_match_cmp_bgp_ls, NULL, bms->bnv,
			  &result, &info);

      if (result) {
        pptrs->igp_dst = (char *) &result->p;
        pptrs->igp_dst_info = (char *) result->info;
        if (result->p.prefixlen > pptrs->lm_mask_dst) {
          pptrs->lm_mask_dst = result->p.prefixlen;
          pptrs->lm_method_dst = NF_NET_IGP;
        }
      }
    }
  }
}
