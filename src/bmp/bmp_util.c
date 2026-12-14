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
#include "bgp/bgp.h"
#include "bmp.h"
#if defined WITH_RABBITMQ
#include "amqp_common.h"
#endif
#ifdef WITH_KAFKA
#include "kafka_common.h"
#endif
#ifdef WITH_AVRO
#include "plugin_cmn_avro.h"
#endif

char *bmp_get_and_check_length(char **bmp_packet_ptr, u_int32_t *pkt_size, u_int32_t len)
{
  char *current_ptr = NULL;
  
  if (bmp_packet_ptr && (*bmp_packet_ptr) && pkt_size) {
    if ((*pkt_size) >= len) {
      current_ptr = (*bmp_packet_ptr);
      (*pkt_size) -= len;
      (*bmp_packet_ptr) += len;
    }
  }

  return current_ptr;
}

int bmp_jump_offset(char **bmp_packet_ptr, u_int32_t *len, u_int32_t offset)
{
  int ret = ERR;

  if (bmp_packet_ptr && (*bmp_packet_ptr) && len) {
    if (offset <= (*len)) {
      (*bmp_packet_ptr) += offset;
      (*len) -= offset;
      ret = offset;
    }
  }

  return ret;
}

void bgp_peer_log_msg_extras_bmp(struct bgp_peer *peer, int etype, int log_type, int output, void *void_obj)
{
  struct bgp_misc_structs *bms;
  struct bmp_peer *bmpp;

  if (!peer || !void_obj) return;

  bms = bgp_select_misc_db(peer->type);
  bmpp = peer->bmp_se;
  if (!bms || !bmpp) return;

  if (output == PRINT_OUTPUT_JSON) {
#ifdef WITH_JANSSON
    char ip_address[INET6_ADDRSTRLEN];
    json_t *obj = void_obj;

    if (etype == BGP_LOGDUMP_ET_LOG) {
      json_object_set_new_nocheck(obj, "timestamp_arrival", json_string(decode_tstamp_arrival(bms->log_tstamp_str)));
    }

    addr_to_str(ip_address, &bmpp->self.addr);
    json_object_set_new_nocheck(obj, "bmp_router", json_string(ip_address));

    json_object_set_new_nocheck(obj, "bmp_router_port", json_integer((json_int_t)bmpp->self.tcp_port));

    addr_to_str(ip_address, &peer->addr);
    json_object_set_new_nocheck(obj, "peer_ip", json_string(ip_address));
    json_object_set_new_nocheck(obj, "peer_asn", json_integer(peer->as));

    json_object_set_new_nocheck(obj, "peer_tcp_port", json_integer((json_int_t)peer->tcp_port));

    if (log_type == BGP_LOG_TYPE_DELETE) {
      json_object_set_new_nocheck(obj, "bmp_msg_type", json_string("internal"));
    }
    else {
      json_object_set_new_nocheck(obj, "bmp_msg_type", json_string("route_monitor"));
    }
#endif
  }
  else if ((output == PRINT_OUTPUT_AVRO_BIN) ||
	   (output == PRINT_OUTPUT_AVRO_JSON)) {
#ifdef WITH_AVRO
    char ip_address[INET6_ADDRSTRLEN];
    avro_value_t *obj = (avro_value_t *) void_obj, p_avro_field, p_avro_branch;

    if (etype == BGP_LOGDUMP_ET_LOG) {
      pm_avro_check(avro_value_get_by_name(obj, "timestamp_arrival", &p_avro_field, NULL));
      pm_avro_check(avro_value_set_branch(&p_avro_field, TRUE, &p_avro_branch));
      pm_avro_check(avro_value_set_string(&p_avro_branch, decode_tstamp_arrival(bms->log_tstamp_str)));
    }
    else if (etype == BGP_LOGDUMP_ET_DUMP) {
      pm_avro_check(avro_value_get_by_name(obj, "timestamp_arrival", &p_avro_field, NULL));
      pm_avro_check(avro_value_set_branch(&p_avro_field, FALSE, &p_avro_branch));
    }

    addr_to_str(ip_address, &bmpp->self.addr);
    pm_avro_check(avro_value_get_by_name(obj, "bmp_router", &p_avro_field, NULL));
    pm_avro_check(avro_value_set_string(&p_avro_field, ip_address));

    pm_avro_check(avro_value_get_by_name(obj, "bmp_router_port", &p_avro_field, NULL));
    pm_avro_check(avro_value_set_branch(&p_avro_field, TRUE, &p_avro_branch));
    pm_avro_check(avro_value_set_int(&p_avro_branch, bmpp->self.tcp_port));

    addr_to_str(ip_address, &peer->addr);
    pm_avro_check(avro_value_get_by_name(obj, "peer_ip", &p_avro_field, NULL));
    pm_avro_check(avro_value_set_string(&p_avro_field, ip_address));

    pm_avro_check(avro_value_get_by_name(obj, "peer_asn", &p_avro_field, NULL));
    pm_avro_check(avro_value_set_long(&p_avro_field, peer->as));

    pm_avro_check(avro_value_get_by_name(obj, "peer_tcp_port", &p_avro_field, NULL));
    pm_avro_check(avro_value_set_branch(&p_avro_field, TRUE, &p_avro_branch));
    pm_avro_check(avro_value_set_int(&p_avro_branch, peer->tcp_port));

    if (log_type == BGP_LOG_TYPE_DELETE) {
      pm_avro_check(avro_value_get_by_name(obj, "bmp_msg_type", &p_avro_field, NULL));
      pm_avro_check(avro_value_set_string(&p_avro_field, "internal"));
    }
    else {
      pm_avro_check(avro_value_get_by_name(obj, "bmp_msg_type", &p_avro_field, NULL));
      pm_avro_check(avro_value_set_string(&p_avro_field, "route_monitor"));
    }
#endif
  }
}

void bmp_link_misc_structs(struct bgp_misc_structs *bms)
{
#if defined WITH_RABBITMQ
  bms->msglog_amqp_host = &bmp_daemon_msglog_amqp_host;
#endif
#if defined WITH_KAFKA
  bms->msglog_kafka_host = &bmp_daemon_msglog_kafka_host;
#endif
  bms->max_peers = config.bmp_daemon_max_peers;
  bms->peers = bmp_peers;
  bms->peers_cache = NULL;
  bms->peers_port_cache = NULL;
  bms->peers_limit_log = &log_notifications.bmp_peers_limit;
  bms->xconnects = NULL;
  bms->dump_file = config.bmp_dump_file;
  bms->dump_amqp_routing_key = config.bmp_dump_amqp_routing_key;
  bms->dump_amqp_routing_key_rr = config.bmp_dump_amqp_routing_key_rr;
  bms->dump_kafka_topic = config.bmp_dump_kafka_topic;
  bms->dump_kafka_topic_rr = config.bmp_dump_kafka_topic_rr;
  bms->dump_kafka_partition_key = config.bmp_dump_kafka_partition_key;
  bms->dump_kafka_avro_schema_registry = config.bmp_dump_kafka_avro_schema_registry;
  bms->msglog_file = config.bmp_daemon_msglog_file;
  bms->msglog_output = config.bmp_daemon_msglog_output;
  bms->msglog_amqp_routing_key = config.bmp_daemon_msglog_amqp_routing_key;
  bms->msglog_amqp_routing_key_rr = config.bmp_daemon_msglog_amqp_routing_key_rr;
  bms->msglog_kafka_topic = config.bmp_daemon_msglog_kafka_topic;
  bms->msglog_kafka_topic_rr = config.bmp_daemon_msglog_kafka_topic_rr;
  bms->msglog_kafka_partition_key = config.bmp_daemon_msglog_kafka_partition_key;
  bms->msglog_kafka_avro_schema_registry = config.bmp_daemon_msglog_kafka_avro_schema_registry;
  bms->peer_str = malloc(strlen("bmp_router") + 1);
  strcpy(bms->peer_str, "bmp_router");
  bms->peer_port_str = malloc(strlen("bmp_router_port") + 1);
  strcpy(bms->peer_port_str, "bmp_router_port");
  bms->bgp_peer_log_msg_extras = bgp_peer_log_msg_extras_bmp;
  bms->bgp_peer_logdump_initclose_extras = NULL;

  bms->bgp_peer_logdump_extra_data = bgp_extra_data_print_bmp;
  bms->bgp_extra_data_process = bgp_extra_data_process_bmp;
  bms->bgp_extra_data_cmp = bgp_extra_data_cmp_bmp;
  bms->bgp_extra_data_free = bgp_extra_data_free_bmp;
  bms->bgp_extra_data_add_paths_on_wire = bgp_extra_data_add_paths_on_wire_bmp;

  bms->table_peer_buckets = config.bmp_table_peer_buckets;
  bms->table_per_peer_buckets = config.bmp_table_per_peer_buckets;
  bms->table_attr_hash_buckets = config.bmp_table_attr_hash_buckets;
  bms->table_per_peer_hash = config.bmp_table_per_peer_hash;
  bms->route_info_modulo = bmp_route_info_modulo;
  bms->bgp_lookup_find_peer = bgp_lookup_find_bmp_peer;
  bms->bgp_lookup_node_match_cmp = bgp_lookup_node_match_cmp_bmp;

  bms->bgp_msg_open_router_id_check = NULL;

  if (!bms->is_thread && !bms->dump_backend_methods && !bms->has_blackhole) {
    bms->skip_rib = TRUE;
  }

  bms->tag = &bmp_logdump_tag;
  bms->tag_map = config.bmp_daemon_tag_map;
  bms->tag_peer = &bmp_logdump_tag_peer;
  bms->bgp_table_info_delete_tag_find = bgp_table_info_delete_tag_find_bmp;
  bms->msglog_label_filter = &config.bmp_daemon_msglog_label_filter;
  bms->bgp_peer_get = bgp_peer_get_bmp;
}

struct bgp_peer *bgp_peer_get_bmp(struct bgp_peer *peer)
{
  struct bmp_peer *bmpp = NULL;

  if (peer && peer->bmp_se) {
    bmpp = peer->bmp_se;
    return &bmpp->self;
  }

  return NULL;
}

/*
 * BGP peers learned via BMP Peer Up messages, stored in libcdada maps; for each
 * BMP peer (router) and address family there are two maps:
 *
 *  - bgp_peers_vX:         (peer IP, Peer Distinguisher) -> struct bgp_peer *
 *                          this map owns the (heap allocated) struct bgp_peer.
 *  - bgp_peers_by_addr_vX: peer IP -> struct bgp_peer *
 *                          secondary index used by the flow-to-peer lookup,
 *                          which has no Peer Distinguisher at hand. If many
 *                          peers share the same IP (ie. L3VPN), it points to
 *                          any one of them.
 *
 * Keys are explicitly serialized (no padding, no unused union bytes) since
 * libcdada compares them bytewise.
 */
typedef struct bmp_peer_addr_key {
  u_int8_t family;
  u_int8_t addr[16];
} __attribute__ ((packed)) bmp_peer_addr_key_t;

typedef struct bmp_peer_key {
  bmp_peer_addr_key_t addr;
  u_int8_t pd[sizeof(rd_t)];
} __attribute__ ((packed)) bmp_peer_key_t;

struct bmp_peers_addr_scan {
  bmp_peer_addr_key_t addr;
  struct bgp_peer *skip;
  struct bgp_peer *found;
};

static int bmp_peer_addr_key_set(bmp_peer_addr_key_t *key, const struct host_addr *addr)
{
  memset(key, 0, sizeof(bmp_peer_addr_key_t));

  if (addr->family == AF_INET) {
    key->family = AF_INET;
    memcpy(key->addr, &addr->address.ipv4, sizeof(struct in_addr));
  }
  else if (addr->family == AF_INET6) {
    key->family = AF_INET6;
    memcpy(key->addr, &addr->address.ipv6, sizeof(struct in6_addr));
  }
  else return ERR;

  return SUCCESS;
}

static int bmp_peer_key_set(bmp_peer_key_t *key, const struct host_addr *addr, const rd_t *pd)
{
  memset(key, 0, sizeof(bmp_peer_key_t));

  if (bmp_peer_addr_key_set(&key->addr, addr) == ERR) return ERR;
  memcpy(key->pd, pd, sizeof(rd_t));

  return SUCCESS;
}

static cdada_map_t *bmp_bgp_peers_map(struct bmp_peer *bmpp, u_int8_t family, int by_addr)
{
  if (family == AF_INET) return (by_addr ? bmpp->bgp_peers_by_addr_v4 : bmpp->bgp_peers_v4);
  else if (family == AF_INET6) return (by_addr ? bmpp->bgp_peers_by_addr_v6 : bmpp->bgp_peers_v6);

  return NULL;
}

static void bmp_bgp_peers_info_delete_cb(const cdada_map_t *map, const void *key, void *val, void *opaque)
{
  struct bgp_peer *peer = val;

  if (peer && bgp_select_misc_db(peer->type)) bgp_peer_info_delete(peer);
}

static void bmp_bgp_peers_free_cb(const cdada_map_t *map, const void *key, void *val, void *opaque)
{
  bgp_peer_free(val);
}

static void bmp_bgp_peers_addr_scan_cb(const cdada_map_t *map, const void *key, void *val, void *opaque)
{
  struct bmp_peers_addr_scan *scan = opaque;
  const bmp_peer_key_t *pkey = key;

  if (!scan->found && val != scan->skip && !memcmp(&pkey->addr, &scan->addr, sizeof(bmp_peer_addr_key_t))) {
    scan->found = val;
  }
}

int bmp_bgp_peers_init(struct bmp_peer *bmpp)
{
  if (!bmpp) return ERR;

  if (!bmpp->bgp_peers_v4) bmpp->bgp_peers_v4 = cdada_map_create(bmp_peer_key_t);
  if (!bmpp->bgp_peers_v6) bmpp->bgp_peers_v6 = cdada_map_create(bmp_peer_key_t);
  if (!bmpp->bgp_peers_by_addr_v4) bmpp->bgp_peers_by_addr_v4 = cdada_map_create(bmp_peer_addr_key_t);
  if (!bmpp->bgp_peers_by_addr_v6) bmpp->bgp_peers_by_addr_v6 = cdada_map_create(bmp_peer_addr_key_t);

  if (!bmpp->bgp_peers_v4 || !bmpp->bgp_peers_v6 ||
      !bmpp->bgp_peers_by_addr_v4 || !bmpp->bgp_peers_by_addr_v6) {
    bmp_bgp_peers_destroy(bmpp);
    return ERR;
  }

  return SUCCESS;
}

void bmp_bgp_peers_destroy(struct bmp_peer *bmpp)
{
  if (!bmpp) return;

  if (bmpp->bgp_peers_v4) cdada_map_traverse(bmpp->bgp_peers_v4, bmp_bgp_peers_info_delete_cb, NULL);
  if (bmpp->bgp_peers_v6) cdada_map_traverse(bmpp->bgp_peers_v6, bmp_bgp_peers_info_delete_cb, NULL);

  if (bmpp->bgp_peers_v4) {
    cdada_map_traverse(bmpp->bgp_peers_v4, bmp_bgp_peers_free_cb, NULL);
    cdada_map_destroy(bmpp->bgp_peers_v4);
    bmpp->bgp_peers_v4 = NULL;
  }

  if (bmpp->bgp_peers_v6) {
    cdada_map_traverse(bmpp->bgp_peers_v6, bmp_bgp_peers_free_cb, NULL);
    cdada_map_destroy(bmpp->bgp_peers_v6);
    bmpp->bgp_peers_v6 = NULL;
  }

  /* secondary indexes do not own the peers */
  if (bmpp->bgp_peers_by_addr_v4) {
    cdada_map_destroy(bmpp->bgp_peers_by_addr_v4);
    bmpp->bgp_peers_by_addr_v4 = NULL;
  }

  if (bmpp->bgp_peers_by_addr_v6) {
    cdada_map_destroy(bmpp->bgp_peers_by_addr_v6);
    bmpp->bgp_peers_by_addr_v6 = NULL;
  }
}

/* Returns the stored peer matching (addr, peer_distinguisher) of the supplied
   one; if none, a copy of the supplied one is stored and returned. NULL on
   failure. */
struct bgp_peer *bmp_bgp_peers_add(struct bmp_peer *bmpp, struct bgp_peer *peer)
{
  cdada_map_t *map, *idx;
  struct bgp_peer *stored = NULL;
  bmp_peer_key_t key;
  void *val = NULL;

  if (!bmpp || !peer) return NULL;

  map = bmp_bgp_peers_map(bmpp, peer->addr.family, FALSE);
  idx = bmp_bgp_peers_map(bmpp, peer->addr.family, TRUE);
  if (!map || !idx) return NULL;

  if (bmp_peer_key_set(&key, &peer->addr, &peer->peer_distinguisher) == ERR) return NULL;

  if (cdada_map_find(map, &key, &val) == CDADA_SUCCESS) return val;

  stored = malloc(sizeof(struct bgp_peer));
  if (!stored) return NULL;
  memcpy(stored, peer, sizeof(struct bgp_peer));

  if (cdada_map_insert(map, &key, stored) != CDADA_SUCCESS) {
    free(stored);
    return NULL;
  }

  if (cdada_map_find(idx, &key.addr, NULL) != CDADA_SUCCESS) {
    if (cdada_map_insert(idx, &key.addr, stored) != CDADA_SUCCESS) {
      cdada_map_erase(map, &key);
      free(stored);
      return NULL;
    }
  }

  return stored;
}

struct bgp_peer *bmp_bgp_peers_find(struct bmp_peer *bmpp, struct host_addr *addr, rd_t *pd)
{
  cdada_map_t *map;
  bmp_peer_key_t key;
  void *val = NULL;

  if (!bmpp || !addr || !pd) return NULL;

  map = bmp_bgp_peers_map(bmpp, addr->family, FALSE);
  if (!map || bmp_peer_key_set(&key, addr, pd) == ERR) return NULL;

  if (cdada_map_find(map, &key, &val) != CDADA_SUCCESS) return NULL;

  return val;
}

struct bgp_peer *bmp_bgp_peers_find_by_addr(struct bmp_peer *bmpp, struct host_addr *addr)
{
  cdada_map_t *idx;
  bmp_peer_addr_key_t key;
  void *val = NULL;

  if (!bmpp || !addr) return NULL;

  idx = bmp_bgp_peers_map(bmpp, addr->family, TRUE);
  if (!idx || bmp_peer_addr_key_set(&key, addr) == ERR) return NULL;

  if (cdada_map_find(idx, &key, &val) != CDADA_SUCCESS) return NULL;

  return val;
}

/* Removes the peer from the maps and frees it; the caller is expected to have
   cleaned up its route info (bgp_peer_info_delete()) already. */
void bmp_bgp_peers_del(struct bmp_peer *bmpp, struct bgp_peer *peer)
{
  cdada_map_t *map, *idx;
  bmp_peer_key_t key;
  void *val = NULL;

  if (!bmpp || !peer) return;

  map = bmp_bgp_peers_map(bmpp, peer->addr.family, FALSE);
  idx = bmp_bgp_peers_map(bmpp, peer->addr.family, TRUE);
  if (!map || !idx) return;

  if (bmp_peer_key_set(&key, &peer->addr, &peer->peer_distinguisher) == ERR) return;

  cdada_map_erase(map, &key);

  if (cdada_map_find(idx, &key.addr, &val) == CDADA_SUCCESS && val == peer) {
    struct bmp_peers_addr_scan scan;

    cdada_map_erase(idx, &key.addr);

    /* re-point the secondary index to another peer with the same IP, if any */
    memset(&scan, 0, sizeof(scan));
    memcpy(&scan.addr, &key.addr, sizeof(bmp_peer_addr_key_t));
    scan.skip = peer;
    cdada_map_traverse(map, bmp_bgp_peers_addr_scan_cb, &scan);

    if (scan.found) cdada_map_insert(idx, &key.addr, scan.found);
  }

  bgp_peer_free(peer);
}

struct bgp_peer *bmp_sync_loc_rem_peers(struct bgp_peer *bgp_peer_loc, struct bgp_peer *bgp_peer_rem, int is_loc_rib)
{
  if (!bgp_peer_loc || !bgp_peer_rem) return NULL;

  if (!bgp_peer_loc->cap_4as.is_used || !bgp_peer_rem->cap_4as.is_used) bgp_peer_rem->cap_4as.is_used = FALSE;

  /* ADD-PATH (RFC 7911) is negotiated per direction. In a BMP Peer Up
     the Sent OPEN is the monitored (local) router's, the Received OPEN
     is the remote peer's. Path Identifiers are present in:
     - routes remote -> local (Adj-RIB-In) if remote can Send and local
       can Receive;
     - routes local -> remote (Adj-RIB-Out) if local can Send and remote
       can Receive.
     For Loc-RIB (RFC 9069) both OPENs are fabricated copies of each other
     and the capability being present means Path Identifiers are in use.
     The result is stored in bgp_peer_rem as BMP_ADD_PATH_IN / _OUT flags */
  {
    afi_t afi, afi_max;
    safi_t safi, safi_max;
    u_int8_t loc, rem, dir;

    afi_max = MAX(bgp_peer_loc->cap_add_paths.afi_max, bgp_peer_rem->cap_add_paths.afi_max);
    safi_max = MAX(bgp_peer_loc->cap_add_paths.safi_max, bgp_peer_rem->cap_add_paths.safi_max);

    for (afi = 0; afi <= afi_max && afi < AFI_MAX; afi++) {
      for (safi = 0; safi <= safi_max && safi < SAFI_MAX; safi++) {
	loc = bgp_peer_loc->cap_add_paths.cap[afi][safi];
	rem = bgp_peer_rem->cap_add_paths.cap[afi][safi];
	dir = 0;

	if (is_loc_rib) {
	  if (loc || rem) dir |= BMP_ADD_PATH_IN;
	}
	else {
	  if ((rem & BGP_ADD_PATH_SEND) && (loc & BGP_ADD_PATH_RECEIVE)) dir |= BMP_ADD_PATH_IN;
	  if ((loc & BGP_ADD_PATH_SEND) && (rem & BGP_ADD_PATH_RECEIVE)) dir |= BMP_ADD_PATH_OUT;
	}

	bgp_peer_loc->cap_add_paths.cap[afi][safi] = dir;
	bgp_peer_rem->cap_add_paths.cap[afi][safi] = dir;
      }
    }

    bgp_peer_rem->cap_add_paths.afi_max = afi_max;
    bgp_peer_rem->cap_add_paths.safi_max = safi_max;
  }

  bgp_peer_rem->type = FUNC_TYPE_BMP;
  memcpy(&bgp_peer_rem->id, &bgp_peer_rem->addr, sizeof(struct host_addr));

  return bgp_peer_rem;
}

int bmp_peer_init(struct bmp_peer *bmpp, int type)
{
  int ret;

  if (!bmpp) return ERR;

  ret = bgp_peer_init(&bmpp->self, type, BGP_BUFFER_SIZE);
  log_notification_init(&bmpp->missing_peer_up);

  if (!ret && bmp_bgp_peers_init(bmpp) == ERR) ret = ERR;

  return ret;
}

void bmp_peer_close(struct bmp_peer *bmpp, int type)
{
  struct bgp_misc_structs *bms;
  struct bgp_peer *peer;

  if (!bmpp) return;

  peer = &bmpp->self;
  bms = bgp_select_misc_db(peer->type);

  if (!bms) return;

  bmp_bgp_peers_destroy(bmpp);

  if (bms->dump_file || bms->dump_amqp_routing_key || bms->dump_kafka_topic) {
    bmp_dump_close_peer(peer);
  }

  bgp_peer_close(peer, type, FALSE, FALSE, FALSE, FALSE, NULL);
}

void bgp_msg_data_set_data_bmp(struct bmp_chars *bmed_bmp, struct bmp_data *bdata)
{
  memcpy(bmed_bmp, &bdata->chars, sizeof(struct bmp_chars));
}

/* BMP: ADD-PATH may be negotiated in one direction only */
int bgp_extra_data_add_paths_on_wire_bmp(struct bgp_msg_extra_data *bmed, u_int8_t cap)
{
  const struct bmp_chars *bmed_bmp;

  if (!bmed || bmed->id != BGP_MSG_EXTRA_DATA_BMP || !bmed->data) return FALSE;

  bmed_bmp = (const struct bmp_chars *) bmed->data;

  return (cap & (bmed_bmp->is_out ? BMP_ADD_PATH_OUT : BMP_ADD_PATH_IN)) ? TRUE : FALSE;
}

/// RETURNS for a and b
///   FALSE if .data is identical
///   TRUE if .data is different
///   ERR if they should not be compared
///
int bgp_extra_data_cmp_bmp(struct bgp_msg_extra_data *a, struct bgp_msg_extra_data *b)
{
  if (a->id != b->id || a->len != b->len || a->id != BGP_MSG_EXTRA_DATA_BMP) {
    return ERR;
  }

  const struct bmp_chars *bca = a->data;
  const struct bmp_chars *bcb = b->data;

  const bool same = bca->peer_type == bcb->peer_type &&
    bca->is_post == bcb->is_post &&
    bca->is_filtered == bcb->is_filtered &&
    bca->is_out == bcb->is_out &&
    bca->is_loc == bcb->is_loc &&
    !memcmp(&bca->pd, &bcb->pd, sizeof(bca->pd));

  return !same;
}

int bgp_extra_data_process_bmp(struct bgp_msg_extra_data *bmed, struct bgp_info *ri, int idx, int nlri_type)
{
  struct bmp_chars *bmed_bmp_src = NULL, *bmed_bmp_dst = NULL;
  int ret = BGP_MSG_EXTRA_DATA_NONE;

  if (bmed && ri && bmed->id == BGP_MSG_EXTRA_DATA_BMP) {
    if (ri->bmed.data && (ri->bmed.len != bmed->len)) {
      free(ri->bmed.data);
      ri->bmed.data = NULL;
    }

    if (!ri->bmed.data) ri->bmed.data = malloc(bmed->len);

    if (ri->bmed.data) {
      memcpy(ri->bmed.data, bmed->data, bmed->len);
      ri->bmed.len = bmed->len; 
      ri->bmed.id = bmed->id;

      bmed_bmp_src = (struct bmp_chars *) bmed->data;
      bmed_bmp_dst = (struct bmp_chars *) ri->bmed.data;

      if (bmed_bmp_src->tlvs) {
	bmed_bmp_dst->tlvs = bmp_tlv_list_copy_v2(bmed_bmp_src->tlvs);

	/* post process copied TLV list */
	{
	  struct bmp_log_tlv *tlv = NULL;
	  int idx_2, rc, size;

	  size = cdada_list_size(bmed_bmp_dst->tlvs);
	  for (idx_2 = 0; idx_2 < size; idx_2++) {
	    rc = cdada_list_get(bmed_bmp_dst->tlvs, idx_2, &tlv);

	    if (rc != CDADA_SUCCESS || !tlv) {
	      continue;
	    }

	    /* Remove from the copy of the list of TLVs those that
	       do not apply to the currently processed NLRI */
	    if (!bmp_tlv_lookup_nlri(tlv->index, (u_int16_t) idx, bmed_bmp_src->groups)) {
	      if (tlv->val) {
		free(tlv->val);
	      }
	      free(tlv);

	      /* Delete element, read new size, rewind index (as
		 it will be incremented shortly there-after */
	      cdada_list_erase(bmed_bmp_dst->tlvs, idx_2);
	      size--; idx_2--;
	    }
	    else {
	      Log(LOG_DEBUG, "DEBUG ( %s/%s ): bmp_tlv_lookup_nlri(): tlv_idx=%d nlri_idx=%d\n",
		  config.name, bmp_misc_db->log_str, tlv->index, idx);
	    }
	  }
	}
      }

      ret = BGP_MSG_EXTRA_DATA_BMP;
    }
  }

  return ret;
}

void bgp_extra_data_free_bmp(struct bgp_msg_extra_data *bmed)
{
  struct bmp_chars *bmed_bmp;

  if (bmed && bmed->id == BGP_MSG_EXTRA_DATA_BMP) {
    if (bmed->data) {
      bmed_bmp = (struct bmp_chars *) bmed->data;

      if (bmed_bmp->tlvs) {
	bmp_tlv_list_destroy_v2(bmed_bmp->tlvs);
      }

      free(bmed->data);
    }

    memset(bmed, 0, sizeof(struct bgp_msg_extra_data));
  }
}

void bgp_extra_data_print_bmp(struct bgp_msg_extra_data *bmed, int output, void *void_obj)
{
  struct bmp_chars *bmed_bmp;

  if (!bmed || !void_obj || bmed->id != BGP_MSG_EXTRA_DATA_BMP) return;

  bmed_bmp = bmed->data;

  if (output == PRINT_OUTPUT_JSON) {
#ifdef WITH_JANSSON
    json_t *obj = void_obj;
    char *bmp_rib_type = NULL;

    char id_buf[INET6_ADDRSTRLEN] = { 0 }, *bgp_id_str = id_buf;

    bmp_rib_type = bmp_rib_type_print(bmed_bmp->rib_type);
    json_object_set_new_nocheck(obj, "bmp_rib_type", json_string(bmp_rib_type));
    if (bmp_rib_type) free(bmp_rib_type);

    json_object_set_new_nocheck(obj, "is_filtered", json_integer((json_int_t)bmed_bmp->is_filtered));

    if (!bmed_bmp->is_loc && !bmed_bmp->is_out) {
      json_object_set_new_nocheck(obj, "is_post", json_integer((json_int_t)bmed_bmp->is_post));
      json_object_set_new_nocheck(obj, "is_in", json_integer(1));
    }
    else if (bmed_bmp->is_loc) {
      json_object_set_new_nocheck(obj, "is_loc", json_integer((json_int_t)bmed_bmp->is_loc));
    }
    else if (bmed_bmp->is_out) {
      json_object_set_new_nocheck(obj, "is_post", json_integer((json_int_t)bmed_bmp->is_post));
      json_object_set_new_nocheck(obj, "is_out", json_integer((json_int_t)bmed_bmp->is_out));
    }

    if (!inet_ntop(AF_INET, &bmed_bmp->bgp_id, id_buf, INET6_ADDRSTRLEN)) {
      bgp_id_str = "0.0.0.0";
    }
    json_object_set_new_nocheck(obj, "bgp_id", json_string(bgp_id_str));

    const char* pd_target = config.bmp_daemon_set_pd ? "pd" : "rd";
    const char* pd_origin_target = config.bmp_daemon_set_pd ? "pd_origin" : "rd_origin";

    if (!is_empty_256b(&bmed_bmp->pd, sizeof(bmed_bmp->pd))) {
      char pd_str[SHORTSHORTBUFLEN];

      bgp_rd2str(pd_str, &bmed_bmp->pd);
      json_object_set_new_nocheck(obj, pd_target, json_string(pd_str));
      json_object_set_new_nocheck(obj, pd_origin_target, json_string(bgp_rd_origin_print(bmed_bmp->pd.type)));
    }

#endif
  }
  else if ((output == PRINT_OUTPUT_AVRO_BIN) ||
	   (output == PRINT_OUTPUT_AVRO_JSON)) {
#ifdef WITH_AVRO
    avro_value_t *obj = (avro_value_t *) void_obj, p_avro_field, p_avro_branch;
    char *bmp_rib_type = NULL;
    char id_buf[INET6_ADDRSTRLEN] = { 0 }, *bgp_id_str = id_buf;

    bmp_rib_type = bmp_rib_type_print(bmed_bmp->rib_type);
    pm_avro_check(avro_value_get_by_name(obj, "bmp_rib_type", &p_avro_field, NULL));
    pm_avro_check(avro_value_set_string(&p_avro_field, bmp_rib_type));
    if (bmp_rib_type) free(bmp_rib_type);

    pm_avro_check(avro_value_get_by_name(obj, "is_filtered", &p_avro_field, NULL));
    pm_avro_check(avro_value_set_int(&p_avro_field, bmed_bmp->is_filtered));

    if (!inet_ntop(AF_INET, &bmed_bmp->bgp_id, bgp_id_str, INET6_ADDRSTRLEN)) {
      bgp_id_str = "0.0.0.0";
    }

    pm_avro_check(avro_value_get_by_name(obj, "bgp_id", &p_avro_field, NULL));
    pm_avro_check(avro_value_set_string(&p_avro_field, bgp_id_str));

    if (!bmed_bmp->is_loc && !bmed_bmp->is_out) {
      pm_avro_check(avro_value_get_by_name(obj, "is_in", &p_avro_field, NULL));
      pm_avro_check(avro_value_set_branch(&p_avro_field, TRUE, &p_avro_branch));
      pm_avro_check(avro_value_set_int(&p_avro_branch, 1));

      pm_avro_check(avro_value_get_by_name(obj, "is_post", &p_avro_field, NULL));
      pm_avro_check(avro_value_set_branch(&p_avro_field, TRUE, &p_avro_branch));
      pm_avro_check(avro_value_set_int(&p_avro_branch, bmed_bmp->is_post));

      pm_avro_check(avro_value_get_by_name(obj, "is_loc", &p_avro_field, NULL));
      pm_avro_check(avro_value_set_branch(&p_avro_field, FALSE, &p_avro_branch));

      pm_avro_check(avro_value_get_by_name(obj, "is_out", &p_avro_field, NULL));
      pm_avro_check(avro_value_set_branch(&p_avro_field, FALSE, &p_avro_branch));
    }
    else if (bmed_bmp->is_loc) {
      pm_avro_check(avro_value_get_by_name(obj, "is_in", &p_avro_field, NULL));
      pm_avro_check(avro_value_set_branch(&p_avro_field, FALSE, &p_avro_branch));

      pm_avro_check(avro_value_get_by_name(obj, "is_loc", &p_avro_field, NULL));
      pm_avro_check(avro_value_set_branch(&p_avro_field, TRUE, &p_avro_branch));
      pm_avro_check(avro_value_set_int(&p_avro_branch, bmed_bmp->is_loc));

      pm_avro_check(avro_value_get_by_name(obj, "is_post", &p_avro_field, NULL));
      pm_avro_check(avro_value_set_branch(&p_avro_field, FALSE, &p_avro_branch));

      pm_avro_check(avro_value_get_by_name(obj, "is_out", &p_avro_field, NULL));
      pm_avro_check(avro_value_set_branch(&p_avro_field, FALSE, &p_avro_branch));
    }
    else if (bmed_bmp->is_out) {
      pm_avro_check(avro_value_get_by_name(obj, "is_in", &p_avro_field, NULL));
      pm_avro_check(avro_value_set_branch(&p_avro_field, FALSE, &p_avro_branch));

      pm_avro_check(avro_value_get_by_name(obj, "is_loc", &p_avro_field, NULL));
      pm_avro_check(avro_value_set_branch(&p_avro_field, FALSE, &p_avro_branch));

      pm_avro_check(avro_value_get_by_name(obj, "is_post", &p_avro_field, NULL));
      pm_avro_check(avro_value_set_branch(&p_avro_field, TRUE, &p_avro_branch));
      pm_avro_check(avro_value_set_int(&p_avro_branch, bmed_bmp->is_post));

      pm_avro_check(avro_value_get_by_name(obj, "is_out", &p_avro_field, NULL));
      pm_avro_check(avro_value_set_branch(&p_avro_field, TRUE, &p_avro_branch));
      pm_avro_check(avro_value_set_int(&p_avro_branch, bmed_bmp->is_out));
    }

    const char* pd_target = config.bmp_daemon_set_pd ? "pd" : "rd";
    const char* pd_origin_target = config.bmp_daemon_set_pd ? "pd_origin" : "rd_origin";

    if (!is_empty_256b(&bmed_bmp->pd, sizeof(bmed_bmp->pd))) {
      char rd_str[SHORTSHORTBUFLEN];

      bgp_rd2str(rd_str, &bmed_bmp->pd);
      pm_avro_check(avro_value_get_by_name(obj, pd_target, &p_avro_field, NULL));
      pm_avro_check(avro_value_set_branch(&p_avro_field, TRUE, &p_avro_branch));
      pm_avro_check(avro_value_set_string(&p_avro_branch, rd_str));

      pm_avro_check(avro_value_get_by_name(obj, pd_origin_target, &p_avro_field, NULL));
      pm_avro_check(avro_value_set_branch(&p_avro_field, TRUE, &p_avro_branch));
      pm_avro_check(avro_value_set_string(&p_avro_branch, bgp_rd_origin_print(bmed_bmp->pd.type)));
    }
    else {
      pm_avro_check(avro_value_get_by_name(obj, pd_target, &p_avro_field, NULL));
      pm_avro_check(avro_value_set_branch(&p_avro_field, FALSE, &p_avro_branch));

      pm_avro_check(avro_value_get_by_name(obj, pd_origin_target, &p_avro_field, NULL));
      pm_avro_check(avro_value_set_branch(&p_avro_field, FALSE, &p_avro_branch));
    }
#endif
  }

  if (bmed_bmp->tlvs) {
    bmp_log_msg_route_monitor_tlv(bmed_bmp->tlvs, output, void_obj);
  }
}

char *bmp_term_reason_print(u_int16_t in)
{
  char *out = NULL;
  int value_len;

  if (in <= BMP_TERM_REASON_MAX) {
    value_len = strlen(bmp_term_reason_types[in]);
    out = malloc(value_len + 1 /* null */);
    sprintf(out, "%s", bmp_term_reason_types[in]);
  }
  else {
    out = malloc(5 /* value len */ + 1 /* null */);
    sprintf(out, "%u", in);
  }

  return out;
}

void bmp_rib_type_set(struct bmp_chars *chars)
{
  if (chars->is_loc) {
    chars->rib_type = BMP_RIB_LOC_RIB; 
  }
  else if (chars->is_out) {
    if (chars->is_post) {
      chars->rib_type = BMP_RIB_ADJ_RIB_OUT_POST;
    }
    else {
      chars->rib_type = BMP_RIB_ADJ_RIB_OUT_PRE;
    }
  }
  else {
    if (chars->is_post) {
      chars->rib_type = BMP_RIB_ADJ_RIB_IN_POST;
    }
    else {
      chars->rib_type = BMP_RIB_ADJ_RIB_IN_PRE;
    }
  }
}

char *bmp_rib_type_print(u_int8_t in)
{
  char *out = NULL;
  int value_len;

  if (in <= BMP_RIB_MAX) {
    value_len = strlen(bmp_rib_types[in]);
    out = malloc(value_len + 1 /* null */);
    sprintf(out, "%s", bmp_rib_types[in]);
  }
  else {
    out = malloc(3 /* value len */ + 1 /* null */);
    sprintf(out, "%u", in);
  }

  return out;
}

void encode_tstamp_arrival(char *buf, int buflen, struct timeval *tv, int usec)
{
  char *tstamp_arrival;
  int tstamp_len;

  tstamp_len = strlen(buf);

  tstamp_arrival = (buf + tstamp_len);
  (*tstamp_arrival) = '\0';
  tstamp_arrival++;

  compose_timestamp(tstamp_arrival, (buflen - tstamp_len), tv, usec,
                    config.timestamps_since_epoch, config.timestamps_rfc9557,
                    config.timestamps_utc);
}

char *decode_tstamp_arrival(char *buf)
{
  int tstamp_len;

  tstamp_len = strlen(buf);

  return &buf[tstamp_len + 1];
}

void bgp_table_info_delete_tag_find_bmp(struct bgp_peer *peer)
{
  struct bgp_misc_structs *bms = bgp_select_misc_db(peer->type);
  struct bmp_peer *bmpp = NULL;
  struct bgp_peer *bgpp = NULL;

  if (peer && peer->bmp_se) bmpp = peer->bmp_se;
  if (bmpp) bgpp = &bmpp->self;

  bgp_tag_init_find(bgpp ? bgpp : peer, (struct sockaddr *) bms->tag_peer, NULL, bms->tag, TRUE);
  bgp_tag_find((struct id_table *)bms->tag->tag_table, bms->tag, &bms->tag->tag, NULL);
}
