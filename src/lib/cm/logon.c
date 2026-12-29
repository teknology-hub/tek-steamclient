//===-- logon.c - Steam CM client logon implementation --------------------===//
//
// Copyright (c) 2026 Nuclearist <nuclearist@teknology-hub.com>
// Part of tek-steamclient, under the GNU General Public License v3.0 or later
// See https://github.com/teknology-hub/tek-steamclient/blob/main/COPYING for
//    license information.
// SPDX-License-Identifier: GPL-3.0-or-later
//
//===----------------------------------------------------------------------===//
///
/// @file
/// Implementation of CM client functions for logon request and its handling.
///
//===----------------------------------------------------------------------===//
#include "cm.h"

#include "common/mkres.h"
#include "ctx.h" // IWYU pragma: keep
#include "tek-steamclient/base.h"
#include "tek-steamclient/cm.h"
#include "tek-steamclient/res.h"

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <time.h>
#include <uv.h>

//===-- Private functions -------------------------------------------------===//

/// Close callback for logon response await entry's libuv timer handle.
[[gnu::nonnull(1)]]
static void tscp_cm_close_logon(uv_handle_t *_Nonnull timer) {
  tsci_cm_await_ent *const await = uv_handle_get_data(timer);
  auto const client = await->client;
  free(await);
  if (!--client->uv_ref_count) {
    tsci_cm_release(client);
  }
}

/// Timer callback for logon response await entry's libuv timer handle.
[[gnu::nonnull(1)]]
static void tscp_cm_timeout_logon(uv_timer_t *_Nonnull timer) {
  tsci_cm_await_ent *const await =
      uv_handle_get_data((const uv_handle_t *)timer);
  auto const client = await->client;
  atomic_store_explicit(&client->logon_await, nullptr, memory_order_relaxed);
  auto const req = await->req;
  req->result = tsc_mkres_status(TSC_STATUS_cm_timeout);
  req->cb(client, req, client->user_data);
  uv_close((uv_handle_t *)timer, tscp_cm_close_logon);
}

/// Timer callback for heartbeat libuv timer handle.
[[gnu::nonnull(1)]]
static void tscp_cm_heartbeat(uv_timer_t *_Nonnull timer) {
  tsc_cm_client *const client = uv_handle_get_data((const uv_handle_t *)timer);
  auto const ent = tsci_cm_enc_heartbeat(client, &(tsc_status){});
  if (ent) {
    tsci_cm_submit_pending(client, ent, nullptr);
  }
}

//===-- Internal functions ------------------------------------------------===//

void tsci_cm_logged_on(tsc_cm_client *client, const tsci_cm_res_hdr *hdr,
                       const void *payload, size_t payload_size) {
  auto const await = atomic_exchange_explicit(&client->logon_await, nullptr,
                                              memory_order_relaxed);
  if (!await) {
    // This message is not expected at the moment
    return;
  }
  auto const req = await->req;
  // Cancel the timeout
  switch (await->state) {
  case TSCI_CM_TIMER_STATE_inactive:
    free(await);
    break;
  case TSCI_CM_TIMER_STATE_closing:
    break;
  case TSCI_CM_TIMER_STATE_active:
    await->state = TSCI_CM_TIMER_STATE_active;
    uv_close((uv_handle_t *)&await->timer, tscp_cm_close_logon);
    break;
  }
  tsci_cm_res_logon res;
  auto const dec_res = tsci_cm_dec_logon(payload, payload_size, &res);
  if (dec_res != TSC_STATUS_ok) {
    req->result = tsc_mkres_status(dec_res);
    req->cb(client, req, client->user_data);
    return;
  }
  if (res.result == TSC_CM_ERESULT_ok) {
    client->steam_id = hdr->steam_id;
    client->session_id = hdr->session_id;
    atomic_store_explicit(&client->state, TSCI_CM_STATE_logged_on,
                          memory_order_release);
    // Setup heartbeat timer
    if (!client->heartbeat_timer) {
      client->heartbeat_timer = malloc(sizeof *client->heartbeat_timer);
      if (client->heartbeat_timer) {
        if (uv_timer_init(client->lib->loop, client->heartbeat_timer) == 0) {
          ++client->uv_ref_count;
          uv_handle_set_data((uv_handle_t *)client->heartbeat_timer, client);
          uv_timer_start(client->heartbeat_timer, tscp_cm_heartbeat,
                         res.heartbeat_interval * 1000,
                         res.heartbeat_interval * 1000);
        } else {
          free(client->heartbeat_timer);
          client->heartbeat_timer = nullptr;
        }
      }
    }
    ((tsc_cm_req_logon *)req)->cell_id = res.cell_id;
    req->result = tsc_mkres_ok();
  } else {
    req->result =
        (tsc_res){.cm = {.type = TSC_RES_TYPE_cm, .eresult = hdr->result}};
  }
  req->cb(client, req, client->user_data);
}

void tsci_cm_req_logon(tsc_cm_client *client, tsc_cm_req_logon *req) {
  auto const cur_state =
      atomic_load_explicit(&client->state, memory_order_relaxed);
  if (cur_state == TSCI_CM_STATE_logged_on) {
    req->base.result = tsc_mkres_status(TSC_STATUS_cm_alr_logged_on);
    req->base.cb(client, &req->base, client->user_data);
    return;
  }
  if (cur_state < TSCI_CM_STATE_connected) {
    req->base.result = tsc_mkres_status(TSC_STATUS_cm_not_connected);
    req->base.cb(client, &req->base, client->user_data);
    return;
  }
  uint64_t steam_id = 0x1A0000000000000;
  if (req->token) {
    // Check if the token is valid
    tsc_cm_auth_token_info info;
    if (!tsc_cm_parse_auth_token(req->token, &info)) {
      req->base.result = tsc_mkres_status(TSC_STATUS_cm_token_invalid);
      req->base.cb(client, &req->base, client->user_data);
      return;
    }
    if (info.expires < time(nullptr)) {
      req->base.result = tsc_mkres_status(TSC_STATUS_cm_token_expired);
      req->base.cb(client, &req->base, client->user_data);
      return;
    }
    steam_id = info.steam_id;
  }
  tsci_cm_await_ent *const await = malloc(sizeof *await);
  if (!await) {
    req->base.result = tsc_mkres_status(TSC_STATUS_mem_alloc);
    req->base.cb(client, &req->base, client->user_data);
    return;
  }
  await->client = client;
  await->req = &req->base;
  await->state = TSCI_CM_TIMER_STATE_inactive;
  if (!atomic_compare_exchange_strong_explicit(
          &client->logon_await, &(tsci_cm_await_ent *){}, await,
          memory_order_release, memory_order_relaxed)) {
    free(await);
    req->base.result = tsc_mkres_status(TSC_STATUS_cm_another_logon);
    req->base.cb(client, &req->base, client->user_data);
    return;
  }
  tsc_status errc;
  auto const ent = tsci_cm_enc_logon(steam_id, req->cell_id,
                                     client->lib->os_type, req->token, &errc);
  if (!ent) {
    atomic_store_explicit(&client->logon_await, nullptr, memory_order_relaxed);
    free(await);
    req->base.result = tsc_mkres_status(errc);
    req->base.cb(client, &req->base, client->user_data);
    return;
  }
  ent->timer = &await->timer;
  ent->timer_state = &await->state;
  ent->timer_cb = tscp_cm_timeout_logon;
  ent->timeout = req->base.timeout_ms;
  ent->timer_data = await;
  tsci_cm_submit_pending(client, ent, nullptr);
}
