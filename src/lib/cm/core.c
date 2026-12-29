//===-- core.c - Steam CM client core implementation ----------------------===//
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
/// Implementation of CM client core functions and callbacks.
///
//===----------------------------------------------------------------------===//
#include "cm.h"

#include "common/mkres.h"
#include "ctx.h"
#include "tek-steamclient/base.h"
#include "tek-steamclient/cm.h"
#include "tek-steamclient/res.h"
#include "ws_close_code.h"
#include "zlib_api.h"

#include <curl/curl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <uv.h>

//===-- Private functions -------------------------------------------------===//

/// curl write data callback for CM server list HTTP downloads.
[[gnu::nonnull(1, 4), gnu::access(read_only, 1, 3), gnu::access(read_write, 4)]]
static size_t tscp_cm_http_write(char *_Nonnull ptr, size_t, size_t size,
                                 void *_Nonnull userdata) {
  auto const dw = (tsci_cm_http_dw *)userdata;
  if (!dw->buf) {
    curl_off_t content_len;
    if (curl_easy_getinfo(dw->curl, CURLINFO_CONTENT_LENGTH_DOWNLOAD_T,
                          &content_len) == CURLE_OK &&
        content_len > 0) {
      dw->buf = malloc(content_len);
      if (dw->buf) {
        dw->buf_size = content_len;
      }
    }
  }
  if (dw->offset + size > dw->buf_size) {
    auto const new_size = dw->buf_size + size * 16;
    auto const new_buf = realloc(dw->buf, new_size);
    if (!new_buf) {
      return CURL_WRITEFUNC_ERROR;
    }
    dw->buf = new_buf;
    dw->buf_size = new_size;
  }
  memcpy(dw->buf + dw->offset, ptr, size);
  dw->offset += size;
  return size;
}

/// Close callback for heartbeat libuv timer handle.
[[gnu::nonnull(1)]]
static void tscp_cm_heartbeat_close_cb(uv_handle_t *_Nonnull handle) {
  tsc_cm_client *const client = uv_handle_get_data(handle);
  free(handle);
  if (!--client->uv_ref_count) {
    tsci_cm_release(client);
  }
}

/// Close callback for job response await entry's libuv timer handle.
[[gnu::nonnull(1)]]
static void tscp_cm_job_close_cb(uv_handle_t *_Nonnull handle) {
  tsci_cm_job_await_ent *const job = uv_handle_get_data(handle);
  auto const client = job->client;
  free(job);
  if (!--client->uv_ref_count) {
    tsci_cm_release(client);
  }
}

/// Close callback for WebSocket connection libuv poll handles.
[[gnu::nonnull(1)]]
static void tscp_ws_poll_close_cb(uv_handle_t *_Nonnull handle) {
  tsc_cm_client *const client = uv_handle_get_data(handle);
  auto const ent = (tsci_poll_ent *)handle;
  free(ent);
  auto const lib = client->lib;
  curl_multi_remove_handle(lib->curlm, client->curl);
  if (!--client->uv_ref_count) {
    tsci_cm_release(client);
  }
  if (atomic_fetch_sub_explicit(&lib->ref_count, 1, memory_order_relaxed) ==
      3) {
    atomic_store_explicit(&lib->state, TSCI_LOOP_STATE_stopped,
                          memory_order_relaxed);
    uv_async_send(&lib->loop_async);
  }
}

//===-- Internal functions ------------------------------------------------===//

//===--- CM client internal API functions ---------------------------------===//

void tsci_cm_client_destroy(tsc_cm_client *client) {
  auto const lib = client->lib;
  pthread_mutex_lock(&lib->queue_mtx);
  for (tsci_ctx_req *req = lib->req_queue, *prev_req = nullptr, *next; req;
       req = next) {
    next = req->next;
    if (req->client == client) {
      free(req);
      if (prev_req) {
        prev_req->next = next;
      }
    } else {
      prev_req = req;
    }
  }
  pthread_mutex_unlock(&lib->queue_mtx);
  tsci_z_inflateEnd(&client->zstream);
  pthread_mutex_destroy(&client->pending_mtx);
  curl_easy_cleanup(client->curl);
  curl_url_cleanup(client->curlu);
  free(client);
}

void tsci_cm_connected(tsc_cm_client *client) {
  ++client->uv_ref_count;
  atomic_store_explicit(&client->state, TSCI_CM_STATE_connected,
                        memory_order_relaxed);
  auto const req = client->conn_req;
  req->base.result = tsc_mkres_ok();
  req->base.cb(client, &req->base, client->user_data);
  // Send hello message
  tsc_status errc;
  auto const ent = tsci_cm_enc_hello(&errc);
  if (!ent) {
    client->disconn_reason = tsc_mkres_status(errc);
    tsc_cm_disconnect(client);
    return;
  }
  client->disconn_reason = tsc_mkres_ok();
  tsci_cm_submit_pending(client, ent, nullptr);
}

// cm disconnected free recv_buf
void tsci_cm_disconnected(tsc_cm_client *client, tsci_ws_close_code code) {
  atomic_store_explicit(&client->state, TSCI_CM_STATE_disconnected,
                        memory_order_relaxed);
  curl_socket_t sock;
  curl_easy_getinfo(client->curl, CURLINFO_ACTIVESOCKET, &sock);
  tsci_poll_ent *prev_ent;
  auto const poll = tsci_find_poll(client->lib, sock, &prev_ent);
  if (poll) {
    if (prev_ent) {
      prev_ent->next = poll->next;
    } else {
      client->lib->poll_ents = poll->next;
    }
    uv_close((uv_handle_t *)&poll->poll, tscp_ws_poll_close_cb);
  }
  pthread_mutex_lock(&client->pending_mtx);
  while (client->pending) {
    auto const next = client->pending->next;
    free(client->pending);
    client->pending = next;
  }
  while (client->jobs) {
    auto const job = client->jobs;
    client->jobs = job->next;
    job->timeout(job);
    switch (job->timer_state) {
    case TSCI_CM_TIMER_STATE_inactive:
      free(job);
      break;
    case TSCI_CM_TIMER_STATE_closing:
      break;
    case TSCI_CM_TIMER_STATE_active:
      job->timer_state = TSCI_CM_TIMER_STATE_closing;
      uv_close((uv_handle_t *)&job->timer, tscp_cm_job_close_cb);
      break;
    }
  }
  pthread_mutex_unlock(&client->pending_mtx);
  if (client->heartbeat_timer) {
    uv_close((uv_handle_t *)client->heartbeat_timer,
             tscp_cm_heartbeat_close_cb);
    client->heartbeat_timer = nullptr;
  }
  auto const await = atomic_exchange_explicit(&client->logon_await, nullptr,
                                              memory_order_relaxed);
  if (await) {
    auto const req = await->req;
    req->result = tsc_mkres_status(TSC_STATUS_cm_timeout);
    req->cb(client, req, client->user_data);
    switch (await->state) {
    case TSCI_CM_TIMER_STATE_inactive:
      free(await);
      break;
    case TSCI_CM_TIMER_STATE_closing:
      break;
    case TSCI_CM_TIMER_STATE_active:
      await->state = TSCI_CM_TIMER_STATE_closing;
      uv_close((uv_handle_t *)&await->timer, tsci_cm_uv_close_cb);
      break;
    }
  }
  client->steam_id = 0;
  client->session_id = 0;
  auto const ctx = atomic_exchange_explicit(&client->auth_ctx, nullptr,
                                            memory_order_relaxed);
  if (ctx) {
    if (ctx->request_id) {
      free(ctx->request_id);
    }
    switch (ctx->await.state) {
    case TSCI_CM_TIMER_STATE_inactive:
      free(ctx);
      break;
    case TSCI_CM_TIMER_STATE_closing:
      break;
    case TSCI_CM_TIMER_STATE_active:
      ctx->await.state = TSCI_CM_TIMER_STATE_closing;
      uv_close((uv_handle_t *)&ctx->await.timer, tsci_cm_auth_close_cb);
      break;
    }
  }
  client->send_off = 0;
  if (client->recv_buf) {
    free(client->recv_buf);
    client->recv_buf = nullptr;
    client->recv_buf_size = 0;
    client->recv_off = 0;
  }
  auto const cb = client->ev_cbs[TSC_CM_EV_TYPE_disconnect];
  if (!cb) {
    return;
  }
  tsc_cm_ev_disconnect ev;
  if (!tsc_res_ok(&client->disconn_reason)) {
    ev.reason = client->disconn_reason;
  } else if (code == TSCI_WS_CLOSE_CODE_NORMAL ||
             code == TSCI_WS_CLOSE_CODE_STEAM_NORMAL) {
    ev.reason = tsc_mkres_ok();
  } else {
    char *url = nullptr;
    curl_url_get(client->curlu, CURLUPART_URL, &url, 0);
    auto const url_size = url ? strlen(url) + 1 : 0;
    tsc_res *const inner = malloc(sizeof *inner + url_size);
    if (inner) {
      auto const url_buf = url_size ? (char *)&inner[1] : nullptr;
      if (url_buf) {
        memcpy(url_buf, url, url_size);
      }
      *inner = (tsc_res){.ws = {.type = TSC_RES_TYPE_ws,
                                .close_code = code,
                                .srv_url = url_buf}};
    }
    if (url) {
      curl_free(url);
    }
    ev.reason = (tsc_res){.status = {.type = TSC_RES_TYPE_status,
                                     .status = TSC_STATUS_cm_disconnect},
                          .inner = inner};
  }
  cb(client, TSC_CM_EV_TYPE_disconnect, &ev, client->user_data);
}

void tsci_cm_process_job(tsc_cm_client *client, const tsci_cm_res_hdr *hdr,
                         const void *payload, size_t payload_size) {
  pthread_mutex_lock(&client->pending_mtx);
  auto job = client->jobs;
  if (job) {
    while (job->job_id != hdr->target_job_id && job->next) {
      job = job->next;
    }
    if (job->job_id != hdr->target_job_id) {
      job = nullptr;
    }
  }
  pthread_mutex_unlock(&client->pending_mtx);
  if (!job) {
    return;
  }
  if (!job->proc(job, hdr, payload, payload_size)) {
    return;
  }
  pthread_mutex_lock(&client->pending_mtx);
  tsci_cm_job_await_ent *prev_job = client->jobs;
  if (prev_job) {
    if (prev_job == job) {
      client->jobs = job->next;
    } else {
      while (prev_job->next && prev_job->next != job) {
        prev_job = prev_job->next;
      }
      if (prev_job->next == job) {
        prev_job->next = job->next;
      }
    }
  }
  pthread_mutex_unlock(&client->pending_mtx);
  switch (job->timer_state) {
  case TSCI_CM_TIMER_STATE_inactive:
    free(job);
    break;
  case TSCI_CM_TIMER_STATE_closing:
    break;
  case TSCI_CM_TIMER_STATE_active:
    job->timer_state = TSCI_CM_TIMER_STATE_closing;
    uv_close((uv_handle_t *)&job->timer, tscp_cm_job_close_cb);
    break;
  }
}

void tsci_cm_job_timeout(tsci_cm_job_await_ent *ent) {
  auto const client = ent->client;
  auto const req = ent->req;
  req->result = tsc_mkres_status(TSC_STATUS_cm_timeout);
  req->cb(client, req, client->user_data);
}

void tsci_cm_submit_pending(tsc_cm_client *client, tsci_pending_ent *ent,
                            tsci_cm_job_await_ent *job) {
  pthread_mutex_lock(&client->pending_mtx);
  if (client->pending) {
    auto prev_ent = client->pending;
    while (prev_ent->next) {
      prev_ent = prev_ent->next;
    }
    prev_ent->next = ent;
  } else {
    client->pending = ent;
  }
  if (job) {
    if (client->jobs) {
      auto prev_job = client->jobs;
      while (prev_job->next) {
        prev_job = prev_job->next;
      }
      prev_job->next = job;
    } else {
      client->jobs = job;
    }
  }
  pthread_mutex_unlock(&client->pending_mtx);
  auto const lib = client->lib;
  pthread_mutex_lock(&lib->queue_mtx);
  bool found = false;
  auto prev_req = lib->req_queue;
  if (prev_req) {
    for (;;) {
      if (prev_req->type == TSCI_CTX_REQ_TYPE_pending &&
          prev_req->client == client) {
        found = true;
        break;
      }
      if (prev_req->next) {
        prev_req = prev_req->next;
      } else {
        break;
      }
    }
  }
  if (!found) {
    tsci_ctx_req *const req = malloc(sizeof *req);
    if (req) {
      *req =
          (tsci_ctx_req){.type = TSCI_CTX_REQ_TYPE_pending, .client = client};
      if (prev_req) {
        prev_req->next = req;
      } else {
        lib->req_queue = req;
      }
    }
  }
  pthread_mutex_unlock(&lib->queue_mtx);
  if (!found) {
    uv_async_send(&lib->loop_async);
  }
}

//===--- libuv callbacks --------------------------------------------------===//

void tsci_cm_job_timer_cb(uv_timer_t *_Nonnull timer) {
  auto const handle = (uv_handle_t *)timer;
  tsci_cm_job_await_ent *const job = uv_handle_get_data(handle);
  job->timeout(job);
  uv_close(handle, tscp_cm_job_close_cb);
}

void tsci_cm_uv_close_cb(uv_handle_t *_Nonnull handle) {
  tsci_cm_await_ent *const await = uv_handle_get_data(handle);
  auto const client = await->client;
  free(await);
  if (!--client->uv_ref_count) {
    tsci_cm_release(client);
  }
}

//===--- Request processing function --------------------------------------===//

void tsci_cm_req_connect(tsc_cm_client *client, tsc_cm_req_connect *req) {
  if (!atomic_compare_exchange_strong_explicit(
          &client->state, &(tsci_cm_state){TSCI_CM_STATE_disconnected},
          TSCI_CM_STATE_connecting, memory_order_relaxed,
          memory_order_relaxed)) {
    req->base.result = tsc_mkres_status(TSC_STATUS_cm_alr_connected);
    req->base.cb(client, &req->base, client->user_data);
    return;
  }
  tsci_ctx_req *const conn_req = malloc(sizeof *conn_req);
  if (!conn_req) {
    req->base.result = tsc_mkres_status(TSC_STATUS_mem_alloc);
    req->base.cb(client, &req->base, client->user_data);
    return;
  }
  *conn_req = (tsci_ctx_req){
      .type = TSCI_CTX_REQ_TYPE_conn, .client = client, .req = req};
  atomic_fetch_add_explicit(&client->ref_count, 1, memory_order_relaxed);
  auto const lib = client->lib;
  pthread_mutex_lock(&lib->queue_mtx);
  if (lib->req_queue) {
    auto cur = lib->req_queue;
    while (cur->next) {
      cur = cur->next;
    }
    cur->next = conn_req;
  } else {
    lib->req_queue = conn_req;
  }
  pthread_mutex_unlock(&lib->queue_mtx);
  uv_async_send(&lib->loop_async);
}

//===-- Public functions --------------------------------------------------===//

tsc_cm_srv_list tsc_cm_get_srv_list(tsc_cell_id cell_id, long timeout_ms,
                                    tsc_res *res) {
  tsci_cm_http_dw dw = {.curl = curl_easy_init()};
  if (!dw.curl) {
    if (res) {
      *res = tsc_mkres_status(TSC_STATUS_curle_init);
    }
    return (tsc_cm_srv_list){};
  }
  curl_easy_setopt(dw.curl, CURLOPT_FAILONERROR, 1L);
  curl_easy_setopt(dw.curl, CURLOPT_NOSIGNAL, 1L);
  curl_easy_setopt(dw.curl, CURLOPT_TIMEOUT_MS, timeout_ms);
  curl_easy_setopt(dw.curl, CURLOPT_CONNECTTIMEOUT_MS, 16000L);
  curl_easy_setopt(dw.curl, CURLOPT_WRITEDATA, &dw);
  char url[122];
  snprintf(url, sizeof url,
           "https://api.steampowered.com/ISteamDirectory/GetCMListForConnect/"
           "v1?cmtype=websockets&realm=steamglobal&cellid=%u",
           cell_id);
  curl_easy_setopt(dw.curl, CURLOPT_URL, url);
  curl_easy_setopt(dw.curl, CURLOPT_USERAGENT, TSC_UA);
  curl_easy_setopt(dw.curl, CURLOPT_ACCEPT_ENCODING, "");
  curl_easy_setopt(dw.curl, CURLOPT_WRITEFUNCTION, tscp_cm_http_write);
  auto const curl_res = curl_easy_perform(dw.curl);
  if (curl_res != CURLE_OK) {
    if (res) {
      *res = tsc_mkres_curle(TSC_STATUS_http_dw, curl_res, dw.curl);
    }
    if (dw.buf) {
      free(dw.buf);
    }
    curl_easy_cleanup(dw.curl);
    dw.curl = nullptr;
    return (tsc_cm_srv_list){};
  }
  curl_easy_cleanup(dw.curl);
  dw.curl = nullptr;
  auto const list = tsci_cm_parse_srv_list(dw.buf, dw.buf_size, res);
  free(dw.buf);
  return list;
}

void tsc_cm_client_destroy(tsc_cm_client *client) {
  if (atomic_fetch_sub_explicit(&client->ref_count, 1, memory_order_release) ==
      1) {
    atomic_thread_fence(memory_order_acquire);
    tsci_cm_client_destroy(client);
  } else if (atomic_load_explicit(&client->state, memory_order_relaxed) !=
             TSCI_CM_STATE_disconnected) {
    tsc_cm_disconnect(client);
  }
}

tsc_cm_client *tsc_cm_client_create(tsc_lib_ctx *lib, void *user_data,
                                    tsc_res *res) {
  if (!lib->wss_supported) {
    if (res) {
      *res = tsc_mkres_status(TSC_STATUS_cm_wss_unsupp);
    }
    return nullptr;
  }
  tsc_cm_client *const client = calloc(1, sizeof *client);
  if (!client) {
    if (res) {
      *res = tsc_mkres_status(TSC_STATUS_mem_alloc);
    }
    return nullptr;
  }
  client->lib = lib;
  client->user_data = user_data;
  client->curlu = curl_url();
  if (!client->curlu) {
    if (res) {
      *res = tsc_mkres_status(TSC_STATUS_curl_url);
    }
    goto free_client;
  }
  curl_url_set(client->curlu, CURLUPART_SCHEME, "wss", 0);
  curl_url_set(client->curlu, CURLUPART_PATH, "/cmsocket/", 0);
  client->curl = curl_easy_init();
  if (!client->curl) {
    if (res) {
      *res = tsc_mkres_status(TSC_STATUS_curle_init);
    }
    goto cleanup_curlu;
  }
  curl_easy_setopt(client->curl, CURLOPT_FAILONERROR, 1L);
  curl_easy_setopt(client->curl, CURLOPT_NOSIGNAL, 1L);
  curl_easy_setopt(client->curl, CURLOPT_CONNECT_ONLY, 2L);
  curl_easy_setopt(client->curl, CURLOPT_USERAGENT, TSC_UA);
  curl_easy_setopt(client->curl, CURLOPT_PRIVATE, client);
  curl_easy_setopt(client->curl, CURLOPT_CURLU, client->curlu);
  if (pthread_mutex_init(&client->pending_mtx, nullptr) != 0) {
    if (res) {
      *res = tsc_mkres_status(TSC_STATUS_pthread_mutex);
    }
    goto cleanup_curl;
  }
  if (tsci_z_inflateInit2(&client->zstream, 16) != Z_OK) {
    if (res) {
      *res = tsc_mkres_status(TSC_STATUS_gzip);
    }
    goto destroy_mtx;
  }
  atomic_init(&client->ref_count, 1);
  return client;
  // Error handling section
destroy_mtx:
  pthread_mutex_destroy(&client->pending_mtx);
cleanup_curl:
  curl_easy_cleanup(client->curl);
cleanup_curlu:
  curl_url_cleanup(client->curlu);
free_client:
  free(client);
  return nullptr;
}

void tsc_cm_set_user_data(tsc_cm_client *client, void *user_data) {
  client->user_data = user_data;
}

void tsc_cm_set_ev_cb(tsc_cm_client *client, tsc_cm_ev_type type,
                      tsc_cm_ev_cb *cb) {
  if (type >= 0 && type < TSC_CM_NUM_EV_TYPES) {
    client->ev_cbs[type] = cb;
  }
}

void tsc_cm_req(tsc_cm_client *client, tsc_cm_req_base *req) {
  switch (req->type) {
  case TSC_CM_REQ_TYPE_connect:
    tsci_cm_req_connect(client, (tsc_cm_req_connect *)req);
    break;
  case TSC_CM_REQ_TYPE_auth:
    tsci_cm_req_auth(client, (tsc_cm_req_auth *)req);
    break;
  case TSC_CM_REQ_TYPE_renew_token:
    tsci_cm_req_renew_token(client, (tsc_cm_req_renew_token *)req);
    break;
  case TSC_CM_REQ_TYPE_logon:
    tsci_cm_req_logon(client, (tsc_cm_req_logon *)req);
    break;
  case TSC_CM_REQ_TYPE_enc_app_ticket:
    tsci_cm_req_enc_app_ticket(client, (tsc_cm_req_enc_app_ticket *)req);
    break;
  case TSC_CM_REQ_TYPE_pics_at:
    tsci_cm_req_pics_at(client, (tsc_cm_req_pics *)req);
    break;
  case TSC_CM_REQ_TYPE_pics_pi:
    tsci_cm_req_pics_pi(client, (tsc_cm_req_pics *)req);
    break;
  case TSC_CM_REQ_TYPE_picsc:
    tsci_cm_req_picsc(client, (tsc_cm_req_picsc *)req);
    break;
  case TSC_CM_REQ_TYPE_sp_srvs:
    tsci_cm_req_sp_srvs(client, (tsc_cm_req_sp_srvs *)req);
    break;
  case TSC_CM_REQ_TYPE_cdn_at:
    tsci_cm_req_cdn_at(client, (tsc_cm_req_cdn_at *)req);
    break;
  case TSC_CM_REQ_TYPE_dk:
    tsci_cm_req_dk(client, (tsc_cm_req_dk *)req);
    break;
  case TSC_CM_REQ_TYPE_mrc:
    tsci_cm_req_mrc(client, (tsc_cm_req_mrc *)req);
    break;
  case TSC_CM_REQ_TYPE_dp_info:
    tsci_cm_req_dp_info(client, (tsc_cm_req_dp_info *)req);
    break;
  case TSC_CM_REQ_TYPE_ws_details:
    tsci_cm_req_ws_details(client, (tsc_cm_req_ws *)req);
    break;
  case TSC_CM_REQ_TYPE_ws_query:
    tsci_cm_req_ws_query(client, (tsc_cm_req_ws *)req);
    break;
  default:
  }
}

void tsc_cm_disconnect(tsc_cm_client *client) {
  switch (atomic_load_explicit(&client->state, memory_order_relaxed)) {
  case TSCI_CM_STATE_disconnected:
    // Already disonnected
    return;
  case TSCI_CM_STATE_logged_on: {
    /// Send logoff request
    auto const ent = tsci_cm_enc_logoff(client, &(tsc_status){});
    if (ent) {
      tsci_cm_submit_pending(client, ent, nullptr);
      break;
    }
    // Fallback to closing the connection from client side
    [[fallthrough]];
  }
  case TSCI_CM_STATE_connecting:
  case TSCI_CM_STATE_connected: {
    /// Submit disconnection request
    tsci_pending_ent *const ent =
        malloc(sizeof *ent + sizeof(tsci_ws_close_code));
    if (ent) {
      *ent = (tsci_pending_ent){.size = sizeof(tsci_ws_close_code),
                                .frame_type = CURLWS_CLOSE};
      *(tsci_ws_close_code *)&ent[1] = TSCI_WS_CLOSE_CODE_NORMAL;
      tsci_cm_submit_pending(client, ent, nullptr);
    }
  }
  }
}
