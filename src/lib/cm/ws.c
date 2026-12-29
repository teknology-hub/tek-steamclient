//===-- ws.c - Steam CM client WebSocket infrastructure implementation ----===//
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
/// Implementation of library context's libuv event loop handling and processing
///    of CM clients' WebSocket connections.
///
//===----------------------------------------------------------------------===//
#include "cm.h"

#include "common/mkres.h"
#include "ctx.h"
#include "os.h"
#include "tek-steamclient/base.h"
#include "tek-steamclient/cm.h"
#include "tek-steamclient/res.h"
#include "ws_close_code.h"

#include <curl/curl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <uv.h>

//===-- Private functions -------------------------------------------------===//

/// Event callback for libuv poll handles used for WebSocket connection sockets.
[[gnu::nonnull(1)]]
static void tscp_ws_poll_cb(uv_poll_t *_Nonnull poll, int status, int events) {
  tsc_cm_client *const client = uv_handle_get_data((const uv_handle_t *)poll);
  if (status < 0) {
    if (status == UV_EBADF) {
      tsci_cm_disconnected(client, TSCI_WS_CLOSE_CODE_ABNORMAL);
    }
    return;
  }
  if (events & (UV_READABLE | UV_DISCONNECT)) {
    bool done = false;
    for (;;) {
      size_t recv;
      const struct curl_ws_frame *meta;
      switch (curl_ws_recv(
          client->curl,
          client->recv_buf ? (client->recv_buf + client->recv_off) : nullptr,
          client->recv_buf_size - client->recv_off, &recv, &meta)) {
      case CURLE_OK:
        if (!(meta->flags & CURLWS_BINARY)) {
          if (meta->flags == CURLWS_CLOSE) {
            tsci_ws_close_code code = TSCI_WS_CLOSE_CODE_NO_STATUS;
            if (recv >= sizeof code) {
              memcpy(&code, client->recv_buf + client->recv_off, sizeof code);
            }
            tsci_cm_disconnected(client, code);
            return;
          }
          continue;
        }
        client->recv_off += recv;
        if (meta->bytesleft) {
          auto const total_size = client->recv_off + meta->bytesleft;
          if (client->recv_buf_size < total_size) {
            auto const new_buf = realloc(client->recv_buf, total_size);
            if (!new_buf) {
              tsci_cm_disconnected(client, TSCI_WS_CLOSE_CODE_MSG_TOO_BIG);
              return;
            }
            client->recv_buf = new_buf;
            client->recv_buf_size = total_size;
          }
        } else if (!(meta->flags & CURLWS_CONT)) {
          auto const size = client->recv_off;
          client->recv_off = 0;
          tsci_cm_msg_received(client, client->recv_buf, size);
        }
        break;
      case CURLE_AGAIN:
        done = true;
        break;
      default:
        tsci_cm_disconnected(client, TSCI_WS_CLOSE_CODE_ABNORMAL);
        return;
      }
      if (done) {
        break;
      }
    }
  }
  if (events & UV_WRITABLE) {
    bool done = true;
    pthread_mutex_lock(&client->pending_mtx);
    for (tsci_pending_ent *ent = client->pending, *prev_ent = nullptr; ent;) {
      if (!ent->size) {
        prev_ent = ent;
        ent = ent->next;
        continue;
      }
      size_t sent;
      switch (curl_ws_send(
          client->curl, (const void *)&ent[1] + client->send_off,
          ent->size - client->send_off, &sent, 0, ent->frame_type)) {
      case CURLE_OK:
        client->send_off += sent;
        if (client->send_off >= (size_t)ent->size) {
          client->send_off = 0;
          if (ent->timer && *ent->timer_state == TSCI_CM_TIMER_STATE_inactive &&
              uv_timer_init(client->lib->loop, ent->timer) == 0) {
            uv_handle_set_data((uv_handle_t *)ent->timer, ent->timer_data);
            uv_timer_start(ent->timer, ent->timer_cb, ent->timeout, 0);
            *ent->timer_state = TSCI_CM_TIMER_STATE_active;
            ++client->uv_ref_count;
          }
          if (prev_ent) {
            prev_ent->next = ent->next;
            free(ent);
            ent = prev_ent->next;
          } else {
            client->pending = ent->next;
            free(ent);
            ent = client->pending;
          }
        }
        break;
      case CURLE_AGAIN:
        done = false;
        break;
      default:
        pthread_mutex_unlock(&client->pending_mtx);
        tsci_cm_disconnected(client, TSCI_WS_CLOSE_CODE_ABNORMAL);
        return;
      }
      if (!done) {
        break;
      }
    }
    pthread_mutex_unlock(&client->pending_mtx);
    if (done) {
      client->poll_events &= ~UV_WRITABLE;
      uv_poll_start(poll, client->poll_events, tscp_ws_poll_cb);
    }
  }
}

/// Close callback for libuv poll handles not associated with a CM client
///    instance.
[[gnu::nonnull(1)]]
static void tscp_poll_close_cb(uv_handle_t *_Nonnull handle) {
  tsc_lib_ctx *const lib = uv_handle_get_data(handle);
  auto const ent = (tsci_poll_ent *)handle;
  free(ent);
  if (atomic_fetch_sub_explicit(&lib->ref_count, 1, memory_order_relaxed) ==
      3) {
    atomic_store_explicit(&lib->state, TSCI_LOOP_STATE_stopped,
                          memory_order_relaxed);
    uv_async_send(&lib->loop_async);
  }
}

/// Process pending curl multi completion messages.
static void tscp_proc_curl_msgs(tsc_lib_ctx *_Nonnull lib) {
  int num_queued;
  do {
    auto const msg = curl_multi_info_read(lib->curlm, &num_queued);
    if (!msg) {
      break;
    }
    tsc_cm_client *client;
    curl_easy_getinfo(msg->easy_handle, CURLINFO_PRIVATE, &client);
    tsc_res res;
    if (msg->data.result != CURLE_OK) {
      res = tsc_mkres_curle(TSC_STATUS_cm_connect, msg->data.result,
                            msg->easy_handle);
      goto fail;
    }
    curl_socket_t sock;
    curl_easy_getinfo(msg->easy_handle, CURLINFO_ACTIVESOCKET, &sock);
    tsci_poll_ent *prev_ent;
    auto ent = tsci_find_poll(lib, sock, &prev_ent);
    if (!ent) {
      ent = malloc(sizeof *ent);
      if (!ent) {
        res = tsc_mkres_status(TSC_STATUS_mem_alloc);
        goto fail;
      }
      ent->socket = sock;
      ent->next = nullptr;
      const int uv_res = uv_poll_init_socket(lib->loop, &ent->poll, sock);
      if (uv_res != 0) {
        free(ent);
        res = tsc_mkres_uv(TSC_STATUS_uv_poll_init_socket, uv_res);
        goto fail;
      }
      atomic_fetch_add_explicit(&lib->ref_count, 1, memory_order_relaxed);
      if (prev_ent) {
        prev_ent->next = ent;
      } else {
        lib->poll_ents = ent;
      }
    }
    uv_handle_set_data((uv_handle_t *)&ent->poll, client);
    client->poll_events = UV_READABLE | UV_DISCONNECT;
    const int uv_res =
        uv_poll_start(&ent->poll, client->poll_events, tscp_ws_poll_cb);
    if (uv_res != 0) {
      uv_handle_set_data((uv_handle_t *)&ent->poll, lib);
      uv_close((uv_handle_t *)&ent->poll, tscp_poll_close_cb);
      res = tsc_mkres_uv(TSC_STATUS_uv_poll_start, uv_res);
      goto fail;
    }
    tsci_cm_connected(client);
    continue;
  fail:
    auto const req = client->conn_req;
    client->conn_req = nullptr;
    curl_multi_remove_handle(lib->curlm, msg->easy_handle);
    atomic_store_explicit(&client->state, TSCI_CM_STATE_disconnected,
                          memory_order_relaxed);
    req->base.result = res;
    req->base.cb(client, &req->base, client->user_data);
    tsci_cm_release(client);
  } while (num_queued);
}

/// Close callback for libuv handles owned by library context.
[[gnu::nonnull(1)]]
static void tscp_uv_close_cb(uv_handle_t *_Nonnull handle) {
  tsc_lib_ctx *const lib = uv_handle_get_data(handle);
  if (atomic_fetch_sub_explicit(&lib->ref_count, 1, memory_order_relaxed) ==
      1) {
    tsci_lib_destroy(lib);
  }
}

/// Trigger callback for libuv event loop's async handle.
[[gnu::nonnull(1)]]
static void tscp_uv_async_cb(uv_async_t *_Nonnull async) {
  tsc_lib_ctx *const lib = uv_handle_get_data((const uv_handle_t *)async);
  if (atomic_load_explicit(&lib->state, memory_order_relaxed) ==
      TSCI_LOOP_STATE_stopped) {
    uv_close((uv_handle_t *)&lib->loop_timer, tscp_uv_close_cb);
    uv_close((uv_handle_t *)&lib->loop_async, tscp_uv_close_cb);
    return;
  }
  pthread_mutex_lock(&lib->queue_mtx);
  while (lib->req_queue) {
    auto const ctx_req = lib->req_queue;
    auto const client = ctx_req->client;
    switch (ctx_req->type) {
    case TSCI_CTX_REQ_TYPE_conn: {
      auto const req = ctx_req->req;
      auto curlu_res =
          curl_url_set(client->curlu, CURLUPART_HOST, req->hostname, 0);
      if (curlu_res != CURLUE_OK) {
        req->base.result = tsc_mkres_curlu(curlu_res);
        goto err;
      }
      char port_buf[6];
      snprintf(port_buf, sizeof port_buf, "%hu", req->port);
      curlu_res = curl_url_set(client->curlu, CURLUPART_PORT, port_buf, 0);
      if (curlu_res != CURLUE_OK) {
        req->base.result = tsc_mkres_curlu(curlu_res);
        goto err;
      }
      curl_easy_setopt(client->curl, CURLOPT_TIMEOUT_MS,
                       (long)req->base.timeout_ms);
      auto const curlm_res = curl_multi_add_handle(lib->curlm, client->curl);
      if (curlm_res != CURLM_OK) {
        req->base.result =
            tsc_mkres_curlm(TSC_STATUS_curlm_add_handle, curlm_res);
        goto err;
      }
      client->conn_req = req;
      lib->req_queue = ctx_req->next;
      free(ctx_req);
      break;
    // Error handling section
    err:
      lib->req_queue = ctx_req->next;
      free(ctx_req);
      pthread_mutex_unlock(&lib->queue_mtx);
      req->base.cb(client, &req->base, client->user_data);
      pthread_mutex_lock(&lib->queue_mtx);
      break;
    }
    case TSCI_CTX_REQ_TYPE_pending: {
      bool need_send = false;
      pthread_mutex_lock(&client->pending_mtx);
      for (tsci_pending_ent *ent = client->pending, *prev_ent = nullptr; ent;) {
        if (ent->timer && *ent->timer_state == TSCI_CM_TIMER_STATE_inactive &&
            uv_timer_init(lib->loop, ent->timer) == 0) {
          uv_handle_set_data((uv_handle_t *)ent->timer, ent->timer_data);
          uv_timer_start(ent->timer, ent->timer_cb, ent->timeout, 0);
          *ent->timer_state = TSCI_CM_TIMER_STATE_active;
          ++client->uv_ref_count;
        }
        if (ent->size) {
          need_send = true;
          prev_ent = ent;
          ent = ent->next;
        } else {
          if (prev_ent) {
            prev_ent->next = ent->next;
            free(ent);
            ent = prev_ent->next;
          } else {
            client->pending = ent->next;
            free(ent);
            ent = client->pending;
          }
        }
      }
      pthread_mutex_unlock(&client->pending_mtx);
      if (need_send && !(client->poll_events & UV_WRITABLE)) {
        client->poll_events |= UV_WRITABLE;
        curl_socket_t sock;
        curl_easy_getinfo(client->curl, CURLINFO_ACTIVESOCKET, &sock);
        tsci_poll_ent *prev_ent;
        auto const ent = tsci_find_poll(lib, sock, &prev_ent);
        if (ent) {
          uv_poll_start(&ent->poll, client->poll_events, tscp_ws_poll_cb);
        }
      }
      lib->req_queue = ctx_req->next;
      free(ctx_req);
      break;
    }
    }
  }
  pthread_mutex_unlock(&lib->queue_mtx);
  curl_multi_socket_action(lib->curlm, CURL_SOCKET_TIMEOUT, 0, &(int){});
  tscp_proc_curl_msgs(lib);
}

/// Event callback for libuv poll handles used for curl multi sockets.
[[gnu::nonnull(1)]]
static void tscp_uv_poll_cb(uv_poll_t *_Nonnull poll, int status, int events) {
  tsc_lib_ctx *const lib = uv_handle_get_data((const uv_handle_t *)poll);
  auto const sock = ((tsci_poll_ent *)poll)->socket;
  if (status < 0) {
    curl_multi_socket_action(lib->curlm, sock, CURL_CSELECT_ERR, &(int){});
    if (status == UV_EBADF) {
      uv_close((uv_handle_t *)poll, tscp_poll_close_cb);
    }
    return;
  }
  int bitmask = 0;
  if (events & UV_READABLE) {
    bitmask |= CURL_CSELECT_IN;
  }
  if (events & UV_WRITABLE) {
    bitmask |= CURL_CSELECT_OUT;
  }
  curl_multi_socket_action(lib->curlm, sock, bitmask, &(int){});
  tscp_proc_curl_msgs(lib);
}

/// Timer callback for libuv timer handle used as curl multi timer.
[[gnu::nonnull(1)]]
static void tscp_uv_timer_cb(uv_timer_t *_Nonnull timer) {
  tsc_lib_ctx *const lib = uv_handle_get_data((const uv_handle_t *)timer);
  curl_multi_socket_action(lib->curlm, CURL_SOCKET_TIMEOUT, 0, &(int){});
  tscp_proc_curl_msgs(lib);
}

/// curl multi socket callback.
[[gnu::nonnull(4)]]
static int tscp_curl_socket_cb(CURL *, curl_socket_t sock, int what,
                               void *_Nonnull clientp, void *) {
  tsc_lib_ctx *const lib = clientp;
  tsci_poll_ent *prev_ent;
  auto ent = tsci_find_poll(lib, sock, &prev_ent);
  if (what == CURL_POLL_REMOVE) {
    if (ent && uv_handle_get_data((const uv_handle_t *)&ent->poll) == lib) {
      if (prev_ent) {
        prev_ent->next = ent->next;
      } else {
        lib->poll_ents = ent->next;
      }
      uv_close((uv_handle_t *)&ent->poll, tscp_poll_close_cb);
    }
    return 0;
  }
  if (!ent) {
    ent = malloc(sizeof *ent);
    if (!ent) {
      return -1;
    }
    if (uv_poll_init_socket(lib->loop, &ent->poll, sock) != 0) {
      free(ent);
      return -1;
    }
    atomic_fetch_add_explicit(&lib->ref_count, 1, memory_order_relaxed);
    uv_handle_set_data((uv_handle_t *)&ent->poll, lib);
    ent->socket = sock;
    ent->next = nullptr;
    if (prev_ent) {
      prev_ent->next = ent;
    } else {
      lib->poll_ents = ent;
    }
  }
  int events;
  switch (what) {
  case CURL_POLL_IN:
    events = UV_READABLE;
    break;
  case CURL_POLL_OUT:
    events = UV_WRITABLE;
    break;
  case CURL_POLL_INOUT:
    events = UV_READABLE | UV_WRITABLE;
    break;
  default:
    events = 0;
  }
  return uv_poll_start(&ent->poll, events, tscp_uv_poll_cb) == 0 ? 0 : -1;
}

/// curl multi timer callback.
[[gnu::nonnull(3)]]
static int tscp_curl_timer_cb(CURLM *, long timeout_ms,
                              void *_Nonnull clientp) {
  tsc_lib_ctx *const lib = clientp;
  return (timeout_ms < 0 ? uv_timer_stop(&lib->loop_timer)
                         : uv_timer_start(&lib->loop_timer, tscp_uv_timer_cb,
                                          timeout_ms, 0)) == 0
             ? 0
             : -1;
}

//===-- Internal functions ------------------------------------------------===//

bool tsci_setup_uv_loop(tsc_lib_ctx *lib, tsc_res *res) {
  // Initialize libcurl and allocate the context
  auto const curl_res = curl_global_init(CURL_GLOBAL_DEFAULT);
  if (curl_res != CURLE_OK) {
    if (res) {
      *res = tsc_mkres_curle(TSC_STATUS_curl_global_init, curl_res, nullptr);
    }
    return false;
  }
  lib->curlm = curl_multi_init();
  if (!lib->curlm) {
    if (res) {
      *res = tsc_mkres_status(TSC_STATUS_curlm_init);
    }
    goto cleanup_curl;
  }
  curl_multi_setopt(lib->curlm, CURLMOPT_SOCKETDATA, lib);
  curl_multi_setopt(lib->curlm, CURLMOPT_TIMERDATA, lib);
  curl_multi_setopt(lib->curlm, CURLMOPT_SOCKETFUNCTION, tscp_curl_socket_cb);
  curl_multi_setopt(lib->curlm, CURLMOPT_TIMERFUNCTION, tscp_curl_timer_cb);
  pthread_mutexattr_t attr;
  if (pthread_mutexattr_init(&attr) != 0) {
    if (res) {
      *res = tsc_mkres_status(TSC_STATUS_pthread_mutex);
    }
    goto cleanup_curlm;
  }
  if (pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE) != 0) {
    if (res) {
      *res = tsc_mkres_status(TSC_STATUS_pthread_mutex);
    }
    goto destroy_mutexattr;
  }
  if (pthread_mutex_init(&lib->queue_mtx, &attr) != 0) {
    if (res) {
      *res = tsc_mkres_status(TSC_STATUS_pthread_mutex);
    }
    goto destroy_mutexattr;
  }
  pthread_mutexattr_destroy(&attr);
  int uv_res = uv_async_init(lib->loop, &lib->loop_async, tscp_uv_async_cb);
  if (uv_res != 0) {
    if (res) {
      *res = tsc_mkres_uv(TSC_STATUS_uv_async_init, uv_res);
    }
    goto destroy_mutex;
  }
  atomic_fetch_add_explicit(&lib->ref_count, 1, memory_order_relaxed);
  uv_handle_set_data((uv_handle_t *)&lib->loop_async, lib);
  uv_res = uv_timer_init(lib->loop, &lib->loop_timer);
  if (uv_res != 0) {
    if (res) {
      *res = tsc_mkres_uv(TSC_STATUS_uv_timer_init, uv_res);
    }
    uv_close((uv_handle_t *)&lib->loop_async, tscp_uv_close_cb);
    return false;
  }
  atomic_fetch_add_explicit(&lib->ref_count, 1, memory_order_relaxed);
  uv_handle_set_data((uv_handle_t *)&lib->loop_timer, lib);
  return true;
destroy_mutex:
  pthread_mutex_destroy(&lib->queue_mtx);
  goto cleanup_curlm;
destroy_mutexattr:
  pthread_mutexattr_destroy(&attr);
cleanup_curlm:
  curl_multi_cleanup(lib->curlm);
cleanup_curl:
  curl_global_cleanup();
  return false;
}

void tsci_event_loop(void *arg) {
  uv_thread_setname("tsc event loop");
  tsc_lib_ctx *const lib = arg;
  uv_loop_t loop;
  lib->loop = &loop;
  tsci_loop_state res = TSCI_LOOP_STATE_error;
  const int uv_res = uv_loop_init(&loop);
  if (uv_res != 0) {
    lib->init_err = tsc_mkres_uv(TSC_STATUS_uv_loop_init, uv_res);
    atomic_store_explicit(&lib->state, res, memory_order_release);
    tsci_os_futex_wake(&lib->state);
    return;
  }
  atomic_store_explicit(&lib->state,
                        tsci_setup_uv_loop(lib, &lib->init_err)
                            ? TSCI_LOOP_STATE_running
                            : TSCI_LOOP_STATE_error,
                        memory_order_release);
  tsci_os_futex_wake(&lib->state);
  uv_run(&loop, UV_RUN_DEFAULT);
  uv_loop_close(&loop);
}
