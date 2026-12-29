//===-- ctx.h - internal library context definitions ----------------------===//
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
/// Definitions of @ref tsc_lib_ctx structure and related types, and
///    declarations of internal functions to be used by
///    library implementation modules.
///
//===----------------------------------------------------------------------===//
#pragma once

#include "tek-steamclient/base.h"

#include "tek-steamclient/cm.h"
#include "tek-steamclient/res.h" // IWYU pragma: keep

#include <curl/curl.h>
#include <pthread.h>
#include <sqlite3.h>
#include <stdatomic.h>
#include <stdint.h>
#include <uv.h>

//===-- Types -------------------------------------------------------------===//

/// Event loop request types.
enum tsci_ctx_req_type {
  /// Establish WebSocket connection to a server.
  TSCI_CTX_REQ_TYPE_conn,
  /// Process a pending message send/timer setup entry.
  TSCI_CTX_REQ_TYPE_pending
};
/// @copydoc tsci_ctx_req_type
typedef enum tsci_ctx_req_type tsci_ctx_req_type;

/// libuv event loop states.
enum tsci_loop_state : uint32_t {
  /// The event loop hasn't been started yet, or should be stopped ASAP.
  TSCI_LOOP_STATE_stopped,
  /// The event loop is currently running.
  TSCI_LOOP_STATE_running,
  /// An error has occurred when setting up the event loop.
  TSCI_LOOP_STATE_error
};
/// @copydoc tsci_loop_state
typedef enum tsci_loop_state tsci_loop_state;

/// Socket poll linked list entry.
typedef struct tsci_poll_ent tsci_poll_ent;
/// @copydoc tsci_poll_ent
struct tsci_poll_ent {
  /// libuv poll handle for the socket.
  uv_poll_t poll;
  /// Socket descriptor.
  curl_socket_t socket;
  /// Pointer to the next entry in the linked list.
  tsci_poll_ent *_Nullable next;
};

/// Event loop request queue entry.
typedef struct tsci_ctx_req tsci_ctx_req;
/// @copydoc tsci_ctx_req
struct tsci_ctx_req {
  /// Pointer to the next entry in the linked list.
  tsci_ctx_req *_Nullable next;
  /// Type of the request.
  tsci_ctx_req_type type;
  /// Pointer to the CM client.
  tsc_cm_client *_Nonnull client;
  /// For @ref TSCI_CTX_REQ_TYPE_conn requests, pointer to the associated CM
  ///    request structure.
  tsc_cm_req_connect *_Nonnull req;
};

/// @copydoc tek_sc_lib_ctx
struct tsc_lib_ctx {
  /// Futex indicating current libuv event loop state.
  _Atomic(tsci_loop_state) state;
  /// Cached OS type value.
  int os_type;
  /// Pointer to the libuv event loop running CM clients.
  uv_loop_t *_Nullable loop;
  /// curl multi handle used for establishing WebSocket connections.
  CURLM *_Nonnull curlm;
  /// Pointer to the head of socket poll linked list.
  tsci_poll_ent *_Nullable poll_ents;
  /// Cache database connection handle.
  sqlite3 *_Nonnull cache;
  /// Futex locking concurrent sqlite3 transactions on @ref cache.
  _Atomic(uint32_t) cache_ftx;
  /// Number of active references to context's libuv handles.
  atomic_int ref_count;
  /// Value indicating whether @ref cache is managed by tek-steamclient due to
  ///    not having been provided by the user.
  bool cache_managed;
  /// Pre-checked value indicating whether loaded libcurl supports WSS protocol.
  bool wss_supported;
  /// Pointer to the head of event loop request queue linked list.
  tsci_ctx_req *_Nullable req_queue;
  /// Mutex locking concurrent access to @ref req_queue.
  pthread_mutex_t queue_mtx;
  /// Async handle for interrupting @ref loop to stop it or initiate
  ///    connections.
  uv_async_t loop_async;
  /// libuv timer handle that runs @ref curlm's timeouts.
  uv_timer_t loop_timer;
  /// Thread that is created for initializing and running a libuv event loop if
  ///    the user didn't provide any.
  uv_thread_t loop_thread;
  /// If @ref loop_thread's loop setup fails, the result structure containing
  ///    the error information.
  tsc_res init_err;
};

//===-- Functions ---------------------------------------------------------===//

/// Find poll entry for specified socket.
///
/// @param lib
///    Pointer to the library context whose socket poll linked list will be
///    searched.
/// @param sock
///    Socket to find corresponding poll entry for.
/// @param prev
///    Address of variable that, if poll entry is found, receives pointer to the
///    entry preceding it in the list, and otherwise receives pointer to the
///    last entry in the list. If such entry would be before the beginning of
///    the list, it receives `nullptr`.
/// @return Pointer to the poll entry for @p sock if found, otherwise `nullptr`.
[[gnu::pure, gnu::nonnull(1, 3), gnu::access(write_only, 3)]]
static inline tsci_poll_ent *_Nullable tsci_find_poll(
    const tsc_lib_ctx *_Nonnull lib, curl_socket_t sock,
    tsci_poll_ent *_Nullable *_Nonnull prev) {
  *prev = nullptr;
  for (auto ent = lib->poll_ents; ent; ent = ent->next) {
    if (ent->socket == sock) {
      return ent;
    }
    *prev = ent;
  };
  return nullptr;
}

/// Free all resources used by a library context instance and delete it.
///
/// @param lib
///    Pointer to the library context to destroy.
[[gnu::visibility("internal"), gnu::nonnull(1),
  clang::ownership_takes(tsc_lib_ctx, 1)]]
void tsci_lib_destroy(tsc_lib_ctx *_Nonnull lib);

/// Setup libuv event loop for a library context.
///
/// @param lib
///    Pointer to the library context to setup event loop for.
/// @param [out] res
///    Optional address of variable that receives the error if operation fails.
/// @return Value indicating whether the operation succeeded.
[[gnu::visibility("internal"), gnu::nonnull(1), gnu::access(write_only, 2)]]
bool tsci_setup_uv_loop(tsc_lib_ctx *_Nonnull lib, tsc_res *_Nullable res);

/// Event loop thread procedure that sets up and runs libuv loop.
///
/// @param arg
///    Pointer to the library context owning the loop.
[[gnu::visibility("internal"), gnu::nonnull(1)]]
void tsci_event_loop(void *_Nonnull arg);
