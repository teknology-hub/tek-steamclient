//===-- lib_ctx.cpp - library context implementation ----------------------===//
//
// Copyright (c) 2025-2026 Nuclearist <nuclearist@teknology-hub.com>
// Part of tek-steamclient, under the GNU General Public License v3.0 or later
// See https://github.com/teknology-hub/tek-steamclient/blob/main/COPYING for
//    license information.
// SPDX-License-Identifier: GPL-3.0-or-later
//
//===----------------------------------------------------------------------===//
///
/// @file
/// Implementation of library context functions.
///
//===----------------------------------------------------------------------===//
#include "lib_ctx.hpp"

#include "common/error.h"
#include "config.h"
#include "lib_ctx_accessors.h"
#include "os.h"
#include "tek-steamclient/base.h"
#include "tek/steamclient/cm/msg_payloads/os_type.pb.h"
#include "ws_conn.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <curl/curl.h>
#include <format>
#include <functional>
#include <locale>
#include <memory>
#include <mutex>
#include <new>
#include <ranges>
#include <sqlite3.h>
#include <string>
#include <string_view>
#include <utility>
#include <uv.h>

namespace tek::steamclient {

namespace {

using cm::msg_payloads::OsType;

class scope_exit {
  std::function<void()> func;

public:
  constexpr scope_exit(std::function<void()> &&func) noexcept : func{func} {}
  constexpr ~scope_exit() { func(); }
  constexpr void release() noexcept {
    func = {[] {}};
  }
};

/// Current cache database schema version. Updated when table names and/or
///    layout are changed.
static constexpr int db_ver_current{1};

//===-- Private functions -------------------------------------------------===//

/// WebSocket connection poll callback.
[[using gnu: nonnull(1), access(read_write, 1)]]
static void ws_poll_cb(uv_poll_t *_Nonnull poll, int status, int events) {
  auto &conn{*reinterpret_cast<ws_conn *>(
      uv_handle_get_data(reinterpret_cast<const uv_handle_t *>(poll)))};
  if (status < 0) {
    if (status == UV_EBADF) {
      conn.handle_disconnection(TSCI_WS_CLOSE_CODE_ABNORMAL);
    }
    return;
  }
  if (events & (UV_READABLE | UV_DISCONNECT)) {
    if (conn.recv() != CURLE_OK) {
      conn.handle_disconnection(TSCI_WS_CLOSE_CODE_ABNORMAL);
      return;
    }
    if (!conn.connected || (events & UV_DISCONNECT)) {
      return;
    }
  }
  if (events & UV_WRITABLE) {
    if (conn.send() != CURLE_OK) {
      conn.handle_disconnection(TSCI_WS_CLOSE_CODE_ABNORMAL);
    } else if (!(conn.poll_events & UV_WRITABLE)) {
      uv_poll_start(poll, conn.poll_events, ws_poll_cb);
    }
  }
}

/// Process pending curl multi completion messages.
static void process_curl_msgs(lib_ctx &ctx) {
  int num_queued;
  do {
    const auto msg{curl_multi_info_read(ctx.curlm.get(), &num_queued)};
    if (!msg) {
      break;
    }
    ws_conn *conn;
    curl_easy_getinfo(msg->easy_handle, CURLINFO_PRIVATE, &conn);
    scope_exit rm_handle{[curlm{ctx.curlm.get()}, curl{msg->easy_handle}] {
      curl_multi_remove_handle(curlm, curl);
    }};
    if (msg->data.result != CURLE_OK) {
      conn->handle_connection(msg->data.result);
      continue;
    }
    curl_socket_t sock;
    curl_easy_getinfo(msg->easy_handle, CURLINFO_ACTIVESOCKET, &sock);
    const auto [it, emplaced]{ctx.poll_handles.try_emplace(sock)};
    if (emplaced) {
      if (uv_poll_init_socket(ctx.loop, &it->second, sock) != 0) {
        conn->handle_connection(CURLE_OUT_OF_MEMORY);
        continue;
      }
    }
    uv_handle_set_data(reinterpret_cast<uv_handle_t *>(&it->second), conn);
    conn->poll_events = UV_READABLE | UV_DISCONNECT;
    if (uv_poll_start(&it->second, conn->poll_events, ws_poll_cb) != 0) {
      conn->handle_connection(CURLE_OUT_OF_MEMORY);
      continue;
    }
    rm_handle.release();
    ++conn->ref_count;
    conn->connected = true;
    conn->handle_connection(CURLE_OK);
  } while (num_queued);
}

static void close_cb(uv_handle_t *_Nonnull handle) noexcept {
  auto &ctx{*reinterpret_cast<lib_ctx *>(uv_handle_get_data(handle))};
  if (ctx.ref_count.fetch_sub(1, std::memory_order::relaxed) == 1) {
    delete &ctx;
  }
}

/// Libuv event loop async callback.
[[using gnu: nonnull(1), access(read_write, 1)]]
static void async_cb(uv_async_t *_Nonnull async) {
  auto &ctx{*reinterpret_cast<lib_ctx *>(
      uv_handle_get_data(reinterpret_cast<const uv_handle_t *>(async)))};
  if (ctx.state.load(std::memory_order::relaxed) == loop_state::stopped) {
    uv_close(reinterpret_cast<uv_handle_t *>(&ctx.curlm_timer), close_cb);
    uv_close(reinterpret_cast<uv_handle_t *>(&ctx.loop_async), close_cb);
    return;
  }
  const std::scoped_lock lock{ctx.conn_mtx};
  while (!ctx.writable_queue.empty()) {
    auto &conn{*ctx.writable_queue.front()};
    for (const std::scoped_lock msg_lock{conn.pending_msgs_mtx};
         auto &msg : conn.pending_msgs) {
      if (msg.timer && *msg.state == timer_state::inactive) {
        if (uv_timer_init(ctx.loop, msg.timer) == 0) {
          uv_handle_set_data(reinterpret_cast<uv_handle_t *>(msg.timer),
                             msg.data);
          uv_timer_start(msg.timer, msg.timer_cb, msg.timeout, 0);
          *msg.state = timer_state::active;
          ++conn.ref_count;
        }
      }
    }
    if (conn.send_expected.load(std::memory_order::relaxed) &&
        !(conn.poll_events & UV_WRITABLE)) {
      conn.poll_events |= UV_WRITABLE;
      curl_socket_t sock;
      curl_easy_getinfo(conn.curl.get(), CURLINFO_ACTIVESOCKET, &sock);
      const auto it{ctx.poll_handles.find(sock)};
      if (it != ctx.poll_handles.end()) {
        uv_poll_start(&it->second, conn.poll_events, ws_poll_cb);
      }
    }
    ctx.writable_queue.pop_front();
  }
  if (ctx.conn_queue.empty()) {
    return;
  }
  while (!ctx.conn_queue.empty()) {
    const scope_exit pop{[&ctx] { ctx.conn_queue.pop_front(); }};
    auto &req{ctx.conn_queue.front()};
    auto &conn{req.conn};
    conn.url = std::move(req.url);
    if (!conn.curl) {
      conn.curl.reset(curl_easy_init());
      if (!conn.curl) {
        conn.handle_connection(CURLE_OUT_OF_MEMORY);
        continue;
      }
      curl_easy_setopt(conn.curl.get(), CURLOPT_PRIVATE, &conn);
      curl_easy_setopt(conn.curl.get(), CURLOPT_CONNECT_ONLY, 2L);
      curl_easy_setopt(conn.curl.get(), CURLOPT_FAILONERROR, 1L);
      curl_easy_setopt(conn.curl.get(), CURLOPT_NOSIGNAL, 1L);
      curl_easy_setopt(conn.curl.get(), CURLOPT_TIMEOUT_MS, req.timeout_ms);
      curl_easy_setopt(conn.curl.get(), CURLOPT_USERAGENT, TSC_UA);
    }
    curl_easy_setopt(conn.curl.get(), CURLOPT_URL, conn.url.data());
    if (curl_multi_add_handle(ctx.curlm.get(), conn.curl.get()) != CURLM_OK) {
      conn.curl.reset();
      conn.handle_connection(CURLE_FAILED_INIT);
    }
  }
  int running_handles;
  curl_multi_socket_action(ctx.curlm.get(), CURL_SOCKET_TIMEOUT, 0,
                           &running_handles);
  process_curl_msgs(ctx);
}

/// Libuv callback for poll handles used by curl multi.
[[using gnu: nonnull(1), access(read_write, 1)]]
static void poll_cb(uv_poll_t *_Nonnull poll, int status, int events) {
  auto &ctx{*reinterpret_cast<lib_ctx *>(
      uv_handle_get_data(reinterpret_cast<const uv_handle_t *>(poll)))};
  using val_type = decltype(ctx.poll_handles)::value_type;
  const auto sock{reinterpret_cast<const val_type *>(
                      reinterpret_cast<const unsigned char *>(poll) -
                      offsetof(val_type, second))
                      ->first};
  if (status < 0) {
    int running_handles;
    curl_multi_socket_action(ctx.curlm.get(), sock, CURL_CSELECT_ERR,
                             &running_handles);
    if (status == UV_EBADF) {
      uv_close(reinterpret_cast<uv_handle_t *>(poll), [](auto poll) {
        auto &ctx{*reinterpret_cast<lib_ctx *>(uv_handle_get_data(poll))};
        ctx.poll_handles.erase(
            reinterpret_cast<const val_type *>(
                reinterpret_cast<const unsigned char *>(poll) -
                offsetof(val_type, second))
                ->first);
      });
    }
    return;
  }
  int bitmask{};
  if (events & UV_READABLE) {
    bitmask |= CURL_CSELECT_IN;
  }
  if (events & UV_WRITABLE) {
    bitmask |= CURL_CSELECT_OUT;
  }
  int running_handles;
  curl_multi_socket_action(ctx.curlm.get(), sock, bitmask, &running_handles);
  process_curl_msgs(ctx);
}

/// Libuv callback for timer handle used by curl multi.
[[using gnu: nonnull(1), access(read_write, 1)]]
static void timer_cb(uv_timer_t *_Nonnull timer) {
  auto &ctx{*reinterpret_cast<lib_ctx *>(
      uv_handle_get_data(reinterpret_cast<const uv_handle_t *>(timer)))};
  int running_handles;
  curl_multi_socket_action(ctx.curlm.get(), CURL_SOCKET_TIMEOUT, 0,
                           &running_handles);
  process_curl_msgs(ctx);
}

/// curl multi timer callback.
[[using gnu: nonnull(3), access(read_write, 3)]]
static int curltimer_cb(CURLM *, long timeout_ms, void *_Nonnull clientp) {
  auto &ctx{*reinterpret_cast<lib_ctx *>(clientp)};
  const int res{timeout_ms < 0 ? uv_timer_stop(&ctx.curlm_timer)
                               : uv_timer_start(&ctx.curlm_timer, timer_cb,
                                                timeout_ms, 0)};
  return res == 0 ? 0 : -1;
}

/// curl multi socket callback.
[[using gnu: nonnull(4), access(read_write, 4)]]
static int curlsocket_cb(CURL *, curl_socket_t sock, int what,
                         void *_Nonnull clientp, void *) {
  auto &ctx{*reinterpret_cast<lib_ctx *>(clientp)};
  if (what == CURL_POLL_REMOVE) {
    const auto it{ctx.poll_handles.find(sock)};
    if (it != ctx.poll_handles.end()) {
      const auto data{uv_handle_get_data(
          reinterpret_cast<const uv_handle_t *>(&it->second))};
      if (data == &ctx) {
        uv_poll_stop(&it->second);
      }
      // Otherwise the socket is managed by a ws_conn
    }
    return 0;
  }
  const auto [it, emplaced]{ctx.poll_handles.try_emplace(sock)};
  if (emplaced) {
    if (uv_poll_init_socket(ctx.loop, &it->second, sock) != 0) {
      return -1;
    }
    uv_handle_set_data(reinterpret_cast<uv_handle_t *>(&it->second), &ctx);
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
  return uv_poll_start(&it->second, events, poll_cb) == 0 ? 0 : -1;
}

static bool setup_loop(lib_ctx &ctx, tsc_res &res) {
  ctx.curlm.reset(curl_multi_init());
  if (!ctx.curlm) {
    res = tsc_mkres_basic(TSC_STATUS_curlm_init);
    return false;
  }
  curl_multi_setopt(ctx.curlm.get(), CURLMOPT_SOCKETDATA, &ctx);
  curl_multi_setopt(ctx.curlm.get(), CURLMOPT_TIMERDATA, &ctx);
  curl_multi_setopt(ctx.curlm.get(), CURLMOPT_SOCKETFUNCTION, curlsocket_cb);
  curl_multi_setopt(ctx.curlm.get(), CURLMOPT_TIMERFUNCTION, curltimer_cb);
  if (uv_async_init(ctx.loop, &ctx.loop_async, async_cb) != 0) {
    res = tsc_mkres_basic(TSC_STATUS_uv_async_init);
    return false;
  }
  uv_handle_set_data(reinterpret_cast<uv_handle_t *>(&ctx.loop_async), &ctx);
  ctx.ref_count.fetch_add(1, std::memory_order::relaxed);
  scope_exit async_close{[&ctx] {
    uv_close(reinterpret_cast<uv_handle_t *>(&ctx.loop_async), close_cb);
  }};
  if (uv_timer_init(ctx.loop, &ctx.curlm_timer) != 0) {
    res = tsc_mkres_basic(TSC_STATUS_uv_async_init);
    return false;
  }
  uv_handle_set_data(reinterpret_cast<uv_handle_t *>(&ctx.curlm_timer), &ctx);
  ctx.ref_count.fetch_add(1, std::memory_order::relaxed);
  async_close.release();
  return true;
}

/// Initialize libuv event loop and run it.
///
/// @param [in, out] arg
///    Pointer to the library context to run event loop for.
[[using gnu: nonnull(1), access(read_write, 1)]]
static void event_loop(void *_Nonnull arg) noexcept {
  uv_thread_setname("tsc event loop");
  auto &ctx{*reinterpret_cast<lib_ctx *>(arg)};
  scope_exit fail{[&ctx] {
    ctx.state.store(loop_state::error, std::memory_order::release);
    tsci_os_futex_wake(reinterpret_cast<std::atomic_uint32_t *>(&ctx.state));
  }};
  uv_loop_t loop;
  ctx.loop = &loop;
  if (uv_loop_init(&loop) != 0) {
    ctx.init_err = tsc_mkres_basic(TSC_STATUS_uv_loop_init);
    return;
  }
  const scope_exit run_loop{[&loop] {
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
  }};
  if (!setup_loop(ctx, ctx.init_err)) {
    return;
  }
  fail.release();
  ctx.state.store(loop_state::running, std::memory_order::relaxed);
  tsci_os_futex_wake(reinterpret_cast<std::atomic_uint32_t *>(&ctx.state));
}

/// Determine Steam's OS type value based on fetched OS version.
/// @return An OS type value.
static OsType get_os_type() noexcept {
  const auto version{tsci_os_get_version()};
#ifdef _WIN32
  switch (version.major) {
  case 10:
    return version.build >= 22000 ? OsType::OS_TYPE_WIN_11
                                  : OsType::OS_TYPE_WINDOWS_10;
  default:
    return OsType::OS_TYPE_WIN_UNKNOWN;
  }
#elifdef __linux__ // def _WIN32
  switch (version.major) {
  case 4:
    switch (version.minor) {
    case 14:
      return OsType::OS_TYPE_LINUX_414;
    case 19:
      return OsType::OS_TYPE_LINUX_419;
    default:
      return OsType::OS_TYPE_LINUX_4X;
    }
  case 5:
    switch (version.minor) {
    case 10:
      return OsType::OS_TYPE_LINUX_510;
    default:
      return OsType::OS_TYPE_LINUX_5X;
    }
  case 6:
    return OsType::OS_TYPE_LINUX_6X;
  case 7:
    return OsType::OS_TYPE_LINUX_7X;
  default:
    return OsType::OS_TYPE_LINUX_UNKNOWN;
  }
#elifdef __APPLE__ // def _WIN32 elifdef __linux__
  switch (version.major) {
  case 22:
    return OsType::OS_TYPE_MAC_OS_13;
  case 23:
    return OsType::OS_TYPE_MAC_OS_14;
  case 24:
    return OsType::OS_TYPE_MAC_OS_15;
  default:
    return OsType::OS_TYPE_MAC_OS_UNKNOWN;
  }
#endif             // def _WIN32 elifdef __linux__ elifdef __APPLE__
}

} // namespace

} // namespace tek::steamclient

using namespace tek::steamclient;

extern "C" {

//===-- Internal functions ------------------------------------------------===//

sqlite3 *tsci_lib_get_cache(tsc_lib_ctx *lib) { return lib->cache; }

_Atomic(uint32_t) *tsci_lib_get_cache_ftx(tsc_lib_ctx *lib) {
  return &lib->cache_ftx;
}

//===-- Public functions --------------------------------------------------===//

const char *tsc_version(void) { return TSC_VERSION; }

void tsc_lib_destroy(tsc_lib_ctx *lib) {
  lib->state.store(loop_state::stopped, std::memory_order::relaxed);
  uv_async_send(&lib->loop_async);
  if (lib->loop_thread) {
    uv_thread_join(&lib->loop_thread);
    delete lib;
  }
  curl_global_cleanup();
}

tsc_lib_ctx *tsc_lib_create(void *cache, void *loop, tsc_res *res) {
  // Initialize libcurl and allocate the context
  if (const auto curl_res{curl_global_init(CURL_GLOBAL_DEFAULT)};
      curl_res != CURLE_OK) {
    const auto inner{reinterpret_cast<tsc_res *>(std::malloc(sizeof(tsc_res)))};
    if (inner) {
      *inner = {.curle = {.type = TSC_RES_TYPE_curle,
                          .errc = curl_res,
                          .http_status{},
                          .url{}},
                .inner{}};
    }
    *res = {.status = {.type = TSC_RES_TYPE_status,
                       .status = TSC_STATUS_curl_global_init},
            .inner = inner};
    return nullptr;
  }
  scope_exit curl_cleanup{curl_global_cleanup};
  std::unique_ptr<tsc_lib_ctx> ctx{new (std::nothrow) tsc_lib_ctx{}};
  if (!ctx) {
    *res = tsc_mkres_basic(TSC_STATUS_mem_alloc);
    return nullptr;
  }
  const auto curl_info{curl_version_info(CURLVERSION_NOW)};
  for (auto proto{curl_info->protocols}; *proto; ++proto) {
    if (std::string_view{*proto} == "wss") {
      ctx->wss_supported = true;
      break;
    }
  }
  if (loop) {
    ctx->loop = reinterpret_cast<uv_loop_t *>(loop);
    if (!setup_loop(*ctx, *res)) {
      if (ctx->ref_count.load(std::memory_order::relaxed)) {
        std::ignore = ctx.release();
      }
      return nullptr;
    }
  } else {
    ctx->ref_count.fetch_add(1, std::memory_order::acq_rel);
    if (uv_thread_create(&ctx->loop_thread, event_loop, ctx.get()) != 0) {
      *res = tsc_mkres_basic(TSC_STATUS_uv_thread_create);
      return nullptr;
    }
    tsci_os_futex_wait(reinterpret_cast<std::atomic_uint32_t *>(&ctx->state),
                       static_cast<std::uint32_t>(loop_state::stopped), 5000);
    if (ctx->state.load(std::memory_order::acquire) == loop_state::error) {
      *res = ctx->init_err;
      uv_thread_join(&ctx->loop_thread);
      return nullptr;
    }
  }
  scope_exit stop_loop{[&ctx] {
    ctx->state.store(loop_state::stopped, std::memory_order::relaxed);
    uv_async_send(&ctx->loop_async);
    if (ctx->loop_thread) {
      uv_thread_join(&ctx->loop_thread);
    } else {
      std::ignore = ctx.release();
    }
  }};
  ctx->os_type = get_os_type();
  const auto sqlite_err{
      [res](tsc_status errc, int sres, const std::string &path = {}) {
        const auto inner{reinterpret_cast<tsc_res *>(
            std::malloc(sizeof(tsc_res) + path.length() + 1))};
        if (inner) {
          const auto path_buf{reinterpret_cast<char *>(&inner[1])};
          *inner = {.sqlite = {.type = TSC_RES_TYPE_sqlite,
                               .errc = sres,
                               .db_path = path_buf},
                    .inner{}};
          std::ranges::copy(path.begin(), path.end() + 1, path_buf);
        }
        *res = {.status = {.type = TSC_RES_TYPE_status, .status = errc},
                .inner = inner};
      }};
  if (cache) {
    ctx->cache = reinterpret_cast<sqlite3 *>(cache);
  } else {
    // Get cache file path
    const std::unique_ptr<tsc_os_char, decltype(&std::free)> cache_dir{
        tsci_os_get_cache_dir(), std::free};
    if (!cache_dir) {
      *res = tsc_mkres_basic(TSC_STATUS_cache_dir_path);
      return nullptr;
    }
    const int cache_dir_len{tsci_os_pstr_strlen(cache_dir.get())};
    std::string cache_file_path;
    constexpr std::string_view cache_file_rel_path{
        TSCI_OS_PATH_SEP_CHAR_STR "tek-steamclient" TSCI_OS_PATH_SEP_CHAR_STR
                                  "cache.sqlite3"};
    cache_file_path.reserve(cache_dir_len + cache_file_rel_path.length());
    cache_file_path.resize(cache_dir_len);
    tsci_os_pstr_to_str(cache_dir.get(), cache_file_path.data());
    cache_file_path.append(cache_file_rel_path);
    // Open the database connection
    auto &db{ctx->cache};
    if (const int sres{sqlite3_open_v2(
            cache_file_path.data(), &db,
            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr)};
        sres != SQLITE_OK) {
      if (db) {
        sqlite3_close_v2(db);
      }
      if (sres != SQLITE_CANTOPEN) {
        sqlite_err(TSC_STATUS_cache_db_open, sres, cache_file_path);
        return nullptr;
      }
      // Most likely the parent directory doesn't exist yet, create the cache
      //    directory and its tek-steamclient subdirectory if they are missing
      const auto cache_dir_handle{tsci_os_dir_create(cache_dir.get())};
      if (cache_dir_handle == TSCI_OS_INVALID_HANDLE) {
        const auto errc{tsci_os_get_last_error()};
        const auto cache_dir_view{std::basic_string_view{cache_dir.get()}};
        const auto inner{reinterpret_cast<tsc_res *>(
            std::malloc(sizeof(tsc_res) +
                        (cache_dir_view.length() + 1) * sizeof(tsc_os_char)))};
        if (inner) {
          const auto path_buf{reinterpret_cast<tsc_os_char *>(&inner[1])};
          *inner = {.os = {.type = TSC_RES_TYPE_os,
                           .errc = errc,
                           .io_type = TSC_IO_TYPE_open,
                           .path = path_buf},
                    .inner{}};
          std::ranges::copy(cache_dir_view.begin(), cache_dir_view.end() + 1,
                            path_buf);
        }
        *res = {.status = {.type = TSC_RES_TYPE_status,
                           .status = TSC_STATUS_cache_dir_open},
                .inner = inner};
        return nullptr;
      }
      const auto tsc_subdir_handle{tsci_os_dir_create_at(
          cache_dir_handle, TSC_OS_STR("tek-steamclient"))};
      tsci_os_close_handle(cache_dir_handle);
      if (tsc_subdir_handle == TSCI_OS_INVALID_HANDLE) {
        const auto errc{tsci_os_get_last_error()};
        const auto path{std::basic_string<tsc_os_char>{cache_dir.get()}.append(
            TSC_OS_STR("" TSCI_OS_PATH_SEP_CHAR_STR "tek-steamclient"))};
        const auto inner{reinterpret_cast<tsc_res *>(std::malloc(
            sizeof(tsc_res) + (path.length() + 1) * sizeof(tsc_os_char)))};
        if (inner) {
          const auto path_buf{reinterpret_cast<tsc_os_char *>(&inner[1])};
          *inner = {.os = {.type = TSC_RES_TYPE_os,
                           .errc = errc,
                           .io_type = TSC_IO_TYPE_open,
                           .path = path_buf},
                    .inner{}};
          std::ranges::copy(path.begin(), path.end() + 1, path_buf);
        }
        *res = {.status = {.type = TSC_RES_TYPE_status,
                           .status = TSC_STATUS_cache_dir_open},
                .inner = inner};
        return nullptr;
      }
      tsci_os_close_handle(tsc_subdir_handle);
      // Try opening the database connection again
      if (const int sres{sqlite3_open_v2(
              cache_file_path.data(), &db,
              SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr)};
          sres != SQLITE_OK) {
        if (db) {
          sqlite3_close_v2(db);
        }
        sqlite_err(TSC_STATUS_cache_db_open, sres, cache_file_path);
        return nullptr;
      }
    }
    ctx->cache_storage.reset(db);
  } // if (cache) else
  const auto db{ctx->cache};
  if (const int sres{sqlite3_exec(db, "PRAGMA foreign_keys = ON", nullptr,
                                  nullptr, nullptr)};
      sres != SQLITE_OK) {
    sqlite_err(TSC_STATUS_cache_db_open, sres);
    return nullptr;
  }
  int db_ver;
  sqlite3_stmt *stmt_ptr;
  std::string_view query{"PRAGMA user_version"};
  if (int sres{sqlite3_prepare_v2(db, query.data(), query.length() + 1,
                                  &stmt_ptr, nullptr)};
      sres == SQLITE_OK) {
    const std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)> stmt{
        stmt_ptr, sqlite3_finalize};
    switch (sres = sqlite3_step(stmt.get())) {
    case SQLITE_ROW:
      db_ver = sqlite3_column_int(stmt.get(), 0);
      break;
    case SQLITE_DONE:
      db_ver = 0;
      break;
    default:
      sqlite_err(TSC_STATUS_cache_ver_query, sres);
      return nullptr;
    }
  } else {
    sqlite_err(TSC_STATUS_cache_ver_query, sres);
    return nullptr;
  }
  if (db_ver != db_ver_current) {
    if (const int sres{sqlite3_exec(db, "BEGIN", nullptr, nullptr, nullptr)};
        sres != SQLITE_OK) {
      sqlite_err(TSC_STATUS_cache_trans_begin, sres);
      return nullptr;
    }
    scope_exit commit{
        [db] { sqlite3_exec(db, "COMMIT", nullptr, nullptr, nullptr); }};
    // Fetch the names of all tables, then drop them and create new ones
    std::vector<std::string> tables;
    query = "SELECT tbl_name FROM sqlite_schema WHERE type = 'table'";
    if (int sres{sqlite3_prepare_v2(db, query.data(), query.length() + 1,
                                    &stmt_ptr, nullptr)};
        sres == SQLITE_OK) {
      const std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)> stmt{
          stmt_ptr, sqlite3_finalize};
      for (sres = sqlite3_step(stmt.get()); sres == SQLITE_ROW;
           sres = sqlite3_step(stmt.get())) {
        tables.emplace_back(std::string{
            reinterpret_cast<const char *>(sqlite3_column_text(stmt.get(), 0)),
            static_cast<std::size_t>(sqlite3_column_bytes(stmt.get(), 0))});
      }
    } else {
      sqlite_err(TSC_STATUS_cache_db_tbl_names, sres);
      return nullptr;
    }
    for (std::array<char, 128> query; const auto &table : tables) {
      *std::format_to_n(query.data(), query.size() - 1, std::locale::classic(),
                        "DROP TABLE {}", table)
           .out = '\0';
      if (const int sres{
              sqlite3_exec(db, query.data(), nullptr, nullptr, nullptr)};
          sres != SQLITE_OK) {
        sqlite_err(TSC_STATUS_cache_db_tbl_drop, sres);
        return nullptr;
      }
    }
    if (const int sres{sqlite3_exec(
            db,
            "CREATE TABLE dk (depot_id INTEGER PRIMARY KEY, key BLOB NOT NULL)",
            nullptr, nullptr, nullptr)};
        sres != SQLITE_OK) {
      sqlite_err(TSC_STATUS_cache_db_tbl_create, sres);
      return nullptr;
    }
    if (const int sres{sqlite3_exec(db,
                                    "CREATE TABLE pat (app_id INTEGER PRIMARY "
                                    "KEY, token INTEGER NOT NULL)",
                                    nullptr, nullptr, nullptr)};
        sres != SQLITE_OK) {
      sqlite_err(TSC_STATUS_cache_db_tbl_create, sres);
      return nullptr;
    }
    if (const int sres{sqlite3_exec(db,
                                    "CREATE TABLE cm_srvs (hostname TEXT, port "
                                    "INTEGER, PRIMARY KEY (hostname, port))",
                                    nullptr, nullptr, nullptr)};
        sres != SQLITE_OK) {
      sqlite_err(TSC_STATUS_cache_db_tbl_create, sres);
      return nullptr;
    }
#ifdef TSCB_S3C
    if (const int sres{
            sqlite3_exec(db,
                         "CREATE TABLE s3_srvs (id INTEGER PRIMARY KEY, url "
                         "TEXT UNIQUE NOT NULL, timestamp INTEGER)",
                         nullptr, nullptr, nullptr)};
        sres != SQLITE_OK) {
      sqlite_err(TSC_STATUS_cache_db_tbl_create, sres);
      return nullptr;
    }
    if (const int sres{sqlite3_exec(
            db,
            "CREATE TABLE s3_entries (app_id INTEGER, depot_id INTEGER, srv_id "
            "INTEGER, PRIMARY KEY (app_id, depot_id, srv_id), FOREIGN KEY "
            "(srv_id) REFERENCES s3_srvs(id) ON DELETE CASCADE)",
            nullptr, nullptr, nullptr)};
        sres != SQLITE_OK) {
      sqlite_err(TSC_STATUS_cache_db_tbl_create, sres);
      return nullptr;
    }
#endif // def TSCB_S3C
    std::array<char, 32> ver_query;
    *std::format_to_n(ver_query.data(), ver_query.size() - 1,
                      std::locale::classic(), "PRAGMA user_version = {}",
                      db_ver_current)
         .out = '\0';
    if (const int sres{
            sqlite3_exec(db, ver_query.data(), nullptr, nullptr, nullptr)};
        sres != SQLITE_OK) {
      sqlite_err(TSC_STATUS_cache_ver_write, sres);
      return nullptr;
    }
    commit.release();
    if (const int sres{sqlite3_exec(db, "COMMIT", nullptr, nullptr, nullptr)};
        sres != SQLITE_OK) {
      sqlite_err(TSC_STATUS_cache_trans_commit, sres);
      return nullptr;
    }
  }
  // Get CM server list
  query = "SELECT hostname, port FROM cm_srvs";
  if (sqlite3_prepare_v2(db, query.data(), query.length() + 1, &stmt_ptr,
                         nullptr) == SQLITE_OK) {
    const std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)> stmt{
        stmt_ptr, sqlite3_finalize};
    for (int sres{sqlite3_step(stmt.get())}; sres == SQLITE_ROW;
         sres = sqlite3_step(stmt.get())) {
      ctx->cm_servers.emplace_back(
          std::string{
              reinterpret_cast<const char *>(
                  sqlite3_column_text(stmt.get(), 0)),
              static_cast<std::size_t>(sqlite3_column_bytes(stmt.get(), 0))},
          sqlite3_column_int(stmt.get(), 1));
    }
    ctx->cm_servers.shrink_to_fit();
    ctx->cm_servers_iter = ctx->cm_servers.cbegin();
  }
  stop_loop.release();
  curl_cleanup.release();
  return ctx.release();
}

} // extern "C"
