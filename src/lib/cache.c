//===-- cache.c - library cache implementation ----------------------------===//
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
/// Implementation of library context cache API.
///
//===----------------------------------------------------------------------===//
#include "tek-steamclient/cache.h"

#include "lib_ctx_accessors.h"
#include "os.h"
#include "tek-steamclient/base.h"

#include <sqlite3.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

bool tsc_cache_dk_add(tsc_lib_ctx *lib, size_t n, const uint32_t *depot_ids,
                      const tsc_aes256_key *keys) {
  constexpr char query[] = "INSERT INTO dk (depot_id, key) VALUES (?, ?)";
  sqlite3_stmt *stmt;
  if (sqlite3_prepare_v2(tsci_lib_get_cache(lib), query, sizeof query, &stmt,
                         nullptr) != SQLITE_OK) {
    return false;
  }
  bool res = false;
  for (size_t i = 0; i < n; ++i) {
    if (sqlite3_bind_int(stmt, 1, (int)depot_ids[i]) != SQLITE_OK) {
      goto finalize_stmt;
    }
    if (sqlite3_bind_blob(stmt, 2, &keys[i], sizeof *keys, SQLITE_STATIC) !=
        SQLITE_OK) {
      goto finalize_stmt;
    }
    const int res = sqlite3_step(stmt);
    if (res != SQLITE_DONE && res != SQLITE_CONSTRAINT) {
      goto finalize_stmt;
    }
    if (sqlite3_reset(stmt) != SQLITE_OK) {
      goto finalize_stmt;
    }
  }
  res = true;
finalize_stmt:
  sqlite3_finalize(stmt);
  return res;
}

bool tsc_cache_dk_clear(tsc_lib_ctx *lib) {
  return sqlite3_exec(tsci_lib_get_cache(lib), "DELETE FROM dk", nullptr,
                      nullptr, nullptr) == SQLITE_OK;
}

bool tsc_cache_dk_del(tsc_lib_ctx *lib, size_t n, const uint32_t *depot_ids) {
  constexpr char query[] = "DELETE FROM dk WHERE depot_id = ?";
  sqlite3_stmt *stmt;
  if (sqlite3_prepare_v2(tsci_lib_get_cache(lib), query, sizeof query, &stmt,
                         nullptr) != SQLITE_OK) {
    return false;
  }
  bool res = false;
  for (size_t i = 0; i < n; ++i) {
    if (sqlite3_bind_int(stmt, 1, (int)depot_ids[i]) != SQLITE_OK) {
      goto finalize_stmt;
    }
    if (sqlite3_step(stmt) != SQLITE_DONE) {
      goto finalize_stmt;
    }
    if (sqlite3_reset(stmt) != SQLITE_OK) {
      goto finalize_stmt;
    }
  }
  res = true;
finalize_stmt:
  sqlite3_finalize(stmt);
  return res;
}

bool tsc_cache_dk_get(tsc_lib_ctx *lib, uint32_t depot_id,
                      tsc_aes256_key *key) {
  constexpr char query[] = "SELECT key FROM dk WHERE depot_id = ?";
  sqlite3_stmt *stmt;
  if (sqlite3_prepare_v2(tsci_lib_get_cache(lib), query, sizeof query, &stmt,
                         nullptr) != SQLITE_OK) {
    return false;
  }
  bool res = false;
  if (sqlite3_bind_int(stmt, 1, (int)depot_id) != SQLITE_OK) {
    goto finalize_stmt;
  }
  if (sqlite3_step(stmt) != SQLITE_ROW) {
    goto finalize_stmt;
  }
  memcpy(key, sqlite3_column_blob(stmt, 0), sizeof *key);
  res = true;
finalize_stmt:
  sqlite3_finalize(stmt);
  return res;
}

bool tsc_cache_dk_get_n(tsc_lib_ctx *lib, tsc_cache_dk_ptrs *ptrs) {
  sqlite3_stmt *stmt;
  bool res = false;
  if (ptrs->n == SIZE_MAX) {
    auto const ftx = tsci_lib_get_cache_ftx(lib);
    while (!atomic_compare_exchange_strong_explicit(
        ftx, &(uint32_t){0}, 1, memory_order_acquire, memory_order_relaxed)) {
      tsci_os_futex_wait(ftx, 1, 5000);
    }
    auto const cache = tsci_lib_get_cache(lib);
    if (sqlite3_exec(cache, "BEGIN", nullptr, nullptr, nullptr) != SQLITE_OK) {
      goto release_ftx;
    }
    constexpr char query1[] = "SELECT COUNT(*) FROM dk";
    if (sqlite3_prepare_v2(cache, query1, sizeof query1, &stmt, nullptr) !=
        SQLITE_OK) {
      goto commit_transaction;
    }
    if (sqlite3_step(stmt) != SQLITE_ROW) {
      goto finalize_stmt1;
    }
    auto const n = (size_t)sqlite3_column_int64(stmt, 0);
    sqlite3_finalize(stmt);
    if (!n) {
      ptrs->n = 0;
      ptrs->depot_ids = nullptr;
      ptrs->keys = nullptr;
      res = true;
      goto commit_transaction;
    }
    constexpr char query2[] = "SELECT depot_id, key FROM dk";
    if (sqlite3_prepare_v2(cache, query2, sizeof query2, &stmt, nullptr) !=
        SQLITE_OK) {
      goto commit_transaction;
    }
    uint32_t *depot_ids = malloc(n * sizeof *depot_ids);
    if (!depot_ids) {
      goto finalize_stmt1;
    }
    tsc_aes256_key *keys = malloc(n * sizeof *keys);
    if (!keys) {
      goto free_depot_ids;
    }
    int step_res = sqlite3_step(stmt);
    for (size_t i = 0; step_res == SQLITE_ROW;
         step_res = sqlite3_step(stmt), ++i) {
      if (i >= n) {
        step_res = SQLITE_DONE;
        break;
      }
      depot_ids[i] = (uint32_t)sqlite3_column_int(stmt, 0);
      memcpy(&keys[i], sqlite3_column_blob(stmt, 1), sizeof *keys);
    }
    if (step_res != SQLITE_DONE) {
      goto free_keys;
    }
    ptrs->n = n;
    ptrs->depot_ids = depot_ids;
    depot_ids = nullptr;
    ptrs->keys = keys;
    keys = nullptr;
    res = true;
  free_keys:
    if (keys) {
      free(keys);
    }
  free_depot_ids:
    if (depot_ids) {
      free(depot_ids);
    }
  finalize_stmt1:
    sqlite3_finalize(stmt);
  commit_transaction:
    sqlite3_exec(cache, "COMMIT", nullptr, nullptr, nullptr);
  release_ftx:
    atomic_store_explicit(ftx, 0, memory_order_release);
    tsci_os_futex_wake(ftx);
  } else { // if (ptrs->n == SIZE_MAX)
    constexpr char query[] = "SELECT key FROM dk WHERE depot_id = ?";
    if (sqlite3_prepare_v2(tsci_lib_get_cache(lib), query, sizeof query, &stmt,
                           nullptr) != SQLITE_OK) {
      return false;
    }
    for (size_t i = 0; i < ptrs->n; ++i) {
      if (sqlite3_bind_int(stmt, 1, (int)ptrs->depot_ids[i]) != SQLITE_OK) {
        goto finalize_stmt2;
      }
      switch (sqlite3_step(stmt)) {
      case SQLITE_ROW:
        memcpy(&ptrs->keys[i], sqlite3_column_blob(stmt, 0),
               sizeof *ptrs->keys);
        ptrs->found[i] = true;
        break;
      case SQLITE_DONE:
        ptrs->found[i] = false;
        break;
      default:
        goto finalize_stmt2;
      }
      if (sqlite3_reset(stmt) != SQLITE_OK) {
        goto finalize_stmt2;
      }
    }
    res = true;
  finalize_stmt2:
    sqlite3_finalize(stmt);
  } // if (ptrs->n == SIZE_MAX) else
  return res;
}

bool tsc_cache_pat_add(tsc_lib_ctx *lib, size_t n, const uint32_t *app_ids,
                       const uint64_t *tokens) {
  constexpr char query[] = "INSERT INTO pat (app_id, token) VALUES (?, ?)";
  sqlite3_stmt *stmt;
  if (sqlite3_prepare_v2(tsci_lib_get_cache(lib), query, sizeof query, &stmt,
                         nullptr) != SQLITE_OK) {
    return false;
  }
  bool res = false;
  for (size_t i = 0; i < n; ++i) {
    if (sqlite3_bind_int(stmt, 1, (int)app_ids[i]) != SQLITE_OK) {
      goto finalize_stmt;
    }
    if (sqlite3_bind_int64(stmt, 2, (sqlite3_int64)tokens[i]) != SQLITE_OK) {
      goto finalize_stmt;
    }
    const int res = sqlite3_step(stmt);
    if (res != SQLITE_DONE && res != SQLITE_CONSTRAINT) {
      goto finalize_stmt;
    }
    if (sqlite3_reset(stmt) != SQLITE_OK) {
      goto finalize_stmt;
    }
  }
  res = true;
finalize_stmt:
  sqlite3_finalize(stmt);
  return res;
}

bool tsc_cache_pat_clear(tsc_lib_ctx *lib) {
  return sqlite3_exec(tsci_lib_get_cache(lib), "DELETE FROM pat", nullptr,
                      nullptr, nullptr) == SQLITE_OK;
}

bool tsc_cache_pat_del(tsc_lib_ctx *lib, size_t n, const uint32_t *app_ids) {
  constexpr char query[] = "DELETE FROM pat WHERE app_id = ?";
  sqlite3_stmt *stmt;
  if (sqlite3_prepare_v2(tsci_lib_get_cache(lib), query, sizeof query, &stmt,
                         nullptr) != SQLITE_OK) {
    return false;
  }
  bool res = false;
  for (size_t i = 0; i < n; ++i) {
    if (sqlite3_bind_int(stmt, 1, (int)app_ids[i]) != SQLITE_OK) {
      goto finalize_stmt;
    }
    if (sqlite3_step(stmt) != SQLITE_DONE) {
      goto finalize_stmt;
    }
    if (sqlite3_reset(stmt) != SQLITE_OK) {
      goto finalize_stmt;
    }
  }
  res = true;
finalize_stmt:
  sqlite3_finalize(stmt);
  return res;
}

bool tsc_cache_pat_get(tsc_lib_ctx *lib, uint32_t app_id, uint64_t *token) {
  constexpr char query[] = "SELECT token FROM pat WHERE app_id = ?";
  sqlite3_stmt *stmt;
  if (sqlite3_prepare_v2(tsci_lib_get_cache(lib), query, sizeof query, &stmt,
                         nullptr) != SQLITE_OK) {
    return false;
  }
  bool res = false;
  if (sqlite3_bind_int(stmt, 1, (int)app_id) != SQLITE_OK) {
    goto finalize_stmt;
  }
  if (sqlite3_step(stmt) != SQLITE_ROW) {
    goto finalize_stmt;
  }
  *token = (uint64_t)sqlite3_column_int64(stmt, 0);
  res = true;
finalize_stmt:
  sqlite3_finalize(stmt);
  return res;
}

bool tsc_cache_pat_get_n(tsc_lib_ctx *lib, tsc_cache_pat_ptrs *ptrs) {
  sqlite3_stmt *stmt;
  bool res = false;
  if (ptrs->n == SIZE_MAX) {
    auto const ftx = tsci_lib_get_cache_ftx(lib);
    while (!atomic_compare_exchange_strong_explicit(
        ftx, &(uint32_t){0}, 1, memory_order_acquire, memory_order_relaxed)) {
      tsci_os_futex_wait(ftx, 1, 5000);
    }
    auto const cache = tsci_lib_get_cache(lib);
    if (sqlite3_exec(cache, "BEGIN", nullptr, nullptr, nullptr) != SQLITE_OK) {
      goto release_ftx;
    }
    constexpr char query1[] = "SELECT COUNT(*) FROM pat";
    if (sqlite3_prepare_v2(cache, query1, sizeof query1, &stmt, nullptr) !=
        SQLITE_OK) {
      goto commit_transaction;
    }
    if (sqlite3_step(stmt) != SQLITE_ROW) {
      goto finalize_stmt1;
    }
    auto const n = (size_t)sqlite3_column_int64(stmt, 0);
    sqlite3_finalize(stmt);
    if (!n) {
      ptrs->n = 0;
      ptrs->app_ids = nullptr;
      ptrs->tokens = nullptr;
      res = true;
      goto commit_transaction;
    }
    constexpr char query2[] = "SELECT app_id, token FROM pat";
    if (sqlite3_prepare_v2(cache, query2, sizeof query2, &stmt, nullptr) !=
        SQLITE_OK) {
      goto commit_transaction;
    }
    uint32_t *app_ids = malloc(n * sizeof *app_ids);
    if (!app_ids) {
      goto finalize_stmt1;
    }
    uint64_t *tokens = malloc(n * sizeof *tokens);
    if (!tokens) {
      goto free_app_ids;
    }
    int step_res = sqlite3_step(stmt);
    for (size_t i = 0; step_res == SQLITE_ROW;
         step_res = sqlite3_step(stmt), ++i) {
      if (i >= n) {
        step_res = SQLITE_DONE;
        break;
      }
      app_ids[i] = (uint32_t)sqlite3_column_int(stmt, 0);
      tokens[i] = (uint64_t)sqlite3_column_int64(stmt, 1);
    }
    if (step_res != SQLITE_DONE) {
      goto free_tokens;
    }
    ptrs->n = n;
    ptrs->app_ids = app_ids;
    app_ids = nullptr;
    ptrs->tokens = tokens;
    tokens = nullptr;
    res = true;
  free_tokens:
    if (tokens) {
      free(tokens);
    }
  free_app_ids:
    if (app_ids) {
      free(app_ids);
    }
  finalize_stmt1:
    sqlite3_finalize(stmt);
  commit_transaction:
    sqlite3_exec(cache, "COMMIT", nullptr, nullptr, nullptr);
  release_ftx:
    atomic_store_explicit(ftx, 0, memory_order_release);
    tsci_os_futex_wake(ftx);
  } else { // if (ptrs->n == SIZE_MAX)
    constexpr char query[] = "SELECT token FROM pat WHERE app_id = ?";
    if (sqlite3_prepare_v2(tsci_lib_get_cache(lib), query, sizeof query, &stmt,
                           nullptr) != SQLITE_OK) {
      return false;
    }
    for (size_t i = 0; i < ptrs->n; ++i) {
      if (sqlite3_bind_int(stmt, 1, (int)ptrs->app_ids[i]) != SQLITE_OK) {
        goto finalize_stmt2;
      }
      switch (sqlite3_step(stmt)) {
      case SQLITE_ROW:
        ptrs->tokens[i] = (uint64_t)sqlite3_column_int64(stmt, 0);
        ptrs->found[i] = true;
        break;
      case SQLITE_DONE:
        ptrs->found[i] = false;
        break;
      default:
        goto finalize_stmt2;
      }
      if (sqlite3_reset(stmt) != SQLITE_OK) {
        goto finalize_stmt2;
      }
    }
    res = true;
  finalize_stmt2:
    sqlite3_finalize(stmt);
  } // if (ptrs->n == SIZE_MAX) else
  return res;
}
