//===-- ctx.c - library context implementation ----------------------------===//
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
/// Implementation of library context functions.
///
//===----------------------------------------------------------------------===//
#include "ctx.h"

#include "cm/cm.h"
#include "common/mkres.h"
#include "config.h"
#include "os.h"
#include "tek-steamclient/base.h"
#include "tek-steamclient/res.h"

#include <curl/curl.h>
#include <pthread.h>
#include <sodium/core.h>
#include <sqlite3.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <uv.h>

/// Current cache database schema version. Updated when table names and/or
///    layout are changed.
static constexpr int tscp_db_ver_current = 1;

void tsci_lib_destroy(tsc_lib_ctx *lib) {
  pthread_mutex_destroy(&lib->queue_mtx);
  curl_multi_cleanup(lib->curlm);
  curl_global_cleanup();
  if (lib->cache_managed) {
    sqlite3_close_v2(lib->cache);
  }
  free(lib);
}

//===-- Public functions --------------------------------------------------===//

const char *tsc_version(void) { return TSC_VERSION; }

void tsc_lib_destroy(tsc_lib_ctx *lib) {
  if (atomic_fetch_sub_explicit(&lib->ref_count, 1, memory_order_relaxed) ==
      3) {
    atomic_store_explicit(&lib->state, TSCI_LOOP_STATE_stopped,
                          memory_order_relaxed);
    uv_async_send(&lib->loop_async);
  }
  if (lib->loop_thread) {
    uv_thread_join(&lib->loop_thread);
  }
}

tsc_lib_ctx *tsc_lib_create(void *cache, void *loop, tsc_res *res) {
  if (sodium_init() < 0) {
    if (res) {
      *res = tsc_mkres_status(TSC_STATUS_sodium_init);
    }
    return nullptr;
  }
  tsc_lib_ctx *const lib = calloc(1, sizeof *lib);
  if (!lib) {
    if (res) {
      *res = tsc_mkres_status(TSC_STATUS_mem_alloc);
    }
    return nullptr;
  }
  if (cache) {
    lib->cache = cache;
  } else {
    lib->cache_managed = true;
    // Get cache file path
    auto const cache_dir_path = tsci_os_get_cache_dir();
    if (!cache_dir_path) {
      if (res) {
        *res = tsc_mkres_status(TSC_STATUS_cache_dir_path);
      }
      goto free_lib;
    }
    const int cache_dir_len = tsci_os_pstr_strlen(cache_dir_path);
    constexpr char cache_file_rel_path[] = TSCI_OS_PATH_SEP_CHAR_STR
        "tek-steamclient" TSCI_OS_PATH_SEP_CHAR_STR "cache.sqlite3";
    char *const cache_file_path =
        malloc(cache_dir_len + sizeof cache_file_rel_path);
    if (!cache_file_path) {
      if (res) {
        *res = tsc_mkres_status(TSC_STATUS_mem_alloc);
      }
      goto free_cdp;
    }
    tsci_os_pstr_to_str(cache_dir_path, cache_file_path);
    memcpy(&cache_file_path[cache_dir_len], cache_file_rel_path,
           sizeof cache_file_rel_path);
    // Open the database connection
    int sqlite_res =
        sqlite3_open_v2(cache_file_path, &lib->cache,
                        SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr);
    if (sqlite_res != SQLITE_OK) {
      if (lib->cache) {
        sqlite3_close_v2(lib->cache);
        lib->cache = nullptr;
      }
      if (sqlite_res != SQLITE_CANTOPEN) {
        if (res) {
          *res = tsc_mkres_sqlite(TSC_STATUS_cache_db_open, sqlite_res,
                                  cache_file_path);
        }
        goto free_cfp;
      }
      // Most likely the parent directory doesn't exist yet, create the cache
      //    directory and its tek-steamclient subdirectory if they are missing
      auto const cache_dir = tsci_os_dir_create(cache_dir_path);
      if (cache_dir == TSCI_OS_INVALID_HANDLE) {
        if (res) {
          *res =
              tsc_mkres_os(TSC_STATUS_cache_dir_open, tsci_os_get_last_error(),
                           TSC_IO_TYPE_open, cache_dir_path);
        }
        goto free_cfp;
      }
      constexpr tsc_os_char tsc_name[] = TSC_OS_STR("tek-steamclient");
      auto const tsc_subdir = tsci_os_dir_create_at(cache_dir, tsc_name);
      if (tsc_subdir == TSCI_OS_INVALID_HANDLE) {
        if (res) {
          auto const errc = tsci_os_get_last_error();
          auto const cache_dir_len = TSCI_OS_STRLEN(cache_dir_path);
          tsc_os_char *const path_buf =
              malloc(cache_dir_len * sizeof *cache_dir_path + sizeof tsc_name);
          if (path_buf) {
            memcpy(path_buf, cache_dir_path, cache_dir_len);
            memcpy(&path_buf[cache_dir_len], tsc_name, sizeof tsc_name);
          }
          *res = tsc_mkres_os(TSC_STATUS_cache_dir_open, errc, TSC_IO_TYPE_open,
                              path_buf);
          if (path_buf) {
            free(path_buf);
          }
        }
        tsci_os_close_handle(cache_dir);
        goto free_cfp;
      }
      tsci_os_close_handle(cache_dir);
      tsci_os_close_handle(tsc_subdir);
      free(cache_dir_path);
      // Try opening the database connection again
      sqlite_res =
          sqlite3_open_v2(cache_file_path, &lib->cache,
                          SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr);
      if (sqlite_res != SQLITE_OK) {
        if (lib->cache) {
          sqlite3_close_v2(lib->cache);
        }
        if (res) {
          *res = tsc_mkres_sqlite(TSC_STATUS_cache_db_open, sqlite_res,
                                  cache_file_path);
        }
        free(cache_file_path);
        goto free_lib;
      }
      free(cache_file_path);
    } // if (sqlite_res != SQLITE_OK)
    if (false) {
      // Error handling section, ignored by regular execution flow
    free_cfp:
      free(cache_file_path);
    free_cdp:
      free(cache_dir_path);
      goto free_lib;
    }
  } // if (cache) else
  auto const db = lib->cache;
  int sqlite_res =
      sqlite3_exec(db, "PRAGMA foreign_keys = ON", nullptr, nullptr, nullptr);
  if (sqlite_res != SQLITE_OK) {
    if (res) {
      *res = tsc_mkres_sqlite(TSC_STATUS_cache_db_pragma, sqlite_res, nullptr);
    }
    goto close_db;
  }
  sqlite3_stmt *stmt;
  constexpr char query1[] = "PRAGMA user_version";
  sqlite_res = sqlite3_prepare_v2(db, query1, sizeof query1, &stmt, nullptr);
  if (sqlite_res != SQLITE_OK) {
    if (res) {
      *res = tsc_mkres_sqlite(TSC_STATUS_cache_ver_query, sqlite_res, nullptr);
    }
    goto close_db;
  }
  int db_ver;
  sqlite_res = sqlite3_step(stmt);
  switch (sqlite_res) {
  case SQLITE_ROW:
    db_ver = sqlite3_column_int(stmt, 0);
    break;
  case SQLITE_DONE:
    db_ver = 0;
    break;
  default:
    sqlite3_finalize(stmt);
    if (res) {
      *res = tsc_mkres_sqlite(TSC_STATUS_cache_ver_query, sqlite_res, nullptr);
    }
    goto close_db;
  }
  sqlite3_finalize(stmt);
  if (db_ver != tscp_db_ver_current) {
    sqlite_res = sqlite3_exec(db, "BEGIN", nullptr, nullptr, nullptr);
    if (sqlite_res != SQLITE_OK) {
      if (res) {
        *res =
            tsc_mkres_sqlite(TSC_STATUS_cache_trans_begin, sqlite_res, nullptr);
      }
      goto close_db;
    }
    // Fetch the names of all tables, then drop them and create new ones
    typedef struct ll_ent ll_ent;
    struct ll_ent {
      ll_ent *_Nullable next;
      char *_Nonnull name;
    };
    constexpr char query2[] =
        "SELECT tbl_name FROM sqlite_schema WHERE type = 'table'";
    sqlite_res = sqlite3_prepare_v2(db, query2, sizeof query2, &stmt, nullptr);
    if (sqlite_res != SQLITE_OK) {
      if (res) {
        *res = tsc_mkres_sqlite(TSC_STATUS_cache_db_tbl_names, sqlite_res,
                                nullptr);
      }
      goto db_commit;
    }
    ll_ent *tbls_head = nullptr, *tbls_tail = nullptr;
    for (sqlite_res = sqlite3_step(stmt); sqlite_res == SQLITE_ROW;
         sqlite_res = sqlite3_step(stmt)) {
      ll_ent *ent = malloc(sizeof *ent + sqlite3_column_bytes(stmt, 0) + 1);
      if (!ent) {
        if (res) {
          *res = tsc_mkres_status(TSC_STATUS_mem_alloc);
        }
        while (tbls_head) {
          auto const next = tbls_head->next;
          free(tbls_head);
          tbls_head = next;
        }
        sqlite3_finalize(stmt);
        goto db_commit;
      }
      *ent = (ll_ent){.name = (char *)&ent[1]};
      memcpy(ent->name, sqlite3_column_text(stmt, 0),
             sqlite3_column_bytes(stmt, 0) + 1);
      if (!tbls_head) {
        tbls_head = ent;
      }
      if (tbls_tail) {
        tbls_tail->next = ent;
      }
      tbls_tail = ent;
    }
    sqlite3_finalize(stmt);
    // Drop all tables
    for (char query[128]; tbls_head;) {
      snprintf(query, sizeof query, "DROP TABLE %s", tbls_head->name);
      auto const next = tbls_head->next;
      free(tbls_head);
      tbls_head = next;
      sqlite_res = sqlite3_exec(db, query, nullptr, nullptr, nullptr);
      if (sqlite_res != SQLITE_OK) {
        if (res) {
          *res = tsc_mkres_sqlite(TSC_STATUS_cache_db_tbl_drop, sqlite_res,
                                  nullptr);
        }
        while (tbls_head) {
          auto const next = tbls_head->next;
          free(tbls_head);
          tbls_head = next;
        }
        goto db_commit;
      }
    }
    // Create tables for current database schema version
    sqlite_res = sqlite3_exec(
        db, "CREATE TABLE dk (depot_id INTEGER PRIMARY KEY, key BLOB NOT NULL)",
        nullptr, nullptr, nullptr);
    if (sqlite_res != SQLITE_OK) {
      if (res) {
        *res = tsc_mkres_sqlite(TSC_STATUS_cache_db_tbl_create, sqlite_res,
                                nullptr);
      }
      goto db_commit;
    }
    sqlite_res = sqlite3_exec(
        db,
        "CREATE TABLE pat (app_id INTEGER PRIMARY KEY, token INTEGER NOT NULL)",
        nullptr, nullptr, nullptr);
    if (sqlite_res != SQLITE_OK) {
      if (res) {
        *res = tsc_mkres_sqlite(TSC_STATUS_cache_db_tbl_create, sqlite_res,
                                nullptr);
      }
      goto db_commit;
    }
    sqlite_res = sqlite3_exec(db,
                              "CREATE TABLE cm_srvs (hostname TEXT, port "
                              "INTEGER, PRIMARY KEY (hostname, port))",
                              nullptr, nullptr, nullptr);
    if (sqlite_res != SQLITE_OK) {
      if (res) {
        *res = tsc_mkres_sqlite(TSC_STATUS_cache_db_tbl_create, sqlite_res,
                                nullptr);
      }
      goto db_commit;
    }
#ifdef TSCB_S3C
    sqlite_res = sqlite3_exec(db,
                              "CREATE TABLE s3_srvs (id INTEGER PRIMARY KEY, "
                              "url TEXT UNIQUE NOT NULL, timestamp INTEGER)",
                              nullptr, nullptr, nullptr);
    if (sqlite_res != SQLITE_OK) {
      if (res) {
        *res = tsc_mkres_sqlite(TSC_STATUS_cache_db_tbl_create, sqlite_res,
                                nullptr);
      }
      goto db_commit;
    }
    sqlite_res = sqlite3_exec(
        db,
        "CREATE TABLE s3_entries (app_id INTEGER, depot_id INTEGER, srv_id "
        "INTEGER, PRIMARY KEY (app_id, depot_id, srv_id), FOREIGN KEY (srv_id) "
        "REFERENCES s3_srvs(id) ON DELETE CASCADE)",
        nullptr, nullptr, nullptr);
    if (sqlite_res != SQLITE_OK) {
      if (res) {
        *res = tsc_mkres_sqlite(TSC_STATUS_cache_db_tbl_create, sqlite_res,
                                nullptr);
      }
      goto db_commit;
    }
#endif // def TSCB_S3C
    // Write new schema version number
    char ver_query[32];
    snprintf(ver_query, sizeof ver_query, "PRAGMA user_version = %u",
             tscp_db_ver_current);
    sqlite_res = sqlite3_exec(db, ver_query, nullptr, nullptr, nullptr);
    if (sqlite_res != SQLITE_OK) {
      if (res) {
        *res =
            tsc_mkres_sqlite(TSC_STATUS_cache_ver_write, sqlite_res, nullptr);
      }
      goto db_commit;
    }
    sqlite_res = sqlite3_exec(db, "COMMIT", nullptr, nullptr, nullptr);
    if (sqlite_res != SQLITE_OK) {
      if (res) {
        *res = tsc_mkres_sqlite(TSC_STATUS_cache_trans_commit, sqlite_res,
                                nullptr);
      }
      goto close_db;
    }
  } // if (db_ver != tscp_db_ver_current)
  lib->os_type = tsci_cm_get_os_type();
  auto const curl_info = curl_version_info(CURLVERSION_NOW);
  for (auto proto = curl_info->protocols; *proto; ++proto) {
    if (!strcmp(*proto, "wss")) {
      lib->wss_supported = true;
      break;
    }
  }
  if (loop) {
    lib->loop = loop;
    if (!tsci_setup_uv_loop(lib, res)) {
      if (atomic_load_explicit(&lib->ref_count, memory_order_relaxed)) {
        return nullptr;
      } else {
        goto close_db;
      }
    }
    atomic_init(&lib->ref_count, 3);
  } else {
    atomic_init(&lib->ref_count, 1);
    const int uv_res =
        uv_thread_create(&lib->loop_thread, tsci_event_loop, lib);
    if (uv_res != 0) {
      if (res) {
        *res = tsc_mkres_uv(TSC_STATUS_uv_thread_create, uv_res);
      }
      goto close_db;
    }
    tsci_os_futex_wait(&lib->state, TSCI_LOOP_STATE_stopped, 5000);
    if (atomic_load_explicit(&lib->state, memory_order_acquire) ==
        TSCI_LOOP_STATE_error) {
      if (res) {
        if (res) {
          *res = lib->init_err;
        }
      }
      uv_thread_join(&lib->loop_thread);
      goto close_db;
    }
  }
  return lib;
  // Error handling section
  goto close_db;
db_commit:
  sqlite3_exec(db, "COMMIT", nullptr, nullptr, nullptr);
close_db:
  if (lib->cache_managed) {
    sqlite3_close_v2(db);
  }
free_lib:
  free(lib);
  return nullptr;
}
