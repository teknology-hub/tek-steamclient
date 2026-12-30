//===-- pics.c - Steam CM client PICS subsystem ---------------------------===//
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
/// Implementation of CM client functions for PICS-related requests.
///
//===----------------------------------------------------------------------===//
#include "cm.h"

#include "common/mkres.h"
#include "config.h"
#include "tek-steamclient/base.h"
#include "tek-steamclient/cm.h"
#include "tek-steamclient/res.h"

#include <sodium/utils.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

//===-- Private functions -------------------------------------------------===//

/// curl write data callback for product info HTTP downloads.
[[gnu::nonnull(1, 4), gnu::access(read_only, 1, 3), gnu::access(read_write, 4)]]
static size_t tscp_cm_pi_http_write(char *_Nonnull ptr, size_t, size_t size,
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
    return CURL_WRITEFUNC_ERROR;
  }
  memcpy(dw->buf + dw->offset, ptr, size);
  dw->offset += size;
  return size;
}

/// Download PICS product info buffers that are stored on an HTTP host.
///
/// @param client
///    Pointer to the CM client instance processing the response.
/// @param req
///    Pointer to the request structure being processed.
/// @param timeout_ms
///    Timeout for the downloads, in milliseconds.
[[gnu::nonnull(1, 2)]]
static void tscp_cm_pics_download_pi(tsc_cm_client *_Nonnull client,
                                     const tsci_cm_res_pics_pi *_Nonnull res,
                                     long timeout_ms) {
  tsc_res err;
  bool do_fail_all = true;
  auto const curlm = curl_multi_init();
  if (!curlm) {
    err = tsc_mkres_status(TSC_STATUS_curlm_init);
    goto fail_all;
  }
  tsci_cm_http_dw *const dws = calloc(res->num_entries, sizeof *dws);
  if (!dws) {
    err = tsc_mkres_status(TSC_STATUS_mem_alloc);
    goto cleanup_curlm;
  }
  do_fail_all = false;
  for (size_t i = 0; i < res->num_entries; ++i) {
    auto const ent = &res->entries[i];
    auto const dw = &dws[i];
    dw->curl = curl_easy_init();
    if (!dw->curl) {
      ent->entry->result = tsc_mkres_status(TSC_STATUS_curle_init);
      continue;
    }
    char sha_str[41];
    sodium_bin2hex(sha_str, sizeof sha_str, ent->sha, sizeof ent->sha);
    char url[256];
    snprintf(url, sizeof url, "http://%s/appinfo/%u/sha/%s.txt.gz",
             res->http_host, ent->entry->id, sha_str);
    curl_easy_setopt(dw->curl, CURLOPT_FAILONERROR, 1L);
    curl_easy_setopt(dw->curl, CURLOPT_HTTP_VERSION, CURL_HTTP_VERSION_1_1);
    curl_easy_setopt(dw->curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(dw->curl, CURLOPT_TIMEOUT_MS, timeout_ms);
    curl_easy_setopt(dw->curl, CURLOPT_CONNECTTIMEOUT_MS, 16000L);
    curl_easy_setopt(dw->curl, CURLOPT_WRITEDATA, dw);
    curl_easy_setopt(dw->curl, CURLOPT_URL, url);
    curl_easy_setopt(dw->curl, CURLOPT_USERAGENT, TSC_UA);
    curl_easy_setopt(dw->curl, CURLOPT_PRIVATE, dw);
    curl_easy_setopt(dw->curl, CURLOPT_WRITEFUNCTION, tscp_cm_pi_http_write);
    auto const curlm_res = curl_multi_add_handle(curlm, dw->curl);
    if (curlm_res != CURLM_OK) {
      curl_easy_cleanup(dw->curl);
      dw->curl = nullptr;
      ent->entry->result =
          tsc_mkres_curlm(TSC_STATUS_curlm_add_handle, curlm_res);
      continue;
    }
    dw->curlm_added = true;
  }
  int num_remaining;
  do {
    auto curlm_res = curl_multi_perform(curlm, &num_remaining);
    if (curlm_res != CURLM_OK) {
      do_fail_all = true;
      err = tsc_mkres_curlm(TSC_STATUS_curlm_perform, curlm_res);
      goto cleanup_dws;
    }
    if (num_remaining) {
      curlm_res = curl_multi_poll(curlm, nullptr, 0, timeout_ms, nullptr);
      if (curlm_res != CURLM_OK) {
        do_fail_all = true;
        err = tsc_mkres_curlm(TSC_STATUS_curlm_poll, curlm_res);
        goto cleanup_dws;
      }
    }
  } while (num_remaining);
  for (CURLMsg *msg; (msg = curl_multi_info_read(curlm, &num_remaining));) {
    if (msg->msg != CURLMSG_DONE) {
      continue;
    }
    tsci_cm_http_dw *dw;
    curl_easy_getinfo(msg->easy_handle, CURLINFO_PRIVATE, &dw);
    curl_multi_remove_handle(curlm, msg->easy_handle);
    dw->curlm_added = false;
    auto const ent = res->entries[dw - dws].entry;
    if (msg->data.result != CURLE_OK) {
      if (dw->buf) {
        free(dw->buf);
        dw->buf = nullptr;
      }
      ent->size = 0;
      ent->result = tsc_mkres_curle(TSC_STATUS_http_dw, msg->data.result,
                                    msg->easy_handle);
      curl_easy_cleanup(dw->curl);
      dw->curl = nullptr;
      continue;
    }
    curl_easy_cleanup(dw->curl);
    dw->curl = nullptr;
    ent->data = malloc(ent->size);
    if (!ent->data) {
      free(dw->buf);
      dw->buf = nullptr;
      ent->size = 0;
      ent->result = tsc_mkres_status(TSC_STATUS_mem_alloc);
      continue;
    }
    auto const zstream = &client->zstream;
    zstream->next_in = dw->buf;
    zstream->avail_in = dw->buf_size;
    zstream->total_in = 0;
    zstream->next_out = ent->data;
    zstream->avail_out = ent->size;
    zstream->total_out = 0;
    auto zres = tsci_z_inflate(zstream, Z_FINISH);
    auto const reset_res = tsci_z_inflateReset2(zstream, 16);
    if (zres == Z_STREAM_END) {
      zres = reset_res;
    }
    free(dw->buf);
    dw->buf = nullptr;
    if (zres != Z_OK) {
      free(ent->data);
      ent->data = nullptr;
      ent->size = 0;
      ent->result = tsc_mkres_status(TSC_STATUS_gzip);
      continue;
    }
    ent->result = tsc_mkres_ok();
  }
cleanup_dws:
  for (size_t i = 0; i < res->num_entries; ++i) {
    auto const dw = &dws[i];
    if (dw->curl) {
      if (dw->curlm_added) {
        curl_multi_remove_handle(curlm, dw->curl);
      }
      curl_easy_cleanup(dw->curl);
      if (dw->buf) {
        free(dw->buf);
      }
    }
  }
  free(dws);
cleanup_curlm:
  curl_multi_cleanup(curlm);
fail_all:
  if (do_fail_all) {
    for (size_t i = 0; i < res->num_entries; ++i) {
      auto const ent = res->entries[i].entry;
      if (ent->data) {
        free(ent->data);
        ent->data = nullptr;
      }
      ent->size = 0;
      ent->result = err;
    }
  }
}

/// Process incoming `EMSG_CLIENT_PICS_ACCESS_TOKEN_RESPONSE` message.
///
/// @param [in, out] job
///    Pointer to the job response await entry associated with the message.
/// @param [in] data
///    Pointer to the buffer containing Protobuf-encoded message payload data.
/// @param size
///    Size of the message payload residing in @p data, in bytes.
/// @return `true`.
[[gnu::nonnull(1, 3), gnu::access(read_only, 3, 4)]]
static bool tscp_cm_proc_pics_at(tsci_cm_job_await_ent *_Nonnull job,
                                 const tsci_cm_res_hdr *,
                                 const void *_Nonnull data, size_t size) {
  auto const client = job->client;
  auto const req = job->req;
  tsci_cm_dec_pics_at(data, size, (tsc_cm_req_pics *)req);
  req->cb(client, req, client->user_data);
  return true;
}

/// Process incoming `EMSG_CLIENT_PICS_PRODUCT_INFO_RESPONSE` message.
///
/// @param [in, out] job
///    Pointer to the job response await entry associated with the message.
/// @param [in] data
///    Pointer to the buffer containing Protobuf-encoded message payload data.
/// @param size
///    Size of the message payload residing in @p data, in bytes.
/// @return Value indicating whether this is the last response message for this
///    request.
[[gnu::nonnull(1, 3), gnu::access(read_only, 3, 4)]]
static bool tscp_cm_proc_pics_pi(tsci_cm_job_await_ent *_Nonnull job,
                                 const tsci_cm_res_hdr *,
                                 const void *_Nonnull data, size_t size) {
  auto const client = job->client;
  auto const req = job->req;
  auto const req_pics = (tsc_cm_req_pics *)req;
  tsci_cm_res_pics_pi *res;
  auto const dec_res = tsci_cm_dec_pics_pi(data, size, req_pics, &res);
  if (dec_res != TSC_STATUS_ok) {
    req->result = tsc_mkres_status(dec_res);
    req->cb(client, req, client->user_data);
    return true;
  }
  if (res->num_entries) {
    tscp_cm_pics_download_pi(client, res, req_pics->http_timeout_ms);
  }
  const bool response_pending = res->response_pending;
  free(res);
  if (response_pending) {
    return false;
  }
  req->result = tsc_mkres_ok();
  req->cb(client, req, client->user_data);
  return true;
}

/// Process incoming `EMSG_CLIENT_PICS_CHANGES_SINCE_RESPONSE` message.
///
/// @param [in, out] job
///    Pointer to the job response await entry associated with the message.
/// @param [in] data
///    Pointer to the buffer containing Protobuf-encoded message payload data.
/// @param size
///    Size of the message payload residing in @p data, in bytes.
/// @return `true`.
static bool tscp_cm_proc_pics_cs(tsci_cm_job_await_ent *_Nonnull job,
                                 const tsci_cm_res_hdr *,
                                 const void *_Nonnull data, size_t size) {
  auto const client = job->client;
  auto const req = job->req;
  tsci_cm_res_pics_cs *res;
  auto const dec_res = tsci_cm_dec_pics_cs(data, size, &res);
  if (dec_res != TSC_STATUS_ok) {
    req->result = tsc_mkres_status(dec_res);
    req->cb(client, req, client->user_data);
    return true;
  }
  auto const req_picsc = (tsc_cm_req_picsc *)req;
  req_picsc->changenum = res->changenum;
  req_picsc->apps = res->apps;
  req_picsc->num_apps = res->num_apps;
  req_picsc->packages = res->packages;
  req_picsc->num_packages = res->num_packages;
  req->result = tsc_mkres_ok();
  req->cb(client, req, client->user_data);
  free(res);
  return true;
}

//===-- Internal functions ------------------------------------------------===//

void tsci_cm_licenses_received(tsc_cm_client *client, const void *payload,
                               size_t payload_size) {
  auto const cb = client->ev_cbs[TSC_CM_EV_TYPE_licenses];
  if (!cb) {
    return;
  }
  tsci_cm_res_ll *res;
  if (tsci_cm_dec_ll(payload, payload_size, &res) != TSC_STATUS_ok) {
    return;
  }
  cb(client, TSC_CM_EV_TYPE_licenses,
     &(const tsc_cm_ev_licenses){.entries = res->entries,
                                 .num_entries = res->num_entries},
     client->user_data);
  free(res);
}

void tsci_cm_req_pics_at(tsc_cm_client *client, tsc_cm_req_pics *req) {
  if (atomic_load_explicit(&client->state, memory_order_relaxed) !=
      TSCI_CM_STATE_logged_on) {
    req->base.result = tsc_mkres_status(TSC_STATUS_cm_not_signed_in);
    req->base.cb(client, &req->base, client->user_data);
    return;
  }
  tsci_cm_job_await_ent *const job = malloc(sizeof *job);
  if (!job) {
    req->base.result = tsc_mkres_status(TSC_STATUS_mem_alloc);
    req->base.cb(client, &req->base, client->user_data);
    return;
  }
  auto const job_id = tsci_cm_gen_job_id();
  job->next = nullptr;
  job->job_id = job_id;
  job->client = client;
  job->req = &req->base;
  job->proc = tscp_cm_proc_pics_at;
  job->timeout = tsci_cm_job_timeout;
  job->timer_state = TSCI_CM_TIMER_STATE_inactive;
  tsc_status errc;
  auto const ent = tsci_cm_enc_pics_at(client, job_id, req, &errc);
  if (!ent) {
    free(job);
    req->base.result = tsc_mkres_status(errc);
    req->base.cb(client, &req->base, client->user_data);
    return;
  }
  ent->timer = &job->timer;
  ent->timer_state = &job->timer_state;
  ent->timer_cb = tsci_cm_job_timer_cb;
  ent->timeout = req->base.timeout_ms;
  ent->timer_data = job;
  tsci_cm_submit_pending(client, ent, job);
}

void tsci_cm_req_pics_pi(tsc_cm_client *client, tsc_cm_req_pics *req) {
  if (atomic_load_explicit(&client->state, memory_order_relaxed) !=
      TSCI_CM_STATE_logged_on) {
    req->base.result = tsc_mkres_status(TSC_STATUS_cm_not_signed_in);
    req->base.cb(client, &req->base, client->user_data);
    return;
  }
  tsci_cm_job_await_ent *const job = malloc(sizeof *job);
  if (!job) {
    req->base.result = tsc_mkres_status(TSC_STATUS_mem_alloc);
    req->base.cb(client, &req->base, client->user_data);
    return;
  }
  auto const job_id = tsci_cm_gen_job_id();
  job->next = nullptr;
  job->job_id = job_id;
  job->client = client;
  job->req = &req->base;
  job->proc = tscp_cm_proc_pics_pi;
  job->timeout = tsci_cm_job_timeout;
  job->timer_state = TSCI_CM_TIMER_STATE_inactive;
  tsc_status errc;
  auto const ent = tsci_cm_enc_pics_pi(client, job_id, req, &errc);
  if (!ent) {
    free(job);
    req->base.result = tsc_mkres_status(errc);
    req->base.cb(client, &req->base, client->user_data);
    return;
  }
  ent->timer = &job->timer;
  ent->timer_state = &job->timer_state;
  ent->timer_cb = tsci_cm_job_timer_cb;
  ent->timeout = req->base.timeout_ms;
  ent->timer_data = job;
  tsci_cm_submit_pending(client, ent, job);
}

void tsci_cm_req_picsc(tsc_cm_client *client, tsc_cm_req_picsc *req) {
  if (atomic_load_explicit(&client->state, memory_order_relaxed) !=
      TSCI_CM_STATE_logged_on) {
    req->base.result = tsc_mkres_status(TSC_STATUS_cm_not_signed_in);
    req->base.cb(client, &req->base, client->user_data);
    return;
  }
  tsci_cm_job_await_ent *const job = malloc(sizeof *job);
  if (!job) {
    req->base.result = tsc_mkres_status(TSC_STATUS_mem_alloc);
    req->base.cb(client, &req->base, client->user_data);
    return;
  }
  auto const job_id = tsci_cm_gen_job_id();
  job->next = nullptr;
  job->job_id = job_id;
  job->client = client;
  job->req = &req->base;
  job->proc = tscp_cm_proc_pics_cs;
  job->timeout = tsci_cm_job_timeout;
  job->timer_state = TSCI_CM_TIMER_STATE_inactive;
  tsc_status errc;
  auto const ent = tsci_cm_enc_pics_cs(client, job_id, req, &errc);
  if (!ent) {
    free(job);
    req->base.result = tsc_mkres_status(errc);
    req->base.cb(client, &req->base, client->user_data);
    return;
  }
  ent->timer = &job->timer;
  ent->timer_state = &job->timer_state;
  ent->timer_cb = tsci_cm_job_timer_cb;
  ent->timeout = req->base.timeout_ms;
  ent->timer_data = job;
  tsci_cm_submit_pending(client, ent, job);
}
