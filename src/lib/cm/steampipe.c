//===-- steampipe.c - Steam CM client SteamPipe subsystem -----------------===//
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
/// Implementation of CM client functions for SteamPipe-related requests.
///
//===----------------------------------------------------------------------===//
#include "cm.h"

#include "common/mkres.h"
#include "tek-steamclient/base.h"
#include "tek-steamclient/cm.h"
#include "tek-steamclient/res.h"

#include <stdatomic.h>
#include <stddef.h>
#include <stdlib.h>

//===-- Private functions -------------------------------------------------===//

/// Process incoming `ContentServerDirectory.GetServersForSteamPipe#1` message.
///
/// @param [in, out] job
///    Pointer to the job response await entry associated with the message.
/// @param [in] hdr
///    Pointer to the message header.
/// @param [in] data
///    Pointer to the buffer containing Protobuf-encoded message payload data.
/// @param size
///    Size of the message payload residing in @p data, in bytes.
/// @return `true`.
static bool tscp_cm_proc_gsfsp(tsci_cm_job_await_ent *_Nonnull job,
                               const tsci_cm_res_hdr *_Nonnull hdr,
                               const void *_Nonnull data, size_t size) {
  auto const client = job->client;
  auto const req = job->req;
  if (hdr->result != TSC_CM_ERESULT_ok) {
    req->result =
        (tsc_res){.cm = {.type = TSC_RES_TYPE_cm, .eresult = hdr->result}};
    req->cb(client, req, client->user_data);
    return true;
  }
  tsci_cm_res_gsfsp *res;
  auto const dec_res = tsci_cm_dec_gsfsp(data, size, &res);
  if (dec_res != TSC_STATUS_ok) {
    req->result = tsc_mkres_status(dec_res);
    req->cb(client, req, client->user_data);
    return true;
  }
  auto const req_sp_srvs = (tsc_cm_req_sp_srvs *)req;
  if (res) {
    req_sp_srvs->srvs = res->entries;
    req_sp_srvs->num_srvs = res->num_entries;
  }
  req->result = tsc_mkres_ok();
  req->cb(client, req, client->user_data);
  free(res);
  return true;
}

/// Process incoming `ContentServerDirectory.GetCDNAuthToken#1` message.
///
/// @param [in, out] job
///    Pointer to the job response await entry associated with the message.
/// @param [in] hdr
///    Pointer to the message header.
/// @param [in] data
///    Pointer to the buffer containing Protobuf-encoded message payload data.
/// @param size
///    Size of the message payload residing in @p data, in bytes.
/// @return `true`.
static bool tscp_cm_proc_gcat(tsci_cm_job_await_ent *_Nonnull job,
                              const tsci_cm_res_hdr *_Nonnull hdr,
                              const void *_Nonnull data, size_t size) {
  auto const client = job->client;
  auto const req = job->req;
  if (hdr->result != TSC_CM_ERESULT_ok) {
    req->result =
        (tsc_res){.cm = {.type = TSC_RES_TYPE_cm, .eresult = hdr->result}};
    req->cb(client, req, client->user_data);
    return true;
  }
  tsci_cm_res_gcat *res;
  auto const dec_res = tsci_cm_dec_gcat(data, size, &res);
  if (dec_res != TSC_STATUS_ok) {
    req->result = tsc_mkres_status(dec_res);
    req->cb(client, req, client->user_data);
    return true;
  }
  auto const req_cdn_at = (tsc_cm_req_cdn_at *)req;
  req_cdn_at->token = res->token;
  req_cdn_at->expires = res->expires;
  req->result = tsc_mkres_ok();
  req->cb(client, req, client->user_data);
  free(res);
  return true;
}

/// Process incoming `EMSG_CLIENT_GET_DEPOT_DECRYPTION_KEY_RESPONSE` message.
///
/// @param [in, out] job
///    Pointer to the job response await entry associated with the message.
/// @param [in] data
///    Pointer to the buffer containing Protobuf-encoded message payload data.
/// @param size
///    Size of the message payload residing in @p data, in bytes.
/// @return `true`.
static bool tscp_cm_proc_gddk(tsci_cm_job_await_ent *_Nonnull job,
                              const tsci_cm_res_hdr *,
                              const void *_Nonnull data, size_t size) {
  auto const client = job->client;
  auto const req = job->req;
  tsci_cm_res_gddk res;
  auto const dec_res = tsci_cm_dec_gddk(data, size, &res);
  if (dec_res != TSC_STATUS_ok) {
    req->result = tsc_mkres_status(dec_res);
    req->cb(client, req, client->user_data);
    return true;
  }
  if (res.result != TSC_CM_ERESULT_ok) {
    req->result =
        (tsc_res){.cm = {.type = TSC_RES_TYPE_cm, .eresult = res.result}};
    req->cb(client, req, client->user_data);
    return true;
  }
  ((tsc_cm_req_dk *)req)->key = res.key;
  req->result = tsc_mkres_ok();
  req->cb(client, req, client->user_data);
  return true;
}

/// Process incoming `ContentServerDirectory.GetManifestRequestCode#1` message.
///
/// @param [in, out] job
///    Pointer to the job response await entry associated with the message.
/// @param [in] hdr
///    Pointer to the message header.
/// @param [in] data
///    Pointer to the buffer containing Protobuf-encoded message payload data.
/// @param size
///    Size of the message payload residing in @p data, in bytes.
/// @return `true`.
static bool tscp_cm_proc_gmrc(tsci_cm_job_await_ent *_Nonnull job,
                              const tsci_cm_res_hdr *_Nonnull hdr,
                              const void *_Nonnull data, size_t size) {
  auto const client = job->client;
  auto const req = job->req;
  if (hdr->result != TSC_CM_ERESULT_ok) {
    req->result =
        (tsc_res){.cm = {.type = TSC_RES_TYPE_cm, .eresult = hdr->result}};
    req->cb(client, req, client->user_data);
    return true;
  }
  tsci_cm_res_gmrc res;
  auto const dec_res = tsci_cm_dec_gmrc(data, size, &res);
  if (dec_res != TSC_STATUS_ok) {
    req->result = tsc_mkres_status(dec_res);
    req->cb(client, req, client->user_data);
    return true;
  }
  ((tsc_cm_req_mrc *)req)->request_code = res.request_code;
  req->result = tsc_mkres_ok();
  req->cb(client, req, client->user_data);
  return true;
}

/// Process incoming `ContentServerDirectory.GetDepotPatchInfo#1` message.
///
/// @param [in, out] job
///    Pointer to the job response await entry associated with the message.
/// @param [in] data
///    Pointer to the buffer containing Protobuf-encoded message payload data.
/// @param size
///    Size of the message payload residing in @p data, in bytes.
/// @return `true`.
static bool tscp_cm_proc_gdpi(tsci_cm_job_await_ent *_Nonnull job,
                              const tsci_cm_res_hdr *,
                              const void *_Nonnull data, size_t size) {
  auto const client = job->client;
  auto const req = job->req;
  tsci_cm_res_gdpi res;
  auto const dec_res = tsci_cm_dec_gdpi(data, size, &res);
  if (dec_res != TSC_STATUS_ok) {
    req->result = tsc_mkres_status(dec_res);
    req->cb(client, req, client->user_data);
    return true;
  }
  ((tsc_cm_req_dp_info *)req)->size = res.size;
  req->result = tsc_mkres_ok();
  req->cb(client, req, client->user_data);
  return true;
}

//===-- Internal functions ------------------------------------------------===//

void tsci_cm_req_sp_srvs(tsc_cm_client *client, tsc_cm_req_sp_srvs *req) {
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
  job->proc = tscp_cm_proc_gsfsp;
  job->timeout = tsci_cm_job_timeout;
  job->timer_state = TSCI_CM_TIMER_STATE_inactive;
  tsc_status errc;
  auto const ent = tsci_cm_enc_gsfsp(client, job_id, req->cell_id, req->srvs,
                                     req->num_srvs, &errc);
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

void tsci_cm_req_cdn_at(tsc_cm_client *client, tsc_cm_req_cdn_at *req) {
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
  job->proc = tscp_cm_proc_gcat;
  job->timeout = tsci_cm_job_timeout;
  job->timer_state = TSCI_CM_TIMER_STATE_inactive;
  tsc_status errc;
  auto const ent =
      tsci_cm_enc_gcat(client, job_id, req->depot_id, req->hostname, &errc);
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

void tsci_cm_req_dk(tsc_cm_client *client, tsc_cm_req_dk *req) {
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
  job->proc = tscp_cm_proc_gddk;
  job->timeout = tsci_cm_job_timeout;
  job->timer_state = TSCI_CM_TIMER_STATE_inactive;
  tsc_status errc;
  auto const ent =
      tsci_cm_enc_gddk(client, job_id, req->app_id, req->depot_id, &errc);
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

void tsci_cm_req_mrc(tsc_cm_client *client, tsc_cm_req_mrc *req) {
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
  job->proc = tscp_cm_proc_gmrc;
  job->timeout = tsci_cm_job_timeout;
  job->timer_state = TSCI_CM_TIMER_STATE_inactive;
  tsc_status errc;
  auto const ent = tsci_cm_enc_gmrc(
      client, job_id, req->app_id, req->depot_id, req->manifest_id,
      req->branch ? req->branch : "public", &errc);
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

void tsci_cm_req_dp_info(tsc_cm_client *client, tsc_cm_req_dp_info *req) {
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
  job->proc = tscp_cm_proc_gdpi;
  job->timeout = tsci_cm_job_timeout;
  job->timer_state = TSCI_CM_TIMER_STATE_inactive;
  tsc_status errc;
  auto const ent =
      tsci_cm_enc_gdpi(client, job_id, req->app_id, req->depot_id,
                       req->src_manifest_id, req->tgt_manifest_id, &errc);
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
