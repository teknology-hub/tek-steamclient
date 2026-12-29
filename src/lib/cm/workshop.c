//===-- workshop.c - Steam CM client Workshop subsystem -------------------===//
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
/// Implementation of CM client functions for Steam Workshop-related requests.
///
//===----------------------------------------------------------------------===//
#include "cm.h"

#include "common/mkres.h"
#include "tek-steamclient/base.h" // IWYU pragma: keep
#include "tek-steamclient/cm.h"
#include "tek-steamclient/res.h"

#include <stdatomic.h>
#include <stddef.h>
#include <stdlib.h>

//===-- Private functions -------------------------------------------------===//

/// Process incoming `PublishedFile.GetDetails#1` message.
///
/// @param [in, out] job
///    Pointer to the job response await entry associated with the message.
/// @param [in] data
///    Pointer to the buffer containing Protobuf-encoded message payload data.
/// @param size
///    Size of the message payload residing in @p data, in bytes.
/// @return `true`.
static bool tscp_cm_proc_gd(tsci_cm_job_await_ent *_Nonnull job,
                            const tsci_cm_res_hdr *, const void *_Nonnull data,
                            size_t size) {
  auto const client = job->client;
  auto const req = job->req;
  tsci_cm_res_ws *res;
  auto const dec_res =
      tsci_cm_dec_ws_gd(data, size, (tsc_cm_req_ws *)req, &res);
  if (dec_res != TSC_STATUS_ok) {
    req->result = tsc_mkres_status(dec_res);
    req->cb(client, req, client->user_data);
    return true;
  }
  req->result = tsc_mkres_ok();
  req->cb(client, req, client->user_data);
  free(res);
  return true;
}

/// Process incoming `PublishedFile.QueryFiles#1` message.
///
/// @param [in, out] job
///    Pointer to the job response await entry associated with the message.
/// @param [in] data
///    Pointer to the buffer containing Protobuf-encoded message payload data.
/// @param size
///    Size of the message payload residing in @p data, in bytes.
/// @return `true`.
static bool tscp_cm_proc_qf(tsci_cm_job_await_ent *_Nonnull job,
                            const tsci_cm_res_hdr *, const void *_Nonnull data,
                            size_t size) {
  auto const client = job->client;
  auto const req = job->req;
  tsci_cm_res_ws *res;
  auto const dec_res =
      tsci_cm_dec_ws_qf(data, size, (tsc_cm_req_ws *)req, &res);
  if (dec_res != TSC_STATUS_ok) {
    req->result = tsc_mkres_status(dec_res);
    req->cb(client, req, client->user_data);
    return true;
  }
  req->result = tsc_mkres_ok();
  req->cb(client, req, client->user_data);
  free(res);
  return true;
}

//===-- Internal functions ------------------------------------------------===//

void tsci_cm_req_ws_details(tsc_cm_client *client, tsc_cm_req_ws *req) {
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
  job->proc = tscp_cm_proc_gd;
  job->timeout = tsci_cm_job_timeout;
  job->timer_state = TSCI_CM_TIMER_STATE_inactive;
  tsc_status errc;
  auto const ent = tsci_cm_enc_ws_gd(client, job_id, req, &errc);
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

void tsci_cm_req_ws_query(tsc_cm_client *client, tsc_cm_req_ws *req) {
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
  job->proc = tscp_cm_proc_qf;
  job->timeout = tsci_cm_job_timeout;
  job->timer_state = TSCI_CM_TIMER_STATE_inactive;
  tsc_status errc;
  auto const ent = tsci_cm_enc_ws_qf(client, job_id, req, &errc);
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
