//===-- auth.c - Steam CM client authentication subsystem implementation --===//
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
/// Implementation of CM client functions for authentication-related requests.
///
//===----------------------------------------------------------------------===//
#include "cm.h"

#include "common/mkres.h"
#include "ctx.h" // IWYU pragma: keep
#include "tek-steamclient/base.h"
#include "tek-steamclient/cm.h"
#include "tek-steamclient/res.h"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/params.h>
#include <openssl/types.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <uv.h>

//===-- Private functions -------------------------------------------------===//

/// Free authentication session context's resources and delete it if possible.
///
/// @param ctx
///    Pointer to the authentication session context to release.
[[gnu::nonnull(1)]]
static void tscp_cm_release_auth_ctx(tsci_cm_auth_ctx *_Nonnull ctx) {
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

/// Handle timeout for authentication-related requests.
///
/// @param [in, out] job
///    Pointer to the job response await entry that timed out.
[[gnu::nonnull(1)]]
static void tscp_cm_timeout_auth(tsci_cm_job_await_ent *_Nonnull job) {
  auto const client = job->client;
  auto const ctx = atomic_exchange_explicit(&client->auth_ctx, nullptr,
                                            memory_order_relaxed);
  if (!ctx) {
    return;
  }
  auto const req = ctx->await.req;
  tscp_cm_release_auth_ctx(ctx);
  ((tsc_cm_req_auth *)req)->status = TSC_CM_AUTH_STATUS_completed;
  req->result = tsc_mkres_status(TSC_STATUS_cm_timeout);
  req->cb(client, req, client->user_data);
}

/// Timer callback for status polling libuv timer handle.
[[gnu::nonnull(1)]]
static void tscp_cm_send_status_req(uv_timer_t *_Nonnull timer);

/// Process incoming `Authentication.BeginAuthSessionViaCredentials#1` message.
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
[[gnu::nonnull(1, 2, 3), gnu::access(read_only, 3, 4)]]
static bool tscp_cm_proc_basvc(tsci_cm_job_await_ent *_Nonnull job,
                               const tsci_cm_res_hdr *_Nonnull hdr,
                               const void *_Nonnull data, size_t size) {
  auto const client = job->client;
  auto const ctx =
      atomic_load_explicit(&client->auth_ctx, memory_order_acquire);
  if (!ctx) {
    return true;
  }
  auto const req = job->req;
  if (hdr->result != TSC_CM_ERESULT_ok) {
    atomic_store_explicit(&client->auth_ctx, nullptr, memory_order_relaxed);
    free(ctx);
    req->result =
        (tsc_res){.cm = {.type = TSC_RES_TYPE_cm, .eresult = hdr->result}};
    req->cb(client, req, client->user_data);
    return true;
  }
  tsci_cm_res_auth_basvc res;
  auto const dec_res = tsci_cm_dec_auth_basvc(data, size, &res);
  if (dec_res != TSC_STATUS_ok) {
    atomic_store_explicit(&client->auth_ctx, nullptr, memory_order_relaxed);
    free(ctx);
    req->result = tsc_mkres_status(dec_res);
    req->cb(client, req, client->user_data);
    return true;
  }
  ctx->client_id = res.client_id;
  ctx->request_id = res.request_id;
  ctx->polling_interval = res.interval * 1000;
  ctx->steam_id = res.steam_id;
  int uv_res = uv_timer_init(client->lib->loop, &ctx->await.timer);
  if (uv_res != 0) {
    atomic_store_explicit(&client->auth_ctx, nullptr, memory_order_relaxed);
    free(ctx);
    req->result = tsc_mkres_uv(TSC_STATUS_uv_timer_init, uv_res);
    req->cb(client, req, client->user_data);
    goto free_req_id;
  }
  ctx->await.state = TSCI_CM_TIMER_STATE_active;
  ++client->uv_ref_count;
  uv_handle_set_data((uv_handle_t *)&ctx->await.timer, ctx);
  auto const auth_req = (tsc_cm_req_auth *)req;
  uv_res = uv_timer_start(&ctx->await.timer, tscp_cm_send_status_req,
                          ctx->polling_interval, 0);
  if (uv_res != 0) {
    atomic_store_explicit(&client->auth_ctx, nullptr, memory_order_relaxed);
    tscp_cm_release_auth_ctx(ctx);
    req->result = tsc_mkres_uv(TSC_STATUS_uv_timer_start, uv_res);
    req->cb(client, req, client->user_data);
    return true;
  }
  auth_req->status = TSC_CM_AUTH_STATUS_awaiting_confirmation;
  auth_req->confirmation_types = res.allowed_confirmations;
  req->cb(client, req, client->user_data);
  return true;
free_req_id:
  free(res.request_id);
  return true;
}

/// Process incoming `Authentication.BeginAuthSessionViaQR#1` message.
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
[[gnu::nonnull(1, 2, 3), gnu::access(read_only, 3, 4)]]
static bool tscp_cm_proc_basvq(tsci_cm_job_await_ent *_Nonnull job,
                               const tsci_cm_res_hdr *_Nonnull hdr,
                               const void *_Nonnull data, size_t size) {
  auto const client = job->client;
  auto const ctx =
      atomic_load_explicit(&client->auth_ctx, memory_order_acquire);
  if (!ctx) {
    return true;
  }
  auto const req = job->req;
  if (hdr->result != TSC_CM_ERESULT_ok) {
    atomic_store_explicit(&client->auth_ctx, nullptr, memory_order_relaxed);
    free(ctx);
    req->result =
        (tsc_res){.cm = {.type = TSC_RES_TYPE_cm, .eresult = hdr->result}};
    req->cb(client, req, client->user_data);
    return true;
  }
  tsci_cm_res_auth_basvq *res;
  auto const dec_res = tsci_cm_dec_auth_basvq(data, size, &res);
  if (dec_res != TSC_STATUS_ok) {
    atomic_store_explicit(&client->auth_ctx, nullptr, memory_order_relaxed);
    free(ctx);
    req->result = tsc_mkres_status(dec_res);
    req->cb(client, req, client->user_data);
    return true;
  }
  ctx->client_id = res->client_id;
  ctx->request_id = res->request_id;
  ctx->polling_interval = res->interval * 1000;
  int uv_res = uv_timer_init(client->lib->loop, &ctx->await.timer);
  if (uv_res != 0) {
    atomic_store_explicit(&client->auth_ctx, nullptr, memory_order_relaxed);
    free(ctx);
    req->result = tsc_mkres_uv(TSC_STATUS_uv_timer_init, uv_res);
    req->cb(client, req, client->user_data);
    goto free_res;
  }
  ctx->await.state = TSCI_CM_TIMER_STATE_active;
  ++client->uv_ref_count;
  uv_handle_set_data((uv_handle_t *)&ctx->await.timer, ctx);
  auto const auth_req = (tsc_cm_req_auth *)req;
  uv_res = uv_timer_start(&ctx->await.timer, tscp_cm_send_status_req,
                          ctx->polling_interval, 0);
  if (uv_res != 0) {
    atomic_store_explicit(&client->auth_ctx, nullptr, memory_order_relaxed);
    tscp_cm_release_auth_ctx(ctx);
    free(res);
    req->result = tsc_mkres_uv(TSC_STATUS_uv_timer_start, uv_res);
    req->cb(client, req, client->user_data);
    return true;
  }
  auth_req->status = TSC_CM_AUTH_STATUS_new_url;
  auth_req->url = res->challenge_url;
  req->cb(client, req, client->user_data);
  free(res);
  return true;
free_res:
  free(res->request_id);
  free(res);
  return true;
}

/// Process incoming `Authentication.GetPasswordRSAPublicKey#1` message.
///
/// @param [in, out] job
///    Pointer to the job response await entry associated with the message.
/// @param [in] data
///    Pointer to the buffer containing Protobuf-encoded message payload data.
/// @param size
///    Size of the message payload residing in @p data, in bytes.
/// @return `true`.
[[gnu::nonnull(1, 3), gnu::access(read_only, 3, 4)]]
static bool tscp_cm_proc_gprpk(tsci_cm_job_await_ent *_Nonnull job,
                               const tsci_cm_res_hdr *,
                               const void *_Nonnull data, size_t size) {
  auto const client = job->client;
  auto const ctx =
      atomic_load_explicit(&client->auth_ctx, memory_order_acquire);
  if (!ctx) {
    return true;
  }
  auto const req = job->req;
  tsci_cm_res_auth_gprpk *res;
  auto const dec_res = tsci_cm_dec_auth_gprpk(data, size, &res);
  if (dec_res != TSC_STATUS_ok) {
    atomic_store_explicit(&client->auth_ctx, nullptr, memory_order_relaxed);
    free(ctx);
    req->result = tsc_mkres_status(dec_res);
    req->cb(client, req, client->user_data);
    return true;
  }
  tsc_status err = TSC_STATUS_cm_pass_encryption;
  auto const param_bld = OSSL_PARAM_BLD_new();
  if (!param_bld) {
    goto enc_err;
  }
  BIGNUM *n = nullptr;
  if (!BN_hex2bn(&n, res->modulus)) {
    goto free_param_bld;
  }
  if (!OSSL_PARAM_BLD_push_BN(param_bld, OSSL_PKEY_PARAM_RSA_N, n)) {
    goto free_n;
  }
  BIGNUM *e = nullptr;
  if (!BN_hex2bn(&e, res->exponent)) {
    goto free_n;
  }
  if (!OSSL_PARAM_BLD_push_BN(param_bld, OSSL_PKEY_PARAM_RSA_E, e)) {
    goto free_e;
  }
  auto const param = OSSL_PARAM_BLD_to_param(param_bld);
  BN_free(e);
  BN_free(n);
  OSSL_PARAM_BLD_free(param_bld);
  if (!param) {
    goto enc_err;
  }
  auto pk_ctx = EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr);
  if (!pk_ctx) {
    goto free_param;
  }
  if (EVP_PKEY_fromdata_init(pk_ctx) != 1) {
    goto free_pk_ctx;
  }
  EVP_PKEY *pkey = nullptr;
  if (EVP_PKEY_fromdata(pk_ctx, &pkey, EVP_PKEY_PUBLIC_KEY, param) != 1) {
    goto free_pk_ctx;
  }
  EVP_PKEY_CTX_free(pk_ctx);
  OSSL_PARAM_free(param);
  pk_ctx = EVP_PKEY_CTX_new_from_pkey(nullptr, pkey, nullptr);
  EVP_PKEY_free(pkey);
  if (!pk_ctx) {
    goto enc_err;
  }
  if (EVP_PKEY_encrypt_init_ex(pk_ctx, nullptr) != 1) {
    goto free_pk_ctx2;
  }
  auto const auth_req = (tsc_cm_req_auth *)req;
  unsigned char enc_pass[512]; // Maximum possible block size
  auto enc_pass_len = sizeof enc_pass;
  if (EVP_PKEY_encrypt(pk_ctx, enc_pass, &enc_pass_len,
                       (const unsigned char *)auth_req->password,
                       strlen(auth_req->password)) != 1) {
    goto free_pk_ctx2;
  }
  EVP_PKEY_CTX_free(pk_ctx);
  err = TSC_STATUS_b64_enc;
  unsigned char b64_pass[685];
  enc_pass_len = EVP_EncodeBlock(b64_pass, enc_pass, enc_pass_len);
  if (!enc_pass_len) {
    goto enc_err;
  }
  tsci_cm_job_await_ent *const job_basvc = malloc(sizeof *job_basvc);
  if (!job_basvc) {
    atomic_store_explicit(&client->auth_ctx, nullptr, memory_order_relaxed);
    free(ctx);
    req->result = tsc_mkres_status(TSC_STATUS_mem_alloc);
    req->cb(client, req, client->user_data);
    goto free_res;
  }
  auto const job_id = tsci_cm_gen_job_id();
  job_basvc->next = nullptr;
  job_basvc->job_id = job_id;
  job_basvc->client = client;
  job_basvc->req = req;
  job_basvc->proc = tscp_cm_proc_basvc;
  job_basvc->timeout = tscp_cm_timeout_auth;
  job_basvc->timer_state = TSCI_CM_TIMER_STATE_inactive;
  tsc_status errc;
  auto const ent = tsci_cm_enc_auth_basvc(
      client, job_id, auth_req->device_name, auth_req->account_name,
      (const char *)b64_pass, enc_pass_len, res->timestamp,
      client->lib->os_type, &errc);
  if (!ent) {
    free(job_basvc);
    atomic_store_explicit(&client->auth_ctx, nullptr, memory_order_relaxed);
    free(ctx);
    req->result = tsc_mkres_status(errc);
    req->cb(client, req, client->user_data);
    goto free_res;
  }
  ent->timer = &job_basvc->timer;
  ent->timer_state = &job_basvc->timer_state;
  ent->timer_cb = tsci_cm_job_timer_cb;
  ent->timeout = req->timeout_ms;
  ent->timer_data = job_basvc;
  tsci_cm_submit_pending(client, ent, job_basvc);
  goto free_res;
free_pk_ctx2:
  EVP_PKEY_CTX_free(pk_ctx);
  goto enc_err;
free_pk_ctx:
  EVP_PKEY_CTX_free(pk_ctx);
free_param:
  OSSL_PARAM_free(param);
  goto enc_err;
free_e:
  BN_free(e);
free_n:
  BN_free(n);
free_param_bld:
  OSSL_PARAM_BLD_free(param_bld);
enc_err:
  atomic_store_explicit(&client->auth_ctx, nullptr, memory_order_relaxed);
  free(ctx);
  req->result = tsc_mkres_status(err);
  req->cb(client, req, client->user_data);
free_res:
  free(res);
  return true;
}

/// Process incoming `Authentication.PollAuthSessionStatus#1` message.
///
/// @param [in, out] job
///    Pointer to the job response await entry associated with the message.
/// @param [in] data
///    Pointer to the buffer containing Protobuf-encoded message payload data.
/// @param size
///    Size of the message payload residing in @p data, in bytes.
/// @return `true`.
[[gnu::nonnull(1, 3), gnu::access(read_only, 3, 4)]]
static bool tscp_cm_proc_pass(tsci_cm_job_await_ent *_Nonnull job,
                              const tsci_cm_res_hdr *,
                              const void *_Nonnull data, size_t size) {
  auto const client = job->client;
  auto const ctx =
      atomic_load_explicit(&client->auth_ctx, memory_order_acquire);
  if (!ctx) {
    return true;
  }
  auto const req = job->req;
  tsci_cm_res_auth_pass *res;
  auto const dec_res = tsci_cm_dec_auth_pass(data, size, &res);
  if (dec_res != TSC_STATUS_ok) {
    atomic_store_explicit(&client->auth_ctx, nullptr, memory_order_relaxed);
    tscp_cm_release_auth_ctx(ctx);
    req->result = tsc_mkres_status(dec_res);
    req->cb(client, req, client->user_data);
    return true;
  }
  auto const auth_req = (tsc_cm_req_auth *)req;
  if (res->token) {
    atomic_store_explicit(&client->auth_ctx, nullptr, memory_order_relaxed);
    tscp_cm_release_auth_ctx(ctx);
    auth_req->status = TSC_CM_AUTH_STATUS_completed;
    auth_req->token = res->token;
    req->result = tsc_mkres_ok();
    req->cb(client, req, client->user_data);
    goto free_res;
  }
  if (res->new_client_id) {
    ctx->client_id = res->new_client_id;
  }
  if (res->new_challenge_url) {
    auth_req->status = TSC_CM_AUTH_STATUS_new_url;
    auth_req->url = res->new_challenge_url;
    req->cb(client, req, client->user_data);
  }
  const int uv_res = uv_timer_start(&ctx->await.timer, tscp_cm_send_status_req,
                                    ctx->polling_interval, 0);
  if (uv_res != 0) {
    atomic_store_explicit(&client->auth_ctx, nullptr, memory_order_relaxed);
    tscp_cm_release_auth_ctx(ctx);
    auth_req->status = TSC_CM_AUTH_STATUS_completed;
    req->result = tsc_mkres_uv(TSC_STATUS_uv_timer_start, uv_res);
    req->cb(client, req, client->user_data);
  }
free_res:
  free(res);
  return true;
}

/// Process incoming `Authentication.GenerateAccessTokenForApp#1` message.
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
[[gnu::nonnull(1, 2, 3), gnu::access(read_only, 3, 4)]]
static bool tscp_cm_proc_gatfa(tsci_cm_job_await_ent *_Nonnull job,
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
  tsci_cm_res_auth_gatfa *res;
  auto const dec_res = tsci_cm_dec_auth_gatfa(data, size, &res);
  if (dec_res != TSC_STATUS_ok) {
    req->result = tsc_mkres_status(dec_res);
    req->cb(client, req, client->user_data);
    return true;
  }
  auto const req_rt = (tsc_cm_req_renew_token *)req;
  req_rt->token = res->token;
  req->result = tsc_mkres_ok();
  req->cb(client, req, client->user_data);
  free(res);
  return true;
}

/// Process incoming `EMSG_CLIENT_REQUEST_ENCRYPTED_APP_TICKET_RESPONSE`
///    message.
///
/// @param [in, out] job
///    Pointer to the job response await entry associated with the message.
/// @param [in] data
///    Pointer to the buffer containing Protobuf-encoded message payload data.
/// @param size
///    Size of the message payload residing in @p data, in bytes.
/// @return `true`.
[[gnu::nonnull(1, 3), gnu::access(read_only, 3, 4)]]
static bool tscp_cm_proc_reat(tsci_cm_job_await_ent *_Nonnull job,
                              const tsci_cm_res_hdr *,
                              const void *_Nonnull data, size_t size) {
  auto const client = job->client;
  auto const req = job->req;
  tsci_cm_res_reat *res;
  auto const dec_res = tsci_cm_dec_reat(data, size, &res);
  if (dec_res != TSC_STATUS_ok) {
    req->result = tsc_mkres_status(dec_res);
    req->cb(client, req, client->user_data);
    return true;
  }
  if (res->result != TSC_CM_ERESULT_ok) {
    req->result =
        (tsc_res){.cm = {.type = TSC_RES_TYPE_cm, .eresult = res->result}};
    req->cb(client, req, client->user_data);
    goto free_res;
  }
  auto const req_eat = (tsc_cm_req_enc_app_ticket *)req;
  req_eat->data = res->ticket;
  req_eat->size = res->ticket_size;
  req->result = tsc_mkres_ok();
  req->cb(client, req, client->user_data);
free_res:
  free(res);
  return true;
}

static void tscp_cm_send_status_req(uv_timer_t *timer) {
  tsci_cm_auth_ctx *const ctx = uv_handle_get_data((const uv_handle_t *)timer);
  auto const client = ctx->await.client;
  auto const req = ctx->await.req;
  auto const auth_req = (tsc_cm_req_auth *)req;
  tsci_cm_job_await_ent *const job = malloc(sizeof *job);
  if (!job) {
    atomic_store_explicit(&client->auth_ctx, nullptr, memory_order_relaxed);
    tscp_cm_release_auth_ctx(ctx);
    auth_req->status = TSC_CM_AUTH_STATUS_completed;
    req->result = tsc_mkres_status(TSC_STATUS_mem_alloc);
    req->cb(client, req, client->user_data);
    return;
  }
  auto const job_id = tsci_cm_gen_job_id();
  job->next = nullptr;
  job->job_id = job_id;
  job->client = client;
  job->req = req;
  job->proc = tscp_cm_proc_pass;
  job->timeout = tscp_cm_timeout_auth;
  job->timer_state = TSCI_CM_TIMER_STATE_inactive;
  tsc_status errc;
  auto const ent = tsci_cm_enc_auth_pass(client, job_id, ctx->client_id,
                                         ctx->request_id, &errc);
  if (!ent) {
    atomic_store_explicit(&client->auth_ctx, nullptr, memory_order_relaxed);
    free(job);
    tscp_cm_release_auth_ctx(ctx);
    auth_req->status = TSC_CM_AUTH_STATUS_completed;
    req->result = tsc_mkres_status(errc);
    req->cb(client, req, client->user_data);
    return;
  }
  ent->timer = &job->timer;
  ent->timer_state = &job->timer_state;
  ent->timer_cb = tsci_cm_job_timer_cb;
  ent->timeout = ctx->polling_interval;
  ent->timer_data = job;
  tsci_cm_submit_pending(client, ent, job);
}

//===-- Internal functions ------------------------------------------------===//

void tsci_cm_auth_close_cb(uv_handle_t *timer) {
  tsci_cm_auth_ctx *const ctx = uv_handle_get_data(timer);
  auto const client = ctx->await.client;
  free(ctx);
  if (!--client->uv_ref_count) {
    tsci_cm_release(client);
  }
}

void tsci_cm_req_auth(tsc_cm_client *client, tsc_cm_req_auth *req) {
  req->status = TSC_CM_AUTH_STATUS_completed;
  if (atomic_load_explicit(&client->state, memory_order_relaxed) <
      TSCI_CM_STATE_connected) {
    req->base.result = tsc_mkres_status(TSC_STATUS_cm_not_connected);
    req->base.cb(client, &req->base, client->user_data);
    return;
  }
  tsci_cm_auth_ctx *const ctx = calloc(1, sizeof *ctx);
  if (!ctx) {
    req->base.result = tsc_mkres_status(TSC_STATUS_mem_alloc);
    req->base.cb(client, &req->base, client->user_data);
    return;
  }
  ctx->await.client = client;
  ctx->await.req = &req->base;
  ctx->await.state = TSCI_CM_TIMER_STATE_inactive;
  if (!atomic_compare_exchange_strong_explicit(
          &client->auth_ctx, &(tsci_cm_auth_ctx *){}, ctx, memory_order_release,
          memory_order_relaxed)) {
    free(ctx);
    req->base.result = tsc_mkres_status(TSC_STATUS_cm_another_auth);
    req->base.cb(client, &req->base, client->user_data);
    return;
  }
  tsci_cm_job_await_ent *const job = malloc(sizeof *job);
  if (!job) {
    atomic_store_explicit(&client->auth_ctx, nullptr, memory_order_relaxed);
    free(ctx);
    req->base.result = tsc_mkres_status(TSC_STATUS_mem_alloc);
    req->base.cb(client, &req->base, client->user_data);
    return;
  }
  auto const job_id = tsci_cm_gen_job_id();
  job->next = nullptr;
  job->job_id = job_id;
  job->client = client;
  job->req = &req->base;
  job->proc = req->account_name ? tscp_cm_proc_gprpk : tscp_cm_proc_basvq;
  job->timeout = tscp_cm_timeout_auth;
  job->timer_state = TSCI_CM_TIMER_STATE_inactive;
  tsc_status errc;
  auto const ent =
      req->account_name
          ? tsci_cm_enc_auth_gprpk(client, job_id, req->account_name, &errc)
          : tsci_cm_enc_auth_basvq(client, job_id, req->device_name,
                                   client->lib->os_type, &errc);
  if (!ent) {
    atomic_store_explicit(&client->auth_ctx, nullptr, memory_order_relaxed);
    free(job);
    free(ctx);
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

void tsci_cm_req_renew_token(tsc_cm_client *client,
                             tsc_cm_req_renew_token *req) {
  if (atomic_load_explicit(&client->state, memory_order_relaxed) <
      TSCI_CM_STATE_connected) {
    req->base.result = tsc_mkres_status(TSC_STATUS_cm_not_connected);
    req->base.cb(client, &req->base, client->user_data);
    return;
  }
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
  if (!info.renewable) {
    req->base.result = tsc_mkres_status(TSC_STATUS_cm_token_not_renewable);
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
  job->proc = tscp_cm_proc_gatfa;
  job->timeout = tsci_cm_job_timeout;
  job->timer_state = TSCI_CM_TIMER_STATE_inactive;
  tsc_status errc;
  auto const ent =
      tsci_cm_enc_auth_gatfa(client, job_id, req->token, info.steam_id, &errc);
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

void tsci_cm_req_enc_app_ticket(tsc_cm_client *client,
                                tsc_cm_req_enc_app_ticket *req) {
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
  job->proc = tscp_cm_proc_reat;
  job->timeout = tsci_cm_job_timeout;
  job->timer_state = TSCI_CM_TIMER_STATE_inactive;
  tsc_status errc;
  auto const ent = tsci_cm_enc_reat(client, job_id, req->app_id, req->data,
                                    req->size, &errc);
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

//===-- Public function ---------------------------------------------------===//

bool tsc_cm_auth_submit_code(tsc_cm_client *client,
                             tsc_cm_auth_confirm_type code_type,
                             const char *code, tsc_res *res) {
  auto const ctx =
      atomic_load_explicit(&client->auth_ctx, memory_order_acquire);
  if (!ctx) {
    if (res) {
      *res = tsc_mkres_status(TSC_STATUS_cm_no_auth);
    }
    return false;
  }
  tsc_status errc;
  auto const ent = tsci_cm_enc_auth_uaswsgc(client, ctx, tsci_cm_gen_job_id(),
                                            code_type, code, &errc);
  if (!ent) {
    if (res) {
      *res = tsc_mkres_status(errc);
    }
    return false;
  }
  tsci_cm_submit_pending(client, ent, nullptr);
  return true;
}
