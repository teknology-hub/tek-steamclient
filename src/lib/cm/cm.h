//===-- cm.h - Steam CM client internal API -------------------------------===//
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
/// Declarations of common types and functions to be used by CM client
///    implementation modules.
///
//===----------------------------------------------------------------------===//
#pragma once

#include "tek-steamclient/cm.h"

#include "tek-steamclient/base.h"
#include "ws_close_code.h"
#include "zlib_api.h"

#include <curl/curl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <uv.h>

//===-- Types -------------------------------------------------------------===//

/// CM client connection states.
enum tsci_cm_state {
  /// Not connected to a server.
  TSCI_CM_STATE_disconnected,
  /// Establishing connection to a server.
  TSCI_CM_STATE_connecting,
  /// Connected to a server without logging on.
  TSCI_CM_STATE_connected,
  /// Connected to a server and logged onto an account.
  TSCI_CM_STATE_logged_on
};
/// @copydoc tsci_cm_state
typedef enum tsci_cm_state tsci_cm_state;

/// libuv timer handle states.
enum tsci_cm_timer_state {
  /// The timer is not attached to a libuv event loop and may safely be freed.
  TSCI_CM_TIMER_STATE_inactive,
  /// The timer has been requested to be closed; neither freeing its memory not
  ///    requesting it to close again is allowed.
  TSCI_CM_TIMER_STATE_closing,
  /// The timer is attached to a libuv event loop and must be closed before its
  ///    memory can be freed.
  TSCI_CM_TIMER_STATE_active
};
/// @copydoc tsci_cm_timer_state
typedef enum tsci_cm_timer_state tsci_cm_timer_state;

/// Pending message send/timer setup entry.
typedef struct tsci_pending_ent tsci_pending_ent;
/// @copydoc tsci_pending_ent
struct tsci_pending_ent {
  /// Pointer to the next entry in the linked list.
  tsci_pending_ent *_Nullable next;
  /// Size of serialized message data to send, in bytes. If non-zero, the data
  ///    is assumed to be following right after the structure, otherwise no
  ///    message will be sent.
  size_t size;
  /// WebSocket frame type. Must be one of `CURLWS_` flags. Has no effect if
  ///    @ref size is zero.
  unsigned frame_type;
  /// Optional pointer to the timer handle to initialize and start when
  ///    processing the entry.
  uv_timer_t *_Nullable timer;
  /// If @ref timer is set, pointer to the value indicating its state, to be
  ///    updated when the timer is initialized.
  tsci_cm_timer_state *_Nullable timer_state;
  /// If @ref timer is set, pointer to the callback procedure that the timer
  ///    will invoke.
  uv_timer_cb _Nullable timer_cb;
  /// If @ref timer is set, the number of milliseconds after which the timer
  ///    will fire.
  uint64_t timeout;
  /// If @ref timer is set, user data pointer that will be set for it.
  void *_Nullable timer_data;
};

/// CM response await entry.
typedef struct tsci_cm_await_ent tsci_cm_await_ent;
/// @copydoc tsci_cm_await_ent
struct tsci_cm_await_ent {
  /// Pointer to the CM client instance awaiting the response.
  tsc_cm_client *_Nonnull client;
  /// Pointer to the request structure that response is being awaited for.
  tsc_cm_req_base *_Nonnull req;
  /// Current state of @ref timer.
  tsci_cm_timer_state state;
  /// libuv timer handle that fires on timeout.
  uv_timer_t timer;
};

/// Parsed CM response message header.
typedef struct tsci_cm_res_hdr tsci_cm_res_hdr;
/// @copydoc tsci_cm_res_hdr
struct tsci_cm_res_hdr {
  /// Steam ID of currently authenticated user.
  uint64_t steam_id;
  /// ID of current account session.
  uint32_t session_id;
  /// Job ID of the incoming message.
  uint64_t target_job_id;
  /// Result code of the incoming message.
  tsc_cm_eresult result;
};

/// CM job response await entry.
typedef struct tsci_cm_job_await_ent tsci_cm_job_await_ent;

#ifdef __cplusplus
extern "C" {
#endif // def __cplusplus

/// Prototype of CM job response message processing function.
///
/// @param [in, out] job
///    Pointer to the job response await entry associated with the message.
/// @param [in] hdr
///    Pointer to the message header.
/// @param [in] data
///    Pointer to the buffer containing Protobuf-encoded message payload data.
/// @param size
///    Size of the message payload residing in @p data, in bytes.
/// @return Value indicating whether the response is final and @p job may be
///    removed, or there are more response messages coming.
typedef bool tsci_cm_msg_proc_func(tsci_cm_job_await_ent *_Nonnull job,
                                   const tsci_cm_res_hdr *_Nonnull hdr,
                                   const void *_Nonnull data, size_t size);

/// Prototype of CM job response timeout handler function.
///
/// @param [in, out] job
///    Pointer to the job response await entry that timed out.
typedef void tsci_cm_msg_timeout_func(tsci_cm_job_await_ent *_Nonnull job);

#ifdef __cplusplus
} // extern "C"
#endif // def __cplusplus

/// @copydoc tsci_cm_job_await_ent
struct tsci_cm_job_await_ent {
  /// Pointer to the next entry in the linked list.
  tsci_cm_job_await_ent *_Nullable next;
  /// Unique ID assigned to the job being awaited.
  uint64_t job_id;
  /// Pointer to the CM client instance running the job.
  tsc_cm_client *_Nonnull client;
  /// Pointer to the request structure associated with the job.
  tsc_cm_req_base *_Nonnull req;
  /// Pointer to the function to use for processing the response message.
  tsci_cm_msg_proc_func *_Nonnull proc;
  /// Pointer to the function to use for handling response timeout.
  tsci_cm_msg_timeout_func *_Nonnull timeout;
  /// Current state of @ref timer.
  tsci_cm_timer_state timer_state;
  /// libuv timer handle that fires on timeout.
  uv_timer_t timer;
};

/// Authentication session context.
typedef struct tsci_cm_auth_ctx tsci_cm_auth_ctx;
/// @copydoc tsci_cm_auth_ctx
struct tsci_cm_auth_ctx {
  /// Session client ID.
  uint64_t client_id;
  /// Session request ID, as a null-terminated UTF-8 string.
  char *_Nullable request_id;
  /// Session polling interval, in milliseconds.
  uint64_t polling_interval;
  /// Steam ID of the account being authenticated. Only used in
  ///    credentials-based authentication sessions.
  uint64_t steam_id;
  /// Response await entry for polling messages.
  tsci_cm_await_ent await;
};

/// @copydoc tsc_cm_client
struct tsc_cm_client {
  /// Pointer to the library context providing the libuv event loop and related
  ///    management structures.
  tsc_lib_ctx *_Nonnull lib;
  /// curl URL handle storing current server endpoint.
  CURLU *_Nullable curlu;
  /// curl easy handle managing the WebSocket connection.
  CURL *_Nullable curl;
  /// User data pointer to pass to callbacks.
  void *_Nullable user_data;
  /// Current connection state.
  _Atomic(tsci_cm_state) state;
  /// Number of active references to the client instance, where one reference is
  ///    held since instance creation until @ref tsc_cm_client_destroy is
  ///    called, and others are held by active WebSocket connections until all
  ///    libuv handles related to them are closed.
  _Atomic(int) ref_count;
  /// Number of active libuv handles referencing the client instance.
  int uv_ref_count;
  /// Mask of libuv events to poll connection socket for.
  int poll_events;
  /// Pointer to the recieve buffer.
  void *_Nullable recv_buf;
  /// Current size of the receive buffer, in bytes.
  size_t recv_buf_size;
  /// Current offset into @ref recv_buf to write next chunk of data to.
  size_t recv_off;
  /// Current offset into @ref pedning's message data to send next chunk from.
  size_t send_off;
  /// Pointer to the head of pending entires' linked list.
  tsci_pending_ent *_Nullable pending;
  /// Pointer to the head of job response message await entires' linked list.
  tsci_cm_job_await_ent *_Nullable jobs;
  /// Mutex locking concurrent access to @ref pending and @ref jobs.
  pthread_mutex_t pending_mtx;
  /// ID of the current account session, `0` if not logged on.
  uint32_t session_id;
  /// Steam ID of the current account, `0` if not logged on.
  uint64_t steam_id;
  /// When a logon request is being processed, pointer to its reponse message
  ///    await entry.
  _Atomic(tsci_cm_await_ent *_Nullable) logon_await;
  /// When authentication is being performed, pointer to its session context.
  _Atomic(tsci_cm_auth_ctx *) auth_ctx;
  /// When a server connection request is being processed, pointer to its
  ///    structure.
  tsc_cm_req_connect *_Nullable conn_req;
  /// After logon, pointer to heap-allocated libuv timer handle running the
  ///    heartbeat.
  uv_timer_t *_Nullable heartbeat_timer;
  /// Last disconnection reason.
  tsc_res disconn_reason;
  /// GZip decompression stream.
  tsci_z_stream zstream;
  /// Event callback map.
  tsc_cm_ev_cb *_Nullable ev_cbs[TSC_CM_NUM_EV_TYPES];
};

/// HTTP downloader instance.
typedef struct tsci_cm_http_dw tsci_cm_http_dw;
/// @copydoc tsci_cm_http_dw
struct tsci_cm_http_dw {
  /// curl easy handle that performs the download.
  CURL *_Nonnull curl;
  /// Pointer to the buffer for storing downloaded data.
  void *_Nullable buf;
  /// Current size of the buffer pointed to by @ref buf, in bytes.
  size_t buf_size;
  /// Current offset into the buffer to write next chunk of downloaded data to.
  size_t offset;
  /// Value indicating whether @ref curl has been addded to a curl multi handle.
  bool curlm_added;
};

//===--- Parsed response message payload types ----------------------------===//

/// Parsed response message payload for
///    `Authentication.GetPasswordRSAPublicKey#1`. String members are stored in
///    the same buffer as the structure.
typedef struct tsci_cm_res_auth_gprpk tsci_cm_res_auth_gprpk;
/// @copydoc tsci_cm_res_auth_gprpk
struct tsci_cm_res_auth_gprpk {
  /// `n` parameter for the key, as a null-terminated UTF-8 string.
  char *_Nonnull modulus;
  /// `e` parameter for the key, as a null-terminated UTF-8 string.
  char *_Nonnull exponent;
  /// Key generation timestamp
  uint64_t timestamp;
};

/// Parsed response message payload for
///    `Authentication.BeginAuthSessionViaCredentials#1`.
typedef struct tsci_cm_res_auth_basvc tsci_cm_res_auth_basvc;
/// @copydoc tsci_cm_res_auth_basvc
struct tsci_cm_res_auth_basvc {
  /// Unique client ID.
  uint64_t client_id;
  /// Unique request ID, as a null-terminated UTF-8 string. Allocated in its own
  ///    buffer, must be freed with `free` after use.
  char *_Nonnull request_id;
  /// Preferred polling interval, in seconds.
  float interval;
  /// Mask of confirmation types supported by the account.
  tsc_cm_auth_confirm_type allowed_confirmations;
  /// Steam ID of the account.
  uint64_t steam_id;
};

/// Parsed response message payload for
///    `Authentication.BeginAuthSessionViaQR#1`.
typedef struct tsci_cm_res_auth_basvq tsci_cm_res_auth_basvq;
/// @copydoc tsci_cm_res_auth_basvq
struct tsci_cm_res_auth_basvq {
  /// Unique client ID.
  uint64_t client_id;
  /// Unique request ID, as a null-terminated UTF-8 string. Allocated in its own
  ///    buffer, must be freed with `free` after use.
  char *_Nonnull request_id;
  /// Authentication challenge URL that is used to generate QR code, as a
  ///    null-terminated UTF-8 string. Stored in the same buffer as the
  ///    structure.
  char *_Nonnull challenge_url;
  /// Preferred polling interval, in seconds.
  float interval;
};

/// Parsed response message payload for
///    `Authentication.PollAuthSessionStatus#1`. String members are stored in
///    the same buffer as the structure.
typedef struct tsci_cm_res_auth_pass tsci_cm_res_auth_pass;
/// @copydoc tsci_cm_res_auth_pass
struct tsci_cm_res_auth_pass {
  /// New client ID, if changed.
  uint64_t new_client_id;
  /// New authenticaiton challenge URL, if changed, as a null-terminated UTF-8
  ///    string.
  char *_Nullable new_challenge_url;
  /// On success, the authorization token, as a null-terminated UTF-8 string.
  char *_Nullable token;
  /// On success, name of the account, as a null-terminated UTF-8 string.
  char *_Nullable account_name;
};

/// Parsed response message payload for
///    `Authentication.GenerateAccessTokenForApp#1`.
typedef struct tsci_cm_res_auth_gatfa tsci_cm_res_auth_gatfa;
/// @copydoc tsci_cm_res_auth_gatfa
struct tsci_cm_res_auth_gatfa {
  /// New authorization token, as a null-terminated UTF-8 string. Stored in the
  ///    same buffer as the structure.
  char *_Nullable token;
};

/// Parsed response message payload for `EMSG_CLIENT_LOG_ON_RESPONSE`.
typedef struct tsci_cm_res_logon tsci_cm_res_logon;
/// @copydoc tsci_cm_res_logon
struct tsci_cm_res_logon {
  /// Logon result code.
  tsc_cm_eresult result;
  /// Heartbeat message interval, in seconds.
  int32_t heartbeat_interval;
  /// Client's cell ID determined by the server.
  tsc_cell_id cell_id;
};

/// Parsed response message payload for
///    `EMSG_CLIENT_REQUEST_ENCRYPTED_APP_TICKET_RESPONSE`.
typedef struct tsci_cm_res_reat tsci_cm_res_reat;
/// @copydoc tsci_cm_res_reat
struct tsci_cm_res_reat {
  /// Operation result code.
  tsc_cm_eresult result;
  /// Pointer to the buffer containing encrypted ticket data. Stored in the same
  ///    buffer as the structure.
  void *_Nullable ticket;
  /// Size of the @ref ticket buffer, in bytes.
  size_t ticket_size;
};

/// Parsed response message payload for `EMSG_CLIENT_LICENSE_LIST`.
typedef struct tsci_cm_res_ll tsci_cm_res_ll;
/// @copydoc tsci_cm_res_ll
struct tsci_cm_res_ll {
  /// Pointer to the array of parsed license entries. Stored in the same buffer
  ///    as the structure.
  tsc_cm_license_ent *_Nullable entries;
  /// Number of elements provided in @ref entries.
  size_t num_entries;
};

/// Product info HTTP download entry.
typedef struct tsci_cm_res_pics_pi_http_ent tsci_cm_res_pics_pi_http_ent;
/// @copydoc tsci_cm_res_pics_pi_http_ent
struct tsci_cm_res_pics_pi_http_ent {
  /// Pointer to the corresponding product entry in the request structure.
  tsc_cm_pics_ent *_Nonnull entry;
  /// SHA-1 hash identifying product info on the host.
  unsigned char sha[20];
};

/// Part of parsed response message payload for
///    `EMSG_CLIENT_PICS_PRODUCT_INFO_RESPONSE` that isn't written directly to
///    the request structure.
typedef struct tsci_cm_res_pics_pi tsci_cm_res_pics_pi;
/// @copydoc tsci_cm_res_pics_pi
struct tsci_cm_res_pics_pi {
  /// Pointer to the array of entries describing products that need their info
  ///    downloaded via HTTP. Stored in the same buffer as the structure.
  tsci_cm_res_pics_pi_http_ent *_Nullable entries;
  /// Number of elements provided in @ref entries.
  size_t num_entries;
  /// Hostname of the server to download product info described by @ref entries
  ///    from, as a null-terminated UTF-8 string. Stored in the same buffer as
  ///    the structure.
  char *_Nullable http_host;
  /// Value indicating whether more messages are to come.
  bool response_pending;
};

/// Parsed response message payload for
///    `EMSG_CLIENT_PICS_CHANGES_SINCE_RESPONSE`. Array members are stored in
///    the same buffer as the structure.
typedef struct tsci_cm_res_pics_cs tsci_cm_res_pics_cs;
/// @copydoc tsci_cm_res_pics_cs
struct tsci_cm_res_pics_cs {
  /// Pointer to the array of application change entries.
  tsc_cm_picsc_ent *_Nullable apps;
  /// Number of elements provided in @ref apps. If it's set to
  ///    @ref TSC_CM_PICSC_FULL_UPD, then @ref apps is `nullptr`.
  size_t num_apps;
  /// Pointer to the array of package change entries.
  tsc_cm_picsc_ent *_Nullable packages;
  /// Number of elements provided in @ref packages. If it's set to
  ///    @ref TSC_CM_PICSC_FULL_UPD, then @ref packages is `nullptr`.
  size_t num_packages;
  /// Current changenumber in PICS.
  uint32_t changenum;
};

/// Parsed response message payload for
///    `ContentServerDirectory.GetServersForSteamPipe#1`.
typedef struct tsci_cm_res_gsfsp tsci_cm_res_gsfsp;
/// @copydoc tsci_cm_res_gsfsp
struct tsci_cm_res_gsfsp {
  /// Pointer to the array of server entries. Stored in the same buffer as the
  ///    structure.
  tsc_cm_sp_srv_ent *_Nullable entries;
  /// Number of elements provided in @ref entries.
  size_t num_entries;
};

/// Parsed response message payload for
///    `ContentServerDirectory.GetCDNAuthToken#1`.
typedef struct tsci_cm_res_gcat tsci_cm_res_gcat;
/// @copydoc tsci_cm_res_gcat
struct tsci_cm_res_gcat {
  /// Ready-to-use argument that must be appended to all request URLs for the
  ///    server, as a null-terminated UTF-8 string. Stored in the same buffer as
  ///    the structure.
  char *_Nullable token;
  /// Unix timestamp indicating when the token expires.
  uint32_t expires;
};

/// Parsed response message payload for
///    `EMSG_CLIENT_GET_DEPOT_DECRYPTION_KEY_RESPONSE`.
typedef struct tsci_cm_res_gddk tsci_cm_res_gddk;
/// @copydoc tsci_cm_res_gddk
struct tsci_cm_res_gddk {
  /// Operation result code.
  tsc_cm_eresult result;
  /// AES-256 decryption key for the depot, only valid if @ref result is
  ///    @ref TSC_CM_ERESULT_ok.
  tsc_aes256_key key;
};

/// Parsed response message payload for
///    `ContentServerDirectory.GetManifestRequestCode#1`.
typedef struct tsci_cm_res_gmrc tsci_cm_res_gmrc;
/// @copydoc tsci_cm_res_gmrc
struct tsci_cm_res_gmrc {
  /// Current manifest request code value.
  uint64_t request_code;
};

/// Parsed response message payload for
///    `ContentServerDirectory.GetDepotPatchInfo#1`.
typedef struct tsci_cm_res_gdpi tsci_cm_res_gdpi;
/// @copydoc tsci_cm_res_gdpi
struct tsci_cm_res_gdpi {
  /// Size of the patch file, in bytes. If zero, no patch is available between
  ///    specified manifests.
  size_t size;
};

/// Buffers for parsed response message payload for
///    `PublishedFile.GetDetails#1` and `PublishedFile.QueryFiles#1`. Buffers
///    are stored in the same allocation as the structure.
typedef struct tsci_cm_res_ws tsci_cm_res_ws;
/// @copydoc tsci_cm_res_ws
struct tsci_cm_res_ws {
  /// Pointer to the buffer containing null-terminated UTF-8 strings referenced
  ///    by items' details.
  char *_Nullable strings;
  /// Pointer to the buffer containing arrays of collections' children IDs.
  uint64_t *_Nullable children;
};

//===-- Functions ---------------------------------------------------------===//

#ifdef __cplusplus
extern "C" {
#endif // def __cplusplus

//===--- CM client internal API functions ---------------------------------===//

/// Generate next unique job ID.
[[gnu::visibility("internal"), gnu::nothrow]]
uint64_t tsci_cm_gen_job_id(void);

/// Get a CM OS type value for current system.
[[gnu::visibility("internal"), gnu::nothrow, gnu::pure]]
int tsci_cm_get_os_type(void);

/// Parse CM server list from the JSON downloaded from Steam Web API.
///
/// @param [in] buf
///    Pointer to the buffer containing JSON downloaded from Steam Web API.
/// @param size
///    Size of the buffer pointed to by @p buf, in bytes.
/// @param [out] res
///    Optional address of variable that receives the error if operation fails.
/// @return Populated CM server list structure. On failure, its `srvs` field is
///    set to `nullptr` is returned, and @p res receives the error information.
///    In the array, the entries with `port` value of 443 are placed first
///    before others, and within those two groups the entries are sorted by
///    `wtd_load` in ascending order.
[[gnu::visibility("internal"), gnu::nonnull(1), gnu::access(read_only, 1, 2),
  gnu::access(write_only, 3)]]
tsc_cm_srv_list tsci_cm_parse_srv_list(const void *_Nonnull buf, size_t size,
                                       tsc_res *_Nullable res);

/// Free all resources used by a CM client instance and delete it.
///
/// @param client
///    Pointer to the CM client instance to destroy.
[[gnu::visibility("internal"), gnu::nothrow, gnu::nonnull(1),
  clang::ownership_takes(tsc_cm_client, 1)]]
void tsci_cm_client_destroy(tsc_cm_client *_Nonnull client);

/// Handle connection establishment event.
///
/// @param client
///    Pointer to the CM client instance that has been connected.
[[gnu::visibility("internal"), gnu::nothrow, gnu::nonnull(1)]]
void tsci_cm_connected(tsc_cm_client *_Nonnull client);

/// Handle disconnection event.
///
/// @param code
///    WebSocket close code received from the server.
[[gnu::visibility("internal"), gnu::nothrow, gnu::nonnull(1)]]
void tsci_cm_disconnected(tsc_cm_client *_Nonnull client,
                          tsci_ws_close_code code);

/// Handle incoming message.
///
/// @param client
///    Pointer to the CM client instance that has received the message.
/// @param [in] data
///    Pointer to the buffer containing serialized message data.
/// @param size
///    Size of serialized message data, in bytes.
[[gnu::visibility("internal"), gnu::nonnull(1, 2),
  gnu::access(read_only, 2, 3)]]
void tsci_cm_msg_received(tsc_cm_client *_Nonnull client,
                          const void *_Nonnull data, size_t size);

/// Handle log-on response message.
///
/// @param client
///    Pointer to the CM client instance that has received the message.
/// @param [in] hdr
///    Pointer to parsed response message header.
/// @param [in] payload
///    Pointer to the buffer containing Protobuf-encoded message payload.
/// @param payload_size
///    Size of Protobuf-encoded message payload, in bytes.
[[gnu::visibility("internal"), gnu::nothrow, gnu::nonnull(1, 2, 3),
  gnu::access(read_only, 2), gnu::access(read_only, 3, 4)]]
void tsci_cm_logged_on(tsc_cm_client *_Nonnull client,
                       const tsci_cm_res_hdr *_Nonnull hdr,
                       const void *_Nonnull payload, size_t payload_size);

/// Handle license list message.
///
/// @param client
///    Pointer to the CM client instance that has received the message.
/// @param [in] payload
///    Pointer to the buffer containing Protobuf-encoded message payload.
/// @param payload_size
///    Size of Protobuf-encoded message payload, in bytes.
[[gnu::visibility("internal"), gnu::nothrow, gnu::nonnull(1, 2),
  gnu::access(read_only, 2, 3)]]
void tsci_cm_licenses_received(tsc_cm_client *_Nonnull client,
                               const void *_Nonnull payload,
                               size_t payload_size);

/// Handle job response message.
///
/// @param client
///    Pointer to the CM client instance that has received the message.
/// @param [in] hdr
///    Pointer to parsed response message header.
/// @param [in] payload
///    Pointer to the buffer containing Protobuf-encoded message payload.
/// @param payload_size
///    Size of Protobuf-encoded message payload, in bytes.
[[gnu::visibility("internal"), gnu::nothrow, gnu::nonnull(1, 2, 3),
  gnu::access(read_only, 2), gnu::access(read_only, 3, 4)]]
void tsci_cm_process_job(tsc_cm_client *_Nonnull client,
                         const tsci_cm_res_hdr *_Nonnull hdr,
                         const void *_Nonnull payload, size_t payload_size);

/// Handle job response timeout.
///
/// @param ent
///    Pointer to the job response await entry that has timed out.
[[gnu::visibility("internal"), gnu::nothrow, gnu::nonnull(1)]]
void tsci_cm_job_timeout(tsci_cm_job_await_ent *_Nonnull ent);

/// Submit a pending entry.
///
/// @param client
///    Pointer to the CM client instance to submit entry to.
/// @param ent
///    Pointer to the pending entry to submit.
/// @param job
///    Optional pointer to the associated job response await entry.
[[gnu::visibility("internal"), gnu::nothrow, gnu::nonnull(1, 2)]]
void tsci_cm_submit_pending(tsc_cm_client *_Nonnull client,
                            tsci_pending_ent *_Nonnull ent,
                            tsci_cm_job_await_ent *_Nullable job);

#ifndef __cplusplus

/// Decrement CM client's reference counter, and destroy the instance if it
///    reached zero.
///
/// @param client
///    Pointer to the CM client instance to release.
[[gnu::nonnull(1)]]
static inline void tsci_cm_release(tsc_cm_client *_Nonnull client) {
  if (atomic_fetch_sub_explicit(&client->ref_count, 1, memory_order_release) ==
      1) {
    atomic_thread_fence(memory_order_acquire);
    tsci_cm_client_destroy(client);
  }
}

#endif // ndef __cplusplus

//===--- libuv callbacks --------------------------------------------------===//

/// Close callback for authentication context's libuv timer handles.
[[gnu::visibility("internal"), gnu::nothrow, gnu::nonnull(1)]]
void tsci_cm_auth_close_cb(uv_handle_t *_Nonnull handle);

/// Timer callback for job timeout libuv timer handles.
[[gnu::visibility("internal"), gnu::nothrow, gnu::nonnull(1)]]
void tsci_cm_job_timer_cb(uv_timer_t *_Nonnull timer);

/// Close callback for response await entries' timer handles.
[[gnu::visibility("internal"), gnu::nothrow, gnu::nonnull(1)]]
void tsci_cm_uv_close_cb(uv_handle_t *_Nonnull handle);

//===--- Request processing functions -------------------------------------===//

/// Begin establishing connection to a CM server.
///
/// @param client
///    Pointer to the CM client instance processing the request.
/// @param req
///    Pointer to the request structure to process.
[[gnu::visibility("internal"), gnu::nothrow, gnu::nonnull(1, 2)]]
void tsci_cm_req_connect(tsc_cm_client *_Nonnull client,
                         tsc_cm_req_connect *_Nonnull req);

/// Begin an account authentication session.
///
/// @param client
///    Pointer to the CM client instance processing the request.
/// @param req
///    Pointer to the request structure to process.
[[gnu::visibility("internal"), gnu::nothrow, gnu::nonnull(1, 2)]]
void tsci_cm_req_auth(tsc_cm_client *_Nonnull client,
                      tsc_cm_req_auth *_Nonnull req);

/// Request an authorization token renewal.
///
/// @param client
///    Pointer to the CM client instance processing the request.
/// @param req
///    Pointer to the request structure to process.
[[gnu::visibility("internal"), gnu::nothrow, gnu::nonnull(1, 2)]]
void tsci_cm_req_renew_token(tsc_cm_client *_Nonnull client,
                             tsc_cm_req_renew_token *_Nonnull req);

/// Request log onto a Steam account.
///
/// @param client
///    Pointer to the CM client instance processing the request.
/// @param req
///    Pointer to the request structure to process.
[[gnu::visibility("internal"), gnu::nothrow, gnu::nonnull(1, 2)]]
void tsci_cm_req_logon(tsc_cm_client *_Nonnull client,
                       tsc_cm_req_logon *_Nonnull req);

/// Request encrypted ticket for an application.
///
/// @param client
///    Pointer to the CM client instance processing the request.
/// @param req
///    Pointer to the request structure to process.
[[gnu::visibility("internal"), gnu::nothrow, gnu::nonnull(1, 2)]]
void tsci_cm_req_enc_app_ticket(tsc_cm_client *_Nonnull client,
                                tsc_cm_req_enc_app_ticket *_Nonnull req);

/// Request PICS access tokens.
///
/// @param client
///    Pointer to the CM client instance processing the request.
/// @param req
///    Pointer to the request structure to process.
[[gnu::visibility("internal"), gnu::nothrow, gnu::nonnull(1, 2)]]
void tsci_cm_req_pics_at(tsc_cm_client *_Nonnull client,
                         tsc_cm_req_pics *_Nonnull req);

/// Request PICS product information.
///
/// @param client
///    Pointer to the CM client instance processing the request.
/// @param req
///    Pointer to the request structure to process.
[[gnu::visibility("internal"), gnu::nothrow, gnu::nonnull(1, 2)]]
void tsci_cm_req_pics_pi(tsc_cm_client *_Nonnull client,
                         tsc_cm_req_pics *_Nonnull req);

/// Request PICS changes.
///
/// @param client
///    Pointer to the CM client instance processing the request.
/// @param req
///    Pointer to the request structure to process.
[[gnu::visibility("internal"), gnu::nothrow, gnu::nonnull(1, 2)]]
void tsci_cm_req_picsc(tsc_cm_client *_Nonnull client,
                       tsc_cm_req_picsc *_Nonnull req);

/// Request SteamPipe server list.
///
/// @param client
///    Pointer to the CM client instance processing the request.
/// @param req
///    Pointer to the request structure to process.
[[gnu::visibility("internal"), gnu::nothrow, gnu::nonnull(1, 2)]]
void tsci_cm_req_sp_srvs(tsc_cm_client *_Nonnull client,
                         tsc_cm_req_sp_srvs *_Nonnull req);

/// Request CDN authorization token.
///
/// @param client
///    Pointer to the CM client instance processing the request.
/// @param req
///    Pointer to the request structure to process.
[[gnu::visibility("internal"), gnu::nothrow, gnu::nonnull(1, 2)]]
void tsci_cm_req_cdn_at(tsc_cm_client *_Nonnull client,
                        tsc_cm_req_cdn_at *_Nonnull req);

/// Request a depot decryption key.
///
/// @param client
///    Pointer to the CM client instance processing the request.
/// @param req
///    Pointer to the request structure to process.
[[gnu::visibility("internal"), gnu::nothrow, gnu::nonnull(1, 2)]]
void tsci_cm_req_dk(tsc_cm_client *_Nonnull client,
                    tsc_cm_req_dk *_Nonnull req);

/// Request a manifest request code.
///
/// @param client
///    Pointer to the CM client instance processing the request.
/// @param req
///    Pointer to the request structure to process.
[[gnu::visibility("internal"), gnu::nothrow, gnu::nonnull(1, 2)]]
void tsci_cm_req_mrc(tsc_cm_client *_Nonnull client,
                     tsc_cm_req_mrc *_Nonnull req);

/// Request a depot patch information.
///
/// @param client
///    Pointer to the CM client instance processing the request.
/// @param req
///    Pointer to the request structure to process.
[[gnu::visibility("internal"), gnu::nothrow, gnu::nonnull(1, 2)]]
void tsci_cm_req_dp_info(tsc_cm_client *_Nonnull client,
                         tsc_cm_req_dp_info *_Nonnull req);

/// Request Steam Workshop item details.
///
/// @param client
///    Pointer to the CM client instance processing the request.
/// @param req
///    Pointer to the request structure to process.
[[gnu::visibility("internal"), gnu::nothrow, gnu::nonnull(1, 2)]]
void tsci_cm_req_ws_details(tsc_cm_client *_Nonnull client,
                            tsc_cm_req_ws *_Nonnull req);

/// Request Steam Workshop item details.
///
/// @param client
///    Pointer to the CM client instance processing the request.
/// @param req
///    Pointer to the request structure to process.
[[gnu::visibility("internal"), gnu::nothrow, gnu::nonnull(1, 2)]]
void tsci_cm_req_ws_query(tsc_cm_client *_Nonnull client,
                          tsc_cm_req_ws *_Nonnull req);

//===--- Request message encoding functions -------------------------------===//

/// Encode `EMSG_CLIENT_HELLO` message.
///
/// @param [out] errc
///    Address of variable that on failure receives the error code.
/// @return On success, pointer to allocated message send entry with encoded
///    message data, otherwise `nullptr`. The entry must be freed with `free`
///    after use.
[[gnu::visibility("internal"), gnu::nonnull(1),
  gnu::access(write_only, 1)]] tsci_pending_ent
    *_Nullable tsci_cm_enc_hello(tsc_status *_Nonnull errc);

/// Encode `Authentication.GetPasswordRSAPublicKey#1` message.
///
/// @param client
///    Pointer to the CM client instance that will send the message.
/// @param job_id
///    Job ID for the request.
/// @param [in] account_name
///    Steam account name (login), as a null-terminated UTF-8 string.
/// @param [out] errc
///    Address of variable that on failure receives the error code.
/// @return On success, pointer to allocated message send entry with encoded
///    message data, otherwise `nullptr`. The entry must be freed with `free`
///    after use.
[[gnu::visibility("internal"), gnu::nonnull(1, 3, 4),
  gnu::null_terminated_string_arg(3), gnu::access(write_only, 4)]]
tsci_pending_ent *_Nullable tsci_cm_enc_auth_gprpk(
    tsc_cm_client *_Nonnull client, uint64_t job_id,
    const char *_Nonnull account_name, tsc_status *_Nonnull errc);

/// Encode `Authentication.BeginAuthSessionViaCredentials#1` message.
///
/// @param client
///    Pointer to the CM client instance that will send the message.
/// @param job_id
///    Job ID for the request.
/// @param [in] device_name
///    User-friendly device name to send to Steam, as a null-terminated UTF-8
///    string.
/// @param [in] account_name
///    Steam account name (login), as a null-terminated UTF-8 string.
/// @param [in] enc_pass
///    Base64-encoded encrypted password for the account, as a UTF-8 string.
/// @param enc_pass_len
///    Length of the @p enc_pass string, in characters/bytes.
/// @param key_timestamp
///    Encryption key generation timestamp.
/// @param os_type
///    CM OS type value for current system.
/// @param [out] errc
///    Address of variable that on failure receives the error code.
/// @return On success, pointer to allocated message send entry with encoded
///    message data, otherwise `nullptr`. The entry must be freed with `free`
///    after use.
[[gnu::visibility("internal"), gnu::nonnull(1, 3, 4, 5, 9),
  gnu::null_terminated_string_arg(3), gnu::null_terminated_string_arg(4),
  gnu::access(read_only, 5, 6), gnu::access(write_only, 9)]]
tsci_pending_ent *_Nullable tsci_cm_enc_auth_basvc(
    tsc_cm_client *_Nonnull client, uint64_t job_id,
    const char *_Nonnull device_name, const char *_Nonnull account_name,
    const char *_Nonnull enc_pass, size_t enc_pass_len, uint64_t key_timestamp,
    int os_type, tsc_status *_Nonnull errc);

/// Encode `Authentication.BeginAuthSessionViaQR#1` message.
///
/// @param client
///    Pointer to the CM client instance that will send the message.
/// @param job_id
///    Job ID for the request.
/// @param [in] device_name
///    User-friendly device name to send to Steam, as a null-terminated UTF-8
///    string.
/// @param os_type
///    CM OS type value for current system.
/// @param [out] errc
///    Address of variable that on failure receives the error code.
/// @return On success, pointer to allocated message send entry with encoded
///    message data, otherwise `nullptr`. The entry must be freed with `free`
///    after use.
[[gnu::visibility("internal"), gnu::nonnull(1, 3, 5),
  gnu::null_terminated_string_arg(3), gnu::access(write_only, 5)]]
tsci_pending_ent *_Nullable tsci_cm_enc_auth_basvq(
    tsc_cm_client *_Nonnull client, uint64_t job_id,
    const char *_Nonnull device_name, int os_type, tsc_status *_Nonnull errc);

/// Encode `Authentication.PollAuthSessionStatus#1` message.
///
/// @param client
///    Pointer to the CM client instance that will send the message.
/// @param job_id
///    Job ID for the request.
/// @param client_id
///    Authentication session client ID.
/// @param request_id
///    Authentication session request ID, as a null-terminated UTF-8 string.
/// @param [out] errc
///    Address of variable that on failure receives the error code.
/// @return On success, pointer to allocated message send entry with encoded
///    message data, otherwise `nullptr`. The entry must be freed with `free`
///    after use.
[[gnu::visibility("internal"), gnu::nonnull(1, 4, 5),
  gnu::null_terminated_string_arg(4), gnu::access(write_only, 5)]]
tsci_pending_ent *_Nullable tsci_cm_enc_auth_pass(
    tsc_cm_client *_Nonnull client, uint64_t job_id, uint64_t client_id,
    const char *_Nonnull request_id, tsc_status *_Nonnull errc);

/// Encode `Authentication.UpdateAuthSessionWithSteamGuardCode#1` message.
///
/// @param client
///    Pointer to the CM client instance that will send the message.
/// @param [in] ctx
///    Pointer to the authentication session context.
/// @param job_id
///    Job ID for the request.
/// @param code_type
///    Type of the Steam Guard confirmation code being submitted.
/// @param [in] code
///    Steam Guard code to submit, as a null-terminated UTF-8 string.
/// @param [out] errc
///    Address of variable that on failure receives the error code.
/// @return On success, pointer to allocated message send entry with encoded
///    message data, otherwise `nullptr`. The entry must be freed with `free`
///    after use.
[[gnu::visibility("internal"), gnu::nonnull(1, 2, 5, 6),
  gnu::access(read_only, 2), gnu::null_terminated_string_arg(5),
  gnu::access(write_only, 6)]]
tsci_pending_ent *_Nullable tsci_cm_enc_auth_uaswsgc(
    tsc_cm_client *_Nonnull client, const tsci_cm_auth_ctx *_Nonnull ctx,
    uint64_t job_id, tsc_cm_auth_confirm_type code_type,
    const char *_Nonnull code, tsc_status *_Nonnull errc);

/// Encode `Authentication.GenerateAccessTokenForApp#1` message.
///
/// @param client
///    Pointer to the CM client instance that will send the message.
/// @param job_id
///    Job ID for the request.
/// @param [in] token
///    Steam authorization token to renew, as a null-terminated UTF-8 string.
/// @param steam_id
///    Steam ID of the account.
/// @param [out] errc
///    Address of variable that on failure receives the error code.
/// @return On success, pointer to allocated message send entry with encoded
///    message data, otherwise `nullptr`. The entry must be freed with `free`
///    after use.
[[gnu::visibility("internal"), gnu::nonnull(1, 3, 5),
  gnu::null_terminated_string_arg(3), gnu::access(write_only, 5)]]
tsci_pending_ent *_Nullable tsci_cm_enc_auth_gatfa(
    tsc_cm_client *_Nonnull client, uint64_t job_id, const char *_Nonnull token,
    uint64_t steam_id, tsc_status *_Nonnull errc);

/// Encode `EMSG_CLIENT_LOG_ON` message.
///
/// @param steam_id
///    Steam ID of the account.
/// @param cell_id
///    Client desired cell ID.
/// @param os_type
///    CM OS type value for current system.
/// @param [in] token
///    Authorization token for the account, as a null-terminated UTF-8 string.
/// @param [out] errc
///    Address of variable that on failure receives the error code.
/// @return On success, pointer to allocated message send entry with encoded
///    message data, otherwise `nullptr`. The entry must be freed with `free`
///    after use.
[[gnu::visibility("internal"), gnu::nonnull(5),
  gnu::null_terminated_string_arg(4), gnu::access(write_only, 5)]]
tsci_pending_ent *_Nullable tsci_cm_enc_logon(uint64_t steam_id,
                                              tsc_cell_id cell_id, int os_type,
                                              const char *_Nullable token,
                                              tsc_status *_Nonnull errc);

/// Encode `EMSG_CLIENT_LOG_OFF` message.
///
/// @param client
///    Pointer to the CM client instance that will send the message.
/// @param [out] errc
///    Address of variable that on failure receives the error code.
/// @return On success, pointer to allocated message send entry with encoded
///    message data, otherwise `nullptr`. The entry must be freed with `free`
///    after use.
[[gnu::visibility("internal"), gnu::nonnull(1, 2),
  gnu::access(write_only, 2)]] tsci_pending_ent
    *_Nullable tsci_cm_enc_logoff(tsc_cm_client *_Nonnull client,
                                  tsc_status *_Nonnull errc);

/// Encode `EMSG_CLIENT_HEARTBEAT` message.
///
/// @param client
///    Pointer to the CM client instance that will send the message.
/// @param [out] errc
///    Address of variable that on failure receives the error code.
/// @return On success, pointer to allocated message send entry with encoded
///    message data, otherwise `nullptr`. The entry must be freed with `free`
///    after use.
[[gnu::visibility("internal"), gnu::nonnull(1, 2),
  gnu::access(write_only, 2)]] tsci_pending_ent
    *_Nullable tsci_cm_enc_heartbeat(tsc_cm_client *_Nonnull client,
                                     tsc_status *_Nonnull errc);

/// Encode `EMSG_CLIENT_REQUEST_ENCRYPTED_APP_TICKET` message.
///
/// @param client
///    Pointer to the CM client instance that will send the message.
/// @param job_id
///    Job ID for the request.
/// @param app_id
///    ID of the application to request ticket for.
/// @param [in] data
///    Optional pointer to data to include into the ticket.
/// @param data_size
///    Size of the buffer pointed to by @ref data, in bytes.
/// @param [out] errc
///    Address of variable that on failure receives the error code.
/// @return On success, pointer to allocated message send entry with encoded
///    message data, otherwise `nullptr`. The entry must be freed with `free`
///    after use.
[[gnu::visibility("internal"), gnu::nonnull(1, 6), gnu::access(read_only, 4, 5),
  gnu::access(write_only, 6)]]
tsci_pending_ent *_Nullable tsci_cm_enc_reat(tsc_cm_client *_Nonnull client,
                                             uint64_t job_id, uint32_t app_id,
                                             const void *_Nullable data,
                                             size_t data_size,
                                             tsc_status *_Nonnull errc);

/// Encode `EMSG_CLIENT_PICS_ACCESS_TOKEN_REQUEST` message.
///
/// @param client
///    Pointer to the CM client instance that will send the message.
/// @param job_id
///    Job ID for the request.
/// @param [in] req
///    Pointer to the request structure with input data.
/// @param [out] errc
///    Address of variable that on failure receives the error code.
/// @return On success, pointer to allocated message send entry with encoded
///    message data, otherwise `nullptr`. The entry must be freed with `free`
///    after use.
[[gnu::visibility("internal"), gnu::nonnull(1, 3, 4), gnu::access(read_only, 3),
  gnu::access(write_only, 4)]]
tsci_pending_ent *_Nullable tsci_cm_enc_pics_at(
    tsc_cm_client *_Nonnull client, uint64_t job_id,
    const tsc_cm_req_pics *_Nonnull req, tsc_status *_Nonnull errc);

/// Encode `EMSG_CLIENT_PICS_PRODUCT_INFO_REQUEST` message.
///
/// @param client
///    Pointer to the CM client instance that will send the message.
/// @param job_id
///    Job ID for the request.
/// @param [in] req
///    Pointer to the request structure with input data.
/// @param [out] errc
///    Address of variable that on failure receives the error code.
/// @return On success, pointer to allocated message send entry with encoded
///    message data, otherwise `nullptr`. The entry must be freed with `free`
///    after use.
[[gnu::visibility("internal"), gnu::nonnull(1, 3, 4), gnu::access(read_only, 3),
  gnu::access(write_only, 4)]]
tsci_pending_ent *_Nullable tsci_cm_enc_pics_pi(
    tsc_cm_client *_Nonnull client, uint64_t job_id,
    const tsc_cm_req_pics *_Nonnull req, tsc_status *_Nonnull errc);

/// Encode `EMSG_CLIENT_PICS_CHANGES_SINCE_REQUEST` message.
///
/// @param client
///    Pointer to the CM client instance that will send the message.
/// @param job_id
///    Job ID for the request.
/// @param [in] req
///    Pointer to the request structure with input data.
/// @param [out] errc
///    Address of variable that on failure receives the error code.
/// @return On success, pointer to allocated message send entry with encoded
///    message data, otherwise `nullptr`. The entry must be freed with `free`
///    after use.
[[gnu::visibility("internal"), gnu::nonnull(1, 3, 4), gnu::access(read_only, 3),
  gnu::access(write_only, 4)]]
tsci_pending_ent *_Nullable tsci_cm_enc_pics_cs(
    tsc_cm_client *_Nonnull client, uint64_t job_id,
    const tsc_cm_req_picsc *_Nonnull req, tsc_status *_Nonnull errc);

/// Encode `ContentServerDirectory.GetServersForSteamPipe#1` message.
///
/// @param client
///    Pointer to the CM client instance that will send the message.
/// @param job_id
///    Job ID for the request.
/// @param cell_id
///    ID of the cell to get servers for.
/// @param srvs
///    Optional pointer to the array of server entries currently used by the
///    user.
/// @param num_srvs
///    Number of elements provided in @ref srvs.
/// @param [out] errc
///    Address of variable that on failure receives the error code.
/// @return On success, pointer to allocated message send entry with encoded
///    message data, otherwise `nullptr`. The entry must be freed with `free`
///    after use.
[[gnu::visibility("internal"), gnu::nonnull(1, 6), gnu::access(read_only, 4, 5),
  gnu::access(write_only, 6)]]
tsci_pending_ent *_Nullable tsci_cm_enc_gsfsp(
    tsc_cm_client *_Nonnull client, uint64_t job_id, tsc_cell_id cell_id,
    const tsc_cm_sp_srv_ent *_Nullable srvs, size_t num_srvs,
    tsc_status *_Nonnull errc);

/// Encode `ContentServerDirectory.GetCDNAuthToken#1` message.
///
/// @param client
///    Pointer to the CM client instance that will send the message.
/// @param job_id
///    Job ID for the request.
/// @param depot_id
///    ID of the depot to get token for.
/// @param [in] hostname
///    Hostname of the server to get token for, as a null-terminated UTF-8
///    string.
/// @param [out] errc
///    Address of variable that on failure receives the error code.
/// @return On success, pointer to allocated message send entry with encoded
///    message data, otherwise `nullptr`. The entry must be freed with `free`
///    after use.
[[gnu::visibility("internal"), gnu::nonnull(1, 4, 5),
  gnu::null_terminated_string_arg(4), gnu::access(write_only, 5)]]
tsci_pending_ent *_Nullable tsci_cm_enc_gcat(tsc_cm_client *_Nonnull client,
                                             uint64_t job_id, uint32_t depot_id,
                                             const char *_Nonnull hostname,
                                             tsc_status *_Nonnull errc);

/// Encode `EMSG_CLIENT_GET_DEPOT_DECRYPTION_KEY` message.
///
/// @param client
///    Pointer to the CM client instance that will send the message.
/// @param job_id
///    Job ID for the request.
/// @param app_id
///    ID of the application that the depot belongs to.
/// @param depot_id
///    ID of the depot to get decryption key for.
/// @param [out] errc
///    Address of variable that on failure receives the error code.
/// @return On success, pointer to allocated message send entry with encoded
///    message data, otherwise `nullptr`. The entry must be freed with `free`
///    after use.
[[gnu::visibility("internal"), gnu::nonnull(1, 5), gnu::access(write_only, 5)]]
tsci_pending_ent *_Nullable tsci_cm_enc_gddk(tsc_cm_client *_Nonnull client,
                                             uint64_t job_id, uint32_t app_id,
                                             uint32_t depot_id,
                                             tsc_status *_Nonnull errc);

/// Encode `ContentServerDirectory.GetManifestRequestCode#1` message.
///
/// @param client
///    Pointer to the CM client instance that will send the message.
/// @param job_id
///    Job ID for the request.
/// @param app_id
///    ID of the application that the depot belongs to.
/// @param depot_id
///    ID of the depot that the manifest belongs to.
/// @param manifest_id
///    ID of the manifest to get request code for.
/// @param [in] branch
///    Name of the content branch that the manifest belongs to, as a
///    null-terminated UTF-8 string.
/// @param [out] errc
///    Address of variable that on failure receives the error code.
/// @return On success, pointer to allocated message send entry with encoded
///    message data, otherwise `nullptr`. The entry must be freed with `free`
///    after use.
[[gnu::visibility("internal"), gnu::nonnull(1, 6, 7),
  gnu::null_terminated_string_arg(6), gnu::access(write_only, 7)]]
tsci_pending_ent *_Nullable tsci_cm_enc_gmrc(tsc_cm_client *_Nonnull client,
                                             uint64_t job_id, uint32_t app_id,
                                             uint32_t depot_id,
                                             uint64_t manifest_id,
                                             const char *_Nonnull branch,
                                             tsc_status *_Nonnull errc);

/// Encode `ContentServerDirectory.GetDepotPatchInfo#1` message.
///
/// @param client
///    Pointer to the CM client instance that will send the message.
/// @param job_id
///    Job ID for the request.
/// @param app_id
///    ID of the application that the depot belongs to.
/// @param depot_id
///    ID of the depot that the manifests belong to.
/// @param src_manifest_id
///    ID of the source manifest for patching.
/// @param tgt_manifest_id
///    ID of the target manifest for patching.
/// @param [out] errc
///    Address of variable that on failure receives the error code.
/// @return On success, pointer to allocated message send entry with encoded
///    message data, otherwise `nullptr`. The entry must be freed with `free`
///    after use.
[[gnu::visibility("internal"), gnu::nonnull(1, 7), gnu::access(write_only, 7)]]
tsci_pending_ent *_Nullable tsci_cm_enc_gdpi(tsc_cm_client *_Nonnull client,
                                             uint64_t job_id, uint32_t app_id,
                                             uint32_t depot_id,
                                             uint64_t src_manifest_id,
                                             uint64_t tgt_manifest_id,
                                             tsc_status *_Nonnull errc);

/// Encode `PublishedFile.GetDetails#1` message.
///
/// @param client
///    Pointer to the CM client instance that will send the message.
/// @param job_id
///    Job ID for the request.
/// @param [in] req
///    Pointer to the request structure with input data.
/// @param [out] errc
///    Address of variable that on failure receives the error code.
/// @return On success, pointer to allocated message send entry with encoded
///    message data, otherwise `nullptr`. The entry must be freed with `free`
///    after use.
[[gnu::visibility("internal"), gnu::nonnull(1, 3, 4), gnu::access(read_only, 3),
  gnu::access(write_only, 4)]]
tsci_pending_ent *_Nullable tsci_cm_enc_ws_gd(tsc_cm_client *_Nonnull client,
                                              uint64_t job_id,
                                              const tsc_cm_req_ws *_Nonnull req,
                                              tsc_status *_Nonnull errc);

/// Encode `PublishedFile.QueryFiles#1` message.
///
/// @param client
///    Pointer to the CM client instance that will send the message.
/// @param job_id
///    Job ID for the request.
/// @param [in] req
///    Pointer to the request structure with input data.
/// @param [out] errc
///    Address of variable that on failure receives the error code.
/// @return On success, pointer to allocated message send entry with encoded
///    message data, otherwise `nullptr`. The entry must be freed with `free`
///    after use.
[[gnu::visibility("internal"), gnu::nonnull(1, 3, 4), gnu::access(read_only, 3),
  gnu::access(write_only, 4)]]
tsci_pending_ent *_Nullable tsci_cm_enc_ws_qf(tsc_cm_client *_Nonnull client,
                                              uint64_t job_id,
                                              const tsc_cm_req_ws *_Nonnull req,
                                              tsc_status *_Nonnull errc);

//===--- Message payload decoding functions -------------------------------===//

/// Decode `Authentication.GetPasswordRSAPublicKey#1` payload.
///
/// @param [in] data
///    Pointer to the buffer containing Protobuf-encoded payload data.
/// @param size
///    Size of encoded payload data, in bytes.
/// @param [out] res
///    Address of variable that on success receives pointer to allocated parsed
///    payload structure, which must be freed with `free` after use.
/// @return `TSC_STATUS_ok` on success, otherwise an error code.
[[gnu::visibility("internal"), gnu::nonnull(1, 3), gnu::access(read_only, 1, 2),
  gnu::access(write_only, 3)]]
tsc_status
tsci_cm_dec_auth_gprpk(const void *_Nonnull data, size_t size,
                       tsci_cm_res_auth_gprpk *_Nullable *_Nonnull res);

/// Decode `Authentication.BeginAuthSessionViaCredentials#1` payload.
///
/// @param [in] data
///    Pointer to the buffer containing Protobuf-encoded payload data.
/// @param size
///    Size of encoded payload data, in bytes.
/// @param [out] res
///    Pointer to the parsed payload structure that will be populated on
///    success.
/// @return `TSC_STATUS_ok` on success, otherwise an error code.
[[gnu::visibility("internal"), gnu::nonnull(1, 3), gnu::access(read_only, 1, 2),
  gnu::access(read_write, 3)]]
tsc_status tsci_cm_dec_auth_basvc(const void *_Nonnull data, size_t size,
                                  tsci_cm_res_auth_basvc *_Nonnull res);

/// Decode `Authentication.BeginAuthSessionViaQR#1` payload.
///
/// @param [in] data
///    Pointer to the buffer containing Protobuf-encoded payload data.
/// @param size
///    Size of encoded payload data, in bytes.
/// @param [out] res
///    Address of variable that on success receives pointer to allocated parsed
///    payload structure, which must be freed with `free` after use.
/// @return `TSC_STATUS_ok` on success, otherwise an error code.
[[gnu::visibility("internal"), gnu::nonnull(1, 3), gnu::access(read_only, 1, 2),
  gnu::access(write_only, 3)]]
tsc_status
tsci_cm_dec_auth_basvq(const void *_Nonnull data, size_t size,
                       tsci_cm_res_auth_basvq *_Nullable *_Nonnull res);

/// Decode `Authentication.PollAuthSessionStatus#1` payload.
///
/// @param [in] data
///    Pointer to the buffer containing Protobuf-encoded payload data.
/// @param size
///    Size of encoded payload data, in bytes.
/// @param [out] res
///    Address of variable that on success receives pointer to allocated parsed
///    payload structure, which must be freed with `free` after use.
/// @return `TSC_STATUS_ok` on success, otherwise an error code.
[[gnu::visibility("internal"), gnu::nonnull(1, 3), gnu::access(read_only, 1, 2),
  gnu::access(write_only, 3)]]
tsc_status
tsci_cm_dec_auth_pass(const void *_Nonnull data, size_t size,
                      tsci_cm_res_auth_pass *_Nullable *_Nonnull res);

/// Decode `Authentication.GenerateAccessTokenForApp#1` payload.
///
/// @param [in] data
///    Pointer to the buffer containing Protobuf-encoded payload data.
/// @param size
///    Size of encoded payload data, in bytes.
/// @param [out] res
///    Address of variable that on success receives pointer to allocated parsed
///    payload structure, which must be freed with `free` after use.
/// @return `TSC_STATUS_ok` on success, otherwise an error code.
[[gnu::visibility("internal"), gnu::nonnull(1, 3), gnu::access(read_only, 1, 2),
  gnu::access(write_only, 3)]]
tsc_status
tsci_cm_dec_auth_gatfa(const void *_Nonnull data, size_t size,
                       tsci_cm_res_auth_gatfa *_Nullable *_Nonnull res);

/// Decode `EMSG_CLIENT_LOG_ON_RESPONSE` payload.
///
/// @param [in] data
///    Pointer to the buffer containing Protobuf-encoded payload data.
/// @param size
///    Size of encoded payload data, in bytes.
/// @param [out] res
///    Pointer to the parsed payload structure that will be populated on
///    success.
/// @return `TSC_STATUS_ok` on success, otherwise an error code.
[[gnu::visibility("internal"), gnu::nonnull(1, 3), gnu::access(read_only, 1, 2),
  gnu::access(write_only, 3)]]
tsc_status tsci_cm_dec_logon(const void *_Nonnull data, size_t size,
                             tsci_cm_res_logon *_Nonnull res);

/// Decode `EMSG_CLIENT_REQUEST_ENCRYPTED_APP_TICKET_RESPONSE` payload.
///
/// @param [in] data
///    Pointer to the buffer containing Protobuf-encoded payload data.
/// @param size
///    Size of encoded payload data, in bytes.
/// @param [out] res
///    Address of variable that on success receives pointer to allocated parsed
///    payload structure, which must be freed with `free` after use.
/// @return `TSC_STATUS_ok` on success, otherwise an error code.
[[gnu::visibility("internal"), gnu::nonnull(1, 3), gnu::access(read_only, 1, 2),
  gnu::access(write_only, 3)]]
tsc_status tsci_cm_dec_reat(const void *_Nonnull data, size_t size,
                            tsci_cm_res_reat *_Nullable *_Nonnull res);

/// Decode `EMSG_CLIENT_LICENSE_LIST` payload.
///
/// @param [in] data
///    Pointer to the buffer containing Protobuf-encoded payload data.
/// @param size
///    Size of encoded payload data, in bytes.
/// @param [out] res
///    Address of variable that on success receives pointer to allocated parsed
///    payload structure, which must be freed with `free` after use.
/// @return `TSC_STATUS_ok` on success, otherwise an error code.
[[gnu::visibility("internal"), gnu::nonnull(1, 3), gnu::access(read_only, 1, 2),
  gnu::access(write_only, 3)]]
tsc_status tsci_cm_dec_ll(const void *_Nonnull data, size_t size,
                          tsci_cm_res_ll *_Nullable *_Nonnull res);

/// Decode `EMSG_CLIENT_PICS_ACCESS_TOKEN_RESPONSE` payload.
///
/// @param [in] data
///    Pointer to the buffer containing Protobuf-encoded payload data.
/// @param size
///    Size of encoded payload data, in bytes.
/// @param [in, out] req
///    Pointer to the request structure that will receive the result, and
///    decoded data on success.
[[gnu::visibility("internal"), gnu::nonnull(1, 3), gnu::access(read_only, 1, 2),
  gnu::access(read_write, 3)]]
void tsci_cm_dec_pics_at(const void *_Nonnull data, size_t size,
                         tsc_cm_req_pics *_Nonnull req);

/// Decode `EMSG_CLIENT_PICS_PRODUCT_INFO_RESPONSE` payload.
///
/// @param [in] data
///    Pointer to the buffer containing Protobuf-encoded payload data.
/// @param size
///    Size of encoded payload data, in bytes.
/// @param [in, out] req
///    Pointer to the request structure that will receive decoded data on
///    success.
/// @param [out] res
///    Address of variable that on success receives pointer to allocated parsed
///    payload structure, which must be freed with `free` after use.
/// @return `TSC_STATUS_ok` on success, otherwise an error code.
[[gnu::visibility("internal"), gnu::nonnull(1, 3, 4),
  gnu::access(read_only, 1, 2), gnu::access(read_write, 3),
  gnu::access(write_only, 4)]]
tsc_status tsci_cm_dec_pics_pi(const void *_Nonnull data, size_t size,
                               tsc_cm_req_pics *_Nonnull req,
                               tsci_cm_res_pics_pi *_Nullable *_Nonnull res);

/// Decode `EMSG_CLIENT_PICS_CHANGES_SINCE_RESPONSE` payload.
///
/// @param [in] data
///    Pointer to the buffer containing Protobuf-encoded payload data.
/// @param size
///    Size of encoded payload data, in bytes.
/// @param [out] res
///    Address of variable that on success receives pointer to allocated parsed
///    payload structure, which must be freed with `free` after use.
/// @return `TSC_STATUS_ok` on success, otherwise an error code.
[[gnu::visibility("internal"), gnu::nonnull(1, 3), gnu::access(read_only, 1, 2),
  gnu::access(write_only, 3)]]
tsc_status tsci_cm_dec_pics_cs(const void *_Nonnull data, size_t size,
                               tsci_cm_res_pics_cs *_Nullable *_Nonnull res);

/// Decode `ContentServerDirectory.GetServersForSteamPipe#1` payload.
///
/// @param [in] data
///    Pointer to the buffer containing Protobuf-encoded payload data.
/// @param size
///    Size of encoded payload data, in bytes.
/// @param [out] res
///    Address of variable that on success receives pointer to allocated parsed
///    payload structure, which must be freed with `free` after use. If the
///    server list hasn't changed compared to the one supplied in request,
///    `nullptr` is received instead.
/// @return `TSC_STATUS_ok` on success, otherwise an error code.
[[gnu::visibility("internal"), gnu::nonnull(1, 3), gnu::access(read_only, 1, 2),
  gnu::access(write_only, 3)]]
tsc_status tsci_cm_dec_gsfsp(const void *_Nonnull data, size_t size,
                             tsci_cm_res_gsfsp *_Nullable *_Nonnull res);

/// Decode `ContentServerDirectory.GetCDNAuthToken#1` payload.
///
/// @param [in] data
///    Pointer to the buffer containing Protobuf-encoded payload data.
/// @param size
///    Size of encoded payload data, in bytes.
/// @param [out] res
///    Address of variable that on success receives pointer to allocated parsed
///    payload structure, which must be freed with `free` after use.
/// @return `TSC_STATUS_ok` on success, otherwise an error code.
[[gnu::visibility("internal"), gnu::nonnull(1, 3), gnu::access(read_only, 1, 2),
  gnu::access(write_only, 3)]]
tsc_status tsci_cm_dec_gcat(const void *_Nonnull data, size_t size,
                            tsci_cm_res_gcat *_Nullable *_Nonnull res);

/// Decode `EMSG_CLIENT_GET_DEPOT_DECRYPTION_KEY_RESPONSE` payload.
///
/// @param [in] data
///    Pointer to the buffer containing Protobuf-encoded payload data.
/// @param size
///    Size of encoded payload data, in bytes.
/// @param [out] res
///    Pointer to the parsed payload structure that will be populated on
///    success.
/// @return `TSC_STATUS_ok` on success, otherwise an error code.
[[gnu::visibility("internal"), gnu::nonnull(1, 3), gnu::access(read_only, 1, 2),
  gnu::access(read_write, 3)]]
tsc_status tsci_cm_dec_gddk(const void *_Nonnull data, size_t size,
                            tsci_cm_res_gddk *_Nonnull res);

/// Decode `ContentServerDirectory.GetManifestRequestCode#1` payload.
///
/// @param [in] data
///    Pointer to the buffer containing Protobuf-encoded payload data.
/// @param size
///    Size of encoded payload data, in bytes.
/// @param [out] res
///    Pointer to the parsed payload structure that will be populated on
///    success.
/// @return `TSC_STATUS_ok` on success, otherwise an error code.
[[gnu::visibility("internal"), gnu::nonnull(1, 3), gnu::access(read_only, 1, 2),
  gnu::access(write_only, 3)]]
tsc_status tsci_cm_dec_gmrc(const void *_Nonnull data, size_t size,
                            tsci_cm_res_gmrc *_Nonnull res);

/// Decode `ContentServerDirectory.GetDepotPatchInfo#1` payload.
///
/// @param [in] data
///    Pointer to the buffer containing Protobuf-encoded payload data.
/// @param size
///    Size of encoded payload data, in bytes.
/// @param [out] res
///    Pointer to the parsed payload structure that will be populated on
///    success.
/// @return `TSC_STATUS_ok` on success, otherwise an error code.
[[gnu::visibility("internal"), gnu::nonnull(1, 3), gnu::access(read_only, 1, 2),
  gnu::access(write_only, 3)]]
tsc_status tsci_cm_dec_gdpi(const void *_Nonnull data, size_t size,
                            tsci_cm_res_gdpi *_Nonnull res);

/// Decode `PublishedFile.GetDetails#1` payload.
///
/// @param [in] data
///    Pointer to the buffer containing Protobuf-encoded payload data.
/// @param size
///    Size of encoded payload data, in bytes.
/// @param [out] res
///    Address of variable that on success receives pointer to allocated parsed
///    payload buffers structure, which must be freed with `free` after use.
/// @return `TSC_STATUS_ok` on success, otherwise an error code.
[[gnu::visibility("internal"), gnu::nonnull(1, 3, 4),
  gnu::access(read_only, 1, 2), gnu::access(read_write, 3),
  gnu::access(write_only, 4)]]
tsc_status tsci_cm_dec_ws_gd(const void *_Nonnull data, size_t size,
                             tsc_cm_req_ws *_Nonnull req,
                             tsci_cm_res_ws *_Nullable *_Nonnull res);

/// Decode `PublishedFile.QueryFiles#1` payload.
///
/// @param [in] data
///    Pointer to the buffer containing Protobuf-encoded payload data.
/// @param size
///    Size of encoded payload data, in bytes.
/// @param [out] res
///    Address of variable that on success receives pointer to allocated parsed
///    payload buffers structure, which must be freed with `free` after use.
/// @return `TSC_STATUS_ok` on success, otherwise an error code.
[[gnu::visibility("internal"), gnu::nonnull(1, 3, 4),
  gnu::access(read_only, 1, 2), gnu::access(read_write, 3),
  gnu::access(write_only, 4)]]
tsc_status tsci_cm_dec_ws_qf(const void *_Nonnull data, size_t size,
                             tsc_cm_req_ws *_Nonnull req,
                             tsci_cm_res_ws *_Nullable *_Nonnull res);

#ifdef __cplusplus
} // extern "C"
#endif // def __cplusplus
