//===-- res.h - TEK Steam Client result and error handling API ------------===//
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
/// Declarations of types and functions for handling @ref tsc_res.
///
//===----------------------------------------------------------------------===//
#pragma once

#include "base.h"
#include "os.h"

#include <stdint.h>

//===-- Types -------------------------------------------------------------===//

/// TEK Steam Client result types.
/// This type identifies the origin of result data, and the type used to
///    identify it.
enum tsc_res_type {
  /// tek-steamclient operation result, described by a @ref tsc_res_status.
  TSC_RES_TYPE_status,
  /// System call error, described by a @ref tsc_res_os.
  TSC_RES_TYPE_os,
  /// SQLite library error, described by a @ref tsc_res_sqlite.
  TSC_RES_TYPE_sqlite,
  /// libuv library error, described by a @ref tsc_res_uv.
  TSC_RES_TYPE_uv,
  /// Abnormal WebSocket connection closure error, described by a
  ///    @ref tsc_res_ws.
  TSC_RES_TYPE_ws,
  /// Error contained in a Steam CM server response, described by a
  ///    @ref tsc_res_cm.
  TSC_RES_TYPE_cm,
  /// libcurl-easy interface error, described by a @ref tsc_res_curle.
  TSC_RES_TYPE_curle,
  /// libcurl-multi interface error, described by a @ref tsc_res_curlm.
  TSC_RES_TYPE_curlm,
  /// libcurl-url interface error, described by a @ref tsc_res_curlu.
  TSC_RES_TYPE_curlu
};
/// @copydoc tsc_res_type
typedef enum tsc_res_type tsc_res_type;

/// TEK Steam Client status codes.
enum tsc_status {
  /// Operation completed successfully.
  TSC_STATUS_ok,
  /// CM client is already connected to a server.
  TSC_STATUS_cm_alr_connected,
  /// CM client is already logged onto an account.
  TSC_STATUS_cm_alr_logged_on,
  /// The job has been paused.
  TSC_STATUS_paused,
  /// Item installation is already up to date.
  TSC_STATUS_up_to_date,
  /// The first status code indicating an error.
  TSC_STATUS_error,
  /// AES decryption failure.
  TSC_STATUS_aes_decryption = TSC_STATUS_error,
  /// Failed to initialize asynchronous I/O context.
  TSC_STATUS_aio_init,
  /// Failed to create an application manager instance.
  TSC_STATUS_am_create,
  /// Failed to insert a database row.
  TSC_STATUS_am_db_insert,
  /// Failed to update a database row.
  TSC_STATUS_am_db_update,
  /// Application manager job I/O error.
  TSC_STATUS_am_io,
  /// The job is already running.
  TSC_STATUS_am_job_alr_running,
  /// Steam didn't provide any manifest ID for this item.
  TSC_STATUS_am_no_man_id,
  /// There is no job for this item.
  TSC_STATUS_am_no_job,
  /// Attempting to start a job for a Steam Workshop item, but no directory
  ///    for such items was provided.
  TSC_STATUS_am_no_ws_dir,
  /// There is already an unifnished job for this item.
  TSC_STATUS_am_unfin_job,
  /// Attempting to uninstall an item with unknown current manifest ID.
  TSC_STATUS_am_uninst_unknown,
  /// Failed to set Steam Workshop item directory.
  TSC_STATUS_am_ws_dir,
  /// Worker thread error.
  TSC_STATUS_am_wt,
  /// base64 decoding failure.
  TSC_STATUS_b64_dec,
  /// base64 encoding failure.
  TSC_STATUS_b64_enc,
  /// Failed to open cache database file.
  TSC_STATUS_cache_db_open,
  /// Failed to set a cache database pragma.
  TSC_STATUS_cache_db_pragma,
  /// Failed to create a cache database table.
  TSC_STATUS_cache_db_tbl_create,
  /// Failed to drop cache database tables.
  TSC_STATUS_cache_db_tbl_drop,
  /// Failed to query cache database table names.
  TSC_STATUS_cache_db_tbl_names,
  /// Failed to create/open cache directory.
  TSC_STATUS_cache_dir_open,
  /// Failed to get cache directory location.
  TSC_STATUS_cache_dir_path,
  /// Failed to begin cache database transaction.
  TSC_STATUS_cache_trans_begin,
  /// Failed to commit cache database transaction.
  TSC_STATUS_cache_trans_commit,
  /// Failed to query cache database version.
  TSC_STATUS_cache_ver_query,
  /// Failed to write cache database version.
  TSC_STATUS_cache_ver_write,
  /// Failed to get PICS access token.
  TSC_STATUS_cm_access_token,
  /// PICS access token request has been denied.
  TSC_STATUS_cm_access_token_denied,
  /// There is another incomplete Steam CM authentication session on the
  ///    client.
  TSC_STATUS_cm_another_auth,
  /// There is another outstanding logon request on this client instance.
  TSC_STATUS_cm_another_logon,
  /// Steam CM authentication session failed.
  TSC_STATUS_cm_auth,
  /// Failed to get PICS changes.
  TSC_STATUS_cm_changes,
  /// Failed to establish connection to a Steam CM server.
  TSC_STATUS_cm_connect,
  /// Failed to create a CM client instance.
  TSC_STATUS_cm_create,
  /// Failed to get depot decryption key.
  TSC_STATUS_cm_depot_key,
  /// Failed to get depot patch information.
  TSC_STATUS_cm_depot_patch_info,
  /// Abnormal disconnection from a Steam CM server.
  TSC_STATUS_cm_disconnect,
  /// Failed to get encrypted app ticket.
  TSC_STATUS_cm_enc_app_ticket,
  /// Failed to get account license list.
  TSC_STATUS_cm_licenses,
  /// Missing PICS access token for the app/package.
  TSC_STATUS_cm_missing_token,
  /// Failed to get manifest request code.
  TSC_STATUS_cm_mrc,
  /// There is no active auth session on the client.
  TSC_STATUS_cm_no_auth,
  /// CM client is not connected to a server.
  TSC_STATUS_cm_not_connected,
  /// CM client is not signed into an account.
  TSC_STATUS_cm_not_signed_in,
  /// Failed to encrypt account password with the RSA public key.
  TSC_STATUS_cm_pass_encryption,
  /// Failed to get PICS product info.
  TSC_STATUS_cm_product_info,
  /// Failed to get Steam CM server list from the Steam Web API.
  TSC_STATUS_cm_server_list,
  /// Steam Web API returned empty CM server list.
  TSC_STATUS_cm_server_list_empty,
  /// Steam CM server reported itself as unavailable.
  TSC_STATUS_cm_server_unavailable,
  /// Failed to sign into a Steam account.
  TSC_STATUS_cm_sign_in,
  /// Failed to get SteamPipe server list.
  TSC_STATUS_cm_sp_servers,
  /// Got empty SteamPipe server list.
  TSC_STATUS_cm_sp_servers_empty,
  /// Failed to submit Steam Guard code.
  TSC_STATUS_cm_submit_code,
  /// Timed out waiting for response to a message.
  TSC_STATUS_cm_timeout,
  /// Expired Steam authorization token.
  TSC_STATUS_cm_token_expired,
  /// Invalid Steam authorization token.
  TSC_STATUS_cm_token_invalid,
  /// The token is not renewable.
  TSC_STATUS_cm_token_not_renewable,
  /// Failed to renew Steam authorization token.
  TSC_STATUS_cm_token_renew,
  /// Unknown app/package ID.
  TSC_STATUS_cm_unknown_product,
  /// Failed to get Steam Workshop item details.
  TSC_STATUS_cm_ws_details,
  /// Failed to query Steam Workshop items.
  TSC_STATUS_cm_ws_query,
  /// CRC32 checksum mismatch.
  TSC_STATUS_crc_mismatch,
  /// curl_easy_init() returned nullptr.
  TSC_STATUS_curle_init,
  /// curl_multi_add_handle() failed.
  TSC_STATUS_curlm_add_handle,
  /// curl_multi_init() returned nullptr.
  TSC_STATUS_curlm_init,
  /// curl_multi_perform() failed.
  TSC_STATUS_curlm_perform,
  /// curl_multi_poll() failed.
  TSC_STATUS_curlm_poll,
  /// curl_global_init() failed.
  TSC_STATUS_curl_global_init,
  /// curl_url() returned nullptr.
  TSC_STATUS_curl_url,
  /// Failed to deserialize depot delta.
  TSC_STATUS_delta_deserialize,
  /// Provided manifests do not match the ones expected by the delta.
  TSC_STATUS_delta_manifests_mismatch,
  /// Provided patch does not match the one expected by the delta.
  TSC_STATUS_delta_patch_mismatch,
  /// Depot decryption key not found in the cache.
  TSC_STATUS_depot_key_not_found,
  /// GZip decompression failure.
  TSC_STATUS_gzip,
  /// HTTP download failed.
  TSC_STATUS_http_dw,
  /// Encountered invalid data.
  TSC_STATUS_invalid_data,
  /// Invalid URL was specified.
  TSC_STATUS_invalid_url,
  /// JSON parsing failure.
  TSC_STATUS_json_parse,
  /// LZMA decompression failure.
  TSC_STATUS_lzma,
  /// Magic number mismatch (data corruption).
  TSC_STATUS_magic_mismatch,
  /// Failed to deserialize depot manifest.
  TSC_STATUS_manifest_deserialize,
  /// Failed to parse depot manifest.
  TSC_STATUS_manifest_parse,
  /// Memory allocation error.
  TSC_STATUS_mem_alloc,
  /// Failed to deserialize depot patch.
  TSC_STATUS_patch_deserialize,
  /// Provided manifests do not match the ones expected by the patch.
  TSC_STATUS_patch_manifests_mismatch,
  /// Failed to parse depot patch.
  TSC_STATUS_patch_parse,
  /// Failed to deserialize a Protobuf message.
  TSC_STATUS_protobuf_deserialize,
  /// Failed to serialize a Protobuf message.
  TSC_STATUS_protobuf_serialize,
  /// Failed to initialize a mutex.
  TSC_STATUS_pthread_mutex,
  /// Failed to fetch a tek-s3 server manifest.
  TSC_STATUS_s3c_manifest,
  /// Failed to get manifest request code from a tek-s3 server.
  TSC_STATUS_s3c_mrc,
  /// Failed to establish WebSocket connection to a tek-s3 server.
  TSC_STATUS_s3c_ws_connect,
  /// Abnormal disconnection from a tek-s3 server.
  TSC_STATUS_s3c_ws_disconnect,
  /// Timed out waiting for server response.
  TSC_STATUS_s3c_ws_timeout,
  /// SHA-1 hashing failure.
  TSC_STATUS_sha,
  /// sodium_init() failed.
  TSC_STATUS_sodium_init,
  /// Failed to download a chunk from SteamPipe.
  TSC_STATUS_sp_chunk,
  /// Failed to decode a chunk.
  TSC_STATUS_sp_decode,
  /// Failed to create a chunk decoding context.
  TSC_STATUS_sp_dec_ctx,
  /// Failed to download a depot manifest from SteamPipe.
  TSC_STATUS_sp_dm,
  /// Failed to download a depot patch from SteamPipe.
  TSC_STATUS_sp_dp,
  /// There is already a maximum number of active requests on the thread.
  TSC_STATUS_sp_max_reqs,
  /// Failed to create multi downloader.
  TSC_STATUS_sp_multi_dlr,
  /// Unknown chunk compression method.
  TSC_STATUS_sp_unknown_comp,
  /// uv_async_init() failed.
  TSC_STATUS_uv_async_init,
  /// uv_loop_init() failed.
  TSC_STATUS_uv_loop_init,
  /// uv_poll_init_socket() failed.
  TSC_STATUS_uv_poll_init_socket,
  /// uv_poll_start() failed.
  TSC_STATUS_uv_poll_start,
  /// uv_thread_create() failed.
  TSC_STATUS_uv_thread_create,
  /// uv_timer_init() failed.
  TSC_STATUS_uv_timer_init,
  /// uv_timer_start() failed.
  TSC_STATUS_uv_timer_start,
  /// Failed to deserialize verification cache.
  TSC_STATUS_vc_deserialize,
  /// Verification cache does not bind to the provided manifest.
  TSC_STATUS_vc_manifest_mismatch,
  /// VDF parsing failure.
  TSC_STATUS_vdf_parse,
  /// Failed to start a worker thread.
  TSC_STATUS_wt_start,
  /// Zip extraction failure.
  TSC_STATUS_zip,
  /// Zstandard decompression failure.
  TSC_STATUS_zstd,
  /// There are no available tek-s3 servers.
  TSC_STATUS_s3c_no_srv,
  /// Failed to get depot decryption key from a tek-s3 server.
  TSC_STATUS_s3c_depot_key,
  /// Failed to get PICS access token from a tek-s3 server.
  TSC_STATUS_s3c_pics_at,
  /// Failed to get CDN auth token.
  TSC_STATUS_cm_cdn_auth_token,
  /// Loaded libcurl version does not support WSS protocol.
  TSC_STATUS_cm_wss_unsupp
};
/// @copydoc tsc_status
typedef enum tsc_status tsc_status;

/// Types of I/O operations that results may apply to.
enum tsc_io_type {
  /// Not an I/O operation.
  TSC_IO_TYPE_none,
  /// Checking for existence of a pathname.
  TSC_IO_TYPE_check_existence,
  /// Creating or opening a file or directory.
  TSC_IO_TYPE_open,
  /// Getting type of a filesystem entry to determine whether it's file or a
  ///    directory.
  TSC_IO_TYPE_get_type,
  /// Getting size of a file.
  TSC_IO_TYPE_get_size,
  /// Truncating a file.
  TSC_IO_TYPE_truncate,
  /// Reading data from a file.
  TSC_IO_TYPE_read,
  /// Writing data to a file.
  TSC_IO_TYPE_write,
  /// Applying flags to a file.
  TSC_IO_TYPE_apply_flags,
  /// Copying data from a file.
  TSC_IO_TYPE_copy,
  /// Moving a file or directory.
  TSC_IO_TYPE_move,
  /// Deleting a file or directory.
  TSC_IO_TYPE_delete,
  /// Creating a symbolic link.
  TSC_IO_TYPE_symlink,
  /// Registering a file for asynchronous I/O.
  TSC_IO_TYPE_aio_reg,
  /// Submitting an asynchronous I/O request.
  TSC_IO_TYPE_aio_submit,
  /// Waiting for asynchronous I/O completions.
  TSC_IO_TYPE_aio_wait
};
/// @copydoc tsc_io_type
typedef enum tsc_io_type tsc_io_type;

/// Status result descriptor.
typedef struct tsc_res_status tsc_res_status;
/// @copydoc tsc_res_status
struct tsc_res_status {
  /// Result type, to match @ref tsc_res layout.
  tsc_res_type type;
  /// tek-steamclient status code.
  tsc_status status;
};

/// OS error descriptor.
typedef struct tsc_res_os tsc_res_os;
/// @copydoc tsc_res_os
struct tsc_res_os {
  /// Result type, to match @ref tsc_res layout.
  tsc_res_type type;
  /// OS error code.
  tsc_os_errc errc;
  /// If the error is an I/O error, type of failed I/O operation.
  tsc_io_type io_type;
  /// If the error is related to a file/directory, its null-terminated path. The
  ///    data resides in the same buffer as the structure, so the pointer should
  ///    not be freed.
  const tsc_os_char *_Nullable path;
};

/// SQLite error descriptor.
typedef struct tsc_res_sqlite tsc_res_sqlite;
/// @copydoc tsc_res_sqlite
struct tsc_res_sqlite {
  /// Result type, to match @ref tsc_res layout.
  tsc_res_type type;
  /// sqlite result code.
  int errc;
  /// If the error is related to opening database file, its null-terminated
  ///    UTF-8 path. The data resides in the same buffer as the structure, so
  ///    the pointer should not be freed.
  const char *_Nullable db_path;
};

/// libuv error descriptor.
typedef struct tsc_res_uv tsc_res_uv;
/// @copydoc tsc_res_uv
struct tsc_res_uv {
  /// Result type, to match @ref tsc_res layout.
  tsc_res_type type;
  /// A `uv_errno_t` value.
  int errc;
};

/// WebSocket connection closure error descriptor.
typedef struct tsc_res_ws tsc_res_ws;
/// @copydoc tsc_res_ws
struct tsc_res_ws {
  /// Result type, to match @ref tsc_res layout.
  tsc_res_type type;
  /// WebSocket close code value.
  uint16_t close_code;
  /// Null-terminated UTF-8 URL of the WebSocket server endpoint. The data
  ///    resides in the same buffer as the structure, so the pointer should not
  ///    be freed.
  const char *_Nonnull srv_url;
};

/// Steam CM error descriptor.
typedef struct tsc_res_cm tsc_res_cm;
/// @copydoc tsc_res_cm
struct tsc_res_cm {
  /// Result type, to match @ref tsc_res layout.
  tsc_res_type type;
  /// A `tsc_cm_eresult` value.
  int eresult;
};

/// libcurl-easy error descriptor.
typedef struct tsc_res_curle tsc_res_curle;
/// @copydoc tsc_res_curle
struct tsc_res_curle {
  /// Result type, to match @ref tsc_res layout.
  tsc_res_type type;
  /// A `CURLcode` value.
  int errc;
  /// If @ref errc is `CURLE_HTTP_RETURNED_ERROR`, HTTP status code returned by
  ///    the server.
  int http_status;
  /// If the error occurred during an HTTP(S) request, null-terminated UTF-8 URL
  ///    associated with the transfer. The data resides in the same buffer as
  ///    the structure, so the pointer should not be freed.
  const char *_Nullable url;
};

/// libcurl-multi error descriptor.
typedef struct tsc_res_curlm tsc_res_curlm;
/// @copydoc tsc_res_curlm
struct tsc_res_curlm {
  /// Result type, to match @ref tsc_res layout.
  tsc_res_type type;
  /// A `CURLMcode` value.
  int errc;
};

/// libcurl-url error descriptor.
typedef struct tsc_res_curlu tsc_res_curlu;
/// @copydoc tsc_res_curlu
struct tsc_res_curlu {
  /// Result type, to match @ref tsc_res layout.
  tsc_res_type type;
  /// A `CURLUcode` value.
  int errc;
};

/// @copydoc tsc_res
struct tsc_res {
  union {
    /// Type of the result.
    tsc_res_type type;
    /// Descriptor used when @ref type is `TSC_RES_TYPE_status`.
    tsc_res_status status;
    /// Descriptor used when @ref type is `TSC_RES_TYPE_os`.
    tsc_res_os os;
    /// Descriptor used when @ref type is `TSC_RES_TYPE_sqlite`.
    tsc_res_sqlite sqlite;
    /// Descriptor used when @ref type is `TSC_RES_TYPE_uv`.
    tsc_res_uv uv;
    /// Descriptor used when @ref type is `TSC_RES_TYPE_ws`.
    tsc_res_ws ws;
    /// Descriptor used when @ref type is `TSC_RES_TYPE_cm`.
    tsc_res_cm cm;
    /// Descriptor used when @ref type is `TSC_RES_TYPE_curle`.
    tsc_res_curle curle;
    /// Descriptor used when @ref type is `TSC_RES_TYPE_curlm`.
    tsc_res_curlm curlm;
    /// Descriptor used when @ref type is `TSC_RES_TYPE_curlu`.
    tsc_res_curlu curlu;
  };
  /// If there is a nested error, pointer to it, which must be freed with `free`
  ///    after use.
  /// Successful results (where @ref tsc_res_ok returns `true`) are guaranteed
  ///    to have this set to `nullptr`.
  tsc_res *_Nullable inner;
};

/// Human-readable messages for @ref tsc_res fields.
typedef struct tsc_res_msgs tsc_res_msgs;
/// @copydoc tsc_res_msgs
struct tsc_res_msgs {
  // Type of the result that the messages were produced for.
  tsc_res_type type;
  /// String representation of @ref type.
  const char *_Nonnull type_msg;
  union {
    /// Message for the `status` member of @ref tsc_res_status.
    const char *_Nonnull status;
    /// Message for the `errc` member of @ref tsc_res_os, @ref tsc_res_sqlite,
    ///    @ref tsc_res_uv, @ref tsc_res_curle, @ref tsc_res_curlm,
    ///    @ref tsc_res_curlu.
    const char *_Nonnull errc;
    /// Message for the `close_code` member of @ref tsc_res_ws.
    const char *_Nullable close_code;
    /// Message for the `eresult` member of @ref tsc_res_cm.
    const char *_Nonnull eresult;
  };
  /// String representation of the `io_type` member of @ref tsc_res_os.
  const char *_Nullable io_type;
};

//===-- Functions ---------------------------------------------------------===//

/// Check whether specified result indicates success.
///
/// @param [in] err
///    Pointer to the result structure to examine.
/// @return Value indicating whether @p res indicates success.
[[gnu::pure, gnu::nothrow, gnu::nonnull(1)]]
static inline bool tsc_res_ok(const tsc_res *_Nonnull res) {
  return res->type == TSC_RES_TYPE_status &&
         res->status.status < TSC_STATUS_error;
}

#ifdef __cplusplus
extern "C" {
#endif // def __cplusplus

/// Get human-readable messages for specified @ref tsc_res instance.
///
/// @param [in] res
///    Pointer to the result instance to get messages for.
/// @param [out] msgs
///    Address of variable that receives messages for @p res. Note that it
///    doesn't include messages for inner errors. The same pointer must be
///    passed to @ref tsc_res_msgs_release after use.
[[gnu::TSC_API, gnu::nonnull(1, 2), gnu::access(read_only, 1),
  gnu::access(write_only, 2)]]
void tsc_res_msgs_get(const tsc_res *_Nonnull res, tsc_res_msgs *_Nonnull msgs);

/// Release memory allocated for error messages by @ref tsc_res_msgs_get.
///
/// @param [in, out] msgs
///    Pointer to the result messages structure whose fields will be released.
[[gnu::TSC_API, gnu::nonnull(1), gnu::access(read_write, 1)]]
void tsc_res_msgs_release(tsc_res_msgs *_Nonnull msgs);

#ifdef __cplusplus
} // extern "C"
#endif // def __cplusplus
