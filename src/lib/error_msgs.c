//===-- error_msgs.c - error message getters implementation ---------------===//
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
/// Implementation of @ref tsc_res_get_msgs and @ref tsc_res_release_msgs.
///
//===----------------------------------------------------------------------===//
#include "tek-steamclient/res.h"

#include "cm/ws_close_code.h"
#include "config.h" // IWYU pragma: keep
#include "os.h"
#include "tek-steamclient/base.h" // IWYU pragma: keep
#include "tek-steamclient/cm.h"

#include <curl/curl.h>
#include <sqlite3.h>
#include <stdlib.h>
#include <uv.h>

#ifdef TSCB_GETTEXT
#include <libintl.h>

[[gnu::returns_nonnull, gnu::nonnull(1), gnu::access(read_only, 1),
  gnu::null_terminated_string_arg(1)]] static inline const char
    *_Nonnull tsc_gettext(const char *_Nonnull msg) {
  return dgettext("tek-steamclient", msg);
}

#else // def TSCB_GETTEXT

#define tsc_gettext(msg) msg

#endif // def TSCB_GETTEXT else

//===-- Private functions -------------------------------------------------===//

/// Get the message for specified @ref tsc_status value.
///
/// @param errc
///    Error code to get the message for.
/// @return Human-readable message for @p errc, as a statically allocated
///    null-terminated UTF-8 string.
[[gnu::returns_nonnull]]
static inline const char *tscp_msg_errc(tsc_status errc) {
  switch (errc) {
  case TSC_STATUS_ok:
    return tsc_gettext("Operation completed successfully");
  case TSC_STATUS_cm_alr_connected:
    return tsc_gettext("CM client is already connected to a server");
  case TSC_STATUS_cm_alr_logged_on:
    return tsc_gettext("CM client is already logged onto an account");
  case TSC_STATUS_aes_decryption:
    return tsc_gettext("AES decryption failure");
  case TSC_STATUS_aio_init:
    return tsc_gettext("Failed to initialize asynchronous I/O context");
  case TSC_STATUS_am_create:
    return tsc_gettext("Failed to create an application manager instance");
  case TSC_STATUS_am_db_insert:
    return tsc_gettext("Failed to insert a database row");
  case TSC_STATUS_am_db_update:
    return tsc_gettext("Failed to update a database row");
  case TSC_STATUS_am_io:
    return tsc_gettext("Application manager job I/O error");
  case TSC_STATUS_am_job_alr_running:
    return tsc_gettext("The job is already running");
  case TSC_STATUS_am_no_man_id:
    return tsc_gettext("Steam didn't provide any manifest ID for this item");
  case TSC_STATUS_am_no_job:
    return tsc_gettext("There is no job for this item");
  case TSC_STATUS_am_no_ws_dir:
    return tsc_gettext(
        "Attempting to start a job for a Steam Workshop item, but no "
        "directory for such items was provided");
  case TSC_STATUS_am_unfin_job:
    return tsc_gettext("There is already an unifnished job for this item");
  case TSC_STATUS_am_uninst_unknown:
    return tsc_gettext(
        "Attempting to uninstall an item with unknown current manifest ID");
  case TSC_STATUS_am_ws_dir:
    return tsc_gettext("Failed to set Steam Workshop item directory");
  case TSC_STATUS_am_wt:
    return tsc_gettext("Worker thread error");
  case TSC_STATUS_b64_dec:
    return tsc_gettext("base64 decoding failure");
  case TSC_STATUS_b64_enc:
    return tsc_gettext("base64 encoding failure");
  case TSC_STATUS_cache_db_open:
    return tsc_gettext("Failed to open cache database file");
  case TSC_STATUS_cache_db_pragma:
    return tsc_gettext("Failed to set a cache database pragma");
  case TSC_STATUS_cache_db_tbl_create:
    return tsc_gettext("Failed to create a cache database table");
  case TSC_STATUS_cache_db_tbl_drop:
    return tsc_gettext("Failed to drop cache database tables");
  case TSC_STATUS_cache_db_tbl_names:
    return tsc_gettext("Failed to query cache database table names");
  case TSC_STATUS_cache_dir_open:
    return tsc_gettext("Failed to create/open cache directory");
  case TSC_STATUS_cache_dir_path:
    return tsc_gettext("Failed to get cache directory location");
  case TSC_STATUS_cache_trans_begin:
    return tsc_gettext("Failed to begin cache database transaction");
  case TSC_STATUS_cache_trans_commit:
    return tsc_gettext("Failed to commit cache database transaction");
  case TSC_STATUS_cache_ver_query:
    return tsc_gettext("Failed to query cache database version");
  case TSC_STATUS_cache_ver_write:
    return tsc_gettext("Failed to write cache database version");
  case TSC_STATUS_cm_access_token:
    return tsc_gettext("Failed to get PICS access token");
  case TSC_STATUS_cm_access_token_denied:
    return tsc_gettext("PICS access token request has been denied");
  case TSC_STATUS_cm_another_auth:
    return tsc_gettext(
        "There is another incomplete authentication session on the client");
  case TSC_STATUS_cm_another_logon:
    return tsc_gettext(
        "There is another outstanding logon request on this client instance");
  case TSC_STATUS_cm_auth:
    return tsc_gettext("Steam CM authenticaiton session failed");
  case TSC_STATUS_cm_changes:
    // L18N: PICS is an acronym that should not be translated
    return tsc_gettext("Failed to get PICS changes");
  case TSC_STATUS_cm_connect:
    return tsc_gettext("Failed to connect to a Steam CM server");
  case TSC_STATUS_cm_create:
    return tsc_gettext("Failed to create a CM client instance");
  case TSC_STATUS_cm_depot_key:
    return tsc_gettext("Failed to get depot decryption key");
  case TSC_STATUS_cm_depot_patch_info:
    return tsc_gettext("Failed to get depot patch information");
  case TSC_STATUS_cm_disconnect:
    return tsc_gettext("Abnormal disconnection from a Steam CM server");
  case TSC_STATUS_cm_enc_app_ticket:
    return tsc_gettext("Failed to get encrypted app ticket");
  case TSC_STATUS_cm_licenses:
    return tsc_gettext("Failed to get account license list");
  case TSC_STATUS_cm_missing_token:
    return tsc_gettext("Missing PICS access token");
  case TSC_STATUS_cm_mrc:
    return tsc_gettext("Failed to get manifest request code");
  case TSC_STATUS_cm_no_auth:
    return tsc_gettext("There is no active auth session on the client");
  case TSC_STATUS_cm_not_connected:
    return tsc_gettext("Not connected to a server");
  case TSC_STATUS_cm_not_signed_in:
    return tsc_gettext("Not signed into an account");
  case TSC_STATUS_cm_pass_encryption:
    return tsc_gettext("Failed to encrypt account password");
  case TSC_STATUS_cm_product_info:
    return tsc_gettext("Failed to get PICS product information");
  case TSC_STATUS_cm_server_list:
    return tsc_gettext("Failed to fetch Steam CM server list");
  case TSC_STATUS_cm_server_list_empty:
    return tsc_gettext("Got empty server list");
  case TSC_STATUS_cm_server_unavailable:
    return tsc_gettext("Server unavailable");
  case TSC_STATUS_cm_sign_in:
    return tsc_gettext("Failed to sign into a Steam account");
  case TSC_STATUS_cm_sp_servers:
    // L18N: "SteamPipe" should not be translated
    return tsc_gettext("Failed to get SteamPipe server list");
  case TSC_STATUS_cm_sp_servers_empty:
    return tsc_gettext("Got empty SteamPipe server list");
  case TSC_STATUS_cm_submit_code:
    return tsc_gettext("Failed to submit Steam Guard code");
  case TSC_STATUS_cm_timeout:
    return tsc_gettext("Timed out waiting for server response");
  case TSC_STATUS_cm_token_expired:
    return tsc_gettext("The authorization token has expired");
  case TSC_STATUS_cm_token_invalid:
    return tsc_gettext("Invalid authorization token");
  case TSC_STATUS_cm_token_not_renewable:
    return tsc_gettext("The token is not renewable");
  case TSC_STATUS_cm_token_renew:
    return tsc_gettext("Failed to renew Steam authorization token");
  case TSC_STATUS_cm_unknown_product:
    return tsc_gettext("Unknown app/package ID");
  case TSC_STATUS_cm_ws_details:
    return tsc_gettext("Failed to get Steam Workshop item details");
  case TSC_STATUS_cm_ws_query:
    return tsc_gettext("Failed to query Steam Workshop items");
  case TSC_STATUS_crc_mismatch:
    return tsc_gettext("CRC32 checksum mismatch");
  case TSC_STATUS_curle_init:
    // L18N: "curl easy/multi/URL" are API names that should not be translated
    return tsc_gettext("Failed to initialize curl easy handle");
  case TSC_STATUS_curlm_add_handle:
    return tsc_gettext("curl_multi_add_handle() failed");
  case TSC_STATUS_curlm_init:
    return tsc_gettext("Failed to initialize curl multi handle");
  case TSC_STATUS_curlm_perform:
    return tsc_gettext("curl_multi_perform() failed");
  case TSC_STATUS_curlm_poll:
    return tsc_gettext("curl_multi_poll() failed");
  case TSC_STATUS_curl_global_init:
    return tsc_gettext("Failed to initialize libcurl global state");
  case TSC_STATUS_curl_url:
    return tsc_gettext("Failed to initialize curl URL handle");
  case TSC_STATUS_delta_deserialize:
    return tsc_gettext("Depot delta deserialization error");
  case TSC_STATUS_delta_manifests_mismatch:
    return tsc_gettext(
        "Provided manifests do not match the ones expected by the delta");
  case TSC_STATUS_delta_patch_mismatch:
    return tsc_gettext(
        "Provided patch does not match the one expected by the delta");
  case TSC_STATUS_depot_key_not_found:
    return tsc_gettext("Depot decryption key not found in the cache");
  case TSC_STATUS_gzip:
    return tsc_gettext("GZip decompression failure");
  case TSC_STATUS_http_dw:
    return tsc_gettext("HTTP download failed");
  case TSC_STATUS_invalid_data:
    return tsc_gettext("Encountered invalid data");
  case TSC_STATUS_invalid_url:
    return tsc_gettext("Invalid URL was specified");
  case TSC_STATUS_json_parse:
    return tsc_gettext("JSON parsing failure");
  case TSC_STATUS_lzma:
    return tsc_gettext("LZMA decompression failure");
  case TSC_STATUS_magic_mismatch:
    return tsc_gettext("Magic number mismatch");
  case TSC_STATUS_manifest_deserialize:
    return tsc_gettext("Depot manifest deserialization error");
  case TSC_STATUS_manifest_parse:
    return tsc_gettext("Depot manifest parsing error");
  case TSC_STATUS_mem_alloc:
    return tsc_gettext("Memory allocation error");
  case TSC_STATUS_patch_deserialize:
    return tsc_gettext("Depot patch deserialization error");
  case TSC_STATUS_protobuf_deserialize:
    return tsc_gettext("Protobuf deserialization failure");
  case TSC_STATUS_protobuf_serialize:
    return tsc_gettext("Protobuf serialization failure");
  case TSC_STATUS_pthread_mutex:
    return tsc_gettext("Failed to initialize a mutex");
  case TSC_STATUS_patch_manifests_mismatch:
    return tsc_gettext(
        "Provided manifests do not match the ones expected by the patch");
  case TSC_STATUS_patch_parse:
    return tsc_gettext("Depot patch parsing error");
  case TSC_STATUS_paused:
    return tsc_gettext("The job has been paused");
  case TSC_STATUS_s3c_manifest:
    return tsc_gettext("Failed to fetch tek-s3 server manifest");
  case TSC_STATUS_s3c_mrc:
    return tsc_gettext(
        "Failed to get manifest request code from tek-s3 server");
  case TSC_STATUS_s3c_ws_connect:
    return tsc_gettext(
        "Failed to establish WebSocket connection to the tek-s3 server");
  case TSC_STATUS_s3c_ws_disconnect:
    return tsc_gettext("Abnormal disconnection from the tek-s3 server");
  case TSC_STATUS_s3c_ws_timeout:
    return tsc_gettext("Timed out waiting for server response");
  case TSC_STATUS_sha:
    return tsc_gettext("SHA-1 hashing failure");
  case TSC_STATUS_sodium_init:
    return tsc_gettext("Failed to initialize libsodium");
  case TSC_STATUS_sp_chunk:
    return tsc_gettext("Failed to download chunk from SteamPipe");
  case TSC_STATUS_sp_decode:
    return tsc_gettext("Failed to decode chunk");
  case TSC_STATUS_sp_dec_ctx:
    return tsc_gettext("Failed to create a chunk decoding context");
  case TSC_STATUS_sp_dm:
    return tsc_gettext("Failed to download depot manifest from SteamPipe");
  case TSC_STATUS_sp_dp:
    return tsc_gettext("Failed to download depot patch from SteamPipe");
  case TSC_STATUS_sp_max_reqs:
    return tsc_gettext(
        "There is already a maximum number of active requests on the thread");
  case TSC_STATUS_sp_multi_dlr:
    return tsc_gettext("Failed to create SteamPipe multi downloader");
  case TSC_STATUS_sp_unknown_comp:
    return tsc_gettext("Unknown chunk compression method");
  case TSC_STATUS_up_to_date:
    return tsc_gettext("Item installation is already up to date");
  case TSC_STATUS_uv_async_init:
    return tsc_gettext("Failed to initialize a libuv async handle");
  case TSC_STATUS_uv_loop_init:
    return tsc_gettext("Failed to initialize a libuv loop handle");
  case TSC_STATUS_uv_poll_init_socket:
    return tsc_gettext("Failed to initialize a libuv poll handle");
  case TSC_STATUS_uv_poll_start:
    return tsc_gettext("Failed to start socket polling");
  case TSC_STATUS_uv_thread_create:
    return tsc_gettext("Failed to create a thread for libuv event loop");
  case TSC_STATUS_uv_timer_init:
    return tsc_gettext("Failed to initialize a libuv timer handle");
  case TSC_STATUS_uv_timer_start:
    return tsc_gettext("Failed to start a libuv timer handle");
  case TSC_STATUS_vc_deserialize:
    return tsc_gettext("Verification cache deserialization error");
  case TSC_STATUS_vc_manifest_mismatch:
    return tsc_gettext(
        "Verification cache does not bind to the provided manifest");
  case TSC_STATUS_vdf_parse:
    return tsc_gettext("VDF parsing failure");
  case TSC_STATUS_wt_start:
    return tsc_gettext("Failed to start a worker thread");
  case TSC_STATUS_zip:
    return tsc_gettext("Zip extraction failure");
  case TSC_STATUS_zstd:
    return tsc_gettext("Zstandard decompression failure");
  case TSC_STATUS_s3c_no_srv:
    return tsc_gettext("There are no available tek-s3 servers");
  case TSC_STATUS_s3c_depot_key:
    return tsc_gettext("Failed to get depot decryption key from tek-s3 server");
  case TSC_STATUS_s3c_pics_at:
    return tsc_gettext("Failed to get PICS access token from tek-s3 server");
  case TSC_STATUS_cm_cdn_auth_token:
    return tsc_gettext("Failed to get CDN auth token");
  case TSC_STATUS_cm_wss_unsupp:
    return tsc_gettext("Loaded libcurl version does not support WSS protocol");
  default:
    return tsc_gettext("Unknown");
  } // switch (errc)
}

/// Get the message for specified @ref tsc_cm_eresult value.
///
/// @param eresult
///    EResult code to get the message for.
/// @return Human-readable message for @p eresult, as a statically allocated
///    null-terminated UTF-8 string.
[[gnu::returns_nonnull]]
static inline const char *tscp_msg_eresult(tsc_cm_eresult eresult) {
  switch (eresult) {
  case TSC_CM_ERESULT_invalid:
    return tsc_gettext("Invalid EResult value");
  case TSC_CM_ERESULT_ok:
    return tsc_gettext("OK");
  case TSC_CM_ERESULT_fail:
    return tsc_gettext("Failure");
  case TSC_CM_ERESULT_no_connection:
    return tsc_gettext("No connection");
  case TSC_CM_ERESULT_invalid_password:
    return tsc_gettext("Invalid password");
  case TSC_CM_ERESULT_logged_in_elsewhere:
    return tsc_gettext("Already logged in elsewhere");
  case TSC_CM_ERESULT_invalid_protocol_ver:
    return tsc_gettext("Invalid protocol version");
  case TSC_CM_ERESULT_invalid_param:
    return tsc_gettext("Invalid parameter");
  case TSC_CM_ERESULT_file_not_found:
    return tsc_gettext("File not found");
  case TSC_CM_ERESULT_busy:
    return tsc_gettext("Busy");
  case TSC_CM_ERESULT_invalid_state:
    return tsc_gettext("Invalid state");
  case TSC_CM_ERESULT_invalid_name:
    return tsc_gettext("Invalid name");
  case TSC_CM_ERESULT_invalid_email:
    return tsc_gettext("Invalid email address");
  case TSC_CM_ERESULT_duplicate_name:
    return tsc_gettext("Duplicate name");
  case TSC_CM_ERESULT_access_denied:
    return tsc_gettext("Access denied");
  case TSC_CM_ERESULT_timeout:
    return tsc_gettext("Timeout");
  case TSC_CM_ERESULT_banned:
    return tsc_gettext("Banned");
  case TSC_CM_ERESULT_account_not_found:
    return tsc_gettext("Account not found");
  case TSC_CM_ERESULT_invalid_steam_id:
    return tsc_gettext("Invalid Steam ID");
  case TSC_CM_ERESULT_service_unavailable:
    return tsc_gettext("Service unavailable");
  case TSC_CM_ERESULT_not_logged_on:
    return tsc_gettext("Not logged on");
  case TSC_CM_ERESULT_pending:
    return tsc_gettext("Pending");
  case TSC_CM_ERESULT_encryption_failure:
    return tsc_gettext("Encryption failure");
  case TSC_CM_ERESULT_insufficient_privilege:
    return tsc_gettext("Insufficient privilege");
  case TSC_CM_ERESULT_limit_exceeded:
    return tsc_gettext("Limit exceeded");
  case TSC_CM_ERESULT_revoked:
    return tsc_gettext("Revoked");
  case TSC_CM_ERESULT_expired:
    return tsc_gettext("Expired");
  case TSC_CM_ERESULT_already_redeemed:
    return tsc_gettext("Already redeemed");
  case TSC_CM_ERESULT_duplicate_request:
    return tsc_gettext("Duplicate request");
  case TSC_CM_ERESULT_already_owned:
    return tsc_gettext("Already owned");
  case TSC_CM_ERESULT_ip_not_found:
    return tsc_gettext("IP not found");
  case TSC_CM_ERESULT_persist_failed:
    return tsc_gettext("Persist failed");
  case TSC_CM_ERESULT_locking_failed:
    return tsc_gettext("Locking failed");
  case TSC_CM_ERESULT_logon_session_replaced:
    return tsc_gettext("Logon session replaced");
  case TSC_CM_ERESULT_connect_failed:
    return tsc_gettext("Connect failed");
  case TSC_CM_ERESULT_handshake_failed:
    return tsc_gettext("Handshake failed");
  case TSC_CM_ERESULT_io_failure:
    return tsc_gettext("I/O failure");
  case TSC_CM_ERESULT_remote_disconnect:
    return tsc_gettext("Remote disconnect");
  case TSC_CM_ERESULT_shopping_cart_not_found:
    return tsc_gettext("Shopping cart not found");
  case TSC_CM_ERESULT_blocked:
    return tsc_gettext("Blocked");
  case TSC_CM_ERESULT_ignored:
    return tsc_gettext("Ignored");
  case TSC_CM_ERESULT_no_match:
    return tsc_gettext("No match");
  case TSC_CM_ERESULT_account_disabled:
    return tsc_gettext("Account disabled");
  case TSC_CM_ERESULT_service_read_only:
    return tsc_gettext("Service read-only");
  case TSC_CM_ERESULT_account_not_featured:
    return tsc_gettext("Account not featured");
  case TSC_CM_ERESULT_administrator_ok:
    return tsc_gettext("Administrator OK");
  case TSC_CM_ERESULT_content_version:
    return tsc_gettext("Content version");
  case TSC_CM_ERESULT_try_another_cm:
    return tsc_gettext("Try another Steam CM server");
  case TSC_CM_ERESULT_password_required_to_kick_session:
    return tsc_gettext("Password required to kick session");
  case TSC_CM_ERESULT_already_logged_in_elsewhere:
    return tsc_gettext("Already logged in elsewhere");
  case TSC_CM_ERESULT_suspended:
    return tsc_gettext("Suspended");
  case TSC_CM_ERESULT_cancelled:
    return tsc_gettext("Cancelled");
  case TSC_CM_ERESULT_data_corruption:
    return tsc_gettext("Data corruption");
  case TSC_CM_ERESULT_disk_full:
    return tsc_gettext("Disk full");
  case TSC_CM_ERESULT_remote_call_failed:
    return tsc_gettext("Remote call failed");
  case TSC_CM_ERESULT_password_unset:
    return tsc_gettext("Password unset");
  case TSC_CM_ERESULT_external_account_unlinked:
    return tsc_gettext("External account unlinked");
  case TSC_CM_ERESULT_psn_ticket_invalid:
    return tsc_gettext("PSN ticket invalid");
  case TSC_CM_ERESULT_external_account_already_linked:
    return tsc_gettext("External account already linked");
  case TSC_CM_ERESULT_remote_file_conflict:
    return tsc_gettext("Remote file conflict");
  case TSC_CM_ERESULT_illegal_password:
    return tsc_gettext("Illegal password");
  case TSC_CM_ERESULT_same_as_previous_value:
    return tsc_gettext("Same as previous value");
  case TSC_CM_ERESULT_account_logon_denied:
    return tsc_gettext("Account logon denied");
  case TSC_CM_ERESULT_cannot_use_old_password:
    return tsc_gettext("Cannot use old password");
  case TSC_CM_ERESULT_invalid_login_auth_code:
    return tsc_gettext("Invalid login auth code");
  case TSC_CM_ERESULT_account_logon_denied_no_mail:
    return tsc_gettext("Account logon denied, no mail");
  case TSC_CM_ERESULT_hardware_not_capable_of_ipt:
    return tsc_gettext("Hardware not capable of IPT");
  case TSC_CM_ERESULT_ipt_init_error:
    return tsc_gettext("IPT initialization error");
  case TSC_CM_ERESULT_parental_control_restricted:
    return tsc_gettext("Parental control restricted");
  case TSC_CM_ERESULT_facebook_query_error:
    return tsc_gettext("Facebook query error");
  case TSC_CM_ERESULT_expired_login_auth_code:
    return tsc_gettext("Expired login auth code");
  case TSC_CM_ERESULT_ip_login_restriction_failed:
    return tsc_gettext("IP login restriction failed");
  case TSC_CM_ERESULT_account_locked_down:
    return tsc_gettext("Account locked down");
  case TSC_CM_ERESULT_account_logon_denied_verified_email_required:
    return tsc_gettext("Account logon denied, verified email required");
  case TSC_CM_ERESULT_no_matching_url:
    return tsc_gettext("No matching URL");
  case TSC_CM_ERESULT_bad_response:
    return tsc_gettext("Bad response");
  case TSC_CM_ERESULT_require_password_reentry:
    return tsc_gettext("Require password reentry");
  case TSC_CM_ERESULT_value_out_of_range:
    return tsc_gettext("Value out of range");
  case TSC_CM_ERESULT_unexpected_error:
    return tsc_gettext("Unexpected error");
  case TSC_CM_ERESULT_disabled:
    return tsc_gettext("Disabled");
  case TSC_CM_ERESULT_invalid_ceg_submission:
    return tsc_gettext("Invalid CEG submission");
  case TSC_CM_ERESULT_restricted_device:
    return tsc_gettext("Restricted device");
  case TSC_CM_ERESULT_region_locked:
    return tsc_gettext("Region locked");
  case TSC_CM_ERESULT_rate_limit_exceeded:
    return tsc_gettext("Rate limit exceeded");
  case TSC_CM_ERESULT_account_login_denied_need_two_factor:
    return tsc_gettext("Account login denied, need two-factor authentication");
  case TSC_CM_ERESULT_item_deleted:
    return tsc_gettext("Item deleted");
  case TSC_CM_ERESULT_account_login_denied_throttle:
    return tsc_gettext("Account login denied, throttle");
  case TSC_CM_ERESULT_two_factor_code_mismatch:
    return tsc_gettext("Two-factor code mismatch");
  case TSC_CM_ERESULT_two_factor_activation_code_mismatch:
    return tsc_gettext("Two-factor activation code mismatch");
  case TSC_CM_ERESULT_account_associated_to_multiple_partners:
    return tsc_gettext("Account associated to multiple partners");
  case TSC_CM_ERESULT_not_modified:
    return tsc_gettext("Not modified");
  case TSC_CM_ERESULT_no_mobile_device:
    return tsc_gettext("No mobile device");
  case TSC_CM_ERESULT_time_not_synced:
    return tsc_gettext("Time not synced");
  case TSC_CM_ERESULT_sms_code_failed:
    return tsc_gettext("SMS code failed");
  case TSC_CM_ERESULT_account_limit_exceeded:
    return tsc_gettext("Account limit exceeded");
  case TSC_CM_ERESULT_account_activity_limit_exceeded:
    return tsc_gettext("Account activity limit exceeded");
  case TSC_CM_ERESULT_phone_activity_limit_exceeded:
    return tsc_gettext("Phone activity limit exceeded");
  case TSC_CM_ERESULT_refund_to_wallet:
    return tsc_gettext("Refund to wallet");
  case TSC_CM_ERESULT_email_send_failure:
    return tsc_gettext("Email send failure");
  case TSC_CM_ERESULT_not_settled:
    return tsc_gettext("Not settled");
  case TSC_CM_ERESULT_need_captcha:
    return tsc_gettext("Need CAPTCHA");
  case TSC_CM_ERESULT_gslt_denied:
    return tsc_gettext("GSLT denied");
  case TSC_CM_ERESULT_gs_owner_denied:
    return tsc_gettext("GS owner denied");
  case TSC_CM_ERESULT_invalid_item_type:
    return tsc_gettext("Invalid item type");
  case TSC_CM_ERESULT_ip_banned:
    return tsc_gettext("IP banned");
  case TSC_CM_ERESULT_gslt_expired:
    return tsc_gettext("GSLT expired");
  case TSC_CM_ERESULT_insufficient_funds:
    return tsc_gettext("Insufficient funds");
  case TSC_CM_ERESULT_too_many_pending:
    return tsc_gettext("Too many pending");
  case TSC_CM_ERESULT_no_site_licenses_found:
    return tsc_gettext("No site licenses found");
  case TSC_CM_ERESULT_wg_network_send_exceeded:
    return tsc_gettext("WG network send exceeded");
  case TSC_CM_ERESULT_account_not_friends:
    return tsc_gettext("Account not friends");
  case TSC_CM_ERESULT_limited_user_account:
    return tsc_gettext("Limited user account");
  case TSC_CM_ERESULT_cant_remove_item:
    return tsc_gettext("Can't remove item");
  case TSC_CM_ERESULT_account_deleted:
    return tsc_gettext("Account deleted");
  case TSC_CM_ERESULT_existing_user_cancelled_license:
    return tsc_gettext("Existing user cancelled license");
  case TSC_CM_ERESULT_community_cooldown:
    return tsc_gettext("Community cooldown");
  case TSC_CM_ERESULT_no_launcher_specified:
    return tsc_gettext("No launcher specified");
  case TSC_CM_ERESULT_must_agree_to_ssa:
    return tsc_gettext("Must agree to Steam Subscriber Agreement");
  case TSC_CM_ERESULT_launcher_migrated:
    return tsc_gettext("Launcher migrated");
  case TSC_CM_ERESULT_steam_realm_mismatch:
    return tsc_gettext("Steam realm mismatch");
  case TSC_CM_ERESULT_invalid_signature:
    return tsc_gettext("Invalid signature");
  case TSC_CM_ERESULT_parse_failure:
    return tsc_gettext("Parse failure");
  case TSC_CM_ERESULT_no_verified_phone:
    return tsc_gettext("No verified phone");
  case TSC_CM_ERESULT_insufficient_battery:
    return tsc_gettext("Insufficient battery");
  case TSC_CM_ERESULT_charger_required:
    return tsc_gettext("Charger required");
  case TSC_CM_ERESULT_cached_credential_invalid:
    return tsc_gettext("Cached credential invalid");
  case TSC_CM_ERESULT_phone_number_is_voip:
    return tsc_gettext("Phone number is VoIP");
  case TSC_CM_ERESULT_not_supported:
    return tsc_gettext("Not supported");
  case TSC_CM_ERESULT_family_size_limit_exceeded:
    return tsc_gettext("Family size limit exceeded");
  default:
    return tsc_gettext("Unknown");
  } // switch (eresult)
}

/// Get the message for specified @ref tsc_io_type value.
///
/// @param type
///    I/O operation type to get the message for.
/// @return Human-readable message for @p type, as a statically allocated
///    null-terminated UTF-8 string.
[[gnu::returns_nonnull]]
static inline const char *tscp_msg_io_type(tsc_io_type type) {
  switch (type) {
  case TSC_IO_TYPE_check_existence:
    return tsc_gettext("Checking for existence");
  case TSC_IO_TYPE_open:
    return tsc_gettext("Creating or opening");
  case TSC_IO_TYPE_get_type:
    return tsc_gettext("Getting type of filesystem entry");
  case TSC_IO_TYPE_get_size:
    return tsc_gettext("Getting file size");
  case TSC_IO_TYPE_truncate:
    return tsc_gettext("Truncating");
  case TSC_IO_TYPE_read:
    return tsc_gettext("Reading data");
  case TSC_IO_TYPE_write:
    return tsc_gettext("Writing data");
  case TSC_IO_TYPE_apply_flags:
    return tsc_gettext("Setting attributes or permissions");
  case TSC_IO_TYPE_copy:
    return tsc_gettext("Copying data");
  case TSC_IO_TYPE_move:
    return tsc_gettext("Moving");
  case TSC_IO_TYPE_delete:
    return tsc_gettext("Deleting");
  case TSC_IO_TYPE_symlink:
    return tsc_gettext("Creating symbolic link");
  case TSC_IO_TYPE_aio_reg:
    return tsc_gettext("Registering for asynchronous I/O");
  case TSC_IO_TYPE_aio_submit:
    return tsc_gettext("Submitting an asynchronous I/O request");
  case TSC_IO_TYPE_aio_wait:
    return tsc_gettext("Waiting for asynchronous I/O completions");
  default:
    return tsc_gettext("Unknown");
  } // switch (type)
}

/// Get the message for specified @ref tsci_ws_close_code value.
///
/// @param code
///    WebSocket close code to get the message for.
/// @return Human-readable message for @p code, as a statically allocated
///    null-terminated UTF-8 string.
[[gnu::returns_nonnull]]
static inline const char *tscp_msg_ws_cc(tsci_ws_close_code code) {
  switch (code) {
  case TSCI_WS_CLOSE_CODE_NORMAL:
    return tsc_gettext("Normal closure");
  case TSCI_WS_CLOSE_CODE_GOING_AWAY:
    return tsc_gettext("Going away");
  case TSCI_WS_CLOSE_CODE_PROTO_ERR:
    return tsc_gettext("Protocol error");
  case TSCI_WS_CLOSE_CODE_UNSUPP_DATA:
    return tsc_gettext("Unsupported data");
  case TSCI_WS_CLOSE_CODE_NO_STATUS:
    return tsc_gettext("No status code received");
  case TSCI_WS_CLOSE_CODE_ABNORMAL:
    return tsc_gettext("Abnormal closure");
  case TSCI_WS_CLOSE_CODE_INVALID_PAYLOAD:
    return tsc_gettext("Invalid payload");
  case TSCI_WS_CLOSE_CODE_POLICY_VIOLATION:
    return tsc_gettext("Policy violation");
  case TSCI_WS_CLOSE_CODE_MSG_TOO_BIG:
    return tsc_gettext("Message too big");
  case TSCI_WS_CLOSE_CODE_MANDATORY_EXT:
    return tsc_gettext("Mandatory extension not supported");
  case TSCI_WS_CLOSE_CODE_INTERNAL_ERR:
    return tsc_gettext("Internal server error");
  case TSCI_WS_CLOSE_CODE_SVC_RESTART:
    return tsc_gettext("Service restart");
  case TSCI_WS_CLOSE_CODE_TRY_AGAIN:
    return tsc_gettext("Try again later");
  case TSCI_WS_CLOSE_CODE_BAD_GATEWAY:
    return tsc_gettext("Bad gateway");
  case TSCI_WS_CLOSE_CODE_TLS_HANDSHAKE:
    return tsc_gettext("TLS handshake failure");
  case TSCI_WS_CLOSE_CODE_STEAM_NORMAL:
    return tsc_gettext("Steam CM normal closure");
  default:
    return tsc_gettext("Unknown");
  } // switch (code)
}

//===-- Public functions --------------------------------------------------===//

void tsc_res_msgs_get(const tsc_res *res, tsc_res_msgs *msgs) {
  msgs->type = res->type;
  msgs->io_type = nullptr;
  switch (res->type) {
  case TSC_RES_TYPE_status:
    msgs->type_msg = tsc_gettext("tek-steamclient error");
    msgs->status = tscp_msg_errc(res->status.status);
    break;
  case TSC_RES_TYPE_os:
    msgs->type_msg = tsc_gettext("OS");
    msgs->errc = tsci_os_get_err_msg(res->os.errc);
    if (res->os.io_type != TSC_IO_TYPE_none) {
      msgs->io_type = tscp_msg_io_type(res->os.io_type);
    }
    break;
  case TSC_RES_TYPE_sqlite:
    msgs->type_msg = tsc_gettext("SQLite");
    msgs->errc = sqlite3_errstr(res->sqlite.errc);
    break;
  case TSC_RES_TYPE_uv:
    msgs->type_msg = tsc_gettext("libuv");
    char *const buf = malloc(512);
    if (buf) {
      uv_strerror_r(res->uv.errc, buf, 512);
    }
    msgs->errc = buf;
    break;
  case TSC_RES_TYPE_ws:
    msgs->type_msg = tsc_gettext("WebSocket");
    msgs->close_code = tscp_msg_ws_cc(res->ws.close_code);
    break;
  case TSC_RES_TYPE_cm:
    msgs->type_msg = tsc_gettext("Steam CM response");
    msgs->eresult = tscp_msg_eresult(res->cm.eresult);
    break;
  case TSC_RES_TYPE_curle:
    msgs->type_msg = tsc_gettext("libcurl-easy");
    msgs->errc = curl_easy_strerror(res->curle.errc);
    break;
  case TSC_RES_TYPE_curlm:
    msgs->type_msg = tsc_gettext("libcurl-multi");
    msgs->errc = curl_multi_strerror(res->curlm.errc);
    break;
  case TSC_RES_TYPE_curlu:
    msgs->type_msg = tsc_gettext("libcurl-url");
    msgs->errc = curl_url_strerror(res->curlu.errc);
    break;
  default:
    msgs->type_msg = tsc_gettext("Unknown");
    msgs->errc = nullptr;
  }
}

void tsc_res_msgs_release(tsc_res_msgs *msgs) {
  switch (msgs->type) {
  case TSC_RES_TYPE_os:
    free((char *)msgs->errc);
    break;
  case TSC_RES_TYPE_uv:
    free((char *)msgs->errc);
    break;
  default:
  }
  *msgs = (tsc_res_msgs){};
}
