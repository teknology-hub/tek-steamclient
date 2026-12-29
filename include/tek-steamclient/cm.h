//===-- cm.h - Steam CM client interface ----------------------------------===//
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
/// Declarations for the interface for Steam CM (Connection Manager) servers.
/// CM handles account authentication and all account-related functions.
///
//===----------------------------------------------------------------------===//
#pragma once

#include "base.h"
#include "res.h" // IWYU pragma: keep

#include <stddef.h>
#include <stdint.h>
#include <time.h>

//===-- Types -------------------------------------------------------------===//

//===--- Common types -----------------------------------------------------===//

/// Opaque CM client instance type.
/// This instance holds WebSocket connection to a CM server and keeps track of
///    outgoing and incoming messages.
typedef struct tsc_cm_client tsc_cm_client;

/// CM server entry.
typedef struct tsc_cm_srv_ent tsc_cm_srv_ent;
/// @copydoc tsc_cm_srv_ent
struct tsc_cm_srv_ent {
  /// Hostname of the server, as a null-terminated UTF-8 string. Stored in the
  ///    same buffer as the structure.
  const char *_Nonnull hostname;
  /// TCP port number that the server listens for WebSocket connections at.
  uint16_t port;
  /// Server's weighted load, affected by server's own load and distance to it
  ///    from the client. Smaller value means more preferable.
  float wtd_load;
};

/// CM server list result.
typedef struct tsc_cm_srv_list tsc_cm_srv_list;
/// @copydoc tsc_cm_srv_list
struct tsc_cm_srv_list {
  /// Pointer to the array of CM server entries. Must be freed with `free` after
  ///    use.
  tsc_cm_srv_ent *_Nullable srvs;
  /// Number of elements provided in @ref srvs.
  size_t num_srvs;
};

/// Steam's EResult enumeration returned by some CM functions.
enum tsc_cm_eresult {
  TSC_CM_ERESULT_invalid,
  TSC_CM_ERESULT_ok,
  TSC_CM_ERESULT_fail,
  TSC_CM_ERESULT_no_connection,
  TSC_CM_ERESULT_invalid_password = 5,
  TSC_CM_ERESULT_logged_in_elsewhere,
  TSC_CM_ERESULT_invalid_protocol_ver,
  TSC_CM_ERESULT_invalid_param,
  TSC_CM_ERESULT_file_not_found,
  TSC_CM_ERESULT_busy,
  TSC_CM_ERESULT_invalid_state,
  TSC_CM_ERESULT_invalid_name,
  TSC_CM_ERESULT_invalid_email,
  TSC_CM_ERESULT_duplicate_name,
  TSC_CM_ERESULT_access_denied,
  TSC_CM_ERESULT_timeout,
  TSC_CM_ERESULT_banned,
  TSC_CM_ERESULT_account_not_found,
  TSC_CM_ERESULT_invalid_steam_id,
  TSC_CM_ERESULT_service_unavailable,
  TSC_CM_ERESULT_not_logged_on,
  TSC_CM_ERESULT_pending,
  TSC_CM_ERESULT_encryption_failure,
  TSC_CM_ERESULT_insufficient_privilege,
  TSC_CM_ERESULT_limit_exceeded,
  TSC_CM_ERESULT_revoked,
  TSC_CM_ERESULT_expired,
  TSC_CM_ERESULT_already_redeemed,
  TSC_CM_ERESULT_duplicate_request,
  TSC_CM_ERESULT_already_owned,
  TSC_CM_ERESULT_ip_not_found,
  TSC_CM_ERESULT_persist_failed,
  TSC_CM_ERESULT_locking_failed,
  TSC_CM_ERESULT_logon_session_replaced,
  TSC_CM_ERESULT_connect_failed,
  TSC_CM_ERESULT_handshake_failed,
  TSC_CM_ERESULT_io_failure,
  TSC_CM_ERESULT_remote_disconnect,
  TSC_CM_ERESULT_shopping_cart_not_found,
  TSC_CM_ERESULT_blocked,
  TSC_CM_ERESULT_ignored,
  TSC_CM_ERESULT_no_match,
  TSC_CM_ERESULT_account_disabled,
  TSC_CM_ERESULT_service_read_only,
  TSC_CM_ERESULT_account_not_featured,
  TSC_CM_ERESULT_administrator_ok,
  TSC_CM_ERESULT_content_version,
  TSC_CM_ERESULT_try_another_cm,
  TSC_CM_ERESULT_password_required_to_kick_session,
  TSC_CM_ERESULT_already_logged_in_elsewhere,
  TSC_CM_ERESULT_suspended,
  TSC_CM_ERESULT_cancelled,
  TSC_CM_ERESULT_data_corruption,
  TSC_CM_ERESULT_disk_full,
  TSC_CM_ERESULT_remote_call_failed,
  TSC_CM_ERESULT_password_unset,
  TSC_CM_ERESULT_external_account_unlinked,
  TSC_CM_ERESULT_psn_ticket_invalid,
  TSC_CM_ERESULT_external_account_already_linked,
  TSC_CM_ERESULT_remote_file_conflict,
  TSC_CM_ERESULT_illegal_password,
  TSC_CM_ERESULT_same_as_previous_value,
  TSC_CM_ERESULT_account_logon_denied,
  TSC_CM_ERESULT_cannot_use_old_password,
  TSC_CM_ERESULT_invalid_login_auth_code,
  TSC_CM_ERESULT_account_logon_denied_no_mail,
  TSC_CM_ERESULT_hardware_not_capable_of_ipt,
  TSC_CM_ERESULT_ipt_init_error,
  TSC_CM_ERESULT_parental_control_restricted,
  TSC_CM_ERESULT_facebook_query_error,
  TSC_CM_ERESULT_expired_login_auth_code,
  TSC_CM_ERESULT_ip_login_restriction_failed,
  TSC_CM_ERESULT_account_locked_down,
  TSC_CM_ERESULT_account_logon_denied_verified_email_required,
  TSC_CM_ERESULT_no_matching_url,
  TSC_CM_ERESULT_bad_response,
  TSC_CM_ERESULT_require_password_reentry,
  TSC_CM_ERESULT_value_out_of_range,
  TSC_CM_ERESULT_unexpected_error,
  TSC_CM_ERESULT_disabled,
  TSC_CM_ERESULT_invalid_ceg_submission,
  TSC_CM_ERESULT_restricted_device,
  TSC_CM_ERESULT_region_locked,
  TSC_CM_ERESULT_rate_limit_exceeded,
  TSC_CM_ERESULT_account_login_denied_need_two_factor,
  TSC_CM_ERESULT_item_deleted,
  TSC_CM_ERESULT_account_login_denied_throttle,
  TSC_CM_ERESULT_two_factor_code_mismatch,
  TSC_CM_ERESULT_two_factor_activation_code_mismatch,
  TSC_CM_ERESULT_account_associated_to_multiple_partners,
  TSC_CM_ERESULT_not_modified,
  TSC_CM_ERESULT_no_mobile_device,
  TSC_CM_ERESULT_time_not_synced,
  TSC_CM_ERESULT_sms_code_failed,
  TSC_CM_ERESULT_account_limit_exceeded,
  TSC_CM_ERESULT_account_activity_limit_exceeded,
  TSC_CM_ERESULT_phone_activity_limit_exceeded,
  TSC_CM_ERESULT_refund_to_wallet,
  TSC_CM_ERESULT_email_send_failure,
  TSC_CM_ERESULT_not_settled,
  TSC_CM_ERESULT_need_captcha,
  TSC_CM_ERESULT_gslt_denied,
  TSC_CM_ERESULT_gs_owner_denied,
  TSC_CM_ERESULT_invalid_item_type,
  TSC_CM_ERESULT_ip_banned,
  TSC_CM_ERESULT_gslt_expired,
  TSC_CM_ERESULT_insufficient_funds,
  TSC_CM_ERESULT_too_many_pending,
  TSC_CM_ERESULT_no_site_licenses_found,
  TSC_CM_ERESULT_wg_network_send_exceeded,
  TSC_CM_ERESULT_account_not_friends,
  TSC_CM_ERESULT_limited_user_account,
  TSC_CM_ERESULT_cant_remove_item,
  TSC_CM_ERESULT_account_deleted,
  TSC_CM_ERESULT_existing_user_cancelled_license,
  TSC_CM_ERESULT_community_cooldown,
  TSC_CM_ERESULT_no_launcher_specified,
  TSC_CM_ERESULT_must_agree_to_ssa,
  TSC_CM_ERESULT_launcher_migrated,
  TSC_CM_ERESULT_steam_realm_mismatch,
  TSC_CM_ERESULT_invalid_signature,
  TSC_CM_ERESULT_parse_failure,
  TSC_CM_ERESULT_no_verified_phone,
  TSC_CM_ERESULT_insufficient_battery,
  TSC_CM_ERESULT_charger_required,
  TSC_CM_ERESULT_cached_credential_invalid,
  TSC_CM_ERESULT_phone_number_is_voip,
  TSC_CM_ERESULT_not_supported,
  TSC_CM_ERESULT_family_size_limit_exceeded
};
/// @copydoc tsc_cm_eresult
typedef enum tsc_cm_eresult tsc_cm_eresult;

/// CM authentication session status values.
enum tsc_cm_auth_status {
  /// Authentication session has been completed, `result` and `token` can be
  ///    inspected for result.
  TSC_CM_AUTH_STATUS_completed,
  /// New URL for QR code has been generated, speicifed in `url`.
  TSC_CM_AUTH_STATUS_new_url,
  /// A confirmation specified by `confirmation_types` is required for
  ///    authentication to proceed.
  TSC_CM_AUTH_STATUS_awaiting_confirmation
};
/// @copydoc tsc_cm_auth_status
typedef enum tsc_cm_auth_status tsc_cm_auth_status;

/// Types of CM authentication confirmations.
enum [[gnu::flag_enum]] tsc_cm_auth_confirm_type {
  /// No confirmation required.
  TSC_CM_AUTH_CONFIRM_TYPE_none,
  /// Pressing confirmation button in the mobile app.
  TSC_CM_AUTH_CONFIRM_TYPE_device = 1 << 0,
  /// Entering TOTP Steam Guard code from the mobile app.
  TSC_CM_AUTH_CONFIRM_TYPE_guard_code = 1 << 1,
  /// Entering confirmation code sent via email.
  TSC_CM_AUTH_CONFIRM_TYPE_email = 1 << 2
};
/// @copydoc tsc_cm_auth_confirm_type
typedef enum tsc_cm_auth_confirm_type tsc_cm_auth_confirm_type;

/// Data parsed from a Steam authorization token.
typedef struct tsc_cm_auth_token_info tsc_cm_auth_token_info;
/// @copydoc tsc_cm_auth_token_info
struct tsc_cm_auth_token_info {
  // Steam ID of the account that the token authorizes.
  uint64_t steam_id;
  // Token expiration timestamp.
  time_t expires;
  // Value indicating whether the token is eligible for renewal.
  bool renewable;
};

//===--- Event types ------------------------------------------------------===//

/// CM client event types.
enum tsc_cm_ev_type {
  /// The client has been disconnected from CM server. `data` points to a
  ///    @ref tsc_cm_ev_disconnect.
  TSC_CM_EV_TYPE_disconnect,
  /// Received license list from the server. It's fired after successful logon
  ///    or when a new license is added to current account. `data` points to a
  ///    @ref tsc_cm_ev_licenses.
  TSC_CM_EV_TYPE_licenses,
  TSC_CM_NUM_EV_TYPES
};
/// @copydoc tsc_cm_ev_type
typedef enum tsc_cm_ev_type tsc_cm_ev_type;

#ifdef __cplusplus
extern "C" {
#endif // def __cplusplus

/// Prototype of CM client event callback function.
///
/// These callbacks are invoked in the thread that runs library context's libuv
///    event loop when receiving certain messages not associated with any
///    particular requests.
///
/// @param client
///    Pointer to the CM client instance that emitted the callback.
/// @param type
///    Type of the event that has occurred.
/// @param [in] data
///    Pointer to the event data, depending on @p type.
/// @param user_data
///    User data pointer previously passed to @ref tsc_cm_client_create or
///    @ref tsc_cm_set_user_data for @p client.
typedef void tsc_cm_ev_cb(tsc_cm_client *_Nonnull client, tsc_cm_ev_type type,
                          const void *_Nonnull data, void *_Nullable user_data);

#ifdef __cplusplus
} // extern "C"
#endif // def __cplusplus

/// Data for @ref TSC_CM_EV_TYPE_disconnect callback.
typedef struct tsc_cm_ev_disconnect tsc_cm_ev_disconnect;
/// @copydoc tsc_cm_ev_disconnect
struct tsc_cm_ev_disconnect {
  /// Disconnection reason. For intended disconnections, @ref tsc_res_ok on it
  ///    will return `true`.
  tsc_res reason;
};

/// Steam account license entry.
typedef struct tsc_cm_license_ent tsc_cm_license_ent;
/// @copydoc tsc_cm_license_ent
struct tsc_cm_license_ent {
  /// ID of the package granted by the license.
  uint32_t id;
  /// PICS access token for the package.
  uint64_t token;
};

/// Data for @ref TSC_CM_EV_TYPE_licenses callback.
typedef struct tsc_cm_ev_licenses tsc_cm_ev_licenses;
/// @copydoc tsc_cm_ev_licenses
struct tsc_cm_ev_licenses {
  /// On success, pointer to the array of license entries sorted by package ID
  ///    in ascending order. The pointer stays valid only during callback
  ///    execution.
  const tsc_cm_license_ent *_Nullable entries;
  /// Number of elements provided in @ref entries.
  size_t num_entries;
};

//===--- Request types ----------------------------------------------------===//

/// CM request types identifying the structures used for them.
enum tsc_cm_req_type {
  /// Establish connection to a CM server. The request structure is
  ///    @ref tsc_cm_req_connect.
  TSC_CM_REQ_TYPE_connect,
  /// Perform authentication to get token for a Steam account. The request
  ///    structure is @ref tsc_cm_req_auth. The callback may be invoked multiple
  ///    times, check `status` field.
  TSC_CM_REQ_TYPE_auth,
  /// Attempt to renew a Steam authorization token. The request structure is
  ///    @ref tsc_cm_renew_token.
  TSC_CM_REQ_TYPE_renew_token,
  /// Log onto a Steam account. The request structure is @ref tsc_cm_req_logon.
  TSC_CM_REQ_TYPE_logon,
  /// Request encrypted ticket for an application. The request structure is
  ///    @ref tsc_cm_req_enc_app_ticket.
  TSC_CM_REQ_TYPE_enc_app_ticket,
  /// Request PICS access tokens for specified products. The request structure
  ///    is @ref tsc_cm_req_pics.
  TSC_CM_REQ_TYPE_pics_at,
  /// Request PICS product information for specified products. The request
  ///    structure is @ref tsc_cm_req_pics.
  TSC_CM_REQ_TYPE_pics_pi,
  /// Request the list of products that have had changes since specified
  ///    changenumber via PICS. The request structure is @ref tsc_cm_req_picsc.
  TSC_CM_REQ_TYPE_picsc,
  /// Request SteamPipe server list. The request structure is
  ///    @ref tsc_cm_req_sp_srvs.
  TSC_CM_REQ_TYPE_sp_srvs,
  /// Request CDN authorization token for specified SteamPipe server. The
  ///    request structure is @ref tsc_cm_req_cdn_at.
  TSC_CM_REQ_TYPE_cdn_at,
  /// Request AES-256 decryption key for specified depot. The request structure
  ///    is @ref tsc_cm_req_dk.
  TSC_CM_REQ_TYPE_dk,
  /// Request a manifest request code. The request structure is
  ///    @ref tsc_cm_req_mrc.
  TSC_CM_REQ_TYPE_mrc,
  /// Request information about patch between specified manifests. The request
  ///    structure is @ref tsc_cm_req_dp_info.
  TSC_CM_REQ_TYPE_dp_info,
  /// Request details for specified Steam Workshop items. The request structure
  ///    is @ref tsc_cm_req_ws.
  TSC_CM_REQ_TYPE_ws_details,
  /// Query Steam Workshop items. The request structure is @ref tsc_cm_req_ws.
  TSC_CM_REQ_TYPE_ws_query
};
/// @copydoc tsc_cm_req_type
typedef enum tsc_cm_req_type tsc_cm_req_type;

/// Base structure for CM requests.
typedef struct tsc_cm_req_base tsc_cm_req_base;

#ifdef __cplusplus
extern "C" {
#endif // def __cplusplus

/// Prototype of CM client callback function.
///
/// These callbacks may be invoked either in the the thread that called the
///    request function, before said function returns, or in the thread that
///    runs library context's libuv event loop. Applications should not make any
///    assumptions regarding which context the callback is executed in.
///
/// @param client
///    Pointer to the CM client instance that emitted the callback.
/// @param data
///    Pointer to the request structure previously passed to @ref tsc_cm_req.
/// @param user_data
///    User data pointer previously passed to @ref tsc_cm_client_create or
///    @ref tsc_cm_set_user_data for @p client.
typedef void tsc_cm_req_cb(tsc_cm_client *_Nonnull client,
                           tsc_cm_req_base *_Nonnull data,
                           void *_Nullable user_data);

#ifdef __cplusplus
} // extern "C"
#endif // def __cplusplus

/// @copydoc tsc_cm_req_base
struct tsc_cm_req_base {
  /// [In] Type of the request that identifies which structure will it be cast
  ///    to.
  tsc_cm_req_type type;
  /// [In] Timeout for performing the request, after which it'll be forcibly
  ///    cancelled, in milliseconds.
  uint32_t timeout_ms;
  /// [In] Pointer to the callback function that will be invoked upon request
  ///    completion. It will be invoked exactly once unless otherwise specified
  ///    by the request type. It can be invoked either in the the thread that
  ///    called @ref tsc_cm_req, before it returns, or in the thread that runs
  ///    library context's libuv event loop. Users should not make any
  ///    assumptions regarding which context the callback is executed in.
  tsc_cm_req_cb *_Nonnull cb;
  /// [In, Out] User-defined pointer.
  void *_Nullable user_data;
  /// [Out] Result of performing the request. It will be set right before
  ///    invoking @ref cb.
  tsc_res result;
};

/// CM connection request.
typedef struct tsc_cm_req_connect tsc_cm_req_connect;
/// @copydoc tsc_cm_req_connect
struct tsc_cm_req_connect {
  /// Base request data.
  tsc_cm_req_base base;
  /// Hostname of the CM server to connect to, as a null-terminated UTF-8
  ///    string. The pointer must remain valid until the request is complete.
  const char *_Nonnull hostname;
  /// CM server's port to connect to.
  uint16_t port;
};

/// Authentication session request.
///
/// All [In] string pointers must remain valid until the request is complete.
typedef struct tsc_cm_req_auth tsc_cm_req_auth;
/// @copydoc tsc_cm_req_auth
struct tsc_cm_req_auth {
  /// Base request data.
  tsc_cm_req_base base;
  /// [In] User-friendly device name to send to Steam, as a null-terminated
  ///    UTF-8 string. This name will be displayed in the list of authorized
  ///    devices in the Steam mobile app.
  const char *_Nonnull device_name;
  /// [In] Steam account name (login), as a null-terminated UTF-8 string. If
  ///    `nullptr`, QR-code based authentication session is started and
  ///    @ref password is unused.
  const char *_Nullable account_name;
  /// [In] Password for the account, as a null-terminated UTF-8 string. Must
  ///    be set if @ref account_name is set as well. The password is encrypted
  ///    with account's RSA public key before being sent to the server.
  const char *_Nullable password;
  /// [Out] Current status of the authentication session.
  tsc_cm_auth_status status;
  union {
    /// [Out] If @ref status is @ref TSC_CM_AUTH_STATUS_awaiting_confirmation,
    ///    bitmask of supported confirmation types.
    tsc_cm_auth_confirm_type confirmation_types;
    /// [Out] If @ref status is @ref TSC_CM_AUTH_STATUS_new_url, authentication
    ///    URL, as a null-terminated UTF-8 string, to be encoded into a QR code.
    ///    The pointer stays valid only during callback execution.
    const char *_Nullable url;
    /// [Out] If @ref status is @ref TSC_CM_AUTH_STATUS_completed and
    ///    `base.result` indicates success, authorization token, as a
    ///    null-terminated UTF-8 string. The pointer stays valid only during
    ///    callback execution.
    const char *_Nullable token;
  };
};

/// Authorization token renewal request.
typedef struct tsc_cm_req_renew_token tsc_cm_req_renew_token;
/// @copydoc tsc_cm_req_renew_token
struct tsc_cm_req_renew_token {
  /// Base request data.
  tsc_cm_req_base base;
  /// [In, Out] On request, Steam authorization token to renew, as a
  ///    null-terminated UTF-8 string, which only must remain valid during
  ///    @ref tsc_cm_req call. On successful response, if Steam accepted the
  ///    renewal, it's set to the new authorization token (the pointer stays
  ///    valid only during callback execution), while the old one is
  ///    invalidated. If Steam refused the renewal, it's set to `nullptr`.
  const char *_Nullable token;
};

/// Account log-on request.
typedef struct tsc_cm_req_logon tsc_cm_req_logon;
/// @copydoc tsc_cm_req_logon
struct tsc_cm_req_logon {
  /// Base request data.
  tsc_cm_req_base base;
  /// [In] Authorization token for an account to log onto, as a null-terminated
  ///    UTF-8 string. The pointer must remain valid only during @ref tsc_cm_req
  ///    call. If `nullptr`, an anonymous account is used instead.
  const char *_Nullable token;
  /// [In, Out] On request, cell ID desired by the client. On successful
  ///    response, client's cell ID determined by the server, which should be
  ///    the same if it wasn't @ref TSC_CELL_ID_auto.
  tsc_cell_id cell_id;
};

/// Encrypted application ticket request.
typedef struct tsc_cm_req_enc_app_ticket tsc_cm_req_enc_app_ticket;
/// @copydoc tsc_cm_req_enc_app_ticket
struct tsc_cm_req_enc_app_ticket {
  /// Base request data.
  tsc_cm_req_base base;
  /// [In] ID of the application to request ticket for.
  uint32_t app_id;
  /// [In, Out] On request, optional pointer to data to include into the ticket,
  ///    which only must remain valid during @ref tsc_cm_req call. On successful
  ///    response, pointer to the buffer containing the encrypted
  ///    ticket, which stays valid only during callback execution.
  const void *_Nullable data;
  /// [In, Out] Size of the buffer pointed to by @ref data, in bytes.
  size_t size;
};

/// PICS product entry used by related requests.
typedef struct tsc_cm_pics_ent tsc_cm_pics_ent;
/// @copydoc tsc_cm_pics_ent
struct tsc_cm_pics_ent {
  /// [In] ID of the application/package.
  uint32_t id;
  /// [Out for @ref TSC_CM_REQ_TYPE_pics_at,
  //     In for @ref TSC_CM_REQ_TYPE_pics_pi] PICS access token for the product.
  uint64_t token;
  /// [Out] On successful @ref TSC_CM_REQ_TYPE_pics_pi response, pointer to the
  ///    buffer containing the product info in VDF or Binary VDF format. Must be
  ///    freed with `free` after use.
  void *_Nullable data;
  /// [Out] Size of the buffer pointed to by @ref data, in bytes.
  size_t size;
  /// [Out] Result of performing the request for the product.
  tsc_res result;
};

/// PICS request.
typedef struct tsc_cm_req_pics tsc_cm_req_pics;
/// @copydoc tsc_cm_req_pics
struct tsc_cm_req_pics {
  /// Base request data.
  tsc_cm_req_base base;
  /// [In] Pointer to the array of application entries to process. On successful
  ///    response, entries' [Out] fields will be set. Note that their `result`
  ///    memeber value may be different from `base.result` and each other.
  tsc_cm_pics_ent *_Nullable apps;
  /// [In] Number of elements provided in @ref apps.
  size_t num_apps;
  /// [In] Pointer to the array of package entries to process. On successful
  ///    response, entries' [Out] fields will be set. Note that their `result`
  ///    memeber value may be different from `base.result` and each other.
  tsc_cm_pics_ent *_Nullable packages;
  /// [In] Number of elements provided in @ref packages.
  size_t num_packages;
  /// [In] Timeout for HTTP downloads that might be performed when processing
  ///    @ref TSC_CM_REQ_TYPE_pics_pi requests, in milliseconds. The downloads
  ///    are performed in the thread that runs library context's libuv event
  ///    loop, which means that no other CM messages will be processed until
  ///    they finish or this timeout is reached.
  long http_timeout_ms;
};

/// PICS product info change entry.
typedef struct tsc_cm_picsc_ent tsc_cm_picsc_ent;
/// @copydoc tsc_cm_picsc_ent
struct tsc_cm_picsc_ent {
  /// ID of the application/package that had a change.
  uint32_t id;
  /// Value indicating whether requesting product info requires an access token.
  bool needs_token;
};

/// @def TSC_CM_PICSC_FULL_UPD
/// A value indicating that there've been too many products changed for their
///    list to be provided.
#define TSC_CM_PICSC_FULL_UPD SIZE_MAX

/// PICS changes request.
typedef struct tsc_cm_req_picsc tsc_cm_req_picsc;
/// @copydoc tsc_cm_req_picsc
struct tsc_cm_req_picsc {
  /// Base request data.
  tsc_cm_req_base base;
  /// [In, Out] On request, the changenumber to get changes since. On successful
  ///    response, PICS' current changenumber.
  uint32_t changenum;
  /// [Out] On success, pointer to the array of application change entries. The
  ///    pointer stays valid only during callback execution.
  const tsc_cm_picsc_ent *_Nullable apps;
  /// [Out] Number of elements provided in @ref apps. If it's set to
  ///    @ref TSC_CM_PICSC_FULL_UPD, then @ref apps is `nullptr`, and the user
  ///    should assume that all applications had changes.
  size_t num_apps;
  /// [Out] On success, pointer to the array of package change entries. The
  ///    pointer stays valid only during callback execution.
  const tsc_cm_picsc_ent *_Nullable packages;
  /// [Out] Number of elements provided in @ref packages. If it's set to
  ///    @ref TSC_CM_PICSC_FULL_UPD, then @ref packages is `nullptr`, and the
  ///    user should assume that all packages had changes.
  size_t num_packages;
};

/// SteamPipe server types.
enum tsc_cm_sp_srv_type {
  /// Other server types ignored by tek-steamclient.
  TSC_CM_SP_SRV_TYPE_other,
  /// Third-party CDNs.
  TSC_CM_SP_SRV_TYPE_cdn,
  /// Valve-managed regional cache servers.
  TSC_CM_SP_SRV_TYPE_steam_cache
};
/// @copydoc tsc_cm_sp_srv_type
typedef enum tsc_cm_sp_srv_type tsc_cm_sp_srv_type;

/// SteamPipe server entry.
typedef struct tsc_cm_sp_srv_ent tsc_cm_sp_srv_ent;
/// @copydoc tsc_cm_sp_srv_ent
struct tsc_cm_sp_srv_ent {
  /// Type of the server.
  tsc_cm_sp_srv_type type;
  /// Steam's internal source ID of the server.
  uint32_t src_id;
  /// Hostname of the server, as a null-terminated UTF-8 string. The pointer
  ///    stays valid only during callback execution.
  const char *_Nonnull hostname;
  /// Server's weighted load, affected by server's own load and distance to it
  ///    from the client. Smaller value means more preferable.
  float wtd_load;
  /// Priority class that the server belongs to. Servers from the higher
  ///    priority class should be used first.
  uint32_t priority_class;
  /// Value indicating whether the server mandates using HTTPS protocol.
  bool https_mandatory;
};

/// SteamPipe server list request.
typedef struct tsc_cm_req_sp_srvs tsc_cm_req_sp_srvs;
/// @copydoc tsc_cm_req_sp_srvs
struct tsc_cm_req_sp_srvs {
  /// Base request data.
  tsc_cm_req_base base;
  /// [In] ID of the cell to get servers for. May have no effect on some
  ///    networks.
  tsc_cell_id cell_id;
  /// [In, Out] On request, optional pointer to the array of server entries
  ///    currently used by the user. On success, pointer to the array of
  ///    returned server entries. Such pointer stays valid only during callback
  ///    execution. If the list hasn't changed compared to the one supplied in
  ///    request, the pointer remains unchanged instead.
  const tsc_cm_sp_srv_ent *_Nullable srvs;
  /// [In, Out] Number of elements provided in @ref srvs.
  size_t num_srvs;
};

/// CDN authorization token request.
typedef struct tsc_cm_req_cdn_at tsc_cm_req_cdn_at;
/// @copydoc tsc_cm_req_cdn_at
struct tsc_cm_req_cdn_at {
  /// Base request data.
  tsc_cm_req_base base;
  /// [In] ID of the depot to get token for.
  uint32_t depot_id;
  /// [In] Hostname of the server to get token for, as a null-terminated UTF-8
  ///    string. The pointer must remain valid only during @ref tsc_cm_req call.
  const char *_Nonnull hostname;
  /// [Out] On success, ready-to-use argument that must be appended to all
  ///    request URLs for the server, as a null-terminated UTF-8 string. The
  ///    pointer stays valid only during callback execution. `nullptr` indicates
  ///    that the server doesn't need authorization tokens.
  const char *_Nullable token;
  /// [Out] If @ref token is provided, its expiration timestamp.
  time_t expires;
};

/// Depot decryption key request.
typedef struct tsc_cm_req_dk tsc_cm_req_dk;
/// @copydoc tsc_cm_req_dk
struct tsc_cm_req_dk {
  /// Base request data.
  tsc_cm_req_base base;
  /// [In] ID of the application that the depot belongs to.
  uint32_t app_id;
  /// [In] ID of the depot to get decryption key for.
  uint32_t depot_id;
  /// [Out] On success, decryption key for the depot.
  tsc_aes256_key key;
};

/// Manifest request code request.
typedef struct tsc_cm_req_mrc tsc_cm_req_mrc;
/// @copydoc tsc_cm_req_mrc
struct tsc_cm_req_mrc {
  /// Base request data.
  tsc_cm_req_base base;
  /// [In] ID of the application that the depot belongs to.
  uint32_t app_id;
  /// [In] ID of the depot that the manifest belongs to.
  uint32_t depot_id;
  /// [In] ID of the manifest to get request code for.
  uint64_t manifest_id;
  /// [In] Name of the content branch that the manifest belongs to, as a
  ///    null-terminated UTF-8 string. The pointer must remain valid only during
  ///    @ref tsc_cm_req call. If `nullptr`, the default "public" branch is
  ///    implied.
  const char *_Nullable branch;
  /// [Out] On success, current manifest request code value. MRCs on the servers
  ///    are updated every 5 minutes, but exact intervals are unpredictable due
  ///    to clock drifting.
  uint64_t request_code;
};

/// Depot patch information request.
typedef struct tsc_cm_req_dp_info tsc_cm_req_dp_info;
/// @copydoc tsc_cm_req_dp_info
struct tsc_cm_req_dp_info {
  /// Base request data.
  tsc_cm_req_base base;
  /// [In] ID of the application that the depot belongs to.
  uint32_t app_id;
  /// [In] ID of the depot that the manifests belong to.
  uint32_t depot_id;
  /// [In] ID of the source manifest for patching.
  uint64_t src_manifest_id;
  /// [In] ID of the target manifest for patching.
  uint64_t tgt_manifest_id;
  /// [Out] On success, size of the patch file, in bytes. If zero, no patch is
  ///    available between specified manifests.
  size_t size;
};

/// Steam Workshop item details.
///
/// Pointers stay valid only during callback execution.
typedef struct tsc_cm_ws_item_details tsc_cm_ws_item_details;
/// @copydoc tsc_cm_ws_item_details
struct tsc_cm_ws_item_details {
  /// [In for @ref TSC_CM_REQ_TYPE_ws_details,
  ///    Out for @ref TSC_CM_REQ_TYPE_ws_query] ID of the Workshop item.
  uint64_t id;
  /// [Out] ID of the application that the item belongs to.
  uint32_t app_id;
  /// [Out] ID of the item's current manifest.
  uint64_t manifest_id;
  /// [Out] Item's last update timestamp.
  time_t last_updated;
  /// [Out] Name of the item, as a null-terminated UTF-8 string.
  const char *_Nullable name;
  /// [Out] URL of the item's preview image, as a null-terminated UTF-8 string.
  const char *_Nullable preview_url;
  /// [Out] If the item is a collection, pointer to the array of IDs of items
  ///    contained in it.
  const uint64_t *_Nullable children;
  /// [Out] Number of elements provided in @ref children.
  size_t num_children;
  /// [Out] Result of performing the request for the item.
  tsc_res result;
};

/// Steam Workshop request.
typedef struct tsc_cm_req_ws tsc_cm_req_ws;
/// @copydoc tsc_cm_req_ws
struct tsc_cm_req_ws {
  /// Base request data.
  tsc_cm_req_base base;
  /// [In] Pointer to the array of item details entries to process. For
  ///    @ref TSC_CM_REQ_TYPE_ws_details requests, on success the entires will
  ///    be populated with details based on their `id` value. For
  ///    @ref TSC_CM_REQ_TYPE_ws_query requests, on success up to
  ///    @ref num_details entries will be populated with details of items
  ///    matching the query, with @ref query.details_written set to number of
  ///    populated entries.
  tsc_cm_ws_item_details *_Nullable details;
  /// [In] Number of elements provided in @ref details.
  size_t num_details;
  /// Fields applying only to @ref TSC_CM_REQ_TYPE_ws_query requests.
  struct {
    /// [In] ID of the application to query items for.
    uint32_t app_id;
    /// [In] Current page number to query, assuming that pages contain
    ///    @ref num_details items each.
    uint32_t page;
    /// [In] Optional null-terminated UTF-8 search query text. The pointer must
    ///    remain valid only during @ref tsc_cm_req call.
    const char *_Nullable search_query;
    /// [Out] The number of entries in @ref details that have been written.
    size_t details_written;
    /// [Out] The total number of items matching the query.
    uint32_t total_items;
  } query;
};

//===-- Functions ---------------------------------------------------------===//

#ifdef __cplusplus
extern "C" {
#endif // def __cplusplus

/// Download CM server list from Steam Web API.
///
/// @param cell_id
///    User's cell ID to get closest servers for.
/// @param timeout_ms
///    Timeout for the download, in milliseconds.
/// @param [out] res
///    Optional address of variable that receives the error if operation fails.
/// @return Populated CM server list structure. On failure, its `srvs` field is
///    set to `nullptr` is returned, and @p res receives the error information.
///    In the array, the entries with `port` value of 443 are placed first
///    before others, due to them being less likely to be blocked by firewalls,
///    and within those two groups the entries are sorted by `wtd_load` in
///    ascending order.
[[gnu::TSC_API, gnu::access(write_only, 3)]]
tsc_cm_srv_list tsc_cm_get_srv_list(tsc_cell_id cell_id, long timeout_ms,
                                    tsc_res *_Nullable res);

/// Parse Steam authorization token.
///
/// @param [in] token
///    Steam authorization token, as a null-terminated UTF-8 string.
/// @param [out] info
///    Address of variable that receives parsed token information on success.
/// @return Value indicating whether the operation succeeded.
[[gnu::TSC_API, gnu::nonnull(1, 2), gnu::null_terminated_string_arg(1),
  gnu::access(write_only, 2)]]
bool tsc_cm_parse_auth_token(const char *_Nonnull token,
                             tsc_cm_auth_token_info *_Nonnull info);

/// Destroy a CM client instance.
///
/// @param client
///    Pointer to the CM client instance to destroy. If it's connected, the
///    function will submit disconnection request instead, and destruction will
///    be delayed until the client is disconnected and all its libuv handles are
///    closed.
[[gnu::TSC_API, gnu::nonnull(1), clang::ownership_takes(tsc_cm_client, 1)]]
void tsc_cm_client_destroy(tsc_cm_client *_Nonnull client);

/// Create a Steam CM client instance.
///
/// @param lib
///    Pointer to the library context that will provide libuv event loop for
///    processing connections and timeouts.
/// @param user_data
///    A user-defined pointer that will be passed to all callbacks associated
///    with this client instance.
/// @param [out] res
///    Optional address of variable that receives the error if operation fails.
/// @return Pointer to the created CM client instance that can be passed to
///    other functions. It must be destroyed with @ref tsc_cm_client_destroy
///    after use. On failure, `nullptr` is returned, and @p res receives the
///    error information.
[[gnu::TSC_API, gnu::nonnull(1), gnu::access(none, 2),
  gnu::access(write_only, 3),
  clang::ownership_returns(
      tsc_cm_client)]] TSC_MALLOC_ATTR(tsc_cm_client_destroy)
    tsc_cm_client *_Nullable tsc_cm_client_create(tsc_lib_ctx *_Nonnull lib,
                                                  void *_Nullable user_data,
                                                  tsc_res *_Nullable res);

/// Set new user data pointer for specified CM client instance.
///
/// @param client
///    Pointer to the CM client instance to set user data for.
/// @param user_data
///    New user data pointer.
[[gnu::TSC_API, gnu::nothrow, gnu::nonnull(1), gnu::access(none, 2)]]
void tsc_cm_set_user_data(tsc_cm_client *_Nonnull client,
                          void *_Nullable user_data);

/// Set or unset a callback function for specified event.
///
/// @param client
///    Pointer to the CM client instance to (un)set the callback function for.
/// @param type
///    Type of the event to (un)set the callback function for.
/// @param cb
///    Pointer to the callback function to set for the event. `nullptr` unsets
///    the callback.
[[gnu::TSC_API, gnu::nothrow, gnu::nonnull(1)]]
void tsc_cm_set_ev_cb(tsc_cm_client *_Nonnull client, tsc_cm_ev_type type,
                      tsc_cm_ev_cb *_Nullable cb);

/// Submit a request to CM client.
///
/// @param client
///    Pointer to the CM client instance to submit request to.
/// @param [in, out] req
///    Pointer to the request structure to submit. It must remain valid until
///    its last completion callback is fired. The actual type of the structure
///    must correspond to `type` specified in it.
[[gnu::TSC_API, gnu::nonnull(1, 2), gnu::access(read_write, 2)]]
void tsc_cm_req(tsc_cm_client *_Nonnull client, tsc_cm_req_base *_Nonnull req);

/// Submit Steam Guard code for current authentication session.
///
/// @param client
///    Pointer to the CM client instance running authentication session.
/// @param code_type
///    Type of the Steam Guard confirmation code being submitted.
/// @param [in] code
///    Steam Guard code to submit, as a null-terminated UTF-8 string.
/// @param [out] err
///    Optional address of variable that receives the error if operation fails.
/// @return Value indicating whether the operation succeeded.
[[gnu::TSC_API, gnu::nonnull(1, 3), gnu::null_terminated_string_arg(3),
  gnu::access(write_only, 4)]]
bool tsc_cm_auth_submit_code(tsc_cm_client *_Nonnull client,
                             tsc_cm_auth_confirm_type code_type,
                             const char *_Nonnull code, tsc_res *_Nullable err);

/// Request disconnection of CM client from the server.
///
/// @param client
///    Pointer to the CM client instance to submit disconnection request to.
[[gnu::TSC_API, gnu::nonnull(1)]]
void tsc_cm_disconnect(tsc_cm_client *_Nonnull client);

#ifdef __cplusplus
} // extern "C"
#endif // def __cplusplus
