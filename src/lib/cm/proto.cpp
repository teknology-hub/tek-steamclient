//===-- proto.cpp - Protobuf encoding & decoding for Steam CM messages ----===//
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
/// Implementation of Protobuf encoding and decoding functions for Steam CM
///    message headers and payloads.
///
//===----------------------------------------------------------------------===//
#include "cm.h"

#include "common/mkres.hpp"
#include "os.h"
#include "tek-steamclient/base.h"
#include "tek-steamclient/cm.h"
#include "tek-steamclient/res.h"
#include "tek/steamclient/cm/emsg.pb.h"
#include "tek/steamclient/cm/message_header.pb.h"
#include "tek/steamclient/cm/msg_payloads/auth_common.pb.h"
#include "tek/steamclient/cm/msg_payloads/begin_auth_session_via_credentials.pb.h"
#include "tek/steamclient/cm/msg_payloads/begin_auth_session_via_qr.pb.h"
#include "tek/steamclient/cm/msg_payloads/generate_access_token_for_app.pb.h"
#include "tek/steamclient/cm/msg_payloads/get_cdn_auth_token.pb.h"
#include "tek/steamclient/cm/msg_payloads/get_depot_decryption_key.pb.h"
#include "tek/steamclient/cm/msg_payloads/get_depot_patch_info.pb.h"
#include "tek/steamclient/cm/msg_payloads/get_details.pb.h"
#include "tek/steamclient/cm/msg_payloads/get_manifest_request_code.pb.h"
#include "tek/steamclient/cm/msg_payloads/get_password_rsa_public_key.pb.h"
#include "tek/steamclient/cm/msg_payloads/get_servers_for_steampipe.pb.h"
#include "tek/steamclient/cm/msg_payloads/heartbeat.pb.h"
#include "tek/steamclient/cm/msg_payloads/hello.pb.h"
#include "tek/steamclient/cm/msg_payloads/license_list.pb.h"
#include "tek/steamclient/cm/msg_payloads/logoff.pb.h"
#include "tek/steamclient/cm/msg_payloads/logon.pb.h"
#include "tek/steamclient/cm/msg_payloads/multi.pb.h"
#include "tek/steamclient/cm/msg_payloads/os_type.pb.h"
#include "tek/steamclient/cm/msg_payloads/pics_access_token.pb.h"
#include "tek/steamclient/cm/msg_payloads/pics_changes_since.pb.h"
#include "tek/steamclient/cm/msg_payloads/pics_product_info.pb.h"
#include "tek/steamclient/cm/msg_payloads/poll_auth_session_status.pb.h"
#include "tek/steamclient/cm/msg_payloads/published_file_details.pb.h"
#include "tek/steamclient/cm/msg_payloads/query_files.pb.h"
#include "tek/steamclient/cm/msg_payloads/request_encrypted_app_ticket.pb.h"
#include "tek/steamclient/cm/msg_payloads/update_auth_session_with_steam_guard_code.pb.h"
#include "zlib_api.h"

#include <algorithm>
#include <atomic>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <google/protobuf/message_lite.h>
#include <iterator>
#include <memory>
#include <ranges>
#include <span>
#include <string_view>

using namespace tek::steamclient;
using namespace tek::steamclient::cm;
using tek::steamclient::cm::msg_payloads::OsType;

namespace {

/// Current Steam CM protocol version.
constexpr std::uint32_t protocol_ver{65580};

/// Mask for job IDs, pre-generated with process start time.
static const std::uint64_t job_id_mask{
    0x3FF0000000000 |
    (((static_cast<std::uint64_t>(tsci_os_get_process_start_time()) -
       0x41D5E800) &
      0xFFFFF)
     << 20)};

//===-- Private types -----------------------------------------------------===//

/// Steam CM serialized message header.
struct [[gnu::visibility("internal")]] msg_hdr {
  /// Type of the message, with MSB set if it's Protobuf-encoded.
  std::uint32_t raw_emsg;
  /// Size of the Protobuf message header, in bytes.
  std::int32_t header_size;

  /// Check if the message is Protobuf-encoded.
  /// @return Value indicating whether the message is Protobuf-encoded.
  constexpr bool is_proto() const noexcept { return raw_emsg & 0x80000000; }
  /// Get message type.
  /// @return Unmasked EMsg value.
  constexpr EMsg emsg() const noexcept {
    return static_cast<EMsg>(raw_emsg & ~0x80000000);
  }
  /// Set message type.
  ///
  /// @param emsg
  ///    EMsg value to set.
  constexpr void set_emsg(EMsg emsg) noexcept {
    raw_emsg = static_cast<std::uint32_t>(emsg) | 0x80000000;
  }
};

/// Inline deleter type for @ref tsci_pending_ent.
struct [[gnu::visibility("internal")]] pending_del {
  void operator()(tsci_pending_ent *_Nonnull ent) noexcept { std::free(ent); }
};

/// Specialization for `std::unique_ptr` that manages @ref tsci_pending_ent
///    pointers and deletes them via `std::free`.
using pending_uptr = std::unique_ptr<tsci_pending_ent, pending_del>;

//===-- Private functions -------------------------------------------------===//

static constexpr tsc_cm_auth_confirm_type &
operator|=(tsc_cm_auth_confirm_type &left,
           tsc_cm_auth_confirm_type right) noexcept {
  return left = static_cast<tsc_cm_auth_confirm_type>(static_cast<int>(left) |
                                                      static_cast<int>(right));
}

/// Allocate an instance of specified type via `malloc`.
///
/// @tparam T
///    Type of the object to allocate memory for.
///
/// @param extra_size
///    Number of extra bytes to allocate along with the object instance.
template <typename T>
static inline T *_Nullable malloc_typed(std::size_t extra_size) {
  return static_cast<T *>(std::malloc(sizeof(T) + extra_size));
}

/// Allocate a @ref pending_uptr for message of specified size.
///
/// @param msg_size
///    Size of the message that will be included into the buffer, in bytes.
static inline pending_uptr alloc_pending(std::size_t msg_size) {
  pending_uptr ent{malloc_typed<tsci_pending_ent>(msg_size)};
  if (ent) {
    *ent = {.next{},
            .size = msg_size,
            .frame_type = CURLWS_BINARY,
            .timer{},
            .timer_state{},
            .timer_cb{},
            .timeout{},
            .timer_data{}};
  };
  return ent;
}

/// Encode a generic message from its Protobuf header and payload.
///
/// @tparam emsg
///    EMsg value to set in the header.
/// @tparam T
///    Message payload type.
///
/// @param client
///    Optional pointer to a CM client instance to encode session state for.
/// @param header
///    Message's Protobuf header.
/// @param payload
///    Message's Protobuf payload.
/// @param [out] errc
///    Variable that on failure receives the error code.
/// @return On success, pointer to allocated message send entry with encoded
///    message data, otherwise `nullptr`. The entry must be freed with `free`
///    after use.
template <EMsg emsg, typename T>
  requires std::derived_from<T, google::protobuf::MessageLite>
static tsci_pending_ent *_Nullable enc_msg(tsc_cm_client *_Nullable client,
                                           MessageHeader &header, T &payload,
                                           tsc_status &errc) {
  header.set_realm(1); // SteamGlobal
  if (client) {
    if (client->steam_id) {
      header.set_steam_id(client->steam_id);
    }
    if (client->session_id) {
      header.set_session_id(client->session_id);
    }
  }
  const auto header_size{header.ByteSizeLong()};
  const auto payload_size{payload.ByteSizeLong()};
  auto ent{alloc_pending(sizeof(msg_hdr) + header_size + payload_size)};
  if (!ent) {
    errc = TSC_STATUS_mem_alloc;
    return nullptr;
  }
  auto &hdr{*reinterpret_cast<msg_hdr *>(ent.get() + 1)};
  hdr.set_emsg(emsg);
  hdr.header_size = header_size;
  auto data_ptr{reinterpret_cast<unsigned char *>(&hdr + 1)};
  if (!header.SerializeToArray(data_ptr, header_size)) {
    errc = TSC_STATUS_protobuf_serialize;
    return nullptr;
  }
  data_ptr += header_size;
  if (!payload.SerializeToArray(data_ptr, payload_size)) {
    errc = TSC_STATUS_protobuf_serialize;
    return nullptr;
  }
  return ent.release();
}

/// Convert Protobuf message header to a @ref tsci_cm_res_hdr.
static constexpr tsci_cm_res_hdr make_res_hdr(MessageHeader &hdr) noexcept {
  return {.steam_id = hdr.has_steam_id() ? hdr.steam_id() : 0,
          .session_id = hdr.has_session_id() ? hdr.session_id() : 0,
          .target_job_id = hdr.has_target_job_id() ? hdr.target_job_id() : 0,
          .result = hdr.has_eresult()
                        ? static_cast<tsc_cm_eresult>(hdr.eresult())
                        : TSC_CM_ERESULT_invalid};
}

} // namespace

//===-- Internal functions ------------------------------------------------===//

extern "C" {

uint64_t tsci_cm_gen_job_id(void) noexcept {
  static std::atomic_uint64_t counter;
  return job_id_mask | counter.fetch_add(1, std::memory_order::relaxed);
}

int tsci_cm_get_os_type(void) noexcept {
  const auto version{tsci_os_get_version()};
#ifdef _WIN32
  switch (version.major) {
  case 10:
    return version.build >= 22000 ? OsType::OS_TYPE_WIN_11
                                  : OsType::OS_TYPE_WINDOWS_10;
  default:
    return OsType::OS_TYPE_WIN_UNKNOWN;
  }
#elifdef __linux__ // def _WIN32
  switch (version.major) {
  case 4:
    switch (version.minor) {
    case 14:
      return OsType::OS_TYPE_LINUX_414;
    case 19:
      return OsType::OS_TYPE_LINUX_419;
    default:
      return OsType::OS_TYPE_LINUX_4X;
    }
  case 5:
    switch (version.minor) {
    case 10:
      return OsType::OS_TYPE_LINUX_510;
    default:
      return OsType::OS_TYPE_LINUX_5X;
    }
  case 6:
    return OsType::OS_TYPE_LINUX_6X;
  case 7:
    return OsType::OS_TYPE_LINUX_7X;
  default:
    return OsType::OS_TYPE_LINUX_UNKNOWN;
  }
#elifdef __APPLE__ // def _WIN32 elifdef __linux__
  switch (version.major) {
  case 22:
    return OsType::OS_TYPE_MAC_OS_13;
  case 23:
    return OsType::OS_TYPE_MAC_OS_14;
  case 24:
    return OsType::OS_TYPE_MAC_OS_15;
  default:
    return OsType::OS_TYPE_MAC_OS_UNKNOWN;
  }
#endif             // def _WIN32 elifdef __linux__ elifdef __APPLE__
}

//===--- Request message encoding functions -------------------------------===//

tsci_pending_ent *tsci_cm_enc_hello(tsc_status *errc) {
  msg_payloads::Hello payload;
  payload.set_protocol_version(protocol_ver);
  const auto payload_size{payload.ByteSizeLong()};
  auto ent{alloc_pending(sizeof(msg_hdr) + payload_size)};
  if (!ent) {
    *errc = TSC_STATUS_ok;
    return nullptr;
  }
  auto &hdr{*reinterpret_cast<msg_hdr *>(ent.get() + 1)};
  hdr.set_emsg(EMsg::EMSG_CLIENT_HELLO);
  hdr.header_size = 0;
  if (!payload.SerializeToArray(&hdr + 1, payload_size)) {
    *errc = TSC_STATUS_protobuf_serialize;
    return nullptr;
  }
  return ent.release();
}

tsci_pending_ent *tsci_cm_enc_auth_gprpk(tsc_cm_client *client, uint64_t job_id,
                                         const char *account_name,
                                         tsc_status *errc) {
  MessageHeader hdr;
  hdr.set_source_job_id(job_id);
  hdr.set_target_job_name("Authentication.GetPasswordRSAPublicKey#1");
  msg_payloads::GetPasswordRsaPublicKeyRequest payload;
  payload.set_account_name(account_name);
  return enc_msg<EMsg::EMSG_SERVICE_METHOD_CALL_FROM_CLIENT_NON_AUTHED>(
      client, hdr, payload, *errc);
}

tsci_pending_ent *
tsci_cm_enc_auth_basvc(tsc_cm_client *client, uint64_t job_id,
                       const char *device_name, const char *account_name,
                       const char *enc_pass, size_t enc_pass_len,
                       uint64_t key_timestamp, int os_type, tsc_status *errc) {
  MessageHeader hdr;
  hdr.set_source_job_id(job_id);
  hdr.set_target_job_name("Authentication.BeginAuthSessionViaCredentials#1");
  msg_payloads::BeginAuthSessionViaCredentialsRequest payload;
  payload.set_account_name(account_name);
  payload.set_encrypted_password(enc_pass, enc_pass_len);
  payload.set_encryption_timestamp(key_timestamp);
  payload.set_persistence(
      msg_payloads::SessionPersistence::SESSION_PERSISTENCE_PERSISTENT);
  payload.set_website_id("Client");
  auto &device_details{*payload.mutable_device_details()};
  device_details.set_device_friendly_name(device_name);
  device_details.set_platform_type(
      msg_payloads::PlatformType::PLATFORM_TYPE_STEAM_CLIENT);
  device_details.set_os_type(static_cast<msg_payloads::OsType>(os_type));
  return enc_msg<EMsg::EMSG_SERVICE_METHOD_CALL_FROM_CLIENT_NON_AUTHED>(
      client, hdr, payload, *errc);
}

tsci_pending_ent *tsci_cm_enc_auth_basvq(tsc_cm_client *client, uint64_t job_id,
                                         const char *device_name, int os_type,
                                         tsc_status *errc) {
  MessageHeader hdr;
  hdr.set_source_job_id(job_id);
  hdr.set_target_job_name("Authentication.BeginAuthSessionViaQR#1");
  msg_payloads::BeginAuthSessionViaQrRequest payload;
  payload.set_website_id("Client");
  auto &device_details{*payload.mutable_device_details()};
  device_details.set_device_friendly_name(device_name);
  device_details.set_platform_type(
      msg_payloads::PlatformType::PLATFORM_TYPE_STEAM_CLIENT);
  device_details.set_os_type(static_cast<msg_payloads::OsType>(os_type));
  return enc_msg<EMsg::EMSG_SERVICE_METHOD_CALL_FROM_CLIENT_NON_AUTHED>(
      client, hdr, payload, *errc);
}

tsci_pending_ent *tsci_cm_enc_auth_pass(tsc_cm_client *client, uint64_t job_id,
                                        uint64_t client_id,
                                        const char *request_id,
                                        tsc_status *errc) {
  MessageHeader hdr;
  hdr.set_source_job_id(job_id);
  hdr.set_target_job_name("Authentication.PollAuthSessionStatus#1");
  msg_payloads::PollAuthSessionStatusRequest payload;
  payload.set_client_id(client_id);
  payload.set_request_id(request_id);
  return enc_msg<EMsg::EMSG_SERVICE_METHOD_CALL_FROM_CLIENT_NON_AUTHED>(
      client, hdr, payload, *errc);
}

tsci_pending_ent *tsci_cm_enc_auth_uaswsgc(tsc_cm_client *client,
                                           const tsci_cm_auth_ctx *ctx,
                                           uint64_t job_id,
                                           tsc_cm_auth_confirm_type code_type,
                                           const char *code, tsc_status *errc) {
  MessageHeader hdr;
  hdr.set_source_job_id(job_id);
  hdr.set_target_job_name(
      "Authentication.UpdateAuthSessionWithSteamGuardCode#1");
  msg_payloads::UpdateAuthSessionWithSteamGuardCodeRequest payload;
  payload.set_client_id(ctx->client_id);
  payload.set_steam_id(ctx->steam_id);
  payload.set_code(code);
  switch (code_type) {
  case TSC_CM_AUTH_CONFIRM_TYPE_guard_code:
    payload.set_code_type(msg_payloads::GuardType::GUARD_TYPE_DEVICE_CODE);
    break;
  case TSC_CM_AUTH_CONFIRM_TYPE_email:
    payload.set_code_type(msg_payloads::GuardType::GUARD_TYPE_EMAIL_CODE);
    break;
  default:
    break;
  }
  return enc_msg<EMsg::EMSG_SERVICE_METHOD_CALL_FROM_CLIENT_NON_AUTHED>(
      client, hdr, payload, *errc);
}

tsci_pending_ent *tsci_cm_enc_auth_gatfa(tsc_cm_client *client, uint64_t job_id,
                                         const char *token, uint64_t steam_id,
                                         tsc_status *errc) {
  MessageHeader hdr;
  hdr.set_source_job_id(job_id);
  hdr.set_target_job_name("Authentication.GenerateAccessTokenForApp#1");
  msg_payloads::GenerateAccessTokenForAppRequest payload;
  payload.set_token(token);
  payload.set_steam_id(steam_id);
  payload.set_renewal_type(
      msg_payloads::TokenRenewalType::TOKEN_RENEWAL_TYPE_ALLOW);
  return enc_msg<EMsg::EMSG_SERVICE_METHOD_CALL_FROM_CLIENT_NON_AUTHED>(
      client, hdr, payload, *errc);
}

tsci_pending_ent *tsci_cm_enc_logon(uint64_t steam_id, tsc_cell_id cell_id,
                                    int os_type, const char *token,
                                    tsc_status *errc) {
  MessageHeader hdr;
  hdr.set_steam_id(steam_id);
  msg_payloads::LogonRequest payload;
  payload.set_protocol_version(protocol_ver);
  if (cell_id != TSC_CELL_ID_auto) {
    payload.set_cell_id(cell_id);
  }
  payload.set_client_language("english");
  payload.set_client_os_type(os_type);
  if (token) {
    payload.set_access_token(token);
    payload.set_should_remember_password(true);
  }
  return enc_msg<EMsg::EMSG_CLIENT_LOG_ON>(nullptr, hdr, payload, *errc);
}

tsci_pending_ent *tsci_cm_enc_logoff(tsc_cm_client *client, tsc_status *errc) {
  MessageHeader hdr;
  msg_payloads::LogoffRequest payload;
  return enc_msg<EMsg::EMSG_CLIENT_LOG_OFF>(client, hdr, payload, *errc);
}

tsci_pending_ent *tsci_cm_enc_heartbeat(tsc_cm_client *client,
                                        tsc_status *errc) {
  MessageHeader hdr;
  msg_payloads::HeartBeat payload;
  payload.set_send_reply(true);
  return enc_msg<EMsg::EMSG_CLIENT_HEARTBEAT>(client, hdr, payload, *errc);
}

tsci_pending_ent *tsci_cm_enc_reat(tsc_cm_client *client, uint64_t job_id,
                                   uint32_t app_id, const void *data,
                                   size_t data_size, tsc_status *errc) {
  MessageHeader hdr;
  hdr.set_source_job_id(job_id);
  msg_payloads::RequestEncryptedAppTicketRequest payload;
  payload.set_app_id(app_id);
  if (data && data_size) {
    payload.set_user_data(data, data_size);
  }
  return enc_msg<EMsg::EMSG_CLIENT_REQUEST_ENCRYPTED_APP_TICKET>(
      client, hdr, payload, *errc);
}

tsci_pending_ent *tsci_cm_enc_pics_at(tsc_cm_client *client, uint64_t job_id,
                                      const tsc_cm_req_pics *req,
                                      tsc_status *errc) {
  MessageHeader hdr;
  hdr.set_source_job_id(job_id);
  msg_payloads::PicsAccessTokenRequest payload;
  std::ranges::for_each(
      std::span{req->apps, req->num_apps},
      [&payload](auto id) { payload.add_app_ids(id); }, &tsc_cm_pics_ent::id);
  std::ranges::for_each(
      std::span{req->packages, req->num_packages},
      [&payload](auto id) { payload.add_package_ids(id); },
      &tsc_cm_pics_ent::id);
  return enc_msg<EMsg::EMSG_CLIENT_PICS_ACCESS_TOKEN_REQUEST>(client, hdr,
                                                              payload, *errc);
}

tsci_pending_ent *tsci_cm_enc_pics_pi(tsc_cm_client *client, uint64_t job_id,
                                      const tsc_cm_req_pics *req,
                                      tsc_status *errc) {
  MessageHeader hdr;
  hdr.set_source_job_id(job_id);
  msg_payloads::PicsProductInfoRequest payload;
  for (const auto &ent : std::span{req->apps, req->num_apps}) {
    auto &app{*payload.add_apps()};
    app.set_app_id(ent.id);
    if (ent.token) {
      app.set_access_token(ent.token);
    }
  }
  for (const auto &ent : std::span{req->packages, req->num_packages}) {
    auto &package{*payload.add_packages()};
    package.set_package_id(ent.id);
    if (ent.token) {
      package.set_access_token(ent.token);
    }
  }
  return enc_msg<EMsg::EMSG_CLIENT_PICS_PRODUCT_INFO_REQUEST>(client, hdr,
                                                              payload, *errc);
}

tsci_pending_ent *tsci_cm_enc_pics_cs(tsc_cm_client *client, uint64_t job_id,
                                      const tsc_cm_req_picsc *req,
                                      tsc_status *errc) {
  MessageHeader hdr;
  hdr.set_source_job_id(job_id);
  msg_payloads::PicsChangesSinceRequest payload;
  payload.set_since_changenumber(req->changenum);
  payload.set_send_app_info_changes(true);
  payload.set_send_package_info_changes(false);
  return enc_msg<EMsg::EMSG_CLIENT_PICS_CHANGES_SINCE_REQUEST>(client, hdr,
                                                               payload, *errc);
}

tsci_pending_ent *tsci_cm_enc_gsfsp(tsc_cm_client *client, uint64_t job_id,
                                    tsc_cell_id cell_id,
                                    const tsc_cm_sp_srv_ent *srvs,
                                    size_t num_srvs, tsc_status *errc) {
  MessageHeader hdr;
  hdr.set_source_job_id(job_id);
  hdr.set_target_job_name("ContentServerDirectory.GetServersForSteamPipe#1");
  msg_payloads::GetServersForSteamPipeRequest payload;
  if (cell_id != TSC_CELL_ID_auto) {
    payload.set_cell_id(cell_id);
  }
  if (srvs) {
    for (const auto &srv : std::span{srvs, num_srvs}) {
      std::string_view type;
      switch (srv.type) {
      case TSC_CM_SP_SRV_TYPE_cdn:
        type = "CDN";
        break;
      case TSC_CM_SP_SRV_TYPE_steam_cache:
        type = "SteamCache";
        break;
      default:
        continue;
      }
      auto &ent{*payload.add_current_connections()};
      ent.set_type(type);
      ent.set_source_id(srv.src_id);
      ent.set_hostname(srv.hostname);
    }
  }
  return enc_msg<EMsg::EMSG_SERVICE_METHOD>(client, hdr, payload, *errc);
}

tsci_pending_ent *tsci_cm_enc_gcat(tsc_cm_client *client, uint64_t job_id,
                                   uint32_t depot_id, const char *hostname,
                                   tsc_status *errc) {
  MessageHeader hdr;
  hdr.set_source_job_id(job_id);
  hdr.set_target_job_name("ContentServerDirectory.GetCDNAuthToken#1");
  msg_payloads::GetCdnAuthTokenRequest payload;
  payload.set_depot_id(depot_id);
  payload.set_hostname(hostname);
  return enc_msg<EMsg::EMSG_SERVICE_METHOD>(client, hdr, payload, *errc);
}

tsci_pending_ent *tsci_cm_enc_gddk(tsc_cm_client *client, uint64_t job_id,
                                   uint32_t app_id, uint32_t depot_id,
                                   tsc_status *errc) {
  MessageHeader hdr;
  hdr.set_source_job_id(job_id);
  msg_payloads::GetDepotDecryptionKeyRequest payload;
  payload.set_depot_id(depot_id);
  payload.set_app_id(app_id);
  return enc_msg<EMsg::EMSG_CLIENT_GET_DEPOT_DECRYPTION_KEY>(client, hdr,
                                                             payload, *errc);
}

tsci_pending_ent *tsci_cm_enc_gmrc(tsc_cm_client *client, uint64_t job_id,
                                   uint32_t app_id, uint32_t depot_id,
                                   uint64_t manifest_id, const char *branch,
                                   tsc_status *errc) {
  MessageHeader hdr;
  hdr.set_source_job_id(job_id);
  hdr.set_target_job_name("ContentServerDirectory.GetManifestRequestCode#1");
  msg_payloads::GetManifestRequestCodeRequest payload;
  payload.set_app_id(app_id);
  payload.set_depot_id(depot_id);
  payload.set_manifest_id(manifest_id);
  payload.set_app_branch(branch);
  return enc_msg<EMsg::EMSG_SERVICE_METHOD>(client, hdr, payload, *errc);
}

tsci_pending_ent *tsci_cm_enc_gdpi(tsc_cm_client *client, uint64_t job_id,
                                   uint32_t app_id, uint32_t depot_id,
                                   uint64_t src_manifest_id,
                                   uint64_t tgt_manifest_id, tsc_status *errc) {
  MessageHeader hdr;
  hdr.set_source_job_id(job_id);
  hdr.set_target_job_name("ContentServerDirectory.GetDepotPatchInfo#1");
  msg_payloads::GetDepotPatchInfoRequest payload;
  payload.set_app_id(app_id);
  payload.set_depot_id(depot_id);
  payload.set_source_manifest_id(src_manifest_id);
  payload.set_target_manifest_id(tgt_manifest_id);
  return enc_msg<EMsg::EMSG_SERVICE_METHOD>(client, hdr, payload, *errc);
}

tsci_pending_ent *tsci_cm_enc_ws_gd(tsc_cm_client *client, uint64_t job_id,
                                    const tsc_cm_req_ws *req,
                                    tsc_status *errc) {
  MessageHeader hdr;
  hdr.set_source_job_id(job_id);
  hdr.set_target_job_name("PublishedFile.GetDetails#1");
  msg_payloads::GetDetailsRequest payload;
  for (const auto &details : std::span{req->details, req->num_details}) {
    payload.add_ids(details.id);
  }
  payload.set_include_children(true);
  return enc_msg<EMsg::EMSG_SERVICE_METHOD>(client, hdr, payload, *errc);
}

tsci_pending_ent *tsci_cm_enc_ws_qf(tsc_cm_client *client, uint64_t job_id,
                                    const tsc_cm_req_ws *req,
                                    tsc_status *errc) {
  MessageHeader hdr;
  hdr.set_source_job_id(job_id);
  hdr.set_target_job_name("PublishedFile.QueryFiles#1");
  msg_payloads::QueryFilesRequest payload;
  payload.set_page(req->query.page);
  payload.set_num_per_page(req->num_details);
  payload.set_app_id(req->query.app_id);
  if (req->query.search_query) {
    payload.set_search_text(req->query.search_query);
  }
  payload.set_return_metadata(true);
  return enc_msg<EMsg::EMSG_SERVICE_METHOD>(client, hdr, payload, *errc);
}

//===--- Message payload decoding functions -------------------------------===//

tsc_status tsci_cm_dec_auth_gprpk(const void *data, size_t size,
                                  tsci_cm_res_auth_gprpk **res) {
  msg_payloads::GetPasswordRsaPublicKeyResponse payload;
  if (!payload.ParseFromArray(data, size)) {
    return TSC_STATUS_protobuf_deserialize;
  }
  if (!payload.has_modulus() || !payload.has_exponent()) {
    return TSC_STATUS_protobuf_deserialize;
  }
  const auto modulus_size{payload.modulus().length() + 1};
  const auto exponent_size{payload.exponent().length() + 1};
  const auto buf{
      malloc_typed<tsci_cm_res_auth_gprpk>(modulus_size + exponent_size)};
  if (!buf) {
    return TSC_STATUS_mem_alloc;
  }
  buf->modulus = reinterpret_cast<char *>(&buf[1]);
  buf->exponent =
      std::ranges::copy_n(payload.modulus().data(), modulus_size, buf->modulus)
          .out;
  std::ranges::copy_n(payload.exponent().data(), exponent_size, buf->exponent);
  buf->timestamp = payload.timestamp();
  *res = buf;
  return TSC_STATUS_ok;
}

tsc_status tsci_cm_dec_auth_basvc(const void *data, size_t size,
                                  tsci_cm_res_auth_basvc *res) {
  msg_payloads::BeginAuthSessionViaCredentialsResponse payload;
  if (!payload.ParseFromArray(data, size)) {
    return TSC_STATUS_protobuf_deserialize;
  }
  if (!payload.has_request_id()) {
    return TSC_STATUS_protobuf_deserialize;
  }
  res->client_id = payload.client_id();
  const auto request_id_size{payload.request_id().length() + 1};
  res->request_id = static_cast<char *>(std::malloc(request_id_size));
  if (!res->request_id) {
    return TSC_STATUS_mem_alloc;
  }
  std::ranges::copy_n(payload.request_id().data(), request_id_size,
                      res->request_id);
  res->interval = payload.interval();
  res->allowed_confirmations = TSC_CM_AUTH_CONFIRM_TYPE_none;
  for (auto type :
       payload.allowed_confirmations() |
           std::views::transform(
               &msg_payloads::AllowedConfirmation::confirmation_type)) {
    using msg_payloads::GuardType;
    switch (type) {
    case GuardType::GUARD_TYPE_EMAIL_CODE:
      res->allowed_confirmations |= TSC_CM_AUTH_CONFIRM_TYPE_email;
      break;
    case GuardType::GUARD_TYPE_DEVICE_CODE:
      res->allowed_confirmations |= TSC_CM_AUTH_CONFIRM_TYPE_guard_code;
      break;
    case GuardType::GUARD_TYPE_DEVICE_CONFIRMATION:
      res->allowed_confirmations |= TSC_CM_AUTH_CONFIRM_TYPE_device;
      break;
    default:
      break;
    }
  }
  res->steam_id = payload.steam_id();
  return TSC_STATUS_ok;
}

tsc_status tsci_cm_dec_auth_basvq(const void *data, size_t size,
                                  tsci_cm_res_auth_basvq **res) {
  msg_payloads::BeginAuthSessionViaQrResponse payload;
  if (!payload.ParseFromArray(data, size)) {
    return TSC_STATUS_protobuf_deserialize;
  }
  if (!payload.has_request_id() || !payload.has_challenge_url()) {
    return TSC_STATUS_protobuf_deserialize;
  }
  const auto request_id_size{payload.request_id().length() + 1};
  const auto challenge_url_size{payload.challenge_url().length() + 1};
  const auto buf{malloc_typed<tsci_cm_res_auth_basvq>(request_id_size +
                                                      challenge_url_size)};
  if (!buf) {
    return TSC_STATUS_mem_alloc;
  }
  buf->client_id = payload.client_id();
  buf->request_id = reinterpret_cast<char *>(&buf[1]);
  buf->challenge_url = std::ranges::copy_n(payload.request_id().data(),
                                           request_id_size, buf->request_id)
                           .out;
  std::ranges::copy_n(payload.challenge_url().data(), challenge_url_size,
                      buf->challenge_url);
  buf->interval = payload.interval();
  *res = buf;
  return TSC_STATUS_ok;
}

tsc_status tsci_cm_dec_auth_pass(const void *data, size_t size,
                                 tsci_cm_res_auth_pass **res) {
  msg_payloads::PollAuthSessionStatusResponse payload;
  if (!payload.ParseFromArray(data, size)) {
    return TSC_STATUS_protobuf_deserialize;
  }
  const auto new_challenge_url_size{
      payload.has_new_challenge_url() ? payload.new_challenge_url().length() + 1
                                      : 0};
  const auto refresh_token_size{
      payload.has_refresh_token() ? payload.refresh_token().length() + 1 : 0};
  const auto account_name_size{
      payload.has_account_name() ? payload.account_name().length() + 1 : 0};
  const auto total_size{new_challenge_url_size + refresh_token_size +
                        account_name_size};
  const auto buf{malloc_typed<tsci_cm_res_auth_pass>(total_size)};
  if (!buf) {
    return TSC_STATUS_mem_alloc;
  }
  buf->new_client_id = payload.new_client_id();
  auto cur_str{total_size ? reinterpret_cast<char *>(&buf[1]) : nullptr};
  if (new_challenge_url_size) {
    buf->new_challenge_url = cur_str;
    cur_str =
        std::ranges::copy_n(payload.new_challenge_url().data(),
                            new_challenge_url_size, buf->new_challenge_url)
            .out;
  } else {
    buf->new_challenge_url = nullptr;
  }
  if (refresh_token_size) {
    buf->token = cur_str;
    cur_str = std::ranges::copy_n(payload.refresh_token().data(),
                                  refresh_token_size, buf->token)
                  .out;
  } else {
    buf->token = nullptr;
  }
  if (account_name_size) {
    buf->account_name = cur_str;
    std::ranges::copy_n(payload.account_name().data(), account_name_size,
                        buf->account_name);
  } else {
    buf->account_name = nullptr;
  }
  *res = buf;
  return TSC_STATUS_ok;
}

tsc_status tsci_cm_dec_auth_gatfa(const void *data, size_t size,
                                  tsci_cm_res_auth_gatfa **res) {
  msg_payloads::GenerateAccessTokenForAppResponse payload;
  if (!payload.ParseFromArray(data, size)) {
    return TSC_STATUS_protobuf_deserialize;
  }
  const auto token_size{payload.has_token() ? payload.token().length() + 1 : 0};
  const auto buf{malloc_typed<tsci_cm_res_auth_gatfa>(token_size)};
  if (!buf) {
    return TSC_STATUS_mem_alloc;
  }
  if (token_size) {
    buf->token = reinterpret_cast<char *>(&buf[1]);
    std::ranges::copy_n(payload.token().data(), token_size, buf->token);
  } else {
    buf->token = nullptr;
  }
  *res = buf;
  return TSC_STATUS_ok;
}

tsc_status tsci_cm_dec_logon(const void *data, size_t size,
                             tsci_cm_res_logon *res) {
  msg_payloads::LogonResponse payload;
  if (!payload.ParseFromArray(data, size)) {
    return TSC_STATUS_protobuf_deserialize;
  }
  *res = {.result = payload.has_eresult()
                        ? static_cast<tsc_cm_eresult>(payload.eresult())
                        : TSC_CM_ERESULT_invalid,
          .heartbeat_interval =
              payload.has_heartbeat_seconds() ? payload.heartbeat_seconds() : 0,
          .cell_id = static_cast<tsc_cell_id>(payload.cell_id())};
  return TSC_STATUS_ok;
}

tsc_status tsci_cm_dec_reat(const void *data, size_t size,
                            tsci_cm_res_reat **res) {
  msg_payloads::RequestEncryptedAppTicketResponse payload;
  if (!payload.ParseFromArray(data, size)) {
    return TSC_STATUS_protobuf_deserialize;
  }
  const auto ticket_size{payload.has_ticket() ? payload.ticket().ByteSizeLong()
                                              : 0};
  const auto buf{malloc_typed<tsci_cm_res_reat>(ticket_size)};
  if (!buf) {
    return TSC_STATUS_mem_alloc;
  }
  buf->result = static_cast<tsc_cm_eresult>(payload.eresult());
  if (ticket_size) {
    if (!payload.ticket().SerializeToArray(buf->ticket, ticket_size)) {
      std::free(buf);
      return TSC_STATUS_protobuf_serialize;
    }
    buf->ticket_size = ticket_size;
  } else {
    buf->ticket = nullptr;
    buf->ticket_size = 0;
  }
  *res = buf;
  return TSC_STATUS_ok;
}

tsc_status tsci_cm_dec_ll(const void *data, size_t size, tsci_cm_res_ll **res) {
  msg_payloads::LicenseList payload;
  if (!payload.ParseFromArray(data, size)) {
    return TSC_STATUS_protobuf_deserialize;
  }
  auto num_licenses{static_cast<std::size_t>(payload.licenses_size())};
  if (payload.has_eresult() && payload.eresult() != TSC_CM_ERESULT_ok) {
    num_licenses = 0;
  }
  const auto buf{
      malloc_typed<tsci_cm_res_ll>(num_licenses * sizeof(tsc_cm_license_ent))};
  if (!buf) {
    return TSC_STATUS_mem_alloc;
  }
  *buf = {.entries = num_licenses
                         ? reinterpret_cast<tsc_cm_license_ent *>(&buf[1])
                         : nullptr,
          .num_entries = num_licenses};
  if (num_licenses) {
    const std::span span{buf->entries, buf->num_entries};
    std::ranges::transform(
        payload.licenses(), span.begin(), [](const auto &lic) {
          return tsc_cm_license_ent{.id = lic.package_id(),
                                    .token = lic.access_token()};
        });
    std::ranges::sort(span, {}, &tsc_cm_license_ent::id);
  }
  *res = buf;
  return TSC_STATUS_ok;
}

void tsci_cm_dec_pics_at(const void *data, size_t size, tsc_cm_req_pics *req) {
  msg_payloads::PicsAccessTokenResponse payload;
  if (!payload.ParseFromArray(data, size)) {
    req->base.result = mkres(TSC_STATUS_protobuf_deserialize);
    return;
  }
  const std::span apps{req->apps, req->num_apps};
  for (const auto &app : payload.app_tokens()) {
    const auto ent{std::ranges::find(apps, app.app_id(), &tsc_cm_pics_ent::id)};
    if (ent != apps.end()) {
      ent->token = app.access_token();
      ent->result = mkres();
    }
  }
  for (auto app_id : payload.denied_apps()) {
    const auto ent{std::ranges::find(apps, app_id, &tsc_cm_pics_ent::id)};
    if (ent != apps.end()) {
      ent->result = mkres(TSC_STATUS_cm_access_token_denied);
    }
  }
  const std::span packages{req->packages, req->num_packages};
  for (const auto &package : payload.package_tokens()) {
    const auto ent{std::ranges::find(packages, package.package_id(),
                                     &tsc_cm_pics_ent::id)};
    if (ent != packages.end()) {
      ent->token = package.access_token();
      ent->result = mkres();
    }
  }
  for (auto package_id : payload.denied_packages()) {
    const auto ent{
        std::ranges::find(packages, package_id, &tsc_cm_pics_ent::id)};
    if (ent != packages.end()) {
      ent->result = mkres(TSC_STATUS_cm_access_token_denied);
    }
  }
  req->base.result = mkres();
}

tsc_status tsci_cm_dec_pics_pi(const void *data, size_t size,
                               tsc_cm_req_pics *req,
                               tsci_cm_res_pics_pi **res) {
  msg_payloads::PicsProductInfoResponse payload;
  if (!payload.ParseFromArray(data, size)) {
    return TSC_STATUS_protobuf_deserialize;
  }
  const bool has_http{payload.has_http_min_size() && payload.has_http_host()};
  const auto http_min_size{has_http ? payload.http_min_size() : 0};
  std::size_t num_http{};
  const std::span apps{req->apps, req->num_apps};
  for (auto &app : apps) {
    app.data = nullptr;
    app.size = 0;
  }
  for (const auto &app : payload.apps()) {
    const auto ent{std::ranges::find(apps, app.app_id(), &tsc_cm_pics_ent::id)};
    if (ent == apps.end()) {
      continue;
    }
    if (app.missing_token()) {
      ent->result = mkres(TSC_STATUS_cm_missing_token);
      continue;
    }
    if (has_http && app.size() >= http_min_size) {
      ++num_http;
      continue;
    }
    const auto &buffer{app.buffer()};
    const auto size{std::min<std::size_t>(buffer.size(), app.size())};
    ent->data = std::malloc(size);
    if (!ent->data) {
      ent->result = mkres(TSC_STATUS_mem_alloc);
      continue;
    }
    ent->size = size;
    std::memcpy(ent->data, buffer.data(), size);
    ent->result = mkres();
  }
  for (auto app_id : payload.unknown_app_ids()) {
    const auto ent{std::ranges::find(apps, app_id, &tsc_cm_pics_ent::id)};
    if (ent != apps.end()) {
      ent->result = mkres(TSC_STATUS_cm_unknown_product);
    }
  }
  const std::span packages{req->packages, req->num_packages};
  for (auto &package : packages) {
    package.data = nullptr;
    package.size = 0;
  }
  for (const auto &package : payload.packages()) {
    const auto ent{std::ranges::find(packages, package.package_id(),
                                     &tsc_cm_pics_ent::id)};
    if (ent == packages.end()) {
      continue;
    }
    if (package.missing_token()) {
      ent->result = mkres(TSC_STATUS_cm_missing_token);
      continue;
    }
    if (has_http && package.size() >= http_min_size) {
      ++num_http;
      continue;
    }
    const auto &buffer{package.buffer()};
    const auto size{std::min<std::size_t>(buffer.size(), package.size())};
    ent->data = std::malloc(size);
    if (!ent->data) {
      ent->result = mkres(TSC_STATUS_mem_alloc);
      continue;
    }
    ent->size = size;
    std::memcpy(ent->data, buffer.data(), size);
    ent->result = mkres();
  }
  for (auto package_id : payload.unknown_package_ids()) {
    const auto ent{
        std::ranges::find(packages, package_id, &tsc_cm_pics_ent::id)};
    if (ent != packages.end()) {
      ent->result = mkres(TSC_STATUS_cm_unknown_product);
    }
  }
  const auto http_host_size{num_http ? payload.http_host().length() + 1 : 0};
  const auto buf{malloc_typed<tsci_cm_res_pics_pi>(
      num_http * sizeof(tsci_cm_res_pics_pi_http_ent) + http_host_size)};
  if (!buf) {
    for (auto &app : apps) {
      if (app.data) {
        std::free(app.data);
        app.data = nullptr;
      }
    }
    for (auto &package : packages) {
      if (package.data) {
        std::free(package.data);
        package.data = nullptr;
      }
    }
    return TSC_STATUS_mem_alloc;
  }
  if (num_http) {
    buf->entries = reinterpret_cast<tsci_cm_res_pics_pi_http_ent *>(&buf[1]);
    buf->num_entries = num_http;
    buf->http_host = reinterpret_cast<char *>(&buf->entries[num_http]);
    std::ranges::copy_n(payload.http_host().data(), http_host_size,
                        buf->http_host);
  } else {
    buf->entries = nullptr;
    buf->num_entries = 0;
    buf->http_host = nullptr;
  }
  buf->response_pending = payload.response_pending();
  if (num_http) {
    auto cur_http_ent{buf->entries};
    for (const auto &app : payload.apps()) {
      if (app.missing_token() || app.size() < http_min_size) {
        continue;
      }
      const auto ent{
          std::ranges::find(apps, app.app_id(), &tsc_cm_pics_ent::id)};
      if (ent == apps.end()) {
        continue;
      }
      ent->size = app.size();
      if (app.sha().size() == 20) {
        cur_http_ent->entry = std::to_address(ent);
        std::ranges::copy(app.sha(), cur_http_ent->sha);
        ++cur_http_ent;
      } else {
        ent->result = mkres(TSC_STATUS_invalid_data);
      }
    }
    for (const auto &package : payload.packages()) {
      if (package.missing_token() || package.size() < http_min_size) {
        continue;
      }
      const auto ent{std::ranges::find(packages, package.package_id(),
                                       &tsc_cm_pics_ent::id)};
      if (ent == packages.end()) {
        continue;
      }
      ent->size = package.size();
      if (package.sha().size() == 20) {
        cur_http_ent->entry = std::to_address(ent);
        std::ranges::copy(package.sha(), cur_http_ent->sha);
        ++cur_http_ent;
      } else {
        ent->result = mkres(TSC_STATUS_invalid_data);
      }
    }
  }
  *res = buf;
  return TSC_STATUS_ok;
}

tsc_status tsci_cm_dec_pics_cs(const void *data, size_t size,
                               tsci_cm_res_pics_cs **res) {
  msg_payloads::PicsChangesSinceResponse payload;
  if (!payload.ParseFromArray(data, size)) {
    return TSC_STATUS_protobuf_deserialize;
  }
  if (payload.full_upd()) {
    payload.set_full_app_upd(true);
    payload.set_full_package_upd(true);
  }
  if (payload.full_app_upd()) {
    payload.clear_app_changes();
  }
  if (payload.full_package_upd()) {
    payload.clear_package_changes();
  }
  const auto buf{malloc_typed<tsci_cm_res_pics_cs>(
      (payload.app_changes_size() + payload.package_changes_size()) *
      sizeof(tsc_cm_picsc_ent))};
  if (!buf) {
    return TSC_STATUS_mem_alloc;
  }
  if (payload.app_changes_size()) {
    buf->apps = reinterpret_cast<tsc_cm_picsc_ent *>(&buf[1]);
    buf->num_apps = payload.app_changes_size();
    const std::span span{buf->apps, buf->num_apps};
    std::ranges::transform(
        payload.app_changes(), span.begin(), [](const auto &change) {
          return tsc_cm_picsc_ent{.id = change.app_id(),
                                  .needs_token = change.needs_token()};
        });
  } else {
    buf->apps = nullptr;
    buf->num_apps = payload.full_app_upd() ? TSC_CM_PICSC_FULL_UPD : 0;
  }
  if (payload.package_changes_size()) {
    buf->packages = payload.app_changes_size()
                        ? &buf->apps[buf->num_apps]
                        : reinterpret_cast<tsc_cm_picsc_ent *>(&buf[1]);
    buf->num_packages = payload.package_changes_size();
    const std::span span{buf->packages, buf->num_packages};
    std::ranges::transform(
        payload.package_changes(), span.begin(), [](const auto &change) {
          return tsc_cm_picsc_ent{.id = change.package_id(),
                                  .needs_token = change.needs_token()};
        });
  } else {
    buf->packages = nullptr;
    buf->num_packages = payload.full_package_upd() ? TSC_CM_PICSC_FULL_UPD : 0;
  }
  buf->changenum = payload.current_changenumber();
  *res = buf;
  return TSC_STATUS_ok;
}

tsc_status tsci_cm_dec_gsfsp(const void *data, size_t size,
                             tsci_cm_res_gsfsp **res) {
  msg_payloads::GetServersForSteamPipeResponse payload;
  if (!payload.ParseFromArray(data, size)) {
    return TSC_STATUS_protobuf_deserialize;
  }
  if (payload.no_change()) {
    *res = nullptr;
    return TSC_STATUS_ok;
  }
  std::size_t num_srvs{};
  std::size_t extra_size{};
  for (const auto &srv : payload.servers()) {
    if (srv.use_as_proxy() || srv.allowed_app_ids_size()) {
      continue;
    }
    ++num_srvs;
    extra_size += sizeof(tsc_cm_sp_srv_ent) + srv.vhost().length() + 1;
  }
  if (!num_srvs) {
    return TSC_STATUS_cm_sp_servers_empty;
  }
  const auto buf{malloc_typed<tsci_cm_res_gsfsp>(extra_size)};
  if (!buf) {
    return TSC_STATUS_mem_alloc;
  }
  *buf = {.entries = reinterpret_cast<tsc_cm_sp_srv_ent *>(&buf[1]),
          .num_entries = num_srvs};
  auto cur_ent{buf->entries};
  for (auto cur_str{reinterpret_cast<char *>(&buf->entries[buf->num_entries])};
       const auto &srv : payload.servers()) {
    if (srv.use_as_proxy() || srv.allowed_app_ids_size()) {
      continue;
    }
    auto type{TSC_CM_SP_SRV_TYPE_other};
    if (srv.type() == "CDN") {
      type = TSC_CM_SP_SRV_TYPE_cdn;
    } else if (srv.type() == "SteamCache") {
      type = TSC_CM_SP_SRV_TYPE_steam_cache;
    }
    *cur_ent++ = {.type = type,
                  .src_id = srv.source_id(),
                  .hostname = cur_str,
                  .wtd_load = srv.weighted_load(),
                  .priority_class = srv.priority_class(),
                  .https_mandatory = srv.https_support() == "mandatory"};
    cur_str = std::ranges::copy_n(srv.vhost().data(), srv.vhost().length() + 1,
                                  cur_str)
                  .out;
  }
  *res = buf;
  return TSC_STATUS_ok;
}

tsc_status tsci_cm_dec_gcat(const void *data, size_t size,
                            tsci_cm_res_gcat **res) {
  msg_payloads::GetCdnAuthTokenResponse payload;
  if (!payload.ParseFromArray(data, size)) {
    return TSC_STATUS_protobuf_deserialize;
  }
  const auto token_size{payload.has_token() ? payload.token().length() + 1 : 0};
  const auto buf{malloc_typed<tsci_cm_res_gcat>(token_size)};
  if (!buf) {
    return TSC_STATUS_mem_alloc;
  }
  if (token_size) {
    buf->token = reinterpret_cast<char *>(&buf[1]);
    std::ranges::copy_n(payload.token().data(), token_size, buf->token);
    buf->expires = payload.expiration_time();
  } else {
    buf->token = nullptr;
    buf->expires = 0;
  }
  *res = buf;
  return TSC_STATUS_ok;
}

tsc_status tsci_cm_dec_gddk(const void *data, size_t size,
                            tsci_cm_res_gddk *res) {
  msg_payloads::GetDepotDecryptionKeyResponse payload;
  if (!payload.ParseFromArray(data, size)) {
    return TSC_STATUS_protobuf_deserialize;
  }
  res->result = static_cast<tsc_cm_eresult>(payload.eresult());
  if (res->result != TSC_CM_ERESULT_ok) {
    return TSC_STATUS_ok;
  }
  if (payload.decryption_key().size() != sizeof res->key.data) {
    return TSC_STATUS_invalid_data;
  }
  std::memcpy(res->key.data, payload.decryption_key().data(),
              sizeof res->key.data);
  return TSC_STATUS_ok;
}

tsc_status tsci_cm_dec_gmrc(const void *data, size_t size,
                            tsci_cm_res_gmrc *res) {
  msg_payloads::GetManifestRequestCodeResponse payload;
  if (!payload.ParseFromArray(data, size)) {
    return TSC_STATUS_protobuf_deserialize;
  }
  res->request_code = payload.manifest_request_code();
  return TSC_STATUS_ok;
}

tsc_status tsci_cm_dec_gdpi(const void *data, size_t size,
                            tsci_cm_res_gdpi *res) {
  msg_payloads::GetDepotPatchInfoResponse payload;
  if (!payload.ParseFromArray(data, size)) {
    return TSC_STATUS_protobuf_deserialize;
  }
  res->size = payload.is_available() ? payload.size() : 0;
  return TSC_STATUS_ok;
}

tsc_status tsci_cm_dec_ws_gd(const void *data, size_t size, tsc_cm_req_ws *req,
                             tsci_cm_res_ws **res) {
  msg_payloads::GetDetailsResponse payload;
  if (!payload.ParseFromArray(data, size)) {
    return TSC_STATUS_protobuf_deserialize;
  }
  std::size_t strings_size{};
  std::size_t num_children{};
  for (const auto &details : payload.details()) {
    if (details.has_preview_url()) {
      strings_size += details.preview_url().length() + 1;
    }
    if (details.has_title()) {
      strings_size += details.title().length() + 1;
    }
    num_children += details.children_size();
  }
  const auto buf{malloc_typed<tsci_cm_res_ws>(
      strings_size + num_children * sizeof(std::uint64_t))};
  if (!buf) {
    return TSC_STATUS_mem_alloc;
  }
  buf->strings = strings_size ? reinterpret_cast<char *>(&buf[1]) : nullptr;
  buf->children =
      num_children
          ? strings_size
                ? reinterpret_cast<uint64_t *>(buf->strings[strings_size])
                : reinterpret_cast<uint64_t *>(&buf[1])
          : nullptr;
  auto cur_str{buf->strings};
  auto cur_child{buf->children};
  const std::span span{req->details, req->num_details};
  for (const auto &details : payload.details()) {
    const auto ent{
        std::ranges::find(span, details.id(), &tsc_cm_ws_item_details::id)};
    if (ent == span.end()) {
      continue;
    }
    if (const auto eresult{static_cast<tsc_cm_eresult>(details.eresult())};
        eresult != TSC_CM_ERESULT_ok) {
      ent->result = {.cm = {.type = TSC_RES_TYPE_cm, .eresult = eresult},
                     .inner{}};
      continue;
    }
    ent->app_id = details.app_id();
    ent->manifest_id = details.hcontent_file();
    ent->last_updated = details.last_updated();
    if (details.has_title()) {
      ent->name = cur_str;
      cur_str = std::ranges::copy_n(details.title().data(),
                                    details.title().length() + 1, cur_str)
                    .out;
    } else {
      ent->name = nullptr;
    }
    if (details.has_preview_url()) {
      ent->preview_url = cur_str;
      cur_str = std::ranges::copy_n(details.preview_url().data(),
                                    details.preview_url().length() + 1, cur_str)
                    .out;
    } else {
      ent->preview_url = nullptr;
    }
    if (details.children_size()) {
      ent->children = cur_child;
      ent->num_children = details.children_size();
      cur_child = std::ranges::copy(
                      details.children() |
                          std::views::transform(
                              &msg_payloads::PublishedFileDetails::Child::id),
                      cur_child)
                      .out;
    } else {
      ent->children = nullptr;
      ent->num_children = 0;
    }
    ent->result = mkres();
  }
  *res = buf;
  return TSC_STATUS_ok;
}

tsc_status tsci_cm_dec_ws_qf(const void *data, size_t size, tsc_cm_req_ws *req,
                             tsci_cm_res_ws **res) {
  msg_payloads::QueryFilesResponse payload;
  if (!payload.ParseFromArray(data, size)) {
    return TSC_STATUS_protobuf_deserialize;
  }
  req->query.details_written =
      std::min<std::size_t>(payload.details_size(), req->num_details);
  req->query.total_items = payload.total();
  const auto payload_details{
      std::ranges::subrange{payload.details(), req->query.details_written}};
  std::size_t strings_size{};
  for (const auto &details : payload_details) {
    if (details.has_preview_url()) {
      strings_size += details.preview_url().length() + 1;
    }
    if (details.has_title()) {
      strings_size += details.title().length() + 1;
    }
  }
  const auto buf{malloc_typed<tsci_cm_res_ws>(strings_size)};
  if (!buf) {
    return TSC_STATUS_mem_alloc;
  }
  *buf = {.strings = strings_size ? reinterpret_cast<char *>(&buf[1]) : nullptr,
          .children{}};
  auto cur_str{buf->strings};
  for (auto &&[details, ent] : std::views::zip(
           payload_details, std::span{req->details, req->num_details})) {
    if (const auto eresult{static_cast<tsc_cm_eresult>(details.eresult())};
        eresult != TSC_CM_ERESULT_ok) {
      ent.result = {.cm = {.type = TSC_RES_TYPE_cm, .eresult = eresult},
                    .inner{}};
      continue;
    }
    ent.id = details.id();
    ent.app_id = details.app_id();
    ent.manifest_id = details.hcontent_file();
    ent.last_updated = details.last_updated();
    if (details.has_title()) {
      ent.name = cur_str;
      cur_str = std::ranges::copy_n(details.title().data(),
                                    details.title().length() + 1, cur_str)
                    .out;
    } else {
      ent.name = nullptr;
    }
    if (details.has_preview_url()) {
      ent.preview_url = cur_str;
      cur_str = std::ranges::copy_n(details.preview_url().data(),
                                    details.preview_url().length() + 1, cur_str)
                    .out;
    } else {
      ent.preview_url = nullptr;
    }
    ent.children = nullptr;
    ent.num_children = 0;
    ent.result = mkres();
  }
  *res = buf;
  return TSC_STATUS_ok;
}

//===--- CM client internal API function ----------------------------------===//

void tsci_cm_msg_received(tsc_cm_client *client, const void *data,
                          size_t size) {
  msg_hdr hdr;
  if (size < sizeof hdr) {
    return;
  }
  std::memcpy(&hdr, data, sizeof hdr);
  if (!hdr.is_proto() || size < (sizeof hdr + hdr.header_size)) {
    return;
  }
  auto data_ptr{static_cast<const unsigned char *>(data) + sizeof hdr};
  MessageHeader header;
  if (!header.ParseFromArray(data_ptr, hdr.header_size)) {
    return;
  }
  data_ptr += hdr.header_size;
  const auto payload_size{size - sizeof hdr - hdr.header_size};
  switch (hdr.emsg()) {
  case EMsg::EMSG_MULTI: {
    msg_payloads::Multi payload;
    if (!payload.ParseFromArray(data_ptr, payload_size)) {
      return;
    }
    std::unique_ptr<unsigned char[]> msg_buf;
    std::span<const unsigned char> msg_data;
    if (payload.uncompressed_size()) {
      // Inner message buffer is GZip-compressed, inflate it
      msg_buf = std::make_unique_for_overwrite<unsigned char[]>(
          payload.uncompressed_size());
      msg_data = {msg_buf.get(), payload.uncompressed_size()};
      auto &zstream{client->zstream};
      zstream.next_in = reinterpret_cast<decltype(zstream.next_in)>(
          payload.inner_messages().data());
      zstream.avail_in = payload.inner_messages().size();
      zstream.total_in = 0;
      zstream.next_out = msg_buf.get();
      zstream.avail_out = msg_data.size();
      zstream.total_out = 0;
      auto res{tsci_z_inflate(&zstream, Z_FINISH)};
      if (const auto reset_res{tsci_z_inflateReset2(&zstream, 16)};
          res == Z_STREAM_END) {
        res = reset_res;
      }
      if (res != Z_OK) {
        // Abort processing if inflate fails, to avoid further corruption
        return;
      }
    } else {
      // Inner message buffer can be used as-is
      msg_data = {reinterpret_cast<const unsigned char *>(
                      payload.inner_messages().data()),
                  payload.inner_messages().size()};
    }
    // Process inner messages one by one
    for (auto i{msg_data.begin()}; i < msg_data.end();) {
      std::uint32_t msg_size;
      if (std::ranges::distance(i, msg_data.end()) <
          static_cast<std::ptrdiff_t>(sizeof msg_size)) {
        break;
      }
      std::memcpy(&msg_size, std::to_address(i), sizeof msg_size);
      i += sizeof msg_size;
      if (std::ranges::distance(i, msg_data.end()) <
          static_cast<std::ptrdiff_t>(msg_size)) {
        break;
      }
      tsci_cm_msg_received(client, std::to_address(i), msg_size);
      i += msg_size;
    }
    break;
  } // case EMsg::EMSG_MULTI
  case EMsg::EMSG_CLIENT_LOG_ON_RESPONSE: {
    const auto res_hdr{make_res_hdr(header)};
    tsci_cm_logged_on(client, &res_hdr, data_ptr, payload_size);
    break;
  }
  case EMsg::EMSG_CLIENT_LICENSE_LIST:
    tsci_cm_licenses_received(client, data_ptr, payload_size);
    break;
  case EMsg::EMSG_CLIENT_SERVER_UNAVAILABLE:
    client->disconn_reason = mkres(TSC_STATUS_cm_server_unavailable);
    tsc_cm_disconnect(client);
    break;
  default: {
    if (!header.has_target_job_id()) {
      break;
    }
    const auto res_hdr{make_res_hdr(header)};
    tsci_cm_process_job(client, &res_hdr, data_ptr, payload_size);
  }
  } // switch (hdr.emsg())
}

} // extern "C"
