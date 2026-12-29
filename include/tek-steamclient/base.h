//===-- base.h - basic TEK Steam Client library declarations --------------===//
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
/// Declarations of TEK Steam Client's basic macros, types and library context
///    functions.
///
//===----------------------------------------------------------------------===//
#pragma once

#include <stdint.h>

//===-- Compiler macros ---------------------------------------------------===//

#ifdef __clang__

#if __clang_major__ >= 21
#define TSC_MALLOC_ATTR(destructor) [[gnu::malloc(destructor)]]
#else // __clang_major__ >= 21
#define TSC_MALLOC_ATTR(destructor)
#endif // __clang_major__ >= 21 else

#else // def __clang__

#define TSC_MALLOC_ATTR(destructor) [[gnu::malloc(destructor)]]

// Clang nullability attributes are replaced with mock macros for other
//    compilers.

#ifndef _Nullable
#define _Nullable
#endif // ndef _Nullable
#ifndef _Nonnull
#define _Nonnull
#endif // ndef _Nonnull
#ifndef _Null_unspecified
#define _Null_unspecified
#endif // ndef _Null_unspecified

#endif // def __clang__ else

// Public API attribute.
#if defined(_WIN32) && !defined(TSC_STATIC)

// Use DLL exports/imports.
#ifdef TSC_EXPORT
#define TSC_API dllexport
#else // def TSC_EXPORT
#define TSC_API dllimport
#endif // def TSC_EXPORT else

#else // defined(_WIN32) && !defined(TSC_STATIC)
#define TSC_API visibility("default")
#endif // defined(_WIN32) && !defined(TSC_STATIC) else

//===-- Types -------------------------------------------------------------===//

/// Steam regional cell IDs. Names are derived by the following logic:
///    Cities: IATA code for city's metropolitan area, if available, or primary
///      airport, since Steam uses them for naming their server domains.
///    Countries: the above logic for country's capital
///    Wider geographical regions: ISO 3166 code of region's "primary"(?)
///      country datamined from old versions of Steam client.
enum tsc_cell_id : uint32_t {
  /// The server will determine current cell automatically based on client's IP
  ///    address.
  TSC_CELL_ID_auto = 0,
  /// US - Chicago.
  TSC_CELL_ID_chi = 1,
  /// US - New York.
  TSC_CELL_ID_nyc = 2,
  /// UK - London.
  TSC_CELL_ID_lon = 4,
  /// Germany - Frankfurt.
  TSC_CELL_ID_fra = 5,
  /// Russia - Moscow.
  TSC_CELL_ID_mow = 7,
  /// South Korea - Seoul.
  TSC_CELL_ID_sel = 8,
  /// Taiwan (Taipei).
  TSC_CELL_ID_tpe = 9,
  /// US - San Jose.
  TSC_CELL_ID_sjc = 10,
  /// US - Phoenix.
  TSC_CELL_ID_phx = 11,
  /// US - Miami.
  TSC_CELL_ID_mia = 12,
  /// France - Paris.
  TSC_CELL_ID_par = 14,
  /// Netherlands (Amsterdam).
  TSC_CELL_ID_ams = 15,
  /// Romania (Bucharest).
  TSC_CELL_ID_buh = 16,
  /// Canada - Toronto.
  TSC_CELL_ID_yto = 20,
  /// New Zealand (Wellington).
  TSC_CELL_ID_wlg = 22,
  /// Brazil - São Paulo.
  TSC_CELL_ID_sao = 25,
  /// South Africa - Johannesburg.
  TSC_CELL_ID_jnb = 26,
  /// Iceland, Greenland, and Faroe Islands (Iceland).
  TSC_CELL_ID_is = 29,
  /// Israel (Tel Aviv).
  TSC_CELL_ID_tlv = 30,
  /// US - Seattle.
  TSC_CELL_ID_sea = 31,
  /// Japan - Tokyo.
  TSC_CELL_ID_tyo = 32,
  /// China - Hong Kong.
  TSC_CELL_ID_hkg = 33,
  /// Thailand (Bangkok).
  TSC_CELL_ID_bkk = 34,
  /// Singapore.
  TSC_CELL_ID_sin = 35,
  /// India - Mumbai.
  TSC_CELL_ID_bom = 36,
  /// Italy - Rome.
  TSC_CELL_ID_rom = 37,
  /// Poland - Warsaw.
  TSC_CELL_ID_waw = 38,
  /// Russia - Yekaterinburg.
  TSC_CELL_ID_svx = 39,
  /// Spain - Madrid.
  TSC_CELL_ID_mad = 40,
  /// Denmark (Copenhagen).
  TSC_CELL_ID_cph = 41,
  /// Czech Republic (Prague).
  TSC_CELL_ID_prg = 42,
  /// Greece (Athens).
  TSC_CELL_ID_ath = 43,
  /// Indonesia - Jakarta.
  TSC_CELL_ID_jkt = 44,
  /// Philippines - Manila.
  TSC_CELL_ID_mnl = 45,
  /// China - Beijing.
  TSC_CELL_ID_bjs = 46,
  /// China - Shanghai.
  TSC_CELL_ID_sha = 47,
  /// China - Chengdu.
  TSC_CELL_ID_ctu = 48,
  /// US - Denver.
  TSC_CELL_ID_den = 49,
  /// US - Atlanta.
  TSC_CELL_ID_atl = 50,
  /// Australia - Brisbane.
  TSC_CELL_ID_bne = 51,
  /// Australia - Sydney.
  TSC_CELL_ID_syd = 52,
  /// Australia - Melbourne.
  TSC_CELL_ID_mel = 53,
  /// Australia - Adelaide.
  TSC_CELL_ID_adl = 54,
  /// Australia - Perth.
  TSC_CELL_ID_per = 55,
  /// Russia - Novosibirsk.
  TSC_CELL_ID_ovb = 62,
  /// US - Washington, DC.
  TSC_CELL_ID_was = 63,
  /// US - Los Angeles.
  TSC_CELL_ID_lax = 64,
  /// US - Dallas.
  TSC_CELL_ID_dfw = 65,
  /// Sweden - Stockholm.
  TSC_CELL_ID_sto = 66,
  /// Norway - Oslo.
  TSC_CELL_ID_osl = 67,
  /// Finland - Helsinki.
  TSC_CELL_ID_hel = 68,
  /// Ireland (Dublin).
  TSC_CELL_ID_dub = 69,
  /// Cambodia (Phnom Penh).
  TSC_CELL_ID_kti = 70,
  /// Vietnam (Hanoi).
  TSC_CELL_ID_han = 71,
  /// Malaysia - Kuala Lumpur.
  TSC_CELL_ID_kul = 72,
  /// Ukraine - Kyiv.
  TSC_CELL_ID_iev = 73,
  /// US - San Diego.
  TSC_CELL_ID_san = 74,
  /// US - Sacramento.
  TSC_CELL_ID_smf = 75,
  /// US - Minneapolis.
  TSC_CELL_ID_msp = 76,
  /// US - St. Louis.
  TSC_CELL_ID_stl = 77,
  /// US - Houston.
  TSC_CELL_ID_iah = 78,
  /// US - Detroit.
  TSC_CELL_ID_dtt = 79,
  /// US - Pittsburgh.
  TSC_CELL_ID_pit = 80,
  /// Canada - Montreal.
  TSC_CELL_ID_ymq = 81,
  /// US - Boston.
  TSC_CELL_ID_bos = 82,
  /// US - Philadelphia.
  TSC_CELL_ID_phl = 83,
  /// US - Charlotte.
  TSC_CELL_ID_clt = 84,
  /// UK - Manchester.
  TSC_CELL_ID_man = 85,
  /// Belgium (Brussels).
  TSC_CELL_ID_bru = 86,
  /// Germany - Düsseldorf.
  TSC_CELL_ID_dus = 87,
  /// Switzerland (Bern).
  TSC_CELL_ID_brn = 88,
  /// Germany - Hamburg.
  TSC_CELL_ID_ham = 89,
  /// Germany - Berlin.
  TSC_CELL_ID_ber = 90,
  /// Germany - Munich.
  TSC_CELL_ID_muc = 91,
  /// Austria (Vienna).
  TSC_CELL_ID_vie = 92,
  /// Hungary (Budapest).
  TSC_CELL_ID_bud = 93,
  /// Canada - Vancouver.
  TSC_CELL_ID_yvr = 94,
  /// US - Columbus.
  TSC_CELL_ID_cmh = 95,
  /// France - Marseille.
  TSC_CELL_ID_mrs = 96,
  /// South Africa - Cape Town.
  TSC_CELL_ID_cpt = 97,
  /// Mexico - Mexico City.
  TSC_CELL_ID_mex = 115,
  /// Argentina - Buenos Aires.
  TSC_CELL_ID_bue = 116,
  /// Chile - Santiago.
  TSC_CELL_ID_scl = 117,
  /// Peru - Lima.
  TSC_CELL_ID_lim = 118,
  /// Colombia - Bogota.
  TSC_CELL_ID_bog = 119,
  /// Turkey - Istanbul.
  TSC_CELL_ID_ist = 124,
  /// Egypt - Cairo.
  TSC_CELL_ID_cai = 125,
  /// Saudi Arabia - Riyadh.
  TSC_CELL_ID_ruh = 126,
  /// United Arab Emirates (Abu Dhabi).
  TSC_CELL_ID_auh = 127,
  /// Pakistan - Karachi.
  TSC_CELL_ID_khi = 128,
  /// Luxembourg.
  TSC_CELL_ID_lux = 129,
  /// Africa - West (Nigeria).
  TSC_CELL_ID_ng = 130,
  /// Africa - East (Kenya).
  TSC_CELL_ID_ke = 131,
  /// Africa - Northwest (Morocco).
  TSC_CELL_ID_ma = 132,
  /// Canada - Edmonton.
  TSC_CELL_ID_yea = 133,
  /// Canada - Calgary.
  TSC_CELL_ID_yyc = 134,
  /// Canada - Winnipeg.
  TSC_CELL_ID_ywg = 135,
  /// Canada - Ottawa.
  TSC_CELL_ID_yow = 136,
  /// Central America (Panama).
  TSC_CELL_ID_pa = 139,
  /// Caribbean (Puerto Rico).
  TSC_CELL_ID_pr = 140,
  /// India - Chennai.
  TSC_CELL_ID_maa = 141,
  /// India - Delhi.
  TSC_CELL_ID_del = 142,
  /// India - Bengaluru.
  TSC_CELL_ID_blr = 143,
  /// India - Hyderabad.
  TSC_CELL_ID_hyd = 144,
  /// India - Kolkata.
  TSC_CELL_ID_ccu = 145,
  /// US - Honolulu.
  TSC_CELL_ID_hnl = 146,
  /// US - Anchorage.
  TSC_CELL_ID_anc = 147,
  /// China - Guangzhou.
  TSC_CELL_ID_can = 148,
  /// Russia - Saint Petersburg.
  TSC_CELL_ID_led = 149,
  /// Russia - Rostov-on-Don/Rostov-na-Donu.
  TSC_CELL_ID_rov = 150,
  /// Russia - Kazan.
  TSC_CELL_ID_kzn = 151,
  /// Russia - Vladivostok.
  TSC_CELL_ID_vvo = 152,
  /// Brazil - Recife.
  TSC_CELL_ID_rec = 153,
  /// Brazil - Brasilia.
  TSC_CELL_ID_bsb = 154,
  /// Brazil - Rio de Janeiro.
  TSC_CELL_ID_rio = 155,
  /// Brazil - Porto Alegre.
  TSC_CELL_ID_poa = 156,
  /// Russia - Irkutsk.
  TSC_CELL_ID_ikt = 157,
  /// Kazakhstan - Astana.
  TSC_CELL_ID_nqz = 158,
  /// China - Wuhan.
  TSC_CELL_ID_wuh = 159,
  /// China - Xi'an.
  TSC_CELL_ID_xiy = 160,
  /// Mongolia (Ulaanbaatar).
  TSC_CELL_ID_ubn = 161,
  /// Venezuela (Caracas).
  TSC_CELL_ID_ccs = 162,
  /// Ecuador (Quito).
  TSC_CELL_ID_uio = 163,
  /// Bolivia (Sucre).
  TSC_CELL_ID_sre = 164,
  /// Belarus (Minsk).
  TSC_CELL_ID_msq = 165,
  /// China - Harbin.
  TSC_CELL_ID_hrb = 166,
  /// China - Kunming.
  TSC_CELL_ID_kmg = 167,
  /// China - Qingdao.
  TSC_CELL_ID_tao = 168,
  /// China - Urumqi.
  TSC_CELL_ID_urc = 169,
  /// China - Zhengzhou.
  TSC_CELL_ID_cgo = 170,
  /// China - Changsha.
  TSC_CELL_ID_csx = 171,
  /// Caucasus (Armenia).
  TSC_CELL_ID_am = 172,
  /// Central Asia (Uzbekistan).
  TSC_CELL_ID_uz = 173,
  /// Pacific Islands (No country given).
  TSC_CELL_ID_pacific = 174,
  /// Sweden - Malmo.
  TSC_CELL_ID_mma = 175,
  /// Sweden - Gothenburg.
  TSC_CELL_ID_got = 176,
  /// Japan - Sapporo.
  TSC_CELL_ID_spk = 177,
  /// Japan - Sendai.
  TSC_CELL_ID_sdj = 178,
  /// Japan - Nagoya.
  TSC_CELL_ID_ngo = 179,
  /// Japan - Osaka.
  TSC_CELL_ID_osa = 180,
  /// Japan - Fukuoka.
  TSC_CELL_ID_fuk = 181,
  /// South Korea - Busan.
  TSC_CELL_ID_pus = 182,
  /// Poland - Katowice.
  TSC_CELL_ID_ktw = 183,
  /// Italy - Milan.
  TSC_CELL_ID_mil = 184,
  /// Portugal (Lisbon).
  TSC_CELL_ID_lis = 185,
  /// Spain - Barcelona.
  TSC_CELL_ID_bcn = 186,
  /// Spain - Valencia.
  TSC_CELL_ID_vlc = 187,
  /// Spain - Malaga.
  TSC_CELL_ID_agp = 188,
  /// Turkey - Ankara.
  TSC_CELL_ID_ank = 189,
  /// Turkey - İzmir.
  TSC_CELL_ID_izm = 190,
  /// Ukraine - Odesa.
  TSC_CELL_ID_ods = 191,
  /// Ukraine - Lviv.
  TSC_CELL_ID_lwo = 192,
  /// Ukraine - Kharkiv.
  TSC_CELL_ID_hrk = 193,
  /// Bulgaria (Sofia).
  TSC_CELL_ID_sof = 194,
  /// Croatia (Zagreb).
  TSC_CELL_ID_zag = 195,
  /// Lithuania (Vilnius).
  TSC_CELL_ID_vno = 196,
  /// China - Suzhou.
  TSC_CELL_ID_szv = 197,
  /// China - Hangzhou.
  TSC_CELL_ID_hgh = 198,
  /// China - Ningbo.
  TSC_CELL_ID_ngb = 199,
  /// China - Nanjing.
  TSC_CELL_ID_nkg = 200,
  /// China - Shenzhen.
  TSC_CELL_ID_szx = 201,
  /// China - Dongguan (No airport).
  TSC_CELL_ID_dongguan = 202,
  /// China - Tianjin.
  TSC_CELL_ID_tsn = 203,
  /// China - Chongqing.
  TSC_CELL_ID_ckg = 204,
  /// China - Shenyang.
  TSC_CELL_ID_she = 205,
  /// China - Dalian.
  TSC_CELL_ID_dlc = 206,
  /// US - Austin.
  TSC_CELL_ID_aus = 207,
  /// Philippines - Cebu.
  TSC_CELL_ID_ceb = 208,
  /// Philippines - Davao.
  TSC_CELL_ID_dvo = 209,
  /// Philippines - Baguio.
  TSC_CELL_ID_bag = 210,
  /// China - Nanning.
  TSC_CELL_ID_nng = 211,
  /// Spain - Canary Islands (Tenerife).
  TSC_CELL_ID_tci = 212,
  /// Mauritius.
  TSC_CELL_ID_mru = 213,
  /// France - Réunion.
  TSC_CELL_ID_run = 214,
  /// Kuwait.
  TSC_CELL_ID_kwi = 215,
  /// Russia - Sevastopol.
  TSC_CELL_ID_uks = 216,
  /// Kazakhstan - Almaty.
  TSC_CELL_ID_ala = 217,
  /// Latvia (Riga).
  TSC_CELL_ID_rix = 218,
  /// Brazil - Cuiabá.
  TSC_CELL_ID_cgb = 219,
  /// Brazil - Belo Horizonte.
  TSC_CELL_ID_bhz = 220,
  /// Brazil - Curitiba.
  TSC_CELL_ID_cwb = 221,
  /// Brazil - Campo Grande.
  TSC_CELL_ID_cgr = 222,
  /// Brazil - Manaus.
  TSC_CELL_ID_mao = 223,
  /// Brazil - Belém.
  TSC_CELL_ID_bel = 224,
  /// Brazil - Salvador.
  TSC_CELL_ID_ssa = 225,
  /// Guam.
  TSC_CELL_ID_gum = 226
};
/// @copydoc tsc_cell_id
typedef enum tsc_cell_id tsc_cell_id;

/// AES-256 key type used for depot decryption keys.
typedef struct tsc_aes256_key tsc_aes256_key;
/// @copydoc tsc_aes256_key
struct tsc_aes256_key {
  alignas(uintptr_t) unsigned char data[32];
};

/// Steam content item identifier.
typedef struct tsc_item_id tsc_item_id;
/// @copydoc tsc_item_id
struct tsc_item_id {
  /// ID of a Steam application.
  uint32_t app_id;
  /// ID of a content depot.
  uint32_t depot_id;
  /// ID of a Steam Workshop item, must be `0` unless @ref depot_id identifies a
  ///    Workshop depot.
  uint64_t ws_item_id;
};

/// Opaque TEK Steam Client library context.
///
/// This context manages WebSocket connections for CM clients and provides
///    access to caches.
typedef struct tsc_lib_ctx tsc_lib_ctx;

/// TEK Steam Client result/error structure.
typedef struct tsc_res tsc_res;

//===-- Functions ---------------------------------------------------------===//

#ifdef __cplusplus
extern "C" {
#endif // def __cplusplus

/// Get the version of currently loaded TEK Steam Client library.
///
/// @return Pointer to the statically allocated null-terminated version string.
///    TEK Steam Client versions follow SemVer specification.
[[gnu::TSC_API, gnu::const,
  gnu::returns_nonnull]] const char *_Nonnull tsc_version(void);

/// Destroy a TEK Steam Client library context. If its libuv loop was provided
///    by the user, actual release of the resources will be delayed until next
///    `uv_run` call on that loop.
///
/// @param lib
///    Pointer to the library context to destroy.
[[gnu::TSC_API, gnu::nonnull(1), clang::ownership_takes(tsc_lib_ctx, 1)]]
void tsc_lib_destroy(tsc_lib_ctx *_Nonnull lib);

/// Create a TEK Steam Client library context.
///
/// Not safe to call inside `DllMain`.
///
/// @param cache
///    Optional pointer to an `sqlite3` handle to use for caching. If `nullptr`
///    is passed, the function will create/open a database at
///    `$XDG_CACHE_HOME/tek-steamclient/cache.sqlite3`
///    (`/var/cache/tek-steamclient/cache.sqlite3` for root user if
///    `$XDG_CACHE_HOME` is not set) on Unix-like systems, and
///    `%appdata%\tek-steamclient\cache.sqlite3` on Windows systems.
/// @param loop
///    Optional pointer to a `uv_loop_t` to use for WebSocket connection
///    processing. If `nullptr` is passed, the function will create a loop
///    internally as well as a thread to run it on. If you provide it instead,
///    make sure to keep it running, otherwise CM clients may experience
///    connection losses.
/// @param [out] res
///    Optional address of variable that receives the error if operation fails.
/// @return Pointer to the created library context that can be passed to other
///    functions. It must be destroyed with @ref tsc_lib_destroy after use. On
///    failure, `nullptr` is returned, and @p res receives the error
///    information.
[[gnu::TSC_API, gnu::access(write_only, 3),
  clang::ownership_returns(tsc_lib_ctx)]] TSC_MALLOC_ATTR(tsc_lib_destroy)
    tsc_lib_ctx *_Nullable tsc_lib_create(void *_Nullable cache,
                                          void *_Nullable loop,
                                          tsc_res *_Nullable res);

#ifdef __cplusplus
} // extern "C"
#endif // def __cplusplus
