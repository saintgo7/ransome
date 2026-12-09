#include "rg_note.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define RG_MAX_EXAMINE 16384u

#define RG_GROUP_B 0x01u
#define RG_GROUP_C 0x02u
#define RG_GROUP_D 0x04u
#define RG_GROUP_E 0x08u

typedef struct {
    const char *ascii;     /* ASCII keyword, or NULL for a Korean keyword */
    const uint8_t *utf8;   /* UTF-8 bytes for a Korean keyword */
    const uint8_t *cp949;  /* CP949 bytes for a Korean keyword */
    const uint16_t *u16;   /* UTF-16LE code units for a Korean keyword */
    uint8_t len;           /* ASCII length, or UTF-8 length */
    uint8_t cp949_len;
    uint8_t u16_len;
    uint8_t group;         /* group bit mask for content keywords */
} rg_keyword_t;

#define RG_ASCII_KW(g, s) \
    { (s), NULL, NULL, NULL, (uint8_t)(sizeof(s) - 1u), 0u, 0u, (g) }

#define RG_KOREAN_KW(g, u8, cp, u16a)                                    \
    { NULL, (u8), (cp), (u16a), (uint8_t)(sizeof(u8) - 1u),              \
      (uint8_t)(sizeof(cp) - 1u),                                        \
      (uint8_t)(sizeof(u16a) / sizeof((u16a)[0])), (g) }

/* Korean keyword bytes: UTF-8, CP949, and UTF-16LE code units. */
static const uint8_t rg_u8_bokgu[] = "\xEB\xB3\xB5\xEA\xB5\xAC";
static const uint8_t rg_cp_bokgu[] = "\xBA\xB9\xB1\xB8";
static const uint16_t rg_u16_bokgu[] = { 0xBCF5, 0xAD6C };

static const uint8_t rg_u8_haedok[] = "\xED\x95\xB4\xEB\x8F\x85";
static const uint8_t rg_cp_haedok[] = "\xC7\xD8\xB5\xB6";
static const uint16_t rg_u16_haedok[] = { 0xD574, 0xB3C5 };

static const uint8_t rg_u8_pail[] = "\xED\x8C\x8C\xEC\x9D\xBC";
static const uint8_t rg_cp_pail[] = "\xC6\xC4\xC0\xCF";
static const uint16_t rg_u16_pail[] = { 0xD30C, 0xC77C };

static const uint8_t rg_u8_bangbeop[] = "\xEB\xB0\xA9\xEB\xB2\x95";
static const uint8_t rg_cp_bangbeop[] = "\xB9\xE6\xB9\xFD";
static const uint16_t rg_u16_bangbeop[] = { 0xBC29, 0xBC95 };

static const uint8_t rg_u8_deiteo[] = "\xEB\x8D\xB0\xEC\x9D\xB4\xED\x84\xB0";
static const uint8_t rg_cp_deiteo[] = "\xB5\xA5\xC0\xCC\xC5\xCD";
static const uint16_t rg_u16_deiteo[] = { 0xB370, 0xC774, 0xD130 };

static const uint8_t rg_u8_amho_full[] =
    "\xEC\x95\x94\xED\x98\xB8\xED\x99\x94\xEB\x90\x98\xEC\x97\x88"
    "\xEC\x8A\xB5\xEB\x8B\x88\xEB\x8B\xA4";
static const uint8_t rg_cp_amho_full[] =
    "\xBE\xCF\xC8\xA3\xC8\xAD\xB5\xC7\xBE\xFA\xBD\xC0\xB4\xCF\xB4\xD9";
static const uint16_t rg_u16_amho_full[] = {
    0xC554, 0xD638, 0xD654, 0xB418, 0xC5C8, 0xC2B5, 0xB2C8, 0xB2E4
};

static const uint8_t rg_u8_amho_doeot[] =
    "\xEC\x95\x94\xED\x98\xB8\xED\x99\x94\xEB\x90\x98\xEC\x97\x88";
static const uint8_t rg_cp_amho_doeot[] =
    "\xBE\xCF\xC8\xA3\xC8\xAD\xB5\xC7\xBE\xFA";
static const uint16_t rg_u16_amho_doeot[] = {
    0xC554, 0xD638, 0xD654, 0xB418, 0xC5C8
};

static const uint8_t rg_u8_amho_doeeo[] =
    "\xEC\x95\x94\xED\x98\xB8\xED\x99\x94\xEB\x90\x98\xEC\x96\xB4";
static const uint8_t rg_cp_amho_doeeo[] =
    "\xBE\xCF\xC8\xA3\xC8\xAD\xB5\xC7\xBE\xEE";
static const uint16_t rg_u16_amho_doeeo[] = {
    0xC554, 0xD638, 0xD654, 0xB418, 0xC5B4
};

static const uint8_t rg_u8_amho_doem[] =
    "\xEC\x95\x94\xED\x98\xB8\xED\x99\x94\xEB\x90\xA8";
static const uint8_t rg_cp_amho_doem[] =
    "\xBE\xCF\xC8\xA3\xC8\xAD\xB5\xCA";
static const uint16_t rg_u16_amho_doem[] = {
    0xC554, 0xD638, 0xD654, 0xB428
};

static const uint8_t rg_u8_amho_haet[] =
    "\xEC\x95\x94\xED\x98\xB8\xED\x99\x94\xED\x96\x88";
static const uint8_t rg_cp_amho_haet[] =
    "\xBE\xCF\xC8\xA3\xC8\xAD\xC7\xDF";
static const uint16_t rg_u16_amho_haet[] = {
    0xC554, 0xD638, 0xD654, 0xD588
};

static const uint8_t rg_u8_amho_hayeot[] =
    "\xEC\x95\x94\xED\x98\xB8\xED\x99\x94\xED\x95\x98\xEC\x98\x80";
static const uint8_t rg_cp_amho_hayeot[] =
    "\xBE\xCF\xC8\xA3\xC8\xAD\xC7\xCF\xBF\xB4";
static const uint16_t rg_u16_amho_hayeot[] = {
    0xC554, 0xD638, 0xD654, 0xD558, 0xC600
};

static const uint8_t rg_u8_pail_i_amho[] =
    "\xED\x8C\x8C\xEC\x9D\xBC\xEC\x9D\xB4\x20\xEC\x95\x94\xED\x98\xB8"
    "\xED\x99\x94";
static const uint8_t rg_cp_pail_i_amho[] =
    "\xC6\xC4\xC0\xCF\xC0\xCC\x20\xBE\xCF\xC8\xA3\xC8\xAD";
static const uint16_t rg_u16_pail_i_amho[] = {
    0xD30C, 0xC77C, 0xC774, 0x0020, 0xC554, 0xD638, 0xD654
};

static const uint8_t rg_u8_pail_eul_amho[] =
    "\xED\x8C\x8C\xEC\x9D\xBC\xEC\x9D\x84\x20\xEC\x95\x94\xED\x98\xB8"
    "\xED\x99\x94";
static const uint8_t rg_cp_pail_eul_amho[] =
    "\xC6\xC4\xC0\xCF\xC0\xBB\x20\xBE\xCF\xC8\xA3\xC8\xAD";
static const uint16_t rg_u16_pail_eul_amho[] = {
    0xD30C, 0xC77C, 0xC744, 0x0020, 0xC554, 0xD638, 0xD654
};

static const uint8_t rg_u8_pail_eun_amho[] =
    "\xED\x8C\x8C\xEC\x9D\xBC\xEC\x9D\x80\x20\xEC\x95\x94\xED\x98\xB8"
    "\xED\x99\x94";
static const uint8_t rg_cp_pail_eun_amho[] =
    "\xC6\xC4\xC0\xCF\xC0\xBA\x20\xBE\xCF\xC8\xA3\xC8\xAD";
static const uint16_t rg_u16_pail_eun_amho[] = {
    0xD30C, 0xC77C, 0xC740, 0x0020, 0xC554, 0xD638, 0xD654
};

static const uint8_t rg_u8_jamgyeot[] =
    "\xEC\x9E\xA0\xEA\xB2\xBC\xEC\x8A\xB5\xEB\x8B\x88\xEB\x8B\xA4";
static const uint8_t rg_cp_jamgyeot[] =
    "\xC0\xE1\xB0\xE5\xBD\xC0\xB4\xCF\xB4\xD9";
static const uint16_t rg_u16_jamgyeot[] = {
    0xC7A0, 0xACBC, 0xC2B5, 0xB2C8, 0xB2E4
};

static const uint8_t rg_u8_jamgyeo_it[] =
    "\xEC\x9E\xA0\xEA\xB2\xA8\x20\xEC\x9E\x88\xEC\x8A\xB5\xEB\x8B\x88"
    "\xEB\x8B\xA4";
static const uint8_t rg_cp_jamgyeo_it[] =
    "\xC0\xE1\xB0\xDC\x20\xC0\xD6\xBD\xC0\xB4\xCF\xB4\xD9";
static const uint16_t rg_u16_jamgyeo_it[] = {
    0xC7A0, 0xACA8, 0x0020, 0xC788, 0xC2B5, 0xB2C8, 0xB2E4
};

static const uint8_t rg_u8_jamgeum_doeot[] =
    "\xEC\x9E\xA0\xEA\xB8\x88\xEB\x90\x98\xEC\x97\x88\xEC\x8A\xB5"
    "\xEB\x8B\x88\xEB\x8B\xA4";
static const uint8_t rg_cp_jamgeum_doeot[] =
    "\xC0\xE1\xB1\xDD\xB5\xC7\xBE\xFA\xBD\xC0\xB4\xCF\xB4\xD9";
static const uint16_t rg_u16_jamgeum_doeot[] = {
    0xC7A0, 0xAE08, 0xB418, 0xC5C8, 0xC2B5, 0xB2C8, 0xB2E4
};

static const uint8_t rg_u8_pail_i_jamgeum[] =
    "\xED\x8C\x8C\xEC\x9D\xBC\xEC\x9D\xB4\x20\xEC\x9E\xA0\xEA\xB8\x88";
static const uint8_t rg_cp_pail_i_jamgeum[] =
    "\xC6\xC4\xC0\xCF\xC0\xCC\x20\xC0\xE1\xB1\xDD";
static const uint16_t rg_u16_pail_i_jamgeum[] = {
    0xD30C, 0xC77C, 0xC774, 0x0020, 0xC7A0, 0xAE08
};

static const uint8_t rg_u8_bitcoin_kr[] =
    "\xEB\xB9\x84\xED\x8A\xB8\xEC\xBD\x94\xEC\x9D\xB8";
static const uint8_t rg_cp_bitcoin_kr[] =
    "\xBA\xF1\xC6\xAE\xC4\xDA\xC0\xCE";
static const uint16_t rg_u16_bitcoin_kr[] = {
    0xBE44, 0xD2B8, 0xCF54, 0xC778
};

static const uint8_t rg_u8_jigap[] = "\xEC\xA7\x80\xEA\xB0\x91";
static const uint8_t rg_cp_jigap[] = "\xC1\xF6\xB0\xA9";
static const uint16_t rg_u16_jigap[] = { 0xC9C0, 0xAC11 };

static const uint8_t rg_u8_songgeum[] = "\xEC\x86\xA1\xEA\xB8\x88";
static const uint8_t rg_cp_songgeum[] = "\xBC\xDB\xB1\xDD";
static const uint16_t rg_u16_songgeum[] = { 0xC1A1, 0xAE08 };

static const uint8_t rg_u8_toreureu[] = "\xED\x86\xA0\xEB\xA5\xB4";
static const uint8_t rg_cp_toreureu[] = "\xC5\xE4\xB8\xA3";
static const uint16_t rg_u16_toreureu[] = { 0xD1A0, 0xB974 };

static const uint8_t rg_u8_sakje_doemnida[] =
    "\xEC\x82\xAD\xEC\xA0\x9C\xEB\x90\xA9\xEB\x8B\x88\xEB\x8B\xA4";
static const uint8_t rg_cp_sakje_doemnida[] =
    "\xBB\xE8\xC1\xA6\xB5\xCB\xB4\xCF\xB4\xD9";
static const uint16_t rg_u16_sakje_doemnida[] = {
    0xC0AD, 0xC81C, 0xB429, 0xB2C8, 0xB2E4
};

static const uint8_t rg_u8_sakje_doel[] =
    "\xEC\x82\xAD\xEC\xA0\x9C\xEB\x90\xA0\x20\xEA\xB2\x83\xEC\x9E\x85"
    "\xEB\x8B\x88\xEB\x8B\xA4";
static const uint8_t rg_cp_sakje_doel[] =
    "\xBB\xE8\xC1\xA6\xB5\xC9\x20\xB0\xCD\xC0\xD4\xB4\xCF\xB4\xD9";
static const uint16_t rg_u16_sakje_doel[] = {
    0xC0AD, 0xC81C, 0xB420, 0x0020, 0xAC83, 0xC785, 0xB2C8, 0xB2E4
};

static const uint8_t rg_u8_sigan_inae[] =
    "\xEC\x8B\x9C\xEA\xB0\x84\x20\xEC\x9D\xB4\xEB\x82\xB4";
static const uint8_t rg_cp_sigan_inae[] =
    "\xBD\xC3\xB0\xA3\x20\xC0\xCC\xB3\xBB";
static const uint16_t rg_u16_sigan_inae[] = {
    0xC2DC, 0xAC04, 0x0020, 0xC774, 0xB0B4
};

static const uint8_t rg_u8_gonggae_doemnida[] =
    "\xEA\xB3\xB5\xEA\xB0\x9C\xEB\x90\xA9\xEB\x8B\x88\xEB\x8B\xA4";
static const uint8_t rg_cp_gonggae_doemnida[] =
    "\xB0\xF8\xB0\xB3\xB5\xCB\xB4\xCF\xB4\xD9";
static const uint16_t rg_u16_gonggae_doemnida[] = {
    0xACF5, 0xAC1C, 0xB429, 0xB2C8, 0xB2E4
};

static const uint8_t rg_u8_yuchul_doemnida[] =
    "\xEC\x9C\xA0\xEC\xB6\x9C\xEB\x90\xA9\xEB\x8B\x88\xEB\x8B\xA4";
static const uint8_t rg_cp_yuchul_doemnida[] =
    "\xC0\xAF\xC3\xE2\xB5\xCB\xB4\xCF\xB4\xD9";
static const uint16_t rg_u16_yuchul_doemnida[] = {
    0xC720, 0xCD9C, 0xB429, 0xB2C8, 0xB2E4
};

/* File-name tokens for evidence group (a). */
static const rg_keyword_t rg_name_tokens[] = {
    RG_ASCII_KW(0u, "readme"),
    RG_ASCII_KW(0u, "read_me"),
    RG_ASCII_KW(0u, "read-me"),
    RG_ASCII_KW(0u, "how_to"),
    RG_ASCII_KW(0u, "how-to"),
    RG_ASCII_KW(0u, "howto"),
    RG_ASCII_KW(0u, "how to"),
    RG_ASCII_KW(0u, "recover"),
    RG_ASCII_KW(0u, "restore"),
    RG_ASCII_KW(0u, "decrypt"),
    RG_KOREAN_KW(0u, rg_u8_bokgu, rg_cp_bokgu, rg_u16_bokgu),
    RG_KOREAN_KW(0u, rg_u8_haedok, rg_cp_haedok, rg_u16_haedok)
};

static const rg_keyword_t rg_target_tokens[] = {
    RG_ASCII_KW(0u, "files"),
    RG_ASCII_KW(0u, "file"),
    RG_ASCII_KW(0u, "data"),
    RG_ASCII_KW(0u, "instructions"),
    RG_ASCII_KW(0u, "instruction"),
    RG_KOREAN_KW(0u, rg_u8_pail, rg_cp_pail, rg_u16_pail),
    RG_KOREAN_KW(0u, rg_u8_bangbeop, rg_cp_bangbeop, rg_u16_bangbeop),
    RG_KOREAN_KW(0u, rg_u8_deiteo, rg_cp_deiteo, rg_u16_deiteo)
};

/* Content keywords for evidence groups (b) through (e). */
static const rg_keyword_t rg_content_keywords[] = {
    /* (b) statement that files were encrypted or locked */
    RG_ASCII_KW(RG_GROUP_B, "your files"),
    RG_ASCII_KW(RG_GROUP_B, "your data"),
    RG_ASCII_KW(RG_GROUP_B, "your documents"),
    RG_ASCII_KW(RG_GROUP_B, "your photos"),
    RG_ASCII_KW(RG_GROUP_B, "your computer"),
    RG_ASCII_KW(RG_GROUP_B, "your system"),
    RG_ASCII_KW(RG_GROUP_B, "all your files"),
    RG_ASCII_KW(RG_GROUP_B, "all files"),
    RG_ASCII_KW(RG_GROUP_B, "all data"),
    RG_ASCII_KW(RG_GROUP_B, "files are encrypted"),
    RG_ASCII_KW(RG_GROUP_B, "files were encrypted"),
    RG_ASCII_KW(RG_GROUP_B, "files have been encrypted"),
    RG_ASCII_KW(RG_GROUP_B, "files had been encrypted"),
    RG_ASCII_KW(RG_GROUP_B, "files are locked"),
    RG_ASCII_KW(RG_GROUP_B, "files were locked"),
    RG_ASCII_KW(RG_GROUP_B, "files have been locked"),
    RG_ASCII_KW(RG_GROUP_B, "file is encrypted"),
    RG_ASCII_KW(RG_GROUP_B, "file was encrypted"),
    RG_ASCII_KW(RG_GROUP_B, "file has been encrypted"),
    RG_ASCII_KW(RG_GROUP_B, "data is encrypted"),
    RG_ASCII_KW(RG_GROUP_B, "data was encrypted"),
    RG_ASCII_KW(RG_GROUP_B, "data has been encrypted"),
    RG_ASCII_KW(RG_GROUP_B, "data have been encrypted"),
    RG_ASCII_KW(RG_GROUP_B, "documents are encrypted"),
    RG_ASCII_KW(RG_GROUP_B, "documents were encrypted"),
    RG_ASCII_KW(RG_GROUP_B, "documents have been encrypted"),
    RG_ASCII_KW(RG_GROUP_B, "is encrypted"),
    RG_ASCII_KW(RG_GROUP_B, "are encrypted"),
    RG_ASCII_KW(RG_GROUP_B, "was encrypted"),
    RG_ASCII_KW(RG_GROUP_B, "were encrypted"),
    RG_ASCII_KW(RG_GROUP_B, "has been encrypted"),
    RG_ASCII_KW(RG_GROUP_B, "have been encrypted"),
    RG_ASCII_KW(RG_GROUP_B, "had been encrypted"),
    RG_ASCII_KW(RG_GROUP_B, "is locked"),
    RG_ASCII_KW(RG_GROUP_B, "are locked"),
    RG_ASCII_KW(RG_GROUP_B, "was locked"),
    RG_ASCII_KW(RG_GROUP_B, "were locked"),
    RG_ASCII_KW(RG_GROUP_B, "has been locked"),
    RG_ASCII_KW(RG_GROUP_B, "have been locked"),
    RG_ASCII_KW(RG_GROUP_B, "computer is locked"),
    RG_ASCII_KW(RG_GROUP_B, "computer has been locked"),
    RG_ASCII_KW(RG_GROUP_B, "system is locked"),
    RG_ASCII_KW(RG_GROUP_B, "system has been locked"),
    RG_ASCII_KW(RG_GROUP_B, "everything is encrypted"),
    RG_ASCII_KW(RG_GROUP_B, "everything was encrypted"),
    RG_ASCII_KW(RG_GROUP_B, "everything has been encrypted"),
    RG_ASCII_KW(RG_GROUP_B, "encrypted"),
    RG_ASCII_KW(RG_GROUP_B, "locked"),
    RG_KOREAN_KW(RG_GROUP_B, rg_u8_amho_full, rg_cp_amho_full,
                 rg_u16_amho_full),
    RG_KOREAN_KW(RG_GROUP_B, rg_u8_amho_doeot, rg_cp_amho_doeot,
                 rg_u16_amho_doeot),
    RG_KOREAN_KW(RG_GROUP_B, rg_u8_amho_doeeo, rg_cp_amho_doeeo,
                 rg_u16_amho_doeeo),
    RG_KOREAN_KW(RG_GROUP_B, rg_u8_amho_doem, rg_cp_amho_doem,
                 rg_u16_amho_doem),
    RG_KOREAN_KW(RG_GROUP_B, rg_u8_amho_haet, rg_cp_amho_haet,
                 rg_u16_amho_haet),
    RG_KOREAN_KW(RG_GROUP_B, rg_u8_amho_hayeot, rg_cp_amho_hayeot,
                 rg_u16_amho_hayeot),
    RG_KOREAN_KW(RG_GROUP_B, rg_u8_pail_i_amho, rg_cp_pail_i_amho,
                 rg_u16_pail_i_amho),
    RG_KOREAN_KW(RG_GROUP_B, rg_u8_pail_eul_amho, rg_cp_pail_eul_amho,
                 rg_u16_pail_eul_amho),
    RG_KOREAN_KW(RG_GROUP_B, rg_u8_pail_eun_amho, rg_cp_pail_eun_amho,
                 rg_u16_pail_eun_amho),
    RG_KOREAN_KW(RG_GROUP_B, rg_u8_jamgyeot, rg_cp_jamgyeot,
                 rg_u16_jamgyeot),
    RG_KOREAN_KW(RG_GROUP_B, rg_u8_jamgyeo_it, rg_cp_jamgyeo_it,
                 rg_u16_jamgyeo_it),
    RG_KOREAN_KW(RG_GROUP_B, rg_u8_jamgeum_doeot, rg_cp_jamgeum_doeot,
                 rg_u16_jamgeum_doeot),
    RG_KOREAN_KW(RG_GROUP_B, rg_u8_pail_i_jamgeum, rg_cp_pail_i_jamgeum,
                 rg_u16_pail_i_jamgeum),

    /* (c) payment demand */
    RG_ASCII_KW(RG_GROUP_C, "bitcoin"),
    RG_ASCII_KW(RG_GROUP_C, "btc"),
    RG_ASCII_KW(RG_GROUP_C, "monero"),
    RG_ASCII_KW(RG_GROUP_C, "wallet"),
    RG_ASCII_KW(RG_GROUP_C, "xmr"),
    RG_KOREAN_KW(RG_GROUP_C, rg_u8_bitcoin_kr, rg_cp_bitcoin_kr,
                 rg_u16_bitcoin_kr),
    RG_KOREAN_KW(RG_GROUP_C, rg_u8_jigap, rg_cp_jigap, rg_u16_jigap),
    RG_KOREAN_KW(RG_GROUP_C, rg_u8_songgeum, rg_cp_songgeum,
                 rg_u16_songgeum),

    /* (d) contact or leak channel */
    RG_ASCII_KW(RG_GROUP_D, ".onion"),
    RG_ASCII_KW(RG_GROUP_D, "tor browser"),
    RG_ASCII_KW(RG_GROUP_D, "tor"),
    RG_ASCII_KW(RG_GROUP_D, "tox id"),
    RG_ASCII_KW(RG_GROUP_D, "session id"),
    RG_ASCII_KW(RG_GROUP_D, "protonmail"),
    RG_ASCII_KW(RG_GROUP_D, "onionmail"),
    RG_KOREAN_KW(RG_GROUP_D, rg_u8_toreureu, rg_cp_toreureu,
                 rg_u16_toreureu),

    /* (e) threat or deadline */
    RG_ASCII_KW(RG_GROUP_E, "do not rename"),
    RG_ASCII_KW(RG_GROUP_E, "don't rename"),
    RG_ASCII_KW(RG_GROUP_E, "will be published"),
    RG_ASCII_KW(RG_GROUP_E, "will be leaked"),
    RG_ASCII_KW(RG_GROUP_E, "be published"),
    RG_ASCII_KW(RG_GROUP_E, "72 hours"),
    RG_ASCII_KW(RG_GROUP_E, "48 hours"),
    RG_ASCII_KW(RG_GROUP_E, "96 hours"),
    RG_ASCII_KW(RG_GROUP_E, "price will double"),
    RG_ASCII_KW(RG_GROUP_E, "price will increase"),
    RG_ASCII_KW(RG_GROUP_E, "will be doubled"),
    RG_ASCII_KW(RG_GROUP_E, "will be deleted"),
    RG_ASCII_KW(RG_GROUP_E, "files will be deleted"),
    RG_ASCII_KW(RG_GROUP_E, "permanently deleted"),
    RG_KOREAN_KW(RG_GROUP_E, rg_u8_sakje_doemnida, rg_cp_sakje_doemnida,
                 rg_u16_sakje_doemnida),
    RG_KOREAN_KW(RG_GROUP_E, rg_u8_sakje_doel, rg_cp_sakje_doel,
                 rg_u16_sakje_doel),
    RG_KOREAN_KW(RG_GROUP_E, rg_u8_sigan_inae, rg_cp_sigan_inae,
                 rg_u16_sigan_inae),
    RG_KOREAN_KW(RG_GROUP_E, rg_u8_gonggae_doemnida,
                 rg_cp_gonggae_doemnida, rg_u16_gonggae_doemnida),
    RG_KOREAN_KW(RG_GROUP_E, rg_u8_yuchul_doemnida, rg_cp_yuchul_doemnida,
                 rg_u16_yuchul_doemnida)
};

#define RG_NAME_TOKEN_COUNT \
    (sizeof(rg_name_tokens) / sizeof(rg_name_tokens[0]))
#define RG_TARGET_TOKEN_COUNT \
    (sizeof(rg_target_tokens) / sizeof(rg_target_tokens[0]))
#define RG_CONTENT_KEYWORD_COUNT \
    (sizeof(rg_content_keywords) / sizeof(rg_content_keywords[0]))

static int rg_is_word_byte(uint8_t c)
{
    if (c >= (uint8_t)'a' && c <= (uint8_t)'z') {
        return 1;
    }
    if (c >= (uint8_t)'A' && c <= (uint8_t)'Z') {
        return 1;
    }
    if (c >= (uint8_t)'0' && c <= (uint8_t)'9') {
        return 1;
    }
    return 0;
}

static uint8_t rg_lower(uint8_t c)
{
    if (c >= (uint8_t)'A' && c <= (uint8_t)'Z') {
        return (uint8_t)(c + (uint8_t)('a' - 'A'));
    }
    return c;
}

/* Match an ASCII keyword in a byte-oriented encoding (UTF-8 or CP949). */
static int rg_match_ascii_bytes(const uint8_t *data, size_t pos, size_t end,
                                const char *kw, uint8_t len)
{
    size_t j;
    uint8_t first;
    uint8_t last;

    if (len == 0u || (size_t)len > end - pos) {
        return 0;
    }
    first = (uint8_t)kw[0];
    last = (uint8_t)kw[(size_t)len - 1u];

    if (rg_is_word_byte(first) != 0) {
        if (pos > 0u && rg_is_word_byte(data[pos - 1u]) != 0) {
            return 0;
        }
    }
    if (rg_is_word_byte(last) != 0) {
        if (pos + (size_t)len < end &&
            rg_is_word_byte(data[pos + (size_t)len]) != 0) {
            return 0;
        }
    }
    for (j = 0u; j < (size_t)len; ++j) {
        if (rg_lower(data[pos + j]) != rg_lower((uint8_t)kw[j])) {
            return 0;
        }
    }
    return 1;
}

static int rg_match_raw_bytes(const uint8_t *data, size_t pos, size_t end,
                              const uint8_t *pat, uint8_t len)
{
    if (len == 0u || (size_t)len > end - pos) {
        return 0;
    }
    return memcmp(data + pos, pat, (size_t)len) == 0;
}

/* Match an ASCII keyword in UTF-16LE text. */
static int rg_match_ascii_u16(const uint8_t *data, size_t pos, size_t start,
                              size_t end, const char *kw, uint8_t len)
{
    size_t j;
    size_t need;
    uint8_t first;
    uint8_t last;

    if (len == 0u) {
        return 0;
    }
    need = (size_t)len * 2u;
    if (need > end - pos) {
        return 0;
    }
    first = (uint8_t)kw[0];
    last = (uint8_t)kw[(size_t)len - 1u];

    if (rg_is_word_byte(first) != 0 && pos > start) {
        uint16_t prev = (uint16_t)(data[pos - 2u] |
                                   ((uint16_t)data[pos - 1u] << 8));
        if (prev <= 0x7Fu && rg_is_word_byte((uint8_t)prev) != 0) {
            return 0;
        }
    }
    if (rg_is_word_byte(last) != 0 && pos + need < end) {
        uint16_t next = (uint16_t)(data[pos + need] |
                                   ((uint16_t)data[pos + need + 1u] << 8));
        if (next <= 0x7Fu && rg_is_word_byte((uint8_t)next) != 0) {
            return 0;
        }
    }
    for (j = 0u; j < (size_t)len; ++j) {
        uint8_t lo = data[pos + j * 2u];
        uint8_t hi = data[pos + j * 2u + 1u];
        if (hi != 0u || rg_lower(lo) != rg_lower((uint8_t)kw[j])) {
            return 0;
        }
    }
    return 1;
}

static int rg_match_u16(const uint8_t *data, size_t pos, size_t end,
                        const uint16_t *pat, uint8_t len)
{
    size_t j;
    size_t need;

    if (len == 0u) {
        return 0;
    }
    need = (size_t)len * 2u;
    if (need > end - pos) {
        return 0;
    }
    for (j = 0u; j < (size_t)len; ++j) {
        uint16_t unit = (uint16_t)(data[pos + j * 2u] |
                                   ((uint16_t)data[pos + j * 2u + 1u] << 8));
        if (unit != pat[j]) {
            return 0;
        }
    }
    return 1;
}

static void rg_scan_bytes(const uint8_t *data, size_t start, size_t end,
                          unsigned int *groups)
{
    size_t pos;
    size_t k;

    for (pos = start; pos < end; ++pos) {
        for (k = 0u; k < RG_CONTENT_KEYWORD_COUNT; ++k) {
            const rg_keyword_t *kw = &rg_content_keywords[k];
            if (kw->ascii != NULL) {
                if (rg_match_ascii_bytes(data, pos, end, kw->ascii,
                                         kw->len) != 0) {
                    *groups |= (unsigned int)kw->group;
                }
            } else {
                if (rg_match_raw_bytes(data, pos, end, kw->utf8,
                                       kw->len) != 0 ||
                    rg_match_raw_bytes(data, pos, end, kw->cp949,
                                       kw->cp949_len) != 0) {
                    *groups |= (unsigned int)kw->group;
                }
            }
        }
    }
}

static void rg_scan_utf16le(const uint8_t *data, size_t start, size_t end,
                            unsigned int *groups)
{
    size_t pos;
    size_t k;

    for (pos = start; pos < end; pos += 2u) {
        for (k = 0u; k < RG_CONTENT_KEYWORD_COUNT; ++k) {
            const rg_keyword_t *kw = &rg_content_keywords[k];
            if (kw->ascii != NULL) {
                if (rg_match_ascii_u16(data, pos, start, end, kw->ascii,
                                       kw->len) != 0) {
                    *groups |= (unsigned int)kw->group;
                }
            } else {
                if (rg_match_u16(data, pos, end, kw->u16, kw->u16_len) != 0) {
                    *groups |= (unsigned int)kw->group;
                }
            }
        }
    }
}

static int rg_path_has_token(const uint8_t *base, size_t len,
                             const rg_keyword_t *tokens, size_t count)
{
    size_t pos;
    size_t k;

    for (k = 0u; k < count; ++k) {
        const rg_keyword_t *kw = &tokens[k];
        for (pos = 0u; pos < len; ++pos) {
            if (kw->ascii != NULL) {
                if (rg_match_ascii_bytes(base, pos, len, kw->ascii,
                                         kw->len) != 0) {
                    return 1;
                }
            } else {
                if (rg_match_raw_bytes(base, pos, len, kw->utf8,
                                       kw->len) != 0 ||
                    rg_match_raw_bytes(base, pos, len, kw->cp949,
                                       kw->cp949_len) != 0) {
                    return 1;
                }
            }
        }
    }
    return 0;
}

static int rg_path_score(const char *path)
{
    const uint8_t *base;
    size_t len;
    size_t off;
    size_t i;
    int has_name;
    int has_target;

    if (path == NULL) {
        return 0;
    }

    off = 0u;
    for (i = 0u; path[i] != '\0'; ++i) {
        if (path[i] == '/' || path[i] == '\\') {
            off = i + 1u;
        }
    }
    base = (const uint8_t *)(path + off);
    len = strlen(path + off);

    has_name = rg_path_has_token(base, len, rg_name_tokens,
                                 RG_NAME_TOKEN_COUNT);
    if (has_name == 0) {
        return 0;
    }
    has_target = rg_path_has_token(base, len, rg_target_tokens,
                                   RG_TARGET_TOKEN_COUNT);
    if (has_target != 0) {
        return 25;
    }
    return 5;
}

int rg_note_score(const char *path, const uint8_t *data, size_t n)
{
    unsigned int groups;
    int score;

    groups = 0u;
    score = rg_path_score(path);

    if (data != NULL && n > 0u) {
        size_t limit = n < (size_t)RG_MAX_EXAMINE ? n : (size_t)RG_MAX_EXAMINE;

        if (limit >= 2u && data[0] == 0xFFu && data[1] == 0xFEu) {
            size_t end = 2u + ((limit - 2u) & ~(size_t)1u);
            rg_scan_utf16le(data, 2u, end, &groups);
        } else {
            size_t start = 0u;
            if (limit >= 3u && data[0] == 0xEFu && data[1] == 0xBBu &&
                data[2] == 0xBFu) {
                start = 3u;
            }
            rg_scan_bytes(data, start, limit, &groups);
        }
    }

    if ((groups & RG_GROUP_B) != 0u) {
        score += 30;
    }
    if ((groups & RG_GROUP_C) != 0u) {
        score += 30;
    }
    if ((groups & RG_GROUP_D) != 0u) {
        score += 30;
    }
    if ((groups & RG_GROUP_E) != 0u) {
        score += 30;
    }
    if (score > 100) {
        score = 100;
    }
    return score;
}