#include "rg_note.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int failures = 0;

static void check_score(const char *label, const char *path,
                        const uint8_t *data, size_t n, int expected)
{
    int got = rg_note_score(path, data, n);
    if (got != expected) {
        printf("FAIL %-42s got %d expected %d\n", label, got, expected);
        ++failures;
    }
}

static void check_below(const char *label, const char *path,
                        const uint8_t *data, size_t n, int limit)
{
    int got = rg_note_score(path, data, n);
    if (got >= limit) {
        printf("FAIL %-42s got %d expected < %d\n", label, got, limit);
        ++failures;
    }
}

static void check_at_least(const char *label, const char *path,
                           const uint8_t *data, size_t n, int minimum)
{
    int got = rg_note_score(path, data, n);
    if (got < minimum) {
        printf("FAIL %-42s got %d expected >= %d\n", label, got, minimum);
        ++failures;
    }
}

static size_t put_ascii_u16(uint8_t *out, size_t cap, size_t pos,
                            const char *s)
{
    while (*s != '\0' && pos + 2u <= cap) {
        out[pos] = (uint8_t)*s;
        out[pos + 1u] = 0u;
        pos += 2u;
        ++s;
    }
    return pos;
}

static size_t put_unit_u16(uint8_t *out, size_t cap, size_t pos, uint16_t unit)
{
    if (pos + 2u <= cap) {
        out[pos] = (uint8_t)(unit & 0xFFu);
        out[pos + 1u] = (uint8_t)((unit >> 8) & 0xFFu);
        pos += 2u;
    }
    return pos;
}

static void test_null_and_empty(void)
{
    static const uint8_t bitcoin[] = "bitcoin";

    check_score("both NULL", NULL, NULL, 0u, 0);
    check_score("NULL path, content only", NULL, bitcoin,
                sizeof(bitcoin) - 1u, 30);
    check_score("NULL data, name token only", "readme.txt", NULL, 0u, 5);
    check_score("NULL data, name+target", "how_to_decrypt_files.txt",
                NULL, 0u, 25);
    check_score("empty data", "plain.txt", bitcoin, 0u, 0);
}

static void test_filename_group(void)
{
    static const uint8_t empty[] = "";

    check_score("readme_files", "readme_files.txt", empty, 0u, 25);
    check_score("recover_data", "recover_data.txt", empty, 0u, 25);
    check_score("restore_instructions", "restore_instructions.txt",
                empty, 0u, 25);
    check_score("decrypt_files", "decrypt_files.txt", empty, 0u, 25);
    check_score("how-to-decrypt-data", "how-to-decrypt-data.txt",
                empty, 0u, 25);
    check_score("read-me instructions", "read-me instructions.txt",
                empty, 0u, 25);
    check_score("readme only", "README.TXT", empty, 0u, 5);
    check_score("recover only", "recover.txt", empty, 0u, 5);
    check_score("decryption is not decrypt", "decryption.txt",
                empty, 0u, 0);
    check_score("profile is not file", "profile_data.txt", empty, 0u, 0);
    check_score("target only", "files.txt", empty, 0u, 0);
    check_score("plain name", "notes.txt", empty, 0u, 0);
    check_score("path with directories", "C:\\Users\\a\\Desktop\\x/"
                "RESTORE_FILES.txt", empty, 0u, 25);
    check_score("UTF-8 Korean name",
                "\xEB\xB3\xB5\xEA\xB5\xAC_"
                "\xED\x8C\x8C\xEC\x9D\xBC.txt",
                empty, 0u, 25);
    check_score("CP949 Korean name",
                "\xBA\xB9\xB1\xB8_\xC6\xC4\xC0\xCF.txt",
                empty, 0u, 25);
    check_score("Korean name only", "\xED\x95\xB4\xEB\x8F\x85.txt",
                empty, 0u, 5);
}

static void test_single_group_caps(void)
{
    static const uint8_t b_text[] =
        "Your files have been encrypted. encrypted locked your data.";
    static const uint8_t c_text[] = "bitcoin BTC monero wallet xmr";
    static const uint8_t d_text[] =
        "tor .onion tor browser tox id session id protonmail onionmail";
    static const uint8_t e_text[] =
        "do not rename; will be published; 72 hours; price will double";

    check_score("group b cap", NULL, b_text, sizeof(b_text) - 1u, 30);
    check_score("group c cap", NULL, c_text, sizeof(c_text) - 1u, 30);
    check_score("group d cap", NULL, d_text, sizeof(d_text) - 1u, 30);
    check_score("group e cap", NULL, e_text, sizeof(e_text) - 1u, 30);
}

static void test_group_combinations(void)
{
    static const uint8_t bcd[] = "encrypted bitcoin tor";
    static const uint8_t bcd_long[] =
        "Your files have been encrypted. Pay bitcoin. "
        "Contact us through tor browser.";
    static const uint8_t full[] =
        "YOUR FILES HAVE BEEN ENCRYPTED.\n"
        "All your documents, photos and databases were locked.\n"
        "Pay 0.5 BTC to our bitcoin wallet: bc1qexample\n"
        "Contact: http://example.onion\n"
        "Use Tor Browser. Tox ID: 1234 Session ID: 5678\n"
        "Do not rename files. You have 72 hours. Price will double.\n"
        "Your data will be published.\n";

    check_score("b+c+d minimal", NULL, bcd, sizeof(bcd) - 1u, 90);
    check_score("b+c+d realistic", NULL, bcd_long,
                sizeof(bcd_long) - 1u, 90);
    check_at_least("b+c+d >= 70", NULL, bcd, sizeof(bcd) - 1u, 70);
    check_score("full note, no filename", NULL, full, sizeof(full) - 1u,
                100);
    check_score("full note with filename", "HOW_TO_DECRYPT_FILES.txt",
                full, sizeof(full) - 1u, 100);
}

static void test_ordinary_documents(void)
{
    static const uint8_t readme[] =
        "SecureEdit\n"
        "A text editor with encryption support.\n"
        "Files are encrypted with AES-256 before saving.\n"
        "This editor never uploads your data.\n";
    static const uint8_t privacy_utf8[] =
        "\xEA\xB0\x9C\xEC\x9D\xB8\xEC\xA0\x95\xEB\xB3\xB4 "
        "\xEC\xB2\x98\xEB\xA6\xAC\xEB\xB0\xA9\xEC\xB9\xA8\n"
        "\xEA\xB0\x9C\xEC\x9D\xB8\xEC\xA0\x95\xEB\xB3\xB4\xEB\x8A\x94 "
        "\xEC\x95\x94\xED\x98\xB8\xED\x99\x94\xEB\x90\x98\xEC\x96\xB4 "
        "\xEC\xA0\x80\xEC\x9E\xA5\xEB\x90\xA9\xEB\x8B\x88\xEB\x8B\xA4.\n";
    static const uint8_t bank_cp949[] =
        "\xBC\xDB\xB1\xDD\x20\xBE\xC8\xB3\xBB\n"
        "\xBE\xC6\xB7\xA1\x20"
        "\xB0\xE8\xC1\xC2\xB7\xCE\x20"
        "\xBC\xDB\xB1\xDD\xC7\xD8\x20"
        "\xC1\xD6\xBC\xBC\xBF\xE4.\n";
    static const uint8_t bank_english[] =
        "Bank transfer notice\n"
        "Please remit the funds to account 123-456-789.\n"
        "Reference: invoice 42. Thank you.\n";

    check_below("software README", "README.md", readme,
                sizeof(readme) - 1u, 40);
    check_below("Korean privacy policy", "privacy.txt", privacy_utf8,
                sizeof(privacy_utf8) - 1u, 40);
    check_below("Korean bank notice (CP949)", "notice.txt", bank_cp949,
                sizeof(bank_cp949) - 1u, 40);
    check_below("English bank notice", "notice.txt", bank_english,
                sizeof(bank_english) - 1u, 40);
}

static void test_word_boundaries(void)
{
    static const uint8_t subtcase[] = "subtcase";
    static const uint8_t editor[] = "editor";
    static const uint8_t both[] = "subtcase editor";
    static const uint8_t btc[] = "btc";
    static const uint8_t btc_upper[] = "BTC";
    static const uint8_t xbtc[] = "xbtc";
    static const uint8_t btcx[] = "btcx";
    static const uint8_t btc2[] = "btc2";
    static const uint8_t two_btc[] = "2btc";
    static const uint8_t tor[] = "tor";
    static const uint8_t xtor[] = "xtor";
    static const uint8_t torx[] = "torx";
    static const uint8_t onion[] = ".onion";
    static const uint8_t abc_onion[] = "abc.onion";
    static const uint8_t abc_oniony[] = "abc.oniony";
    static const uint8_t hours72[] = "72 hours";
    static const uint8_t hours172[] = "172 hours";
    static const uint8_t hours72ago[] = "72 hoursago";
    static const uint8_t your_files[] = "your files";
    static const uint8_t fileserver[] = "your fileserver";
    static const uint8_t wallet[] = "wallet";
    static const uint8_t wallet2[] = "wallet2";

    check_score("btc not in subtcase", NULL, subtcase,
                sizeof(subtcase) - 1u, 0);
    check_score("tor not in editor", NULL, editor, sizeof(editor) - 1u, 0);
    check_score("both traps", NULL, both, sizeof(both) - 1u, 0);
    check_score("btc", NULL, btc, sizeof(btc) - 1u, 30);
    check_score("BTC", NULL, btc_upper, sizeof(btc_upper) - 1u, 30);
    check_score("xbtc", NULL, xbtc, sizeof(xbtc) - 1u, 0);
    check_score("btcx", NULL, btcx, sizeof(btcx) - 1u, 0);
    check_score("btc2", NULL, btc2, sizeof(btc2) - 1u, 0);
    check_score("2btc", NULL, two_btc, sizeof(two_btc) - 1u, 0);
    check_score("tor", NULL, tor, sizeof(tor) - 1u, 30);
    check_score("xtor", NULL, xtor, sizeof(xtor) - 1u, 0);
    check_score("torx", NULL, torx, sizeof(torx) - 1u, 0);
    check_score(".onion", NULL, onion, sizeof(onion) - 1u, 30);
    check_score("abc.onion", NULL, abc_onion, sizeof(abc_onion) - 1u, 30);
    check_score("abc.oniony", NULL, abc_oniony,
                sizeof(abc_oniony) - 1u, 0);
    check_score("72 hours", NULL, hours72, sizeof(hours72) - 1u, 30);
    check_score("172 hours", NULL, hours172, sizeof(hours172) - 1u, 0);
    check_score("72 hoursago", NULL, hours72ago,
                sizeof(hours72ago) - 1u, 0);
    check_score("your files", NULL, your_files,
                sizeof(your_files) - 1u, 30);
    check_score("your fileserver", NULL, fileserver,
                sizeof(fileserver) - 1u, 0);
    check_score("wallet", NULL, wallet, sizeof(wallet) - 1u, 30);
    check_score("wallet2", NULL, wallet2, sizeof(wallet2) - 1u, 0);
}

static void test_case_insensitive(void)
{
    static const uint8_t mixed[] = "YoUr DaTa HaS bEeN eNcRyPtEd";
    static const uint8_t mixed2[] = "PaY bItCoIn To OuR wAlLeT vIa ToR";

    check_score("mixed case b", NULL, mixed, sizeof(mixed) - 1u, 30);
    check_score("mixed case c+d", NULL, mixed2, sizeof(mixed2) - 1u, 60);
}

static void test_utf8_bom(void)
{
    static const uint8_t note[] =
        "\xEF\xBB\xBF" "encrypted bitcoin tor";

    check_score("UTF-8 BOM b+c+d", NULL, note, sizeof(note) - 1u, 90);
}

static void test_utf16le(void)
{
    uint8_t buf[1024];
    size_t pos = 0u;
    static const uint16_t korean_bcd[] = {
        0xD30C, 0xC77C, 0xC774, 0x0020, 0xC554, 0xD638, 0xD654, 0x0020,
        0xBE44, 0xD2B8, 0xCF54, 0xC778, 0x0020,
        0xD1A0, 0xB974
    };
    size_t i;

    buf[0] = 0xFFu;
    buf[1] = 0xFEu;
    pos = 2u;
    pos = put_ascii_u16(buf, sizeof(buf), pos,
                        "encrypted bitcoin tor");
    check_score("UTF-16LE ASCII b+c+d", NULL, buf, pos, 90);

    pos = 2u;
    for (i = 0u; i < sizeof(korean_bcd) / sizeof(korean_bcd[0]); ++i) {
        pos = put_unit_u16(buf, sizeof(buf), pos, korean_bcd[i]);
    }
    check_score("UTF-16LE Korean b+c+d", NULL, buf, pos, 90);

    pos = 2u;
    pos = put_ascii_u16(buf, sizeof(buf), pos, "subtcase editor");
    check_score("UTF-16LE boundary traps", NULL, buf, pos, 0);
}

static void test_cp949_and_utf8_korean(void)
{
    static const uint8_t cp949_bcd[] =
        "\xC6\xC4\xC0\xCF\xC0\xCC\x20\xBE\xCF\xC8\xA3\xC8\xAD "
        "\xBA\xF1\xC6\xAE\xC4\xDA\xC0\xCE "
        "\xC5\xE4\xB8\xA3";
    static const uint8_t cp949_all[] =
        "\xC6\xC4\xC0\xCF\xC0\xCC\x20\xBE\xCF\xC8\xA3\xC8\xAD "
        "\xBA\xF1\xC6\xAE\xC4\xDA\xC0\xCE "
        "\xC5\xE4\xB8\xA3 "
        "\xBB\xE8\xC1\xA6\xB5\xCB\xB4\xCF\xB4\xD9 "
        "\xBD\xC3\xB0\xA3\x20\xC0\xCC\xB3\xBB";
    static const uint8_t utf8_bcd[] =
        "\xED\x8C\x8C\xEC\x9D\xBC\xEC\x9D\xB4\x20"
        "\xEC\x95\x94\xED\x98\xB8\xED\x99\x94 "
        "\xEB\xB9\x84\xED\x8A\xB8\xEC\xBD\x94\xEC\x9D\xB8 "
        "\xED\x86\xA0\xEB\xA5\xB4";

    check_score("CP949 Korean b+c+d", NULL, cp949_bcd,
                sizeof(cp949_bcd) - 1u, 90);
    check_score("CP949 Korean b+c+d+e", NULL, cp949_all,
                sizeof(cp949_all) - 1u, 100);
    check_score("UTF-8 Korean b+c+d", NULL, utf8_bcd,
                sizeof(utf8_bcd) - 1u, 90);
}

static void test_examine_limit(void)
{
    uint8_t big[16400];
    uint8_t u16[16400];
    size_t pos;
    size_t i;

    for (i = 0u; i < sizeof(big); ++i) {
        big[i] = 0x20u;
    }
    memcpy(big + 16377u, "bitcoin", 7u);
    check_score("keyword ending at 16384", NULL, big, sizeof(big), 30);

    for (i = 0u; i < sizeof(big); ++i) {
        big[i] = 0x20u;
    }
    memcpy(big + 16384u, "bitcoin", 7u);
    check_score("keyword after 16384", NULL, big, sizeof(big), 0);

    for (i = 0u; i < sizeof(big); ++i) {
        big[i] = 0x20u;
    }
    memcpy(big + 16383u, "bitcoin", 7u);
    check_score("keyword straddling 16384", NULL, big, sizeof(big), 0);

    /* UTF-16LE: BOM, then spaces, then "bitcoin" ending exactly at 16384. */
    for (i = 0u; i < sizeof(u16); ++i) {
        u16[i] = 0u;
    }
    u16[0] = 0xFFu;
    u16[1] = 0xFEu;
    for (i = 2u; i < sizeof(u16); i += 2u) {
        u16[i] = 0x20u;
        u16[i + 1u] = 0u;
    }
    pos = 2u + (16384u - 2u - 14u);
    for (i = 0u; i < 7u; ++i) {
        u16[pos + i * 2u] = (uint8_t)"bitcoin"[i];
        u16[pos + i * 2u + 1u] = 0u;
    }
    check_score("UTF-16 keyword ending at 16384", NULL, u16, sizeof(u16),
                30);

    for (i = 2u; i < sizeof(u16); i += 2u) {
        u16[i] = 0x20u;
        u16[i + 1u] = 0u;
    }
    pos = 16384u;
    for (i = 0u; i < 7u; ++i) {
        u16[pos + i * 2u] = (uint8_t)"bitcoin"[i];
        u16[pos + i * 2u + 1u] = 0u;
    }
    check_score("UTF-16 keyword after 16384", NULL, u16, sizeof(u16), 0);
}

int main(void)
{
    test_null_and_empty();
    test_filename_group();
    test_single_group_caps();
    test_group_combinations();
    test_ordinary_documents();
    test_word_boundaries();
    test_case_insensitive();
    test_utf8_bom();
    test_utf16le();
    test_cp949_and_utf8_korean();
    test_examine_limit();

    if (failures != 0) {
        printf("%d test(s) failed\n", failures);
        return 1;
    }
    printf("all tests passed\n");
    return 0;
}