#include <stdio.h>
#include <string.h>
#include <stdint.h>

#include "rg_magic.h"

static int failures = 0;

#define CHECK(expr)                                                       \
    do {                                                                  \
        if (!(expr)) {                                                    \
            printf("FAIL line %d: %s\n", __LINE__, #expr);               \
            ++failures;                                                   \
        }                                                                 \
    } while (0)

static const uint8_t ole_sig[8] = {
    0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1
};

static const uint8_t png_sig[8] = {
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A
};

static void make_path(char *buf, size_t cap, const char *ext)
{
    size_t i = 0;

    if (cap < 3) {
        return;
    }
    buf[0] = 'a';
    buf[1] = '.';
    i = 2;
    while (ext[0] != '\0' && i + 1 < cap) {
        buf[i] = ext[0];
        ++i;
        ++ext;
    }
    buf[i] = '\0';
}

static void test_null_and_unknown(void)
{
    static const uint8_t zeros[16] = {0};

    CHECK(rg_ext_mismatch(NULL, zeros, sizeof(zeros)) == -1);
    CHECK(rg_ext_mismatch("a.hwp", NULL, 0) == -1);
    CHECK(rg_ext_mismatch(NULL, NULL, 0) == -1);
    CHECK(rg_ext_mismatch("README", zeros, sizeof(zeros)) == -1);
    CHECK(rg_ext_mismatch("a.unknownext", zeros, sizeof(zeros)) == -1);
    CHECK(rg_ext_mismatch("a.", zeros, sizeof(zeros)) == -1);
    CHECK(rg_ext_mismatch(".hwp", zeros, sizeof(zeros)) == -1);
    CHECK(rg_ext_mismatch(".bashrc", zeros, sizeof(zeros)) == -1);
    CHECK(rg_ext_mismatch(".", zeros, sizeof(zeros)) == -1);
    CHECK(rg_ext_mismatch("..", zeros, sizeof(zeros)) == -1);
    CHECK(rg_ext_mismatch("", zeros, sizeof(zeros)) == -1);
    CHECK(rg_ext_mismatch("a/b/c", zeros, sizeof(zeros)) == -1);
    CHECK(rg_ext_mismatch("a.hwp/b", zeros, sizeof(zeros)) == -1);
    CHECK(rg_ext_mismatch("a.hwp\\b", zeros, sizeof(zeros)) == -1);
}

static void test_zip_family(void)
{
    static const uint8_t z1[4] = {0x50, 0x4B, 0x03, 0x04};
    static const uint8_t z2[4] = {0x50, 0x4B, 0x05, 0x06};
    static const uint8_t z3[4] = {0x50, 0x4B, 0x07, 0x08};
    static const uint8_t bad[4] = {0x50, 0x4B, 0x03, 0x05};
    static const char *const exts[] = {
        "zip", "docx", "xlsx", "pptx", "hwpx", "jar"
    };
    char path[32];
    size_t i;

    for (i = 0; i < sizeof(exts) / sizeof(exts[0]); ++i) {
        make_path(path, sizeof(path), exts[i]);
        CHECK(rg_ext_mismatch(path, z1, 4) == 0);
        CHECK(rg_ext_mismatch(path, z2, 4) == 0);
        CHECK(rg_ext_mismatch(path, z3, 4) == 0);
        CHECK(rg_ext_mismatch(path, z1, 3) == -1);
        CHECK(rg_ext_mismatch(path, bad, 4) == 1);
    }
    CHECK(rg_ext_mismatch("a.ZIP", z1, 4) == 0);
    CHECK(rg_ext_mismatch("a.DocX", z2, 4) == 0);
    CHECK(rg_ext_mismatch("a.hwpx", bad, 4) == 1);
}

static void test_ole_family(void)
{
    static const uint8_t bad[8] = {0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE0};
    static const char *const exts[] = {"doc", "xls", "ppt", "hwp", "msi"};
    char path[32];
    size_t i;

    for (i = 0; i < sizeof(exts) / sizeof(exts[0]); ++i) {
        make_path(path, sizeof(path), exts[i]);
        CHECK(rg_ext_mismatch(path, ole_sig, 8) == 0);
        CHECK(rg_ext_mismatch(path, ole_sig, 7) == -1);
        CHECK(rg_ext_mismatch(path, bad, 8) == 1);
    }
    CHECK(rg_ext_mismatch("a.HWP", ole_sig, 8) == 0);
    CHECK(rg_ext_mismatch("a.Msi", ole_sig, 8) == 0);
}

/* ordinary files whose head differs from the extension */
static void test_office_variants(void)
{
    static const uint8_t zip[8] = {0x50, 0x4B, 0x03, 0x04, 0x14, 0, 6, 0};
    static const char html[] = "\xEF\xBB\xBF<html xmlns:x=\"urn:schemas-microsoft-com:office:excel\"><table>";
    static const char tsv[] = "\xC0\xCC\xB8\xA7\t\xB1\xDD\xBE\xD7\r\n\xB1\xE8\t100\r\n"; /* CP949 */
    static const char b64[] = "U2FsdGVkX1+vupppZksvRf5pq5g5XjFRlipRkwB0K1Y96Qsv2Lm+31cmzaAILwyt\r\nU2FsdGVkX1+v";
    static const char kor[] = "\xEC\x9A\xB4\xEC\x98\x81 \xED\x9A\x8C\xEC\x9D\x98 \xEA\xB2\xB0\xEA\xB3\xBC\r\n"
                              "\xEC\xB0\xB8\xEC\x84\x9D \xEC\x9D\xB8\xEC\x9B\x90 \xEB\xAA\x85\xEB\x8B\xA8 "
                              "\xEC\x97\xB4 \xEB\xAA\x85 \xEB\x8B\xA4\xEC\x9D\x8C \xEC\xA3\xBC \xEC\x98\xA4\xED\x9B\x84";
    static const uint8_t zeros[16] = {0};
    static const uint8_t utf16[8] = {0xFF, 0xFE, 'a', 0, '\t', 0, 'b', 0};
    static const uint8_t noise[16] = {0x8F, 0x13, 0xA2, 0x77, 0x01, 0xEE, 0x3C, 0x90, 0x2C, 0x7F, 0x05, 0xB6, 0x44, 0xD1, 0x1B, 0x09};
    static const uint8_t hwp3[32] = "HWP Document File V3.00 \x1a\1\2\3\4";

    CHECK(rg_ext_mismatch("a.docx", ole_sig, 8) == -1);
    CHECK(rg_ext_mismatch("a.XLSX", ole_sig, 8) == -1);
    CHECK(rg_ext_mismatch("a.pptx", ole_sig, 4) == -1);
    CHECK(rg_ext_mismatch("a.hwpx", ole_sig, 8) == -1);
    CHECK(rg_ext_mismatch("a.zip", ole_sig, 8) == 1);
    CHECK(rg_ext_mismatch("a.jar", ole_sig, 8) == 1);

    CHECK(rg_ext_mismatch("a.xls", zip, 8) == -1);
    CHECK(rg_ext_mismatch("a.hwp", zip, 8) == -1);
    CHECK(rg_ext_mismatch("a.msi", zip, 8) == 1);

    CHECK(rg_ext_mismatch("a.xls", (const uint8_t *)html, sizeof(html) - 1) == -1);
    CHECK(rg_ext_mismatch("a.doc", (const uint8_t *)"{\\rtf1\\ansi", 11) == -1);
    /* text tables count as exports; armoured ciphertext, dumps and JSON do not */
    CHECK(rg_ext_mismatch("a.xls", (const uint8_t *)"\r\n <?xml version=\"1.0\"?>", 24) == -1);
    CHECK(rg_ext_mismatch("a.xls", (const uint8_t *)"No\tName\tTotal\r\n1\tKim\t30\r\n", 25) == -1);
    CHECK(rg_ext_mismatch("a.xls", (const uint8_t *)"\xEB\xA7\xA4\xEC\xB6\x9C,2026,30\r\n", 16) == -1);
    CHECK(rg_ext_mismatch("a.doc", (const uint8_t *)"MIME-Version: 1.0\r\nX: 1", 23) == -1);
    CHECK(rg_ext_mismatch("a.xls", (const uint8_t *)"ID;PWXL;N;E\r\nP;PGeneral", 23) == -1);
    CHECK(rg_ext_mismatch("a.xls", (const uint8_t *)"name|total\r\nkim|30\r\n", 20) == -1);
    CHECK(rg_ext_mismatch("a.doc", (const uint8_t *)kor, sizeof(kor) - 1) == -1);
    CHECK(rg_ext_mismatch("a.doc", (const uint8_t *)kor, 60) == 1);
    CHECK(rg_ext_mismatch("a.xls", (const uint8_t *)"-----BEGIN CERTIFICATE-----\r\nMIIB", 33) == 1);
    CHECK(rg_ext_mismatch("a.doc", (const uint8_t *)"-----BEGIN PGP MESSAGE-----\nComment: a, b\n", 42) == 1);
    CHECK(rg_ext_mismatch("a.xls", (const uint8_t *)"8f 3a 01 c4 55 0e 9b 77", 23) == 1);
    CHECK(rg_ext_mismatch("a.ppt", (const uint8_t *)"{\"iv\":\"Zm9v\",\"data\":\"YmFy\"}", 27) == 1);
    CHECK(rg_ext_mismatch("a.xls", (const uint8_t *)tsv, sizeof(tsv) - 1) == -1);
    CHECK(rg_ext_mismatch("a.xls", utf16, 8) == -1);
    CHECK(rg_ext_mismatch("a.xls", (const uint8_t *)b64, sizeof(b64) - 1) == 1);
    CHECK(rg_ext_mismatch("a.xls", noise, sizeof(noise)) == 1);
    CHECK(rg_ext_mismatch("a.xls", zeros, 16) == 1);
    CHECK(rg_ext_mismatch("a.hwp", (const uint8_t *)html, sizeof(html) - 1) == 1);
    CHECK(rg_ext_mismatch("a.docx", (const uint8_t *)html, sizeof(html) - 1) == 1);
    CHECK(rg_ext_mismatch("a.hwp", hwp3, sizeof(hwp3)) == 0);
    CHECK(rg_ext_mismatch("a.doc", hwp3, sizeof(hwp3)) == 1);
}

static void test_pdf(void)
{
    uint8_t buf[2048];

    memset(buf, 0, sizeof(buf));
    CHECK(rg_ext_mismatch("a.pdf", buf, 1024) == 1);
    CHECK(rg_ext_mismatch("a.pdf", buf, 1023) == -1);
    CHECK(rg_ext_mismatch("a.pdf", buf, 5) == -1);
    CHECK(rg_ext_mismatch("a.pdf", buf, 0) == -1);

    memset(buf, 0, sizeof(buf));
    memcpy(buf, "%PDF-", 5);
    CHECK(rg_ext_mismatch("a.pdf", buf, 5) == 0);
    CHECK(rg_ext_mismatch("a.pdf", buf, 4) == -1);
    CHECK(rg_ext_mismatch("a.pdf", buf, 1024) == 0);
    CHECK(rg_ext_mismatch("a.PDF", buf, 5) == 0);
    CHECK(rg_ext_mismatch("a.PdF", buf, 5) == 0);

    memset(buf, 0, sizeof(buf));
    memcpy(buf + 100, "%PDF-", 5);
    CHECK(rg_ext_mismatch("a.pdf", buf, 105) == 0);
    CHECK(rg_ext_mismatch("a.pdf", buf, 104) == -1);

    memset(buf, 0, sizeof(buf));
    memcpy(buf + 1019, "%PDF-", 5);
    CHECK(rg_ext_mismatch("a.pdf", buf, 1024) == 0);
    CHECK(rg_ext_mismatch("a.pdf", buf, 1023) == -1);

    memset(buf, 0, sizeof(buf));
    memcpy(buf + 1020, "%PDF-", 5);
    CHECK(rg_ext_mismatch("a.pdf", buf, 1025) == 1);
    CHECK(rg_ext_mismatch("a.pdf", buf, 1024) == 1);
}

static void test_jpg_png_gif(void)
{
    static const uint8_t jpg[3] = {0xFF, 0xD8, 0xFF};
    static const uint8_t jpg_bad[3] = {0xFF, 0xD8, 0xFE};
    static const uint8_t gif87[6] = {'G', 'I', 'F', '8', '7', 'a'};
    static const uint8_t gif89[6] = {'G', 'I', 'F', '8', '9', 'a'};
    static const uint8_t gif_bad[6] = {'G', 'I', 'F', '8', '8', 'a'};
    static const uint8_t not_png[8] = {0xFF, 0xD8, 0xFF, 0, 0, 0, 0, 0};

    CHECK(rg_ext_mismatch("a.jpg", jpg, 3) == 0);
    CHECK(rg_ext_mismatch("a.jpeg", jpg, 3) == 0);
    CHECK(rg_ext_mismatch("a.JPG", jpg, 3) == 0);
    CHECK(rg_ext_mismatch("a.Jpeg", jpg, 3) == 0);
    CHECK(rg_ext_mismatch("a.jpg", jpg, 2) == -1);
    CHECK(rg_ext_mismatch("a.jpg", jpg_bad, 3) == 1);

    CHECK(rg_ext_mismatch("a.png", png_sig, 8) == 0);
    CHECK(rg_ext_mismatch("a.PNG", png_sig, 8) == 0);
    CHECK(rg_ext_mismatch("a.png", png_sig, 7) == -1);
    CHECK(rg_ext_mismatch("a.png", not_png, 8) == 1);

    CHECK(rg_ext_mismatch("a.gif", gif87, 6) == 0);
    CHECK(rg_ext_mismatch("a.gif", gif89, 6) == 0);
    CHECK(rg_ext_mismatch("a.GIF", gif89, 6) == 0);
    CHECK(rg_ext_mismatch("a.gif", gif87, 5) == -1);
    CHECK(rg_ext_mismatch("a.gif", gif_bad, 6) == 1);
}

static void test_ftyp_family(void)
{
    static const uint8_t mp4[8] = {'a', 'b', 'c', 'd', 'f', 't', 'y', 'p'};
    static const uint8_t bad[8] = {'a', 'b', 'c', 'd', 'f', 't', 'y', 'q'};
    static const char *const exts[] = {"mp4", "mov", "m4a"};
    char path[32];
    size_t i;

    for (i = 0; i < sizeof(exts) / sizeof(exts[0]); ++i) {
        make_path(path, sizeof(path), exts[i]);
        CHECK(rg_ext_mismatch(path, mp4, 8) == 0);
        CHECK(rg_ext_mismatch(path, mp4, 7) == -1);
        CHECK(rg_ext_mismatch(path, bad, 8) == 1);
    }
    CHECK(rg_ext_mismatch("a.MP4", mp4, 8) == 0);
    CHECK(rg_ext_mismatch("a.MoV", mp4, 8) == 0);
}

static void test_paths_and_extensions(void)
{
    static const uint8_t pdf[5] = {'%', 'P', 'D', 'F', '-'};
    static const uint8_t pdf_head[8] = {'%', 'P', 'D', 'F', '-', 0, 0, 0};

    CHECK(rg_ext_mismatch("C:\\dir\\file.hwp", ole_sig, 8) == 0);
    CHECK(rg_ext_mismatch("C:/dir/file.HWP", ole_sig, 8) == 0);
    CHECK(rg_ext_mismatch("/a.b/c.hwp", ole_sig, 8) == 0);
    CHECK(rg_ext_mismatch(".hidden.hwp", ole_sig, 8) == 0);
    CHECK(rg_ext_mismatch("..hwp", ole_sig, 8) == 0);
    CHECK(rg_ext_mismatch(".hwp", ole_sig, 8) == -1);
    CHECK(rg_ext_mismatch("a.hwp.pdf", pdf, 5) == 0);
    CHECK(rg_ext_mismatch("a.pdf.hwp", ole_sig, 8) == 0);
    CHECK(rg_ext_mismatch("a.pdf.hwp", pdf_head, 8) == 1);
    CHECK(rg_ext_mismatch("trailingdot.hwp.", ole_sig, 8) == -1);
    CHECK(rg_ext_mismatch("a/b.hwp/c.pdf", pdf, 5) == 0);
    CHECK(rg_ext_mismatch("a\\b.hwp\\c.pdf", pdf, 5) == 0);

    /* Non-ASCII path bytes do not affect the extension logic. */
    CHECK(rg_ext_mismatch("caf\xc3\xa9.hwp", ole_sig, 8) == 0);
    CHECK(rg_ext_mismatch("a.hw\xc3\xb6", ole_sig, 8) == -1);
    CHECK(rg_ext_mismatch("a.\xd0\xbf\xd0\xb4\xd1\x84", ole_sig, 8) == -1);
}

static void test_double_ext(void)
{
    CHECK(rg_double_ext(NULL) == 0);
    CHECK(rg_double_ext("") == 0);

    CHECK(rg_double_ext("report.hwp.locked") == 1);
    CHECK(rg_double_ext("REPORT.HWP.LOCKED") == 1);
    CHECK(rg_double_ext("a.pdf.exe") == 1);
    CHECK(rg_double_ext("a.b.hwp.locked") == 1);
    CHECK(rg_double_ext("a.hwp.x") == 1);
    CHECK(rg_double_ext("a.hwp.locked!") == 1);
    CHECK(rg_double_ext("a.hwp.lock ed") == 1);
    CHECK(rg_double_ext("a.hwp.tar") == 1);
    CHECK(rg_double_ext("a.hwp.0123456789abcdef") == 1);
    CHECK(rg_double_ext("a.hwp.0123456789abcdefg") == 0);
    CHECK(rg_double_ext("a.hwp.") == 0);

    CHECK(rg_double_ext("a.docx.bak") == 0);
    CHECK(rg_double_ext("a.docx.BAK") == 0);
    CHECK(rg_double_ext("a.docx.tmp") == 0);
    CHECK(rg_double_ext("a.docx.TMP") == 0);
    CHECK(rg_double_ext("a.docx.part") == 0);
    CHECK(rg_double_ext("a.docx.crdownload") == 0);
    CHECK(rg_double_ext("a.docx.CrDoWnLoAd") == 0);
    CHECK(rg_double_ext("a.docx.old") == 0);
    CHECK(rg_double_ext("a.docx.gz") == 0);
    CHECK(rg_double_ext("a.docx.GZ") == 0);
    CHECK(rg_double_ext("a.docx.7z") == 0);
    CHECK(rg_double_ext("archive.tar.gz") == 0);
    CHECK(rg_double_ext("a.pdf.pdf") == 0);
    CHECK(rg_double_ext("a.hwp.docx") == 0);
    CHECK(rg_double_ext("a.hwp.xlsx") == 0);
    CHECK(rg_double_ext("a.hwp.locked.more") == 0);
    CHECK(rg_double_ext("a.hwp.locked.bak") == 0);
    CHECK(rg_double_ext("a.hwp.tar.locked") == 0);

    CHECK(rg_double_ext("report.hwp") == 0);
    CHECK(rg_double_ext("hwp.locked") == 0);
    CHECK(rg_double_ext("a.locked") == 0);
    CHECK(rg_double_ext("a.txt.exe") == 0);
    CHECK(rg_double_ext("noextension") == 0);

    /* A leading dot alone is a file-name character, not an extension. */
    CHECK(rg_double_ext(".hwp") == 0);
    CHECK(rg_double_ext(".hwp.locked") == 0);
    CHECK(rg_double_ext("..hwp.locked") == 1);

    CHECK(rg_double_ext("C:\\docs\\report.hwp.locked") == 1);
    CHECK(rg_double_ext("C:/docs/report.hwp.locked") == 1);
    CHECK(rg_double_ext("/srv/a.docx.bak") == 0);
    CHECK(rg_double_ext("/srv.hwp/report") == 0);
    CHECK(rg_double_ext("a.hwp.locked/b.txt") == 0);
    CHECK(rg_double_ext("a.hwp.locked\\b.txt") == 0);
}

static void test_all_known_exts_double(void)
{
    static const char *const exts[] = {
        "zip", "docx", "xlsx", "pptx", "hwpx", "jar",
        "doc", "xls", "ppt", "hwp", "msi", "pdf",
        "jpg", "jpeg", "png", "gif", "mp4", "mov", "m4a"
    };
    char path[64];
    size_t i;

    for (i = 0; i < sizeof(exts) / sizeof(exts[0]); ++i) {
        make_path(path, sizeof(path), exts[i]);
        CHECK(rg_double_ext(path) == 0);
        strcat(path, ".locked");
        CHECK(rg_double_ext(path) == 1);
    }
}

int main(void)
{
    test_null_and_unknown();
    test_zip_family();
    test_ole_family();
    test_office_variants();
    test_pdf();
    test_jpg_png_gif();
    test_ftyp_family();
    test_paths_and_extensions();
    test_double_ext();
    test_all_known_exts_double();

    if (failures != 0) {
        printf("%d test(s) failed\n", failures);
        return 1;
    }
    printf("all tests passed\n");
    return 0;
}