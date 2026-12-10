#include "rg_magic.h"

#include <string.h>

typedef enum {
    RG_KIND_NONE = 0,
    RG_KIND_ZIP,
    RG_KIND_OLE,
    RG_KIND_PDF,
    RG_KIND_JPG,
    RG_KIND_PNG,
    RG_KIND_GIF,
    RG_KIND_FTYP
} rg_kind;

typedef struct {
    const char *name;
    rg_kind kind;
} rg_ext_entry;

static const rg_ext_entry rg_ext_table[] = {
    {"zip", RG_KIND_ZIP},
    {"docx", RG_KIND_ZIP},
    {"xlsx", RG_KIND_ZIP},
    {"pptx", RG_KIND_ZIP},
    {"hwpx", RG_KIND_ZIP},
    {"jar", RG_KIND_ZIP},
    {"doc", RG_KIND_OLE},
    {"xls", RG_KIND_OLE},
    {"ppt", RG_KIND_OLE},
    {"hwp", RG_KIND_OLE},
    {"msi", RG_KIND_OLE},
    {"pdf", RG_KIND_PDF},
    {"jpg", RG_KIND_JPG},
    {"jpeg", RG_KIND_JPG},
    {"png", RG_KIND_PNG},
    {"gif", RG_KIND_GIF},
    {"mp4", RG_KIND_FTYP},
    {"mov", RG_KIND_FTYP},
    {"m4a", RG_KIND_FTYP}
};

static const char *const rg_excluded_ext[] = {
    "bak", "tmp", "part", "crdownload", "old", "gz", "7z"
};

static const uint8_t rg_ole_sig[8] = {
    0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1
};

static const uint8_t rg_png_sig[8] = {
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A
};

static int rg_ascii_lower(int c)
{
    if (c >= 'A' && c <= 'Z') {
        return c + ('a' - 'A');
    }
    return c;
}

/* Compare a path extension (not NUL-terminated) to a lowercase ASCII name. */
static int rg_ext_eq(const char *ext, size_t len, const char *name)
{
    size_t i;

    for (i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)ext[i];
        unsigned char want = (unsigned char)name[i];

        if (want == 0u) {
            return 0;
        }
        if (rg_ascii_lower((int)c) != (int)want) {
            return 0;
        }
    }
    return name[len] == '\0';
}

static rg_kind rg_kind_of_ext(const char *ext, size_t len)
{
    size_t i;
    size_t count = sizeof(rg_ext_table) / sizeof(rg_ext_table[0]);

    for (i = 0; i < count; ++i) {
        if (rg_ext_eq(ext, len, rg_ext_table[i].name)) {
            return rg_ext_table[i].kind;
        }
    }
    return RG_KIND_NONE;
}

static int rg_is_excluded_ext(const char *ext, size_t len)
{
    size_t i;
    size_t count = sizeof(rg_excluded_ext) / sizeof(rg_excluded_ext[0]);

    for (i = 0; i < count; ++i) {
        if (rg_ext_eq(ext, len, rg_excluded_ext[i])) {
            return 1;
        }
    }
    return 0;
}

static const char *rg_last_component(const char *path)
{
    const char *p = path;
    const char *last = path;

    while (*p != '\0') {
        if (*p == '/' || *p == '\\') {
            last = p + 1;
        }
        ++p;
    }
    return last;
}

/*
 * Return the extension of a single path component (the bytes after its last
 * '.'), or NULL when the component has no extension.  A component that
 * begins with '.' and contains no other '.' has no extension.
 */
static const char *rg_ext_of_component(const char *comp, size_t *ext_len)
{
    const char *p = comp;
    const char *last_dot = NULL;

    while (*p != '\0') {
        if (*p == '.') {
            last_dot = p;
        }
        ++p;
    }
    if (last_dot == NULL || last_dot == comp) {
        return NULL;
    }
    *ext_len = (size_t)(p - last_dot - 1);
    return last_dot + 1;
}

static int rg_is_zip_head(const uint8_t *p, size_t n)
{
    return n >= 4 && p[0] == 0x50 && p[1] == 0x4B &&
           ((p[2] == 0x03 && p[3] == 0x04) || (p[2] == 0x05 && p[3] == 0x06) ||
            (p[2] == 0x07 && p[3] == 0x08));
}

/*
 * Text that a program exported under an Office name: markup, RTF, a web
 * archive, SYLK, UTF-16, a delimited table, or text in a language that needs
 * more than ASCII.  Plain ASCII alone does not count, because armoured
 * ciphertext (certutil -encode, gpg --armor) looks like that as well.
 */
static int rg_is_export_text(const uint8_t *p, size_t n)
{
    size_t i;
    size_t start = 0;
    int cells = 0;
    int wide = 0;

    if (p[0] == 0xFF && p[1] == 0xFE) {
        return 1;
    }
    if (n > 256) {
        n = 256;
    }
    if (p[0] == 0xEF && p[1] == 0xBB && p[2] == 0xBF) {
        start = 3;
    }
    while (start < n && (p[start] == 0x20 || p[start] == 0x09 || p[start] == 0x0A || p[start] == 0x0D)) {
        ++start;
    }
    for (i = start; i < n; ++i) {
        uint8_t c = p[i];

        if ((c < 0x20 && c != 0x09 && c != 0x0A && c != 0x0D) || c == 0x7F) {
            return 0;
        }
        if (c == 0x09 || c == ',' || c == ';' || c == '|') {
            cells = 1;
        }
        if (c >= 0x80) {
            wide = 1;
        }
    }
    if (start == n) {
        return 1;
    }
    if (p[start] == '<' || (n - start >= 5 && memcmp(p + start, "{\\rtf", 5) == 0) ||
        (n - start >= 13 && memcmp(p + start, "MIME-Version:", 13) == 0)) {
        return 1;
    }
    /* 64 random bytes hold a control byte 99.9 % of the time, so this is text */
    if (wide && n - start >= 64) {
        return 1;
    }
    return cells && p[start] != '-' && p[start] != '{' && p[start] != '[';
}

int rg_ext_mismatch(const char *path, const uint8_t *head, size_t n)
{
    const char *comp;
    const char *ext;
    size_t ext_len;
    rg_kind kind;

    if (path == NULL || head == NULL) {
        return -1;
    }
    comp = rg_last_component(path);
    ext = rg_ext_of_component(comp, &ext_len);
    if (ext == NULL) {
        return -1;
    }
    kind = rg_kind_of_ext(ext, ext_len);
    if (kind == RG_KIND_NONE) {
        return -1;
    }

    switch (kind) {
    case RG_KIND_ZIP:
        if (n < 4) {
            return -1;
        }
        if (rg_is_zip_head(head, n)) {
            return 0;
        }
        /* a password-protected document; zip and jar are never wrapped so */
        if (!rg_ext_eq(ext, ext_len, "zip") && !rg_ext_eq(ext, ext_len, "jar") &&
            memcmp(head, rg_ole_sig, n < 8 ? n : 8) == 0) {
            return -1;
        }
        return 1;

    case RG_KIND_OLE:
        if (n < 8) {
            return -1;
        }
        if (memcmp(head, rg_ole_sig, 8) == 0) {
            return 0;
        }
        if (rg_ext_eq(ext, ext_len, "msi")) {
            return 1;
        }
        if (rg_is_zip_head(head, n)) {
            return -1;
        }
        if (rg_ext_eq(ext, ext_len, "hwp")) {
            return n >= 17 && memcmp(head, "HWP Document File", 17) == 0 ? 0 : 1;
        }
        return rg_is_export_text(head, n) ? -1 : 1;

    case RG_KIND_PDF: {
        size_t start;
        size_t max_start;

        if (n >= 5) {
            max_start = n - 5;
            if (max_start > 1019) {
                max_start = 1019;
            }
            for (start = 0; start <= max_start; ++start) {
                if (memcmp(head + start, "%PDF-", 5) == 0) {
                    return 0;
                }
            }
        }
        if (n >= 1024) {
            return 1;
        }
        return -1;
    }

    case RG_KIND_JPG:
        if (n < 3) {
            return -1;
        }
        return (head[0] == 0xFF && head[1] == 0xD8 && head[2] == 0xFF) ? 0 : 1;

    case RG_KIND_PNG:
        if (n < 8) {
            return -1;
        }
        return memcmp(head, rg_png_sig, 8) == 0 ? 0 : 1;

    case RG_KIND_GIF:
        if (n < 6) {
            return -1;
        }
        if (memcmp(head, "GIF87a", 6) == 0) {
            return 0;
        }
        if (memcmp(head, "GIF89a", 6) == 0) {
            return 0;
        }
        return 1;

    case RG_KIND_FTYP:
        if (n < 8) {
            return -1;
        }
        return memcmp(head + 4, "ftyp", 4) == 0 ? 0 : 1;

    case RG_KIND_NONE:
    default:
        return -1;
    }
}

int rg_double_ext(const char *path)
{
    const char *comp;
    const char *p;
    const char *last_dot;
    const char *prev_dot;
    const char *ext1;
    const char *ext2;
    size_t ext1_len;
    size_t ext2_len;

    if (path == NULL) {
        return 0;
    }
    comp = rg_last_component(path);

    last_dot = NULL;
    prev_dot = NULL;
    p = comp;
    while (*p != '\0') {
        if (*p == '.') {
            prev_dot = last_dot;
            last_dot = p;
        }
        ++p;
    }
    if (last_dot == NULL || prev_dot == NULL) {
        return 0;
    }

    ext2 = last_dot + 1;
    ext2_len = (size_t)(p - ext2);
    if (ext2_len < 1 || ext2_len > 16) {
        return 0;
    }
    if (rg_kind_of_ext(ext2, ext2_len) != RG_KIND_NONE) {
        return 0;
    }
    if (rg_is_excluded_ext(ext2, ext2_len)) {
        return 0;
    }

    /*
     * The '.' before ext1 must itself be an extension separator.  A leading
     * dot of a component is part of the file name (".hwp" has no extension),
     * so ".hwp.locked" is not a known type followed by another extension.
     */
    if (prev_dot == comp) {
        return 0;
    }
    ext1 = prev_dot + 1;
    ext1_len = (size_t)(last_dot - ext1);
    if (ext1_len == 0) {
        return 0;
    }
    if (rg_kind_of_ext(ext1, ext1_len) == RG_KIND_NONE) {
        return 0;
    }
    return 1;
}