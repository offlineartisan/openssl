/*
 * Copyright 1995-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/*
 * Stolen from tjh's ssl/ssl_trc.c stuff.
 */

#include <stdio.h>
#include <string.h>
#include "bio_local.h"

#define DUMP_WIDTH 16
#define DUMP_WIDTH_LESS_INDENT(i) (DUMP_WIDTH - ((i - (i > 6 ? 6 : i) + 3) / 4))

static const char bio_dump_hexdig[] = "0123456789abcdef";

static ossl_inline char *format_offset_hex(char *p, unsigned int off)
{
    if (off <= 0xffffU) {
        p[0] = bio_dump_hexdig[(off >> 12) & 0xfU];
        p[1] = bio_dump_hexdig[(off >> 8) & 0xfU];
        p[2] = bio_dump_hexdig[(off >> 4) & 0xfU];
        p[3] = bio_dump_hexdig[off & 0xfU];
        return p + 4;
    } else {
        unsigned int shift = 16;

        while (shift + 4 < sizeof(off) * 8 && (off >> (shift + 4)) != 0)
            shift += 4;
        for (;;) {
            *p++ = bio_dump_hexdig[(off >> shift) & 0xfU];
            if (shift == 0)
                break;
            shift -= 4;
        }
        return p;
    }
}

static ossl_inline void format_hex_and_ascii(char *hex, char *ascii,
    const unsigned char *row, size_t row_len)
{
    size_t j;

    for (j = 0; j < row_len; j++) {
        unsigned char ch = row[j];

        hex[j * 3] = bio_dump_hexdig[ch >> 4];
        hex[j * 3 + 1] = bio_dump_hexdig[ch & 0xfU];
        hex[j * 3 + 2] = ' ';
    }
    for (j = 0; j < row_len; j++) {
        unsigned char ch = row[j];

#if !defined(CHARSET_EBCDIC)
        ascii[j] = ((unsigned char)(ch - ' ') <= (unsigned char)('~' - ' '))
            ? (char)ch
            : '.';
#else
        ascii[j] = (ch >= os_toascii[' '] && ch <= os_toascii['~'])
            ? (char)os_toebcdic[ch]
            : '.';
#endif /* !defined(CHARSET_EBCDIC) */
    }
}

int BIO_dump_cb(int (*cb)(const void *data, size_t len, void *u),
    void *u, const void *s, int len)
{
    return BIO_dump_indent_cb(cb, u, s, len, 0);
}

int BIO_dump_indent_cb(int (*cb)(const void *data, size_t len, void *u),
    void *u, const void *v, int len, int indent)
{
    const unsigned char *s = v;
    int res, ret = 0;
    /*
     * Maximum line: 64 indent + 2 * sizeof(unsigned int) hex offset +
     * 3 (" - ") + 48 (16 * 3 hex) + 2 ("  ") + 16 ASCII + '\n' + '\0'.
     */
    char buf[64 + sizeof(unsigned int) * 2 + 3 + DUMP_WIDTH * 3 + 2 + DUMP_WIDTH + 2];
    size_t dump_width, offset, ulen;

    if (len <= 0)
        return 0;

    if (indent < 0)
        indent = 0;
    else if (indent > 64)
        indent = 64;

    dump_width = (size_t)DUMP_WIDTH_LESS_INDENT(indent);
    ulen = (size_t)len;

    for (offset = 0; offset < ulen; offset += dump_width) {
        const unsigned char *row = s + offset;
        size_t rem = ulen - offset;
        size_t row_len = rem < dump_width ? rem : dump_width;
        char *p = buf;
        char *ascii;

        if (indent > 0) {
            memset(p, ' ', (size_t)indent);
            p += indent;
        }
        p = format_offset_hex(p, (unsigned int)offset);
        p[0] = ' ';
        p[1] = '-';
        p[2] = ' ';
        p += 3;

        ascii = p + dump_width * 3 + 2;
        format_hex_and_ascii(p, ascii, row, row_len);
        if (row_len > 7)
            p[7 * 3 + 2] = '-';
        if (row_len < dump_width)
            memset(p + row_len * 3, ' ', (dump_width - row_len) * 3);
        p[dump_width * 3] = ' ';
        p[dump_width * 3 + 1] = ' ';
        ascii[row_len] = '\n';
        ascii[row_len + 1] = '\0';

        /*
         * if this is the last call then update the ddt_dump thing so that we
         * will move the selection point in the debug window
         */
        res = cb(buf, (size_t)(ascii - buf) + row_len + 1, u);
        if (res < 0)
            return res;
        ret += res;
    }
    return ret;
}

#ifndef OPENSSL_NO_STDIO
static int write_fp(const void *data, size_t len, void *fp)
{
    return (int)UP_fwrite(data, len, 1, fp);
}

int BIO_dump_fp(FILE *fp, const void *s, int len)
{
    return BIO_dump_cb(write_fp, fp, s, len);
}

int BIO_dump_indent_fp(FILE *fp, const void *s, int len, int indent)
{
    return BIO_dump_indent_cb(write_fp, fp, s, len, indent);
}
#endif

static int write_bio(const void *data, size_t len, void *bp)
{
    if (len > INT_MAX)
        return -1;
    return BIO_write((BIO *)bp, (const char *)data, (int)len);
}

int BIO_dump(BIO *bp, const void *s, int len)
{
    return BIO_dump_cb(write_bio, bp, s, len);
}

int BIO_dump_indent(BIO *bp, const void *s, int len, int indent)
{
    return BIO_dump_indent_cb(write_bio, bp, s, len, indent);
}

int BIO_hex_string(BIO *out, int indent, int width, const void *data,
    int datalen)
{
    const unsigned char *d = data;
    int i, j = 0;

    if (datalen < 1)
        return 1;

    for (i = 0; i < datalen - 1; i++) {
        if (i && !j)
            BIO_printf(out, "%*s", indent, "");

        BIO_printf(out, "%02X:", d[i]);

        if (++j >= width) {
            j = 0;
            BIO_printf(out, "\n");
        }
    }

    if (i && !j)
        BIO_printf(out, "%*s", indent, "");
    BIO_printf(out, "%02X", d[datalen - 1]);
    return 1;
}
