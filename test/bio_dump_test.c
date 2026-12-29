/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/bio.h>
#include "internal/nelem.h"
#include "testutil.h"

struct dump_capture {
    char *buf;
    size_t len;
    size_t cap;
    int calls;
    int fail_at;
    int nul_ok;
};

static void dump_capture_reset(struct dump_capture *cap, int fail_at)
{
    cap->len = 0;
    cap->calls = 0;
    cap->fail_at = fail_at;
    cap->nul_ok = 1;
}

static int dump_capture_cb(const void *data, size_t len, void *u)
{
    struct dump_capture *cap = u;
    const char *p = data;

    if (p[len] != '\0')
        cap->nul_ok = 0;
    if (cap->fail_at >= 0 && cap->calls == cap->fail_at)
        return -5;
    cap->calls++;
    if (cap->len + len + 1 > cap->cap) {
        size_t ncap = cap->cap > 0 ? cap->cap * 2 : 4096;
        char *nbuf;

        while (ncap < cap->len + len + 1)
            ncap *= 2;
        nbuf = OPENSSL_realloc(cap->buf, ncap);
        if (nbuf == NULL)
            return -1;
        cap->buf = nbuf;
        cap->cap = ncap;
    }
    memcpy(cap->buf + cap->len, p, len);
    cap->len += len;
    cap->buf[cap->len] = '\0';
    return (int)len;
}

static int ref_dump_indent_cb(int (*cb)(const void *data, size_t len, void *u),
    void *u, const void *v, int len, int indent)
{
    const unsigned char *s = v;
    char buf[289];
    int i, j, rows, dump_width, res, ret = 0;

    if (indent < 0)
        indent = 0;
    else if (indent > 64)
        indent = 64;

    dump_width = 16 - ((indent - (indent > 6 ? 6 : indent) + 3) / 4);
    rows = len / dump_width;
    if (rows * dump_width < len)
        rows++;

    for (i = 0; i < rows; i++) {
        int n = snprintf(buf, sizeof(buf), "%*s%04x - ", indent, "",
            i * dump_width);

        if (n < 0 || (size_t)n >= sizeof(buf))
            return -1;
        for (j = 0; j < dump_width; j++) {
            if (i * dump_width + j >= len)
                strcpy(buf + n, "   ");
            else
                snprintf(buf + n, 4, "%02x%c", s[i * dump_width + j],
                    j == 7 ? '-' : ' ');
            n += 3;
        }
        strcpy(buf + n, "  ");
        n += 2;
        for (j = 0; j < dump_width; j++) {
            unsigned char ch;

            if (i * dump_width + j >= len)
                break;
            ch = s[i * dump_width + j];
            buf[n++] = (ch >= ' ' && ch <= '~') ? (char)ch : '.';
            buf[n] = '\0';
        }
        buf[n++] = '\n';
        buf[n] = '\0';
        res = cb(buf, (size_t)n, u);
        if (res < 0)
            return res;
        ret += res;
    }
    return ret;
}

static int test_bio_dump_empty_and_negative(void)
{
    static const unsigned char dummy[4] = { 1, 2, 3, 4 };
    struct dump_capture cap = { 0 };
    int lens[] = { -100, -1, 0 };
    size_t i;
    int ok = 0;

    for (i = 0; i < OSSL_NELEM(lens); i++) {
        dump_capture_reset(&cap, -1);
        if (!TEST_int_eq(BIO_dump_indent_cb(dump_capture_cb, &cap, dummy,
                             lens[i], 0),
                0)
            || !TEST_int_eq(cap.calls, 0)
            || !TEST_size_t_eq(cap.len, 0))
            goto err;
    }
    ok = 1;
err:
    OPENSSL_free(cap.buf);
    return ok;
}

static int test_bio_dump_known_vectors(void)
{
    static const unsigned char data17[17] = {
        0x00, 0x1f, 0x20, 0x41, 0x42, 0x7e, 0x7f, 0x80,
        0x0a, 0xab, 0xcd, 0xef, 0x12, 0x34, 0x56, 0x78,
        0xff
    };
    static const char expected17[] = "0000 - 00 1f 20 41 42 7e 7f 80-0a ab cd ef 12 34 56 78   .. AB~.......4Vx\n"
                                     "0010 - ff                                                .\n";
    static const char expected7[] = "0000 - 00 1f 20 41 42 7e 7f                              .. AB~.\n";
    static const char expected8[] = "0000 - 00 1f 20 41 42 7e 7f 80-                          .. AB~..\n";
    BIO *bio = NULL;
    char *mem = NULL;
    long memlen;
    int ok = 0;

    if (!TEST_ptr(bio = BIO_new(BIO_s_mem())))
        goto err;
    if (!TEST_int_eq(BIO_dump(bio, data17, sizeof(data17)),
            (int)strlen(expected17)))
        goto err;
    memlen = BIO_get_mem_data(bio, &mem);
    if (!TEST_mem_eq(mem, (size_t)memlen, expected17, strlen(expected17)))
        goto err;

    BIO_free(bio);
    if (!TEST_ptr(bio = BIO_new(BIO_s_mem())))
        goto err;
    if (!TEST_int_eq(BIO_dump(bio, data17, 7), (int)strlen(expected7)))
        goto err;
    memlen = BIO_get_mem_data(bio, &mem);
    if (!TEST_mem_eq(mem, (size_t)memlen, expected7, strlen(expected7)))
        goto err;

    BIO_free(bio);
    if (!TEST_ptr(bio = BIO_new(BIO_s_mem())))
        goto err;
    if (!TEST_int_eq(BIO_dump(bio, data17, 8), (int)strlen(expected8)))
        goto err;
    memlen = BIO_get_mem_data(bio, &mem);
    if (!TEST_mem_eq(mem, (size_t)memlen, expected8, strlen(expected8)))
        goto err;

    ok = 1;
err:
    BIO_free(bio);
    return ok;
}

static int test_bio_dump_indents_and_bytes(void)
{
    static const int indents[] = { -5, 0, 1, 6, 7, 10, 11, 38, 39, 63, 64, 100 };
    static const int lens[] = { 1, 7, 8, 9, 15, 16, 17, 31, 32, 33, 256 };
    unsigned char all256[256];
    struct dump_capture got = { 0 }, exp = { 0 };
    size_t i, ii, li;
    int ok = 0;

    for (i = 0; i < sizeof(all256); i++)
        all256[i] = (unsigned char)i;

    for (ii = 0; ii < OSSL_NELEM(indents); ii++) {
        for (li = 0; li < OSSL_NELEM(lens); li++) {
            int r_got, r_exp;

            dump_capture_reset(&got, -1);
            dump_capture_reset(&exp, -1);
            r_got = BIO_dump_indent_cb(dump_capture_cb, &got, all256,
                lens[li], indents[ii]);
            r_exp = ref_dump_indent_cb(dump_capture_cb, &exp, all256,
                lens[li], indents[ii]);
            if (!TEST_true(got.nul_ok)
                || !TEST_int_eq(r_got, r_exp)
                || !TEST_mem_eq(got.buf, got.len, exp.buf, exp.len))
                goto err;
        }
    }

    ok = 1;
err:
    OPENSSL_free(got.buf);
    OPENSSL_free(exp.buf);
    return ok;
}

static int test_bio_dump_large_offsets(void)
{
    /* Crosses 4->5 digit (0x10000) and 5->6 digit (0x100000) hex offsets */
    const size_t len = 0x100010;
    unsigned char *data = NULL;
    struct dump_capture got = { 0 };
    size_t i;
    int ret, ok = 0;
    const char *p;

    if (!TEST_ptr(data = OPENSSL_malloc(len)))
        goto err;
    for (i = 0; i < len; i++)
        data[i] = (unsigned char)((i * 73 + 11) & 0xff);

    dump_capture_reset(&got, -1);
    ret = BIO_dump_indent_cb(dump_capture_cb, &got, data, (int)len, 0);
    if (!TEST_true(got.nul_ok)
        || !TEST_int_gt(ret, 0)
        || !TEST_size_t_eq((size_t)ret, got.len))
        goto err;

    /* Check exact formatting at 0x0000, 0xfff0, 0x10000, 0xffff0, 0x100000 */
    if (!TEST_ptr(strstr(got.buf, "0000 - "))
        || !TEST_ptr(strstr(got.buf, "\nfff0 - "))
        || !TEST_ptr(strstr(got.buf, "\n10000 - "))
        || !TEST_ptr(strstr(got.buf, "\nffff0 - "))
        || !TEST_ptr(p = strstr(got.buf, "\n100000 - ")))
        goto err;

    /* Verify exact last-row formatting against reference at offset 0x100000 */
    {
        char expected_tail[160];
        int n = snprintf(expected_tail, sizeof(expected_tail),
            "\n100000 - %02x %02x %02x %02x %02x %02x %02x %02x-"
            "%02x %02x %02x %02x %02x %02x %02x %02x   ",
            data[0x100000], data[0x100001], data[0x100002], data[0x100003],
            data[0x100004], data[0x100005], data[0x100006], data[0x100007],
            data[0x100008], data[0x100009], data[0x10000a], data[0x10000b],
            data[0x10000c], data[0x10000d], data[0x10000e], data[0x10000f]);

        if (!TEST_int_gt(n, 0)
            || !TEST_mem_eq(p, (size_t)n, expected_tail, (size_t)n))
            goto err;
    }

    ok = 1;
err:
    OPENSSL_free(got.buf);
    OPENSSL_free(data);
    return ok;
}

static int test_bio_dump_cb_error(void)
{
    unsigned char buf[64];
    struct dump_capture cap = { 0 };
    int fail_at;
    int ok = 0;

    memset(buf, 'A', sizeof(buf));
    for (fail_at = 0; fail_at <= 3; fail_at++) {
        dump_capture_reset(&cap, fail_at);
        if (!TEST_int_eq(BIO_dump_indent_cb(dump_capture_cb, &cap, buf,
                             sizeof(buf), 4),
                -5)
            || !TEST_int_eq(cap.calls, fail_at))
            goto err;
    }
    ok = 1;
err:
    OPENSSL_free(cap.buf);
    return ok;
}

int setup_tests(void)
{
    ADD_TEST(test_bio_dump_empty_and_negative);
    ADD_TEST(test_bio_dump_known_vectors);
    ADD_TEST(test_bio_dump_indents_and_bytes);
    ADD_TEST(test_bio_dump_large_offsets);
    ADD_TEST(test_bio_dump_cb_error);
    return 1;
}
