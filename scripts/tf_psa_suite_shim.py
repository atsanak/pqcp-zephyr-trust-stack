#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Turn a TF-PSA-Crypto .function/.data test suite into one C program.

The Zephyr fork of TF-PSA-Crypto ships without the framework/ submodule
that normally generates and runs test suites. This shim keeps the test
bodies verbatim, supplies the few framework macros they use (TEST_EQUAL,
PSA_ASSERT, TEST_CALLOC, TEST_MEMORY_COMPARE, TEST_LE_U, PSA_DONE, data_t)
and calls every .data case. Each case prints PASS or FAIL with its
description; the program exits nonzero on any failure.
"""

import re
import sys
from pathlib import Path

SHIM = r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <psa/crypto.h>
#include <mbedtls/platform.h>
typedef struct { uint8_t *x; uint32_t len; } data_t;
static int shim_fail;
#define SHIM_FAIL(what) do { printf("  failed: %s (line %d)\n", what, __LINE__); \
    shim_fail = 1; goto exit; } while (0)
#define TEST_ASSERT(c) do { if (!(c)) SHIM_FAIL(#c); } while (0)
#define TEST_EQUAL(a, b) do { if ((long long)(a) != (long long)(b)) { \
    printf("  %s = %lld, expected %lld\n", #a, (long long)(a), (long long)(b)); \
    SHIM_FAIL("TEST_EQUAL"); } } while (0)
#define TEST_LE_U(a, b) TEST_ASSERT((unsigned long long)(a) <= (unsigned long long)(b))
#define PSA_ASSERT(e) TEST_EQUAL((e), PSA_SUCCESS)
#define TEST_CALLOC(p, n) do { (p) = calloc(1, (n) ? (n) : 1); TEST_ASSERT((p) != NULL); } while (0)
#define TEST_MEMORY_COMPARE(a, al, b, bl) do { TEST_EQUAL((al), (bl)); \
    TEST_ASSERT(memcmp((a), (b), (al)) == 0); } while (0)
#define PSA_DONE() mbedtls_psa_crypto_free()
static data_t shim_hex(const char *h)
{
    data_t d; size_t n = strlen(h) / 2;
    d.x = calloc(1, n ? n : 1); d.len = (uint32_t)n;
    for (size_t i = 0; i < n; i++) { unsigned v; sscanf(h + 2 * i, "%2x", &v); d.x[i] = (uint8_t)v; }
    return d;
}
'''


def parse_function(text: str) -> tuple[str, dict]:
    header = re.search(r"/\* BEGIN_HEADER \*/(.*?)/\* END_HEADER \*/", text, re.S).group(1)
    cases = {}
    for body in re.findall(r"/\* BEGIN_CASE[^*]*\*/(.*?)/\* END_CASE \*/", text, re.S):
        m = re.search(r"void\s+(\w+)\s*\((.*?)\)", body, re.S)
        params = [p.strip() for p in m.group(2).split(",") if p.strip()]
        if not re.search(r"^\s*exit:", body, re.M):
            # The framework generator adds the label when a case has none.
            body = body[:body.rindex("}")] + "exit:\n    ;\n}\n"
        cases[m.group(1)] = (body, params)
    return header, cases


def split_args(line: str) -> list[str]:
    out, cur, quoted = [], "", False
    for ch in line:
        if ch == '"':
            quoted = not quoted
        if ch == ":" and not quoted:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    out.append(cur)
    return out


def generate(function_file: Path, data_file: Path) -> str:
    header, cases = parse_function(function_file.read_text())
    lines = [l.rstrip("\n") for l in data_file.read_text().splitlines()]
    calls, i, n = [], 0, 0
    while i < len(lines):
        if not lines[i].strip():
            i += 1
            continue
        desc, call = lines[i], lines[i + 1]
        i += 2
        name, *args = split_args(call)
        if name not in cases:
            raise SystemExit(f"{data_file.name}: unknown test function {name}")
        params = cases[name][1]
        if len(args) != len(params):
            raise SystemExit(f"{desc}: {len(args)} arguments for {len(params)} parameters")
        cargs, pre, post = [], [], []
        for k, (a, p) in enumerate(zip(args, params)):
            if p.startswith("data_t"):
                pre.append(f"data_t d{k} = shim_hex({a});")
                cargs.append(f"&d{k}")
                post.append(f"free(d{k}.x);")
            else:
                cargs.append(f"(int)({a})")
        n += 1
        calls.append(
            f'    {{ {" ".join(pre)} shim_fail = 0; {name}({", ".join(cargs)}); '
            f'{" ".join(post)} printf("%s: %s\\n", shim_fail ? "FAIL" : "PASS", '
            f'{desc!r}.replace("\\"", "")); failures += shim_fail; }}'.replace(
                f'{desc!r}.replace("\\"", "")', '"' + desc.replace('"', "'") + '"'))
    bodies = "\n".join(f"static {b.strip()}" for b, _ in cases.values())
    return (SHIM + header + "\n" + bodies + "\nint main(void)\n{\n    int failures = 0;\n"
            + "\n".join(calls) + f'\n    printf("suite {function_file.stem}: %d of {n} cases '
            'failed\\n", failures);\n    return failures ? 1 : 0;\n}\n')


if __name__ == "__main__":
    if len(sys.argv) != 4:
        raise SystemExit("usage: tf_psa_suite_shim.py SUITE.function SUITE.data OUT.c")
    Path(sys.argv[3]).write_text(generate(Path(sys.argv[1]), Path(sys.argv[2])))
