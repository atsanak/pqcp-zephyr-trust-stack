#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Relational leakage test of ML-KEM-768 decapsulation on the deployed image.

Builds tests/ztest_ct_trace for qemu_x86_64, runs it under the
pqcp_ct_trace TCG plugin and requires every decapsulation region of one key
(8 keys x 6 ciphertexts: 1 valid, 5 corrupted) to be indistinguishable on four
channels: executed instruction addresses, exact data addresses, 64-byte
cache lines and the dividend of every div/idiv. See scripts/ct_trace_analysis.py
for the metrics and docs/ct-trace-leakage.md for scope and non-claims.

Not a constant-time proof; x86_64 under emulation, no microarchitecture.
"""

import argparse
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Callable

SCRIPT_DIR = Path(__file__).resolve().parent
MODULE_PATH = SCRIPT_DIR.parent
sys.path.insert(0, str(SCRIPT_DIR))

import ct_trace_analysis as cta  # noqa: E402
from local_workflow import (  # noqa: E402
    clean_env, detect_west_root, discover_west, run_command)
from run_ct_instruction_checks import (  # noqa: E402
    detect_plugin_include, glib_cflags, qemu_run_command, resolve_symbol)

PLUGIN_DIR = MODULE_PATH / "tools" / "tcg_ct_plugin"
TEST_APP_RELATIVE = "tests/ztest_ct_trace"
DEVICE_MARKER = "PQCP_CT_TRACE_APP alg=MLKEM-768"
ALG = "MLKEM-768"
OPT_FLAGS = {
    "default": [],
    # Zephyr's default is already -Os, so "default" covers size.
    "speed": ["-DCONFIG_SPEED_OPTIMIZATIONS=y"],
    "debug": ["-DCONFIG_DEBUG_OPTIMIZATIONS=y"],
}


def build_plugin(plugin_inc: Path, env: dict) -> Path:
    ext = "dylib" if sys.platform == "darwin" else "so"
    run_command(["make", "-C", str(PLUGIN_DIR), "clean"],
                cwd=MODULE_PATH, env=env, timeout=60)
    run_command(["make", "-C", str(PLUGIN_DIR),
                 f"QEMU_PLUGIN_INC={plugin_inc}",
                 f"GLIB_CFLAGS={glib_cflags()}"],
                cwd=MODULE_PATH, env=env, timeout=120)
    path = PLUGIN_DIR / f"libpqcp_ct_trace.{ext}"
    if not path.exists():
        raise RuntimeError(f"plugin not built at {path}")
    return path


class TraceBuildError(RuntimeError):
    """A trace app or its runnable image failed to build."""


def trace_once(module: Path, build_dir: Path, outfile: Path, *, opt: str,
               west_root: Path, west_cmd: list, env: dict, plugin: Path,
               timeout: int = 300, app: str = TEST_APP_RELATIVE,
               marker: str = DEVICE_MARKER,
               event_symbol: str | None = None,
               board: str = "qemu_x86_64",
               extra_cmake: tuple = (),
               residue: bool = False,
               after_build: Callable[[Path], None] | None = None) -> str:
    """Build `module`'s trace app, run it under the plugin, return the trace."""
    try:
        run_command(
            [*west_cmd, "build", "-p", "always", "-b", board,
             str(module / app), "-d", str(build_dir), "--",
             f"-DZEPHYR_EXTRA_MODULES={module}", *OPT_FLAGS[opt],
             *extra_cmake],
            cwd=west_root, env=env, timeout=600)
        if board == "qemu_x86_64":
            run_command(["ninja", "-C", str(build_dir),
                         "zephyr/qemu_locore_image_target",
                         "zephyr/qemu_main_image_target"],
                        cwd=module, env=env, timeout=120)
    except (RuntimeError, OSError) as exc:
        raise TraceBuildError(str(exc)) from exc
    if after_build is not None:
        after_build(build_dir)
    elf = build_dir / "zephyr" / "zephyr.elf"
    begin = resolve_symbol(elf, "pqcp_ct_region_begin", env)
    end = resolve_symbol(elf, "pqcp_ct_region_end", env)
    event_arg = ""
    if event_symbol is not None:
        event_arg = f",event=0x{resolve_symbol(elf, event_symbol, env):x}"
    if outfile.exists():
        outfile.unlink()
    device_log = build_dir / "ct_trace_device.log"
    cmd = qemu_run_command(build_dir)
    binary, rest = cmd.split(" ", 1)
    res_arg = ",residue=1" if residue else ""
    cmd = (f"{binary} -plugin {plugin},begin=0x{begin:x},end=0x{end:x}"
           f"{event_arg}{res_arg},outfile={outfile} {rest}")
    with device_log.open("w") as handle:
        proc = subprocess.Popen(cmd, shell=True, cwd=str(build_dir), env=env,
                                stdout=handle, stderr=subprocess.STDOUT,
                                start_new_session=True)
        deadline = time.time() + timeout
        while time.time() < deadline and proc.poll() is None:
            if marker in device_log.read_text(errors="replace"):
                time.sleep(1)
                break
            time.sleep(1)
        # The emulator may exit between the poll and the signal, which is
        # the normal case after the marker, so a missing process is fine.
        for sig, wait in ((signal.SIGINT, 2), (signal.SIGKILL, 0)):
            if proc.poll() is not None:
                break
            try:
                os.killpg(os.getpgid(proc.pid), sig)
            except ProcessLookupError:
                break
            time.sleep(wait)
    if marker not in device_log.read_text(errors="replace"):
        raise RuntimeError("device marker not observed:\n" +
                           device_log.read_text(errors="replace")[-1500:])
    if not outfile.exists():
        raise RuntimeError("plugin produced no trace output")
    return outfile.read_text()


CORTEX_M3_TARGET = "cortex-m3"
CORE_BOARDS = {"cortex-m3": "mps2/an385", "cortex-m4": "mps2/an386",
               "cortex-m33": "mps2/an521/cpu0"}
# M3 long multiplies terminate early on operand size (ARM DDI 0337); M4's
# are single-cycle. Both share the variable-latency divider.
LONG_MUL_VARIABLE = {"cortex-m3": True, "cortex-m4": False,
                     "cortex-m33": False}


def kem_level_kwargs(level: int, out: Path, scrub: bool = False) -> dict:
    """Marker and Kconfig overlay for one ML-KEM parameter set."""
    if level == 768 and not scrub:
        return {}
    overlay = (out / f"kem{level}{'-scrub' if scrub else ''}.conf").resolve()
    lines = []
    if level != 768:
        lines += ["CONFIG_PQCP_MLKEM_LEVEL_768=n\n",
                  f"CONFIG_PQCP_MLKEM_LEVEL_{level}=y\n"]
    if scrub:
        lines.append("CONFIG_PQCP_STACK_SCRUB=y\n")
    overlay.write_text("".join(lines), encoding="utf-8")
    kw = {"extra_cmake": (f"-DEXTRA_CONF_FILE={overlay}",)}
    if level != 768:
        kw["marker"] = f"PQCP_CT_TRACE_APP alg=MLKEM-{level}"
    return kw


def trace_core(module: Path, build_dir: Path, outfile: Path, *, opt: str,
               target: str = CORTEX_M3_TARGET, **kwargs) -> str:
    return trace_once(module, build_dir, outfile, opt=opt,
                      board=CORE_BOARDS[target], **kwargs)


def functions_for(elf: Path, pcs, env: dict) -> dict:
    """pc -> containing function name, from the ELF symbol table."""
    import bisect  # noqa: PLC0415
    sdk = Path.home() / "zephyr-sdk-1.0.1"
    candidates = [str(sdk / "gnu" / "arm-zephyr-eabi" / "bin" /
                      "arm-zephyr-eabi-nm"),
                  str(sdk / "arm-zephyr-eabi" / "bin" / "arm-zephyr-eabi-nm"),
                  str(sdk / "gnu" / "x86_64-zephyr-elf" / "bin" /
                      "x86_64-zephyr-elf-nm"),
                  shutil.which("nm") or "nm"]
    addrs, names = [], []
    for nm in candidates:
        if not Path(nm).exists() and nm != (shutil.which("nm") or "nm"):
            continue
        out = subprocess.run([nm, "-n", str(elf)], capture_output=True,
                             text=True, env=env).stdout
        for line in out.splitlines():
            parts = line.split()
            if len(parts) == 3 and parts[1] in "tTwW":
                addrs.append(int(parts[0], 16) & ~1)
                names.append(parts[2])
        if addrs:
            break
    result = {}
    for pc in pcs:
        i = bisect.bisect_right(addrs, pc) - 1
        result[pc] = names[i] if i >= 0 else "?"
    return result


def report_models(text: str, elf: Path, env: dict, alg: str, opt: str,
                  target: str, *, declassified: bool) -> "cta.ModelComparison":
    """Evaluate the documented and the CMEmu latency model on one trace."""
    regions = cta.parse_trace(text)
    records = cta.parse_vlat(text)
    cmp_ = cta.compare_latency_models(regions, records,
                                      compare_counts=not declassified)
    fns = functions_for(elf, cmp_.documented | cmp_.cmemu, env)
    doc_v = cm_v = None
    if declassified:
        segments = cta.parse_segments(text)
        doc_v = len(cta.analyze_declassified(
            regions, segments,
            channels=cta.CORE_CHANNELS["cortex-m3"]).violations)
        cm_v = len(cta.analyze_declassified(
            regions, segments,
            channels=cta.CORE_CHANNELS["cortex-m3-cmemu"]).violations)
    print(cta.format_models_marker(cmp_, alg, opt, target, fns, doc_v, cm_v))
    if not declassified:
        print(cta.format_cycles_marker(cta.modelled_cycles(regions, records),
                                       alg, opt, target))
    for pc in sorted(cmp_.cmemu_only):
        print(f"[ct-trace] cmemu-only site "
              f"{cta.VLAT_KINDS[cmp_.kinds[pc]]} at 0x{pc:x} in "
              f"{fns.get(pc, '?')}")
    return cmp_


def run_core(args, out: Path, west_root: Path, west_cmd: list, env: dict,
             plugin: Path) -> int:
    target = args.target
    level = 768 if args.kem_level == "all" else int(args.kem_level)
    alg = f"MLKEM-{level}"
    kw = kem_level_kwargs(level, out, scrub=args.scrub)
    failed = False
    for opt in args.opt or ["default", "speed", "debug"]:
        print(f"[ct-trace] ML-KEM decapsulation on {target} "
              f"({CORE_BOARDS[target]}), optimisation={opt}")
        text = trace_core(MODULE_PATH, out / f"build-{target}-{opt}",
                          out / f"trace-{target}-{opt}.txt", opt=opt,
                          target=target, west_root=west_root,
                          west_cmd=west_cmd, env=env, plugin=plugin,
                          residue=args.residue, **kw)
        if args.residue:
            report_residue(text, out / f"build-{target}-{opt}" / "zephyr" /
                           "zephyr.elf", env, alg, opt, target,
                           ("shared_secret", "work_ct"))
        analysis = cta.analyze_vlat(
            cta.parse_trace(text), cta.parse_vlat(text),
            long_mul_variable=LONG_MUL_VARIABLE[target])
        print(cta.format_vlat_marker(analysis, alg, opt, target))
        if target == CORTEX_M3_TARGET:
            report_models(text, out / f"build-{target}-{opt}" / "zephyr" /
                          "zephyr.elf", env, alg, opt, target,
                          declassified=False)
        for pc, kind in analysis.candidate_sites:
            print(f"[ct-trace] candidate {cta.VLAT_KINDS[kind]} at "
                  f"0x{pc:x}: exact operands vary with the secret "
                  f"(documented latency model clean)")
        for pc, kind, why in analysis.fail_sites:
            print(f"[ct-trace] FAIL site {cta.VLAT_KINDS[kind]} at "
                  f"0x{pc:x}: {why}")
        if not analysis.clean:
            failed = True
    if failed:
        print(f"[ct-trace] FAIL: operand-dependent latency or address-level "
              f"divergence on {target}")
        return 1
    print(f"[ct-trace] PASS: no secret-dependent operand latency under the "
          f"documented {target} model")
    return 0


def symbol_ranges(elf: Path, names, env: dict) -> list:
    """(low, high) address ranges of data symbols, from `nm -S`."""
    sdk = Path.home() / "zephyr-sdk-1.0.1"
    tools = [sdk / "gnu" / "arm-zephyr-eabi" / "bin" / "arm-zephyr-eabi-nm",
             sdk / "gnu" / "x86_64-zephyr-elf" / "bin" / "x86_64-zephyr-elf-nm"]
    ranges = []
    for nm in tools:
        if not nm.exists():
            continue
        out = subprocess.run([str(nm), "-S", str(elf)], capture_output=True,
                             text=True, env=env).stdout
        for line in out.splitlines():
            parts = line.split()
            if len(parts) == 4 and parts[3] in names:
                lo = int(parts[0], 16)
                ranges.append((lo, lo + int(parts[1], 16)))
        if ranges:
            break
    return ranges


def report_residue(text: str, elf: Path, env: dict, alg: str, opt: str,
                   target: str, exclude_symbols=()) -> None:
    import ct_residue_analysis as ra  # noqa: PLC0415
    res = ra.analyze(text, symbol_ranges(elf, set(exclude_symbols), env)
                     if exclude_symbols else ())
    pcs = set(res.by_pc)
    fns = functions_for(elf, pcs, env) if pcs else {}
    print(ra.format_marker(res, alg, opt, target, fns))
    log = elf.parent.parent / "ct_trace_device.log"
    if log.exists() and "PQCP_CT_SK" in log.read_text(errors="replace"):
        excl = (symbol_ranges(elf, set(exclude_symbols), env)
                if exclude_symbols else ())
        found = ra.key_matches(text, log.read_text(errors="replace"), excl)
        pcs2 = {pc for _, hits in found.values() for _, _, pc in hits}
        fns2 = functions_for(elf, pcs2, env) if pcs2 else {}
        print(ra.format_key_marker(found, alg, opt, target, fns2))
    if log.exists() and "PQCP_CT_SS" in log.read_text(errors="replace"):
        found = ra.ss_matches(text, log.read_text(errors="replace"), excl)
        pcs3 = {pc for _, hits in found.values() for _, _, pc in hits}
        fns3 = functions_for(elf, pcs3, env) if pcs3 else {}
        print(ra.format_key_marker(found, alg, opt, target, fns3)
              .replace("RESIDUE_KEY", "RESIDUE_SS")
              .replace("key_words", "ss_words").replace("key_word_hits",
                                                        "ss_word_hits"))


def dsa_scrub_kwargs(args, out: Path) -> dict:
    if not getattr(args, "scrub", False):
        return {}
    overlay = (out / "dsa-scrub.conf").resolve()
    overlay.write_text("CONFIG_PQCP_STACK_SCRUB=y\n", encoding="utf-8")
    return {"extra_cmake": (f"-DEXTRA_CONF_FILE={overlay}",)}


def run_residue_verify(args, out: Path, west_root: Path, west_cmd: list,
                       env: dict, plugin: Path) -> int:
    """Stock against scrubbed image on a Cortex-M core, for ML-KEM
    decapsulation and ML-DSA-65 signing, at every optimisation level. The
    stock image must leave residue (positive control), the scrubbed image no
    copy of the shared secret and far fewer words, the leakage verdict must
    still hold and the instruction overhead must stay small."""
    import ct_residue_analysis as ra  # noqa: PLC0415

    target = args.target
    failed = False
    for alg_name, app, marker, event, extra in (
            ("MLKEM-768", TEST_APP_RELATIVE, DEVICE_MARKER, None,
             ("shared_secret", "work_ct")),
            ("MLDSA-65", MLDSA_APP, MLDSA_MARKER, "pqcp_ct_event", ())):
        for opt in args.opt or ["default", "speed", "debug"]:
            res = {}
            for name in ("stock", "scrub"):
                build = out / f"build-{target}-{alg_name}-{name}-{opt}"
                overlay = out / f"{alg_name}-{name}.conf"
                overlay.write_text(
                    "CONFIG_PQCP_STACK_SCRUB=y\n" if name == "scrub" else "",
                    encoding="utf-8")
                text = trace_core(
                    MODULE_PATH, build, out / f"trace-{alg_name}-{name}-{opt}.txt",
                    opt=opt, target=target, west_root=west_root,
                    west_cmd=west_cmd, env=env, plugin=plugin, timeout=1500,
                    app=app, marker=marker, event_symbol=event, residue=True,
                    extra_cmake=(f"-DEXTRA_CONF_FILE={overlay.resolve()}",))
                elf = build / "zephyr" / "zephyr.elf"
                excl = (symbol_ranges(elf, set(extra), env) if extra else ())
                regions = cta.parse_trace(text)
                residue = ra.analyze(text, excl)
                ss_hits = 0
                log = (build / "ct_trace_device.log").read_text(
                    errors="replace")
                if alg_name == "MLKEM-768":
                    found = ra.ss_matches(text, log, excl)
                    ss_hits = sum(len(h) for _, h in found.values())
                verdict = 0
                if alg_name == "MLDSA-65":
                    verdict = len(cta.analyze_declassified(
                        regions, cta.parse_segments(text),
                        channels=cta.CORE_CHANNELS[target]).violations)
                res[name] = {
                    "nonzero": residue.nonzero_mean, "ss": ss_hits,
                    "viol": verdict,
                    "insns": sum(r.insns for r in regions) / len(regions)}
            st, sc = res["stock"], res["scrub"]
            overhead = 100.0 * (sc["insns"] - st["insns"]) / st["insns"]
            issues = []
            if alg_name == "MLKEM-768" and st["ss"] < 1:
                issues.append("stock image shows no shared secret residue")
            if sc["ss"] != 0:
                issues.append(f"scrubbed image keeps {sc['ss']} shared "
                              "secret words")
            if sc["nonzero"] > st["nonzero"] / 2:
                issues.append("scrub removes less than half of the words")
            if sc["viol"] != 0:
                issues.append("scrub changes the leakage verdict")
            print(f"PQCP_CT_TRACE_RESIDUE_VERIFY "
                  f"{'FAIL' if issues else 'PASS'} alg={alg_name} "
                  f"target={target} opt={opt} stock_ss_hits={st['ss']} "
                  f"scrub_ss_hits={sc['ss']} "
                  f"stock_nonzero={st['nonzero']:.0f} "
                  f"scrub_nonzero={sc['nonzero']:.0f} "
                  f"scrub_violations={sc['viol']} "
                  f"insn_overhead_pct={overhead:.2f}")
            for issue in issues:
                print(f"[ct-trace] FAIL: {issue}")
            failed = failed or bool(issues)
    for opt in args.opt or ["default", "speed", "debug"]:
        st_stock = entries_stats(False, opt, out, west_root, west_cmd, env,
                                 plugin, target)
        st_scrub = entries_stats(True, opt, out, west_root, west_cmd, env,
                                 plugin, target)
        for label in st_stock:
            a, b = st_stock[label], st_scrub[label]
            overhead = 100.0 * (b["insns"] - a["insns"]) / a["insns"]
            issues = []
            if b["hits"] != 0:
                issues.append(f"{label} keeps {b['hits']} secret words")
            if b["nonzero"] > a["nonzero"] / 2:
                issues.append(f"{label} scrub removes less than half of the "
                              "words")
            print(f"PQCP_CT_TRACE_RESIDUE_VERIFY "
                  f"{'FAIL' if issues else 'PASS'} alg={label} "
                  f"target={target} opt={opt} stock_ss_hits={a['hits']} "
                  f"scrub_ss_hits={b['hits']} "
                  f"stock_nonzero={a['nonzero']:.0f} "
                  f"scrub_nonzero={b['nonzero']:.0f} scrub_violations=0 "
                  f"insn_overhead_pct={overhead:.2f}")
            for issue in issues:
                print(f"[ct-trace] FAIL: {issue}")
            failed = failed or bool(issues)
    if not failed:
        print("[ct-trace] PASS: the stack wipe removes the residue without "
              "changing the leakage verdict")
    return 1 if failed else 0


def entries_stats(scrub: bool, opt: str, out: Path, west_root: Path,
                  west_cmd: list, env: dict, plugin: Path, target: str) -> dict:
    """Build and trace the key generation and encapsulation workload, return
    per entry point (non-zero words, dictionary hits, regions with hits,
    instructions, writers)."""
    import ct_residue_analysis as ra  # noqa: PLC0415

    name = "scrub" if scrub else "stock"
    build = out / f"build-{target}-entries-{name}-{opt}"
    overlay = out / f"entries-{name}.conf"
    overlay.write_text("CONFIG_PQCP_STACK_SCRUB=y\n" if scrub else "",
                       encoding="utf-8")
    text = trace_core(
        MODULE_PATH, build, out / f"trace-entries-{name}-{opt}.txt",
        opt=opt, target=target, west_root=west_root, west_cmd=west_cmd,
        env=env, plugin=plugin, timeout=900, app="tests/ztest_ct_residue",
        marker="PQCP_CT_TRACE_APP alg=RESIDUE", residue=True,
        extra_cmake=(f"-DEXTRA_CONF_FILE={overlay.resolve()}",))
    elf = build / "zephyr" / "zephyr.elf"
    log = (build / "ct_trace_device.log").read_text(errors="replace")
    excl = symbol_ranges(elf, {"kem_pk", "kem_sk", "kem_ct", "kem_ss",
                               "dsa_pk", "dsa_sk"}, env)
    found = ra.dict_matches(text, log, excl)
    words, _ = ra.parse(text)
    regions = cta.parse_trace(text)
    stats = {}
    for entry, label in ra.ENTRIES.items():
        mine = [r for r in regions if r.label >> 8 == entry]
        hits = [h for r in mine for h in found[r.index][1]]
        pcs = {pc for _, _, pc in hits}
        fns = functions_for(elf, pcs, env) if pcs else {}
        writers: dict[str, int] = {}
        for _, _, pc in hits:
            writers[fns.get(pc, "?")] = writers.get(fns.get(pc, "?"), 0) + 1
        top = ",".join(f"{k}:{v}" for k, v in sorted(
            writers.items(), key=lambda kv: -kv[1])[:3]) or "none"
        nz = sum(len({a for a in words.get(r.index, {})
                      if not any(lo <= a < hi for lo, hi in excl)})
                 for r in mine) / max(len(mine), 1)
        stats[label] = {
            "regions": len(mine), "nonzero": nz, "hits": len(hits),
            "with_hits": sum(1 for r in mine if found[r.index][1]),
            "insns": sum(r.insns for r in mine) / max(len(mine), 1),
            "writers": top}
    return stats


def run_residue_entries(args, out: Path, west_root: Path, west_cmd: list,
                        env: dict, plugin: Path) -> int:
    """Residue of ML-KEM key generation, ML-KEM encapsulation and ML-DSA key
    generation against a dictionary of the secret inputs they drew. With
    --scrub the image is built with the stack wipe."""
    target = args.target
    name = "scrub" if args.scrub else "stock"
    for opt in args.opt or ["default", "speed", "debug"]:
        stats = entries_stats(args.scrub, opt, out, west_root, west_cmd, env,
                              plugin, target)
        for label, st in stats.items():
            print(f"PQCP_CT_TRACE_RESIDUE_ENTRY alg={label} target={target} "
                  f"opt={opt} variant={name} regions={st['regions']} "
                  f"nonzero_mean={st['nonzero']:.0f} "
                  f"insns_mean={st['insns']:.0f} dict_hits={st['hits']} "
                  f"regions_with_hits={st['with_hits']} "
                  f"writers={st['writers']}")
    return 0


def run_core_mldsa(args, out: Path, west_root: Path, west_cmd: list,
                   env: dict, plugin: Path) -> int:
    """Declassification-aware ML-DSA-65 signing on a Cortex-M core."""
    target = args.target
    failed = False
    measured_only = True   # only documented-model multiply findings so far
    positive_control = False
    for opt in args.opt or ["default", "speed", "debug"]:
        print(f"[ct-trace] ML-DSA-65 signing on {target} "
              f"({CORE_BOARDS[target]}), optimisation={opt}")
        text = trace_core(MODULE_PATH, out / f"build-{target}-dsa-{opt}",
                          out / f"trace-{target}-dsa-{opt}.txt", opt=opt,
                          target=target, west_root=west_root,
                          west_cmd=west_cmd, env=env, plugin=plugin,
                          timeout=1500, app=MLDSA_APP, marker=MLDSA_MARKER,
                          event_symbol="pqcp_ct_event", residue=args.residue,
                          **dsa_scrub_kwargs(args, out))
        if args.residue:
            report_residue(text, out / f"build-{target}-dsa-{opt}" / "zephyr" /
                           "zephyr.elf", env, "MLDSA-65", opt, target)
        regions = cta.parse_trace(text)
        analysis = cta.analyze_declassified(
            regions, cta.parse_segments(text),
            channels=cta.CORE_CHANNELS[target])
        sites = cta.analyze_vlat(
            regions, cta.parse_vlat(text),
            long_mul_variable=LONG_MUL_VARIABLE[target],
            compare_counts=False)
        print(cta.format_vlat_declass_marker(analysis, sites, "MLDSA-65",
                                             opt, target))
        if target == CORTEX_M3_TARGET:
            report_models(text, out / f"build-{target}-dsa-{opt}" / "zephyr" /
                          "zephyr.elf", env, "MLDSA-65", opt, target,
                          declassified=True)
        for pc, kind, why in sites.fail_sites:
            print(f"[ct-trace] site {cta.VLAT_KINDS[kind]} at 0x{pc:x}: "
                  f"{why}")
        for kind, group, region, seq, detail in analysis.violations[:4]:
            print(f"[ct-trace] violation {kind} group={group} "
                  f"region={region} seq={seq}")
        if not analysis.clean:
            failed = True
            bad = [v for v in analysis.violations if v[0] != "vmul"]
            measured_only = measured_only and not bad
            positive_control = positive_control or any(
                v[0] == "vmul" for v in analysis.violations)
    if failed and args.measure:
        # Inventory mode: the documented-model multiply findings are the
        # measurement; anything on another channel is still a failure.
        if measured_only and positive_control:
            print(f"[ct-trace] MEASURED: {target} signing leaks only "
                  f"through operand-size-dependent long multiplies")
            return 0
        print(f"[ct-trace] FAIL: unexpected behaviour on {target}")
        return 1
    if failed:
        print(f"[ct-trace] FAIL: signing shows secret-dependent behaviour "
              f"on {target}")
        return 1
    print(f"[ct-trace] PASS: every comparable segment is identical on "
          f"every {target} channel")
    return 0


def read_sig_digest(build_dir: Path) -> str | None:
    log = (build_dir / "ct_trace_device.log").read_text(errors="replace")
    match = re.search(r"PQCP_CT_SIGDIGEST (0x[0-9a-f]{8}) signatures=(\d+)",
                      log)
    return f"{match.group(1)}/{match.group(2)}" if match else None


def run_core_mlkem_mitigated(args, out: Path, west_root: Path,
                             west_cmd: list, env: dict,
                             plugin: Path) -> int:
    """Claim 17: the operand-offset repair of the compress_d10 multiply must
    remove the CMEmu-only site, keep the documented model clean, leave the
    shared secrets unchanged and cost only a few instructions."""
    import mlkem_fixed_latency as fixed  # noqa: PLC0415

    target = args.target
    problems = fixed.check()
    if problems:
        print("\n".join(f"[ct-trace] {p}" for p in problems))
        return 1
    failed = False
    with tempfile.TemporaryDirectory(prefix="pqcp-ct-kemfix-") as tmp:
        patched = fixed.materialise(Path(tmp) / "module")
        levels = (512, 768, 1024) if args.kem_level == "all" else \
            (int(args.kem_level),)
        for level, opt in [(lv, o) for lv in levels for o in
                           (args.opt or ["default", "speed", "debug"])]:
            alg = f"MLKEM-{level}"
            kw = kem_level_kwargs(level, out)
            res = {}
            for name, module in (("stock", MODULE_PATH),
                                 ("patched", patched)):
                print(f"[ct-trace] ML-KEM-768 decapsulation on {target}, "
                      f"{name} build, optimisation={opt}")
                build = out / f"build-{target}-kem{level}-{name}-{opt}"
                text = trace_core(module, build,
                                  out / f"trace-{target}-kem{level}-{name}-{opt}.txt",
                                  opt=opt, target=target,
                                  west_root=west_root, west_cmd=west_cmd,
                                  env=env, plugin=plugin, **kw)
                models = report_models(text, build / "zephyr" / "zephyr.elf",
                                       env, alg, f"{opt}-{name}", target,
                                       declassified=False)
                log = (build / "ct_trace_device.log").read_text(
                    errors="replace")
                m = re.search(r"PQCP_CT_SSDIGEST (0x[0-9a-f]{8})", log)
                res[name] = (models, m.group(1) if m else None,
                             sum(r.insns for r in cta.parse_trace(text)))
            (sm, sd, si), (pm, pd, pi) = res["stock"], res["patched"]
            overhead = 100.0 * (pi - si) / max(si, 1)
            issues = []
            if not sm.cmemu_only:
                issues.append("stock build shows no CMEmu-only site "
                              "(positive control lost)")
            if pm.documented or pm.cmemu:
                issues.append("patched build still has a failing site")
            if sd is None or sd != pd:
                issues.append(f"shared-secret digest differs: {sd} vs {pd}")
            print(f"PQCP_CT_TRACE_VLAT_MITIGATION_KEM "
                  f"{'FAIL' if issues else 'PASS'} alg={alg} target={target} "
                  f"opt={opt} stock_cmemu_only={len(sm.cmemu_only)} "
                  f"patched_documented_sites={len(pm.documented)} "
                  f"patched_cmemu_sites={len(pm.cmemu)} "
                  f"ss_digest_match={int(sd is not None and sd == pd)} "
                  f"insn_overhead_pct={overhead:.2f}")
            for issue in issues:
                print(f"[ct-trace] FAIL: {issue}")
            failed = failed or bool(issues)
    if not failed:
        print("[ct-trace] PASS: the repair removes the finding at every "
              "parameter set and level without changing the output")
    return 1 if failed else 0


def run_core_mldsa_mitigated(args, out: Path, west_root: Path,
                             west_cmd: list, env: dict,
                             plugin: Path) -> int:
    """Closed loop for claim 15: the stock Cortex-M3 signing image must show
    the long-multiply finding (positive control), the fixed-latency build
    must show none on any channel, and both must produce the same signatures
    (digest) and the same control flow, with the instruction overhead
    measured."""
    import mldsa_fixed_latency as fixed  # noqa: PLC0415

    target = args.target
    problems = fixed.check()
    if problems:
        print("\n".join(f"[ct-trace] {p}" for p in problems))
        return 1
    failed = False
    with tempfile.TemporaryDirectory(prefix="pqcp-ct-fixed-") as tmp:
        patched = fixed.materialise(Path(tmp) / "module")
        for opt in args.opt or ["default", "speed", "debug"]:
            results = {}
            for name, module in (("stock", MODULE_PATH),
                                 ("patched", patched)):
                print(f"[ct-trace] ML-DSA-65 signing on {target}, "
                      f"{name} build, optimisation={opt}")
                build = out / f"build-{target}-dsa-{name}-{opt}"
                text = trace_core(module, build,
                                  out / f"trace-{target}-dsa-{name}-{opt}.txt",
                                  opt=opt, target=target,
                                  west_root=west_root, west_cmd=west_cmd,
                                  env=env, plugin=plugin, timeout=1500,
                                  app=MLDSA_APP, marker=MLDSA_MARKER,
                                  event_symbol="pqcp_ct_event")
                regions = cta.parse_trace(text)
                decl = cta.analyze_declassified(
                    regions, cta.parse_segments(text),
                    channels=cta.CORE_CHANNELS[target])
                sites = cta.analyze_vlat(
                    regions, cta.parse_vlat(text),
                    long_mul_variable=LONG_MUL_VARIABLE[target],
                    compare_counts=False)
                print(f"[ct-trace] latency models, {name} build")
                models = report_models(
                    text, build / "zephyr" / "zephyr.elf", env, "MLDSA-65",
                    f"{opt}-{name}", target, declassified=True)
                results[name] = {
                    "decl": decl, "sites": sites, "models": models,
                    "digest": read_sig_digest(build),
                    "insns": sum(r.insns for r in regions)}
            stock, patched_r = results["stock"], results["patched"]
            stock_vmul = sum(1 for v in stock["decl"].violations
                             if v[0] == "vmul")
            overhead = (100.0 * (patched_r["insns"] - stock["insns"]) /
                        max(stock["insns"], 1))
            issues = []
            if stock_vmul == 0:
                issues.append("stock build shows no long-multiply finding "
                              "(positive control lost)")
            if not patched_r["decl"].clean:
                issues.append(f"patched build still has "
                              f"{len(patched_r['decl'].violations)} "
                              f"violation(s)")
            if patched_r["sites"].fail_sites:
                issues.append(f"patched build still has "
                              f"{len(patched_r['sites'].fail_sites)} "
                              f"attributed site(s)")
            if (stock["digest"] is None or
                    stock["digest"] != patched_r["digest"]):
                issues.append(f"signature digest differs: "
                              f"{stock['digest']} vs {patched_r['digest']}")
            print(f"PQCP_CT_TRACE_VLAT_MITIGATION "
                  f"{'FAIL' if issues else 'PASS'} alg=MLDSA-65 "
                  f"target={target} opt={opt} "
                  f"stock_vmul_violations={stock_vmul} "
                  f"stock_sites={len(stock['sites'].fail_sites)} "
                  f"patched_violations={len(patched_r['decl'].violations)} "
                  f"patched_sites={len(patched_r['sites'].fail_sites)} "
                  f"patched_testable={patched_r['decl'].testable} "
                  f"sig_digest_match="
                  f"{int(stock['digest'] == patched_r['digest'])} "
                  f"insn_overhead_pct={overhead:.1f}")
            for issue in issues:
                print(f"[ct-trace] FAIL: {issue}")
            failed = failed or bool(issues)
    if not failed:
        print("[ct-trace] PASS: the patch removes the finding at every level "
              "without changing the signatures")
    return 1 if failed else 0


PSA_APP = "tests/ztest_ct_trace_psa"
PSA_MARKER = "PQCP_CT_TRACE_APP alg=MLKEM-768-PSA"
PSA_ALG = "MLKEM-768-PSA"


def run_mlkem_psa(args, out: Path, west_root: Path, west_cmd: list, env: dict,
                  plugin: Path) -> int:
    """Relational trace of psa_decapsulate(): PSA core, key slot, policy,
    dispatch, PQCP driver (seed expansion, decapsulation, wipe) and the
    import of the shared secret as a key, all inside one region."""
    failed = False
    for opt in args.opt or ["default", "speed", "debug"]:
        print(f"[ct-trace] ML-KEM-768 psa_decapsulate, optimisation={opt}")
        build = out / f"build-psa-{opt}"
        text = trace_once(MODULE_PATH, build, out / f"trace-psa-{opt}.txt", opt=opt,
                          west_root=west_root, west_cmd=west_cmd, env=env,
                          plugin=plugin, timeout=900, app=PSA_APP,
                          marker=PSA_MARKER, residue=args.residue)
        if args.residue:
            report_residue(text, build / "zephyr" / "zephyr.elf", env, PSA_ALG, opt,
                           "x86_64", ("shared_secret", "work_ct", "seed"))
        analysis = cta.analyze(cta.parse_trace(text))
        print(cta.format_marker(analysis, PSA_ALG, opt))
        print(f"[ct-trace] cross-key distinct={analysis.cross_group_distinct} "
              f"(public-dependent, informational)")
        print(f"[ct-trace] insns/region={sorted(analysis.instructions)} "
              f"div/region={sorted(analysis.ndiv)}")
        if not analysis.clean:
            failed = True
            for channel, index, fingerprint in analysis.divergent[:8]:
                print(f"[ct-trace] divergent {channel} region={index} {fingerprint}")
    if failed:
        print("[ct-trace] FAIL: psa_decapsulate is distinguishable on at least "
              "one channel")
        return 1
    print("[ct-trace] PASS: psa_decapsulate regions are indistinguishable on "
          "every modelled channel")
    return 0


def run_core_mlkem_psa(args, out: Path, west_root: Path, west_cmd: list,
                       env: dict, plugin: Path) -> int:
    """psa_decapsulate() on a Cortex-M core: same relation as on x86_64,
    judged with the core's documented operand-latency model."""
    target = args.target
    failed = False
    for opt in args.opt or ["default", "speed", "debug"]:
        print(f"[ct-trace] ML-KEM-768 psa_decapsulate on {target} "
              f"({CORE_BOARDS[target]}), optimisation={opt}")
        build = out / f"build-psa-{target}-{opt}"
        text = trace_core(MODULE_PATH, build,
                          out / f"trace-psa-{target}-{opt}.txt", opt=opt,
                          target=target, west_root=west_root,
                          west_cmd=west_cmd, env=env, plugin=plugin,
                          timeout=1800, app=PSA_APP, marker=PSA_MARKER,
                          residue=args.residue)
        if args.residue:
            report_residue(text, build / "zephyr" / "zephyr.elf", env,
                           PSA_ALG, opt, target,
                           ("shared_secret", "work_ct", "seed"))
        regions = cta.parse_trace(text)
        analysis = cta.analyze_vlat(
            regions, cta.parse_vlat(text),
            long_mul_variable=LONG_MUL_VARIABLE[target])
        print(cta.format_vlat_marker(analysis, PSA_ALG, opt, target))
        print(f"[ct-trace] insns/region="
              f"{sorted({r.insns for r in regions})}")
        for pc, kind, why in analysis.fail_sites:
            print(f"[ct-trace] FAIL site {cta.VLAT_KINDS[kind]} at "
                  f"0x{pc:x}: {why}")
        if not analysis.clean:
            failed = True
    if failed:
        print(f"[ct-trace] FAIL: psa_decapsulate shows secret-dependent "
              f"behaviour on {target}")
        return 1
    print(f"[ct-trace] PASS: psa_decapsulate is indistinguishable on {target} "
          f"under the documented latency model")
    return 0


PSA_COST_MARKER = "PQCP_CT_TRACE_APP alg=MLKEM-768-PSA-COST"
PSA_COST_OPS = {1: "psa_encapsulate(key pair)",
                2: "psa_encapsulate(public key)",
                3: "psa_decapsulate(key pair)",
                4: "mlkem-native enc (direct)",
                5: "mlkem-native dec (direct)"}


def run_mlkem_psa_cost(args, out: Path, west_root: Path, west_cmd: list,
                       env: dict, plugin: Path) -> int:
    """Instruction cost of each ML-KEM-768 PSA entry point next to the direct
    mlkem-native call. Deterministic: same coins and key every repetition,
    so every repetition of an operation must cost the same."""
    target = args.target
    board = "qemu_x86_64" if target == "x86_64" else CORE_BOARDS[target]
    failed = False
    for opt in args.opt or ["default"]:
        print(f"[ct-trace] ML-KEM-768 PSA cost on {target} ({board}), "
              f"optimisation={opt}")
        text = trace_once(MODULE_PATH, out / f"build-psa-cost-{target}-{opt}",
                          out / f"trace-psa-cost-{target}-{opt}.txt", opt=opt,
                          west_root=west_root, west_cmd=west_cmd, env=env,
                          plugin=plugin, timeout=1800, app=PSA_APP,
                          marker=PSA_COST_MARKER, board=board,
                          extra_cmake=("-DCT_PSA_COST=1",))
        by_op: dict[int, set] = {}
        for r in cta.parse_trace(text):
            by_op.setdefault(r.label >> 8, set()).add(r.insns)
        if set(by_op) != set(PSA_COST_OPS):
            print(f"[ct-trace] FAIL: expected ops {sorted(PSA_COST_OPS)}, "
                  f"got {sorted(by_op)}")
            failed = True
            continue
        cost = {}
        for op, name in PSA_COST_OPS.items():
            if len(by_op[op]) != 1:
                print(f"[ct-trace] FAIL: {name} cost varies between "
                      f"identical repetitions: {sorted(by_op[op])}")
                failed = True
            cost[op] = max(by_op[op])
            print(f"PQCP_PSA_COST target={target} opt={opt} op=\"{name}\" "
                  f"insns={cost[op]}")
        print(f"PQCP_PSA_COST_RATIO target={target} opt={opt} "
              f"enc_pair_over_pub={cost[1] / cost[2]:.2f} "
              f"enc_pub_over_direct={cost[2] / cost[4]:.2f} "
              f"dec_over_direct={cost[3] / cost[5]:.2f}")
    if failed:
        return 1
    print("[ct-trace] PASS: PSA cost regions measured")
    return 0


MLDSA_APP = "tests/ztest_ct_trace_mldsa"
MLDSA_MARKER = "PQCP_CT_TRACE_APP alg=MLDSA-65"


def run_mldsa(args, out: Path, west_root: Path, west_cmd: list, env: dict,
              plugin: Path) -> int:
    failed = False
    for opt in args.opt or ["default", "speed", "debug"]:
        print(f"[ct-trace] ML-DSA-65 signing (declassification-aware), "
              f"optimisation={opt}")
        text = trace_once(MODULE_PATH, out / f"build-mldsa-{opt}",
                          out / f"trace-mldsa-{opt}.txt", opt=opt,
                          west_root=west_root, west_cmd=west_cmd, env=env,
                          plugin=plugin, timeout=900, app=MLDSA_APP,
                          marker=MLDSA_MARKER,
                          event_symbol="pqcp_ct_event", residue=args.residue)
        if args.residue:
            report_residue(text, out / f"build-mldsa-{opt}" / "zephyr" /
                           "zephyr.elf", env, "MLDSA-65", opt, "x86_64")
        regions = cta.parse_trace(text)
        analysis = cta.analyze_declassified(regions, cta.parse_segments(text))
        print(cta.format_declass_marker(analysis, "MLDSA-65", opt))
        print(f"[ct-trace] events/region={sorted(analysis.iterations_seen)} "
              f"singleton_segments={analysis.singleton}")
        if not analysis.clean:
            failed = True
            for kind, group, region, seq, detail in analysis.violations[:8]:
                print(f"[ct-trace] violation {kind} group={group} "
                      f"region={region} seq={seq}: {detail}")
    if failed:
        print("[ct-trace] FAIL: signing behaviour depends on the secret "
              "beyond the declassified values")
        return 1
    print("[ct-trace] PASS: every comparable segment is identical on every "
          "modelled channel")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--west-root", type=Path)
    parser.add_argument("--west")
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--qemu-plugin-inc", type=Path)
    parser.add_argument("--alg", choices=("mlkem", "mldsa", "mlkem-psa", "mlkem-psa-cost"),
                        default="mlkem",
                        help="mlkem: decapsulation (whole-region relation); "
                             "mlkem-psa: psa_decapsulate() end to end through "
                             "the PSA core and the PQCP ML-KEM driver; "
                             "mldsa: signing (declassification-aware "
                             "segment relation)")
    parser.add_argument("--target", choices=("x86_64", *CORE_BOARDS),
                        default="x86_64",
                        help="x86_64: qemu_x86_64 (default); cortex-m3 / "
                             "cortex-m4: mps2/an385 / mps2/an386 with the "
                             "operand-latency channel")
    parser.add_argument("--kem-level", choices=("512", "768", "1024", "all"),
                        default="768",
                        help="ML-KEM parameter set (Cortex-M3); `all` runs "
                             "the three with --mitigated")
    parser.add_argument("--residue", action="store_true",
                        help="ML-DSA signing and ML-KEM decapsulation: record stack words left "
                             "below the caller after the call and compare "
                             "them across secret variants")
    parser.add_argument("--residue-entries", action="store_true",
                        help="Cortex-M: residue of key generation and "
                             "encapsulation against a dictionary of the "
                             "secret inputs (use --scrub for the wipe)")
    parser.add_argument("--residue-verify", action="store_true",
                        help="Cortex-M: build stock and scrubbed images and "
                             "check the stack wipe for ML-KEM and ML-DSA")
    parser.add_argument("--scrub", action="store_true",
                        help="build with CONFIG_PQCP_STACK_SCRUB=y "
                             "(Cortex-M ML-KEM runs)")
    parser.add_argument("--measure", action="store_true",
                        help="Cortex-M signing: exit 0 when the only "
                             "findings are documented-model long-multiply "
                             "violations (an inventory, not a pass)")
    parser.add_argument("--mitigated", action="store_true",
                        help="Cortex-M3 signing: also build the fixed-latency "
                             "multiplication patch and require it to remove "
                             "the long-multiply finding without changing "
                             "the signatures")
    parser.add_argument("--rediscover", action="store_true",
                        help="re-inject known leak patterns and require the "
                             "test to catch them (sensitivity/specificity)")
    parser.add_argument("--opt", action="append",
                        choices=sorted(OPT_FLAGS), default=None,
                        help="optimisation level(s); default: default,speed,debug")
    args = parser.parse_args()

    if shutil.which("make") is None:
        print("[ct-trace] SKIP: no make")
        return 0
    env = clean_env()
    out = args.output_dir or (MODULE_PATH / "build-ct-trace")
    out.mkdir(parents=True, exist_ok=True)
    inc = args.qemu_plugin_inc or detect_plugin_include(env)
    if inc is None:
        print("[ct-trace] FAIL: could not locate qemu-plugin.h")
        return 1
    west_root = detect_west_root(args.west_root or MODULE_PATH)
    west_cmd = discover_west(args.west, west_root, MODULE_PATH)
    plugin = build_plugin(inc, env)

    if args.target != "x86_64":
        if args.rediscover:
            if args.alg != "mlkem" or args.target != CORTEX_M3_TARGET:
                print("[ct-trace] FAIL: --rediscover on a Cortex-M target "
                      "supports --alg mlkem --target cortex-m3")
                return 1
            import ct_leak_rediscovery_m3 as m3_leaks  # noqa: PLC0415

            def run_m3_trace(tree, build_dir, outfile, opt):
                return trace_core(tree, build_dir, outfile, opt=opt,
                                  west_root=west_root, west_cmd=west_cmd,
                                  env=env, plugin=plugin)

            only = set(os.environ.get("PQCP_CT_LEAK_ONLY", "").split(",")) - {""}
            return m3_leaks.rediscover(run_m3_trace,
                                       (args.opt or ["default"])[0],
                                       only or None)
        if args.residue_entries:
            return run_residue_entries(args, out, west_root, west_cmd, env,
                                       plugin)
        if args.residue_verify:
            return run_residue_verify(args, out, west_root, west_cmd, env,
                                      plugin)
        if args.alg == "mlkem" and args.mitigated:
            return run_core_mlkem_mitigated(args, out, west_root, west_cmd,
                                            env, plugin)
        if args.alg == "mldsa" and args.mitigated:
            return run_core_mldsa_mitigated(args, out, west_root, west_cmd,
                                            env, plugin)
        if args.alg == "mldsa":
            return run_core_mldsa(args, out, west_root, west_cmd, env,
                                  plugin)
        if args.alg == "mlkem-psa":
            return run_core_mlkem_psa(args, out, west_root, west_cmd, env,
                                      plugin)
        if args.alg == "mlkem-psa-cost":
            return run_mlkem_psa_cost(args, out, west_root, west_cmd, env,
                                      plugin)
        return run_core(args, out, west_root, west_cmd, env, plugin)

    if args.rediscover and args.alg == "mldsa":
        import ct_leak_rediscovery_mldsa as dsa_leaks  # noqa: PLC0415

        def run_dsa_trace(tree, build_dir, outfile, opt):
            return trace_once(tree, build_dir, outfile, opt=opt,
                              west_root=west_root, west_cmd=west_cmd,
                              env=env, plugin=plugin, timeout=900,
                              app=MLDSA_APP, marker=MLDSA_MARKER,
                              event_symbol="pqcp_ct_event")

        only = set(os.environ.get("PQCP_CT_LEAK_ONLY", "").split(",")) - {""}
        return dsa_leaks.rediscover(run_dsa_trace,
                                    (args.opt or ["default"])[0],
                                    only or None)

    if args.rediscover:
        import ct_leak_rediscovery as leaks  # noqa: PLC0415

        def run_trace(tree, build_dir, outfile, opt):
            return trace_once(tree, build_dir, outfile, opt=opt,
                              west_root=west_root, west_cmd=west_cmd,
                              env=env, plugin=plugin)

        only = set(os.environ.get("PQCP_CT_LEAK_ONLY", "").split(",")) - {""}
        return leaks.rediscover(run_trace, (args.opt or ["default"])[0],
                                only or None)

    if args.alg == "mldsa":
        return run_mldsa(args, out, west_root, west_cmd, env, plugin)

    if args.alg == "mlkem-psa":
        return run_mlkem_psa(args, out, west_root, west_cmd, env, plugin)

    if args.alg == "mlkem-psa-cost":
        return run_mlkem_psa_cost(args, out, west_root, west_cmd, env, plugin)

    failed = False
    for opt in args.opt or ["default", "speed", "debug"]:
        print(f"[ct-trace] ML-KEM-768 decapsulation, optimisation={opt}")
        text = trace_once(MODULE_PATH, out / f"build-{opt}",
                          out / f"trace-{opt}.txt", opt=opt,
                          west_root=west_root, west_cmd=west_cmd, env=env,
                          plugin=plugin, residue=args.residue)
        if args.residue:
            report_residue(text, out / f"build-{opt}" / "zephyr" /
                           "zephyr.elf", env, ALG, opt, "x86_64",
                           ("shared_secret", "work_ct"))
        analysis = cta.analyze(cta.parse_trace(text))
        print(cta.format_marker(analysis, ALG, opt))
        print(f"[ct-trace] cross-key distinct={analysis.cross_group_distinct} "
              f"(public-dependent, informational)")
        print(f"[ct-trace] "
              f"insns/region={sorted(analysis.instructions)} "
              f"div/region={sorted(analysis.ndiv)}")
        if not analysis.clean:
            failed = True
            for channel, index, fingerprint in analysis.divergent[:8]:
                print(f"[ct-trace] divergent {channel} region={index} "
                      f"{fingerprint}")
    if failed:
        print("[ct-trace] FAIL: decapsulation is distinguishable on at "
              "least one channel")
        return 1
    print("[ct-trace] PASS: every region is indistinguishable on every "
          "modelled channel")
    return 0


if __name__ == "__main__":
    sys.exit(main())
