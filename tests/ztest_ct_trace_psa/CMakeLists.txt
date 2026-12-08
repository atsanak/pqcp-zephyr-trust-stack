# SPDX-License-Identifier: MIT

cmake_minimum_required(VERSION 3.20.0)

set(PQCP_LOCAL_MODULE_ROOT "${CMAKE_CURRENT_LIST_DIR}/../..")
include(${PQCP_LOCAL_MODULE_ROOT}/cmake/pqcp_local_module.cmake)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(pqcp_ztest_ct_trace_psa)

target_sources(app PRIVATE src/main.c)
# -DCT_PSA_COST=1 builds the per-operation cost regions instead of the
# relational decapsulation trace.
if(CT_PSA_COST)
  target_compile_definitions(app PRIVATE CT_PSA_COST=1)
endif()
# Keep the bracketing markers as distinct, un-inlined call sites so the TCG
# plugin can resolve and hook their guest addresses.
target_compile_options(app PRIVATE -fno-inline)
