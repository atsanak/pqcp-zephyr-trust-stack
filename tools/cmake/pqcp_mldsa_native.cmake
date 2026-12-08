# Locate mldsa-native for the host tools, in the same order as the module
# build: the ext/ submodule first, then the west workspace copy under
# modules/crypto/. Override with -DPQCP_MLDSA_NATIVE_DIR=<path>.
if(NOT PQCP_MLDSA_NATIVE_DIR)
    foreach(candidate
            "${PQCP_MODULE_ROOT}/ext/mldsa-native"
            "${PQCP_MODULE_ROOT}/../modules/crypto/mldsa-native")
        if(EXISTS "${candidate}/mldsa/mldsa_native.c")
            set(PQCP_MLDSA_NATIVE_DIR "${candidate}")
            break()
        endif()
    endforeach()
endif()
if(NOT PQCP_MLDSA_NATIVE_DIR)
    message(FATAL_ERROR
        "mldsa-native not found. Run 'git submodule update --init' or "
        "'west update', or pass -DPQCP_MLDSA_NATIVE_DIR=<path>.")
endif()
