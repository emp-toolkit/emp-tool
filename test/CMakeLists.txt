# Test cases, organized into subfolders that mirror the source layers
# (runtime / ir / circuits — see docs/test_conventions.md). Tests are fast
# examples + correctness/regression checks; throughput lives in ../bench and is
# not registered with ctest. The target/ctest name stays the file basename;
# only the source path carries the layer folder.

function(add_test_case folder name)
    add_executable(${name} ${folder}/${name}.cpp)
    target_link_libraries(${name} PRIVATE emp-tool::emp-tool)
    # The headers' defaultless Op switches compile in these TUs, so the
    # -Werror=switch tripwire (see ir/visit.h) must apply here too.
    target_compile_options(${name} PRIVATE -Werror=switch)
    set_target_properties(${name} PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
    add_test(NAME ${name}
             COMMAND ${name}
             WORKING_DIRECTORY ${PROJECT_SOURCE_DIR})
endfunction()

# Two-party tests run under ./run, which takes the port from EMP_PORT. Each gets
# its own block of ports, so `ctest -j` never runs two of them on one port. The
# blocks start at 20000, below the range the OS assigns to outgoing connections
# (32768 and up on Linux, 49152 and up on macOS), so no outgoing connection can
# hold a test's port. A test owns EMP_PORT .. EMP_PORT + PORTS - 1 (PORTS
# defaults to 1).
set_property(GLOBAL PROPERTY EMP_TEST_NEXT_PORT 20000)
function(add_test_case_with_run folder name)
    cmake_parse_arguments(ARG "" "PORTS" "" ${ARGN})
    if(NOT ARG_PORTS)
        set(ARG_PORTS 1)
    endif()
    get_property(port GLOBAL PROPERTY EMP_TEST_NEXT_PORT)
    math(EXPR next_port "${port} + ${ARG_PORTS}")
    set_property(GLOBAL PROPERTY EMP_TEST_NEXT_PORT ${next_port})
    add_executable(${name} ${folder}/${name}.cpp)
    target_link_libraries(${name} PRIVATE emp-tool::emp-tool)
    target_compile_options(${name} PRIVATE -Werror=switch)
    set_target_properties(${name} PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
    add_test(NAME ${name}
             COMMAND ${PROJECT_SOURCE_DIR}/run $<TARGET_FILE:${name}>
             WORKING_DIRECTORY ${PROJECT_SOURCE_DIR})
    set_tests_properties(${name} PROPERTIES ENVIRONMENT "EMP_PORT=${port}")
endfunction()

# emp-tool exports PUBLIC cxx_std_20 (the BooleanContext surface requires it), so
# every test already compiles as C++20. This wrapper is a self-documenting marker
# for the context/typed-layer tests.
function(add_test_case_cxx20 folder name)
    add_executable(${name} ${folder}/${name}.cpp)
    target_link_libraries(${name} PRIVATE emp-tool::emp-tool)
    target_compile_features(${name} PRIVATE cxx_std_20)
    target_compile_options(${name} PRIVATE -Werror=switch)
    set_target_properties(${name} PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
    add_test(NAME ${name}
             COMMAND ${name}
             WORKING_DIRECTORY ${PROJECT_SOURCE_DIR})
endfunction()

# Shell-level regression coverage for the two-party process supervisor itself.
add_test(NAME test_run
         COMMAND /bin/bash ${PROJECT_SOURCE_DIR}/test/test_run.sh
                           ${PROJECT_SOURCE_DIR}/run
         WORKING_DIRECTORY ${PROJECT_SOURCE_DIR})
set_tests_properties(test_run PROPERTIES TIMEOUT 20)

if(TARGET empbc-tool)
    add_test(NAME test_empbc_tool
             COMMAND /bin/bash ${PROJECT_SOURCE_DIR}/test/test_empbc_tool.sh
                               $<TARGET_FILE:empbc-tool>
                               ${PROJECT_SOURCE_DIR}/emp-tool/ir/files
             WORKING_DIRECTORY ${PROJECT_SOURCE_DIR})
    set_tests_properties(test_empbc_tool PROPERTIES TIMEOUT 120)
endif()

# ---- runtime/ : core, crypto, io, execution primitives ----
add_test_case(runtime test_aes)
add_test_case(runtime test_block)
add_test_case(runtime test_block_vector)
add_test_case(runtime test_error)
add_test_case(runtime test_ccrh)
add_test_case(runtime test_f2k)
add_test_case(runtime test_hash)
add_test_case(runtime test_mitccrh)
add_test_case(runtime test_prg)
add_test_case(runtime test_prp)
add_test_case(runtime test_rijndael256)

set(_aes_neg_msg
    "ParaEnc: dimensions must be non-negative"
    "ParaEnc: dimensions must be non-negative"
    "AES_opt_key_schedule: key count must be non-negative"
    "aes_ctr_fill_dm: output width must be non-negative")
foreach(neg RANGE 1 4)
    add_executable(aes_contract_neg_${neg} EXCLUDE_FROM_ALL runtime/aes_contract_probes.cpp)
    target_link_libraries(aes_contract_neg_${neg} PRIVATE emp-tool::emp-tool)
    target_compile_definitions(aes_contract_neg_${neg} PRIVATE AES_NEG_CASE=${neg})
    math(EXPR _idx "${neg} - 1")
    list(GET _aes_neg_msg ${_idx} _expect)
    add_test(NAME aes_contract_neg_${neg}
             COMMAND ${CMAKE_COMMAND} --build . --target aes_contract_neg_${neg}
             WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
    set_tests_properties(aes_contract_neg_${neg} PROPERTIES
        PASS_REGULAR_EXPRESSION "${_expect}" RUN_SERIAL TRUE)
endforeach()

set(_crypto_neg_msg
    "MITCCRH: Ahead must be positive"
    "MITCCRH: K must be positive"
    "MITCCRH: H must be positive"
    "vector_inn_prdt_sum_no_red: size must be non-negative"
    "vector_inn_prdt_sum_red: size must be non-negative"
    "vector_inn_prdt_sum_red: size must be non-negative"
    "vector_self_xor: size must be non-negative"
    "uni_hash_coeff_gen: size must be positive"
    "MITCCRH: Ahead must be positive"
    "MITCCRH: K must be positive"
    "MITCCRH: H must be positive"
    "uni_hash_coeff_gen: size must be positive"
    "vector_inn_prdt_sum_red_x4: size must be non-negative"
    "MITCCRH: bit_ceil"
    "MITCCRHBulk: BatchSize must be positive"
    "MITCCRHBulk: K must divide BatchSize"
    "R256_ecb_encrypt_blks: block count must be non-negative"
    "R256_ecb_decrypt_blks: block count must be non-negative"
    "MITCCRH: ReuseShift out of range"
    "MITCCRHBulk: ReuseShift out of range"
    "MITCCRH: bit_ceil"
    "MITCCRHBulk: K must divide BatchSize")
foreach(neg RANGE 1 22)
    add_executable(crypto_contract_neg_${neg} EXCLUDE_FROM_ALL runtime/crypto_contract_probes.cpp)
    target_link_libraries(crypto_contract_neg_${neg} PRIVATE emp-tool::emp-tool)
    target_compile_definitions(crypto_contract_neg_${neg} PRIVATE CRYPTO_NEG_CASE=${neg})
    math(EXPR _idx "${neg} - 1")
    list(GET _crypto_neg_msg ${_idx} _expect)
    add_test(NAME crypto_contract_neg_${neg}
             COMMAND ${CMAKE_COMMAND} --build . --target crypto_contract_neg_${neg}
             WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
    set_tests_properties(crypto_contract_neg_${neg} PROPERTIES
        PASS_REGULAR_EXPRESSION "${_expect}" RUN_SERIAL TRUE)
endforeach()

# Run-time misuse: each case runs one misuse, which must stop the process with
# the case's message (error() exits; the exit status is not what is checked).
set(_crypto_runtime_neg_msg
    "MITCCRH: set_delta\\(\\) was never called"         # 1 MITCCRH::hash_pair
    "MITCCRH: set_delta\\(\\) was never called"         # 2 MITCCRH::delta
    "MITCCRHBulk: set_delta\\(\\) was never called"     # 3 MITCCRHBulk::hash_pair
    "MITCCRHBulk: set_delta\\(\\) was never called"     # 4 MITCCRHBulk::delta
    "MITCCRH: setS\\(\\) was never called"              # 5 MITCCRH::hash
    "MITCCRHBulk: setS\\(\\) was never called"          # 6 MITCCRHBulk::hash
    "MITCCRH: setS\\(\\) was never called")             # 7 MITCCRH::hash_pair
add_executable(crypto_runtime_probes runtime/crypto_runtime_probes.cpp)
target_link_libraries(crypto_runtime_probes PRIVATE emp-tool::emp-tool)
set_target_properties(crypto_runtime_probes PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
foreach(neg RANGE 1 7)
    math(EXPR _idx "${neg} - 1")
    list(GET _crypto_runtime_neg_msg ${_idx} _expect)
    add_test(NAME crypto_runtime_neg_${neg} COMMAND crypto_runtime_probes ${neg})
    set_tests_properties(crypto_runtime_neg_${neg} PROPERTIES
        PASS_REGULAR_EXPRESSION "${_expect}")
endforeach()

add_test_case(runtime test_deterministic_mode)

# Link-time build-consistency guards (runtime/core/abi_guard.h). The positive
# case links like any consumer; each negative case compiles the probe with one
# build option flipped and must fail to link on that option's marker symbol.
# Every case links with section garbage collection, which drops a guard that
# nothing keeps alive. Serial: the cases share one build tree.
function(link_with_section_gc target)
    if(APPLE)
        target_link_options(${target} PRIVATE LINKER:-dead_strip)
    else()
        target_compile_options(${target} PRIVATE -ffunction-sections -fdata-sections)
        target_link_options(${target} PRIVATE LINKER:--gc-sections)
    endif()
endfunction()
add_test_case(runtime abi_guard_probes)     # positive (ABI_NEG_CASE undefined)
link_with_section_gc(abi_guard_probes)
set(_abi_neg_cases 1)
set(_abi_neg_msg "DeterministicModeAbiMarker")   # 1 the other deterministic mode
if(EMP_WITH_BLAKE3)
    list(APPEND _abi_neg_cases 2 3)
    list(APPEND _abi_neg_msg
        "HashAbiMarker"                      # 2 the other default Hash backend
        "FsVariantAbiMarker")                # 3 FS state without BLAKE3
endif()
if(EMP_HASH_BACKEND STREQUAL "blake3")
    set(_abi_other_hash sha256)
else()
    set(_abi_other_hash blake3)
endif()
foreach(neg IN LISTS _abi_neg_cases)
    add_executable(abi_guard_neg_${neg} EXCLUDE_FROM_ALL runtime/abi_guard_probes.cpp)
    target_link_libraries(abi_guard_neg_${neg} PRIVATE emp-tool::emp-tool)
    target_compile_definitions(abi_guard_neg_${neg} PRIVATE
        ABI_NEG_CASE=${neg} ABI_OTHER_HASH=::emp::HashOption::${_abi_other_hash})
    link_with_section_gc(abi_guard_neg_${neg})
    math(EXPR _idx "${neg} - 1")
    list(GET _abi_neg_msg ${_idx} _expect)
    add_test(NAME abi_guard_neg_${neg}
             COMMAND ${CMAKE_COMMAND} --build . --target abi_guard_neg_${neg}
             WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
    set_tests_properties(abi_guard_neg_${neg} PROPERTIES
        PASS_REGULAR_EXPRESSION "${_expect}" RUN_SERIAL TRUE)
endforeach()

add_test_case(runtime test_thread_pool)
add_test_case(runtime test_utils)
# Exception-free public surface (docs/api_conventions.md): compiled with
# -fno-exceptions, so any `throw` reachable from the umbrella fails the build.
add_test_case(runtime test_no_exceptions)
target_compile_options(test_no_exceptions PRIVATE -fno-exceptions)
add_test_case(runtime test_ecc)
add_test_case(runtime test_ro)
add_test_case(runtime test_session_id)
add_test_case(runtime test_io_channel)
add_test_case_with_run(runtime test_netio PORTS 7)   # port .. port + 6
add_test_case_with_run(runtime test_tlsio PORTS 8)   # port .. port + 7
add_test_case(runtime test_traceio)
set_tests_properties(test_netio test_tlsio PROPERTIES TIMEOUT 130)
add_test_case(runtime test_halfgate)         # half-gate garble/eval free functions

# ---- ir/ : context, session, passes, program, builtins ----
add_test_case(ir test_boolean_program)
add_test_case_cxx20(ir test_passes)              # ir/passes.h: count/liveness/schedule/layout
add_test_case_cxx20(ir test_analysis)            # aggregate scalar metrics for tooling/manifests
add_test_case_cxx20(ir test_transform)           # ir/transform.h: make_compact/uncompact (wire-id reuse)
add_test_case_cxx20(ir test_compose)             # frontend/compose.h: opaque run() + ComposePlan + flatten
add_test_case_cxx20(ir test_context)             # BooleanContext concept + contexts cross-check
add_test_case_cxx20(ir test_session_concepts)    # Session/DirectSession/SessionIO + WireValue
add_test_case_cxx20(ir test_chunk_recorder)        # shared chunk recorder: RAII wire + plan_flush
add_test_case_cxx20(ir test_chunked_session)       # chunked-session reveal/artifact boundary checks
add_test_case_cxx20(ir test_dynamic)             # runtime-width session I/O (RuntimeWidthValue) over ClearSession
add_test_case_cxx20(ir test_builtin_circuits)    # AES/SHA/SHA3 IR-replay == live kernels (ir/builtins.h)
add_test_case_cxx20(ir test_simd)                # ir/simd.h: SIMD-batched replay over a bitsliced BulkBooleanContext
add_test_case_cxx20(ir test_computation)         # ir/computation.h + circuit mode (computation_session.h) over ClearSession

# ---- circuits/ : typed values, crypto circuits, frontend ----
add_test_case_cxx20(circuits test_bit)           # per-type value headers over ClearCtx
add_test_case_cxx20(circuits test_bitvec)
add_test_case_cxx20(circuits test_uint)
add_test_case_cxx20(circuits test_int)
add_test_case_cxx20(circuits test_int_context)   # integer operands from another context stop
target_compile_definitions(test_int_context PRIVATE EMP_CONTEXT_CHECKS=1)
add_test_case_cxx20(circuits test_float)
add_test_case_cxx20(circuits test_sort)          # data-oblivious sort over circuit values
add_test_case_cxx20(circuits test_runtime_int)   # DynamicUInt_T / DynamicInt_T
add_test_case_cxx20(circuits test_typed)         # typed values (Bit/BitVec/UInt/Int/Float) over Ctx
add_test_case_cxx20(circuits test_circuit_fn)    # compile-once / run-on-any-context frontend (rec:: value types)
add_test_case_cxx20(circuits test_computation_fn) # typed circuit mode: Circuit + roles, prepare / run
add_test_case_cxx20(circuits test_crypto_aes)    # AES-128 block over the value layer (vector/record/count)
add_test_case_cxx20(circuits test_crypto_sha256) # SHA-256 compression + full-hash wrapper
add_test_case_cxx20(circuits test_crypto_keccak) # Keccak-f[1600] + SHA3-256 wrapper

# Circuit-function contract probes (circuits/frontend). The positive case compiles
# + runs; the negative cases must fail to compile with the EXPECTED contract
# diagnostic. Each test builds the case and its output must match the per-case
# message (PASS_REGULAR_EXPRESSION) — so a build that succeeds (contract stopped
# rejecting) OR fails with a different/changed message both fail the test, which
# bare WILL_FAIL could not catch. Serial: the cases share one build tree.
add_test_case_cxx20(circuits circuit_fn_contract_probes)   # positive (NEG_CASE undefined)
set(_neg_msg
    "not callable with prvalue circuit-value arguments"   # 1  run + lvalue-ref
    "not callable with prvalue circuit-value arguments"   # 2  compile + lvalue-ref
    "must RETURN BY VALUE"                                 # 3  run + ref return
    "must RETURN BY VALUE"                                 # 4  compile + ref return
    "each arg must be a circuit value"                     # 5  compile<int> (not a circuit value)
    "not a plain value"                                    # 6  run + plain return
    "not void"                                             # 7  run + void return
    "callable in BOTH"                                     # 8  compile + both-forms ambiguity
    "circuit value over RecordCtx"                         # 9  compile arg not over RecordCtx
    "every argument must be a circuit value"               # 10 live run plain argument
    "explicit context parameter must be a mutable lvalue"  # 11 generic binary misread as ctx form
    "return value must use the same context type")         # 12 live return from another context type
foreach(neg RANGE 1 12)
    add_executable(circuit_fn_contract_neg_${neg} EXCLUDE_FROM_ALL circuits/circuit_fn_contract_probes.cpp)
    target_link_libraries(circuit_fn_contract_neg_${neg} PRIVATE emp-tool::emp-tool)
    target_compile_features(circuit_fn_contract_neg_${neg} PRIVATE cxx_std_20)
    target_compile_definitions(circuit_fn_contract_neg_${neg} PRIVATE NEG_CASE=${neg})
    math(EXPR _idx "${neg} - 1")
    list(GET _neg_msg ${_idx} _expect)
    add_test(NAME circuit_fn_contract_neg_${neg}
             COMMAND ${CMAKE_COMMAND} --build . --target circuit_fn_contract_neg_${neg}
             WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
    set_tests_properties(circuit_fn_contract_neg_${neg} PROPERTIES
        PASS_REGULAR_EXPRESSION "${_expect}" RUN_SERIAL TRUE)
endforeach()
