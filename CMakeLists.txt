cmake_minimum_required(VERSION 3.25)

project(ck-core-fs-lib VERSION 0.5.0 LANGUAGES C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)
find_package(Threads REQUIRED)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MSVC)
  # Decode Unicode path literals consistently across Windows code pages.
  add_compile_options(/utf-8)
endif()

option(CK_CORE_FS_BUILD_BROWSER "Build the higher-level C++ file browser models" ON)
option(CK_CORE_FS_TEST_NATIVE_CLOSE_HOOKS "Enable compiled failure-only Windows native close regression seams" OFF)
option(CK_CORE_FS_TEST_JOURNAL_TEMPORARY_CLEANUP
  "Build the standalone Windows journal temporary-close regression with uniform safe hooks" OFF)

set(CK_CORE_FS_SOURCES
  src/files/ancestor_walk_job.cpp
  src/files/attributes.cpp
  src/files/publication_receipt.cpp
  src/files/transfer_reconciliation.cpp
  src/files/child_lookup.cpp
  src/files/data_channels.cpp
  src/files/data_layout.cpp
  src/files/destination_batch_job.cpp
  src/files/destination_conflict_projection.cpp
  src/files/destination_directory_assessment.cpp
  src/files/destination_names_job.cpp
  src/files/directory_access.cpp
  src/files/directory_cursor.cpp
  src/files/directory_entry_probe.cpp
  src/files/directory_index_record.cpp
  src/files/directory_index_store.cpp
  src/files/directory_inventory_job.cpp
  src/files/directory_listing.cpp
  src/files/directory_name_rules.cpp
  src/files/file_limits.cpp
  src/files/file_metadata.cpp
  src/files/frozen_inventory.cpp
  src/files/fscrypt_key_status.cpp
  src/files/fscrypt_policy.cpp
  src/files/held_child.cpp
  src/files/inode_flags.cpp
  src/files/integrity_info.cpp
  src/files/link_metadata.cpp
  src/files/location_info.cpp
  src/files/location_relation.cpp
  src/files/monotonic_clock.cpp
  src/files/name_limits.cpp
  src/files/name_mapping.cpp
  src/files/native_delete_recovery_evidence.cpp
  src/files/native_filesystem.cpp
  src/files/native_name.cpp
  src/files/native_operation_delete_tree.cpp
  src/files/native_operation_recovery.cpp
  src/files/native_operation_recovery_evidence.cpp
  src/files/native_path.cpp
  src/files/object_inventory_job.cpp
  src/files/opened_entry.cpp
  src/files/operation_batch_job.cpp
  src/files/operation_commit_job.cpp
  src/files/operation_consent.cpp
  src/files/operation_copy_job.cpp
  src/files/operation_evidence_assembly.cpp
  src/files/operation_evidence_job.cpp
  src/files/operation_execution_job.cpp
  src/files/operation_journal.cpp
  src/files/operation_journal_file.cpp
  src/files/prepared_journal_root.cpp
  src/files/operation_metadata_job.cpp
  src/files/operation_plan_assembly.cpp
  src/files/operation_planning_coordinator.cpp
  src/files/operation_recovery.cpp
  src/files/operation_review.cpp
  src/files/operation_topology_projection.cpp
  src/files/preservation_capability_diff.cpp
  src/files/recursive_inventory_job.cpp
  src/files/security.cpp
  src/files/sha256.cpp
  src/files/source_capability_projection.cpp
  src/files/source_target_job.cpp
  src/files/storage_info.cpp
  src/files/stream_copy_job.cpp
  src/files/unicode_scalar.cpp
  src/files/windows_directory_record.cpp
  src/files/windows_name.cpp
  src/files/windows_parent_record.cpp
  src/files/windows_stream_records.cpp
)

add_library(ck_core_fs_engine STATIC ${CK_CORE_FS_SOURCES})
target_sources(ck_core_fs_engine PRIVATE
  src/files/preservation_policy.cpp
  src/files/metadata_replay_primitives.cpp
  src/files/metadata_capture_support.cpp
  src/files/comparison_plan.cpp
  src/files/conflict_rules.cpp
  src/files/sync_baseline.cpp
  src/files/metadata_ownership_digest.cpp
  src/files/sync_session.cpp
  src/files/sync_session_reader_epoch.cpp)
target_sources(ck_core_fs_engine PRIVATE src/files/native_trash.cpp)
target_compile_definitions(ck_core_fs_engine PRIVATE CK_FS_POLICY_STATIC)
add_library(ck_file_engine ALIAS ck_core_fs_engine)
set_target_properties(ck_core_fs_engine PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_include_directories(ck_core_fs_engine
  PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src/files>
         $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
         $<INSTALL_INTERFACE:include/ck-core-fs>
         $<INSTALL_INTERFACE:include>)
target_compile_features(ck_core_fs_engine PUBLIC cxx_std_20)
target_link_libraries(ck_core_fs_engine PUBLIC Threads::Threads)

# Pane ordering/filtering and index views depend on browser policy. The reusable
# directory_index_record/store primitives remain in the engine below this layer.
if(CK_CORE_FS_BUILD_BROWSER)
  add_library(ck_core_fs_browser STATIC
    src/files/directory_index_listing_job.cpp
    src/files/directory_index_lookup.cpp
    src/files/directory_index_marks.cpp
    src/files/directory_index_sort_job.cpp
    src/files/indexed_pane.cpp
    src/files/indexed_pane_marks.cpp
    src/files/indexed_pane_refresh.cpp
    src/files/indexed_pane_sources.cpp
    src/files/pane_acquire_job.cpp
    src/files/pane_command.cpp
    src/files/pane_filter.cpp
    src/files/pane_listing_job.cpp
    src/files/pane_model.cpp
    src/files/pane_order.cpp
    src/files/pane_page.cpp
    src/files/pane_refresh_job.cpp)
  add_library(ck_files_core ALIAS ck_core_fs_browser)
  set_target_properties(ck_core_fs_browser PROPERTIES POSITION_INDEPENDENT_CODE ON)
  target_link_libraries(ck_core_fs_browser PUBLIC ck_core_fs_engine)
endif()

add_library(ck_files_platform STATIC)
target_sources(ck_files_platform PRIVATE
  src/files/native_operation_journal_id.cpp
  src/files/native_operation_copy_job.cpp
  src/files/native_operation_move_job.cpp
  src/files/regular_metadata_preservation.cpp
  src/files/metadata_replay.cpp
  src/files/metadata_capture_job.cpp
  src/files/transfer_preflight.cpp
  src/files/native_regular_metadata_job.cpp
  src/files/held_child_metadata.cpp
  src/files/sync_session_native.cpp
  src/files/private_journal_scope.cpp
  src/files/private_journal_membership.cpp
  src/files/platform/native_sync_session_lease.cpp)
set_target_properties(ck_files_platform PROPERTIES POSITION_INDEPENDENT_CODE ON)
if(WIN32)
  target_sources(ck_files_platform PRIVATE
    src/files/platform/metadata_windows.cpp
    src/files/platform/private_journal_scope_windows.cpp
    src/files/platform/private_journal_membership_windows.cpp
    src/files/platform/index_file_windows.cpp
    src/files/platform/operation_journal_file_windows.cpp
    src/files/platform/sync_session_windows.cpp
    src/files/platform/trash_windows.cpp
    src/files/platform/home_windows.cpp)
  target_link_libraries(ck_files_platform PRIVATE ntdll advapi32 bcrypt userenv)
else()
  target_sources(ck_files_platform PRIVATE
    src/files/platform/metadata_posix.cpp
    src/files/platform/private_journal_scope_posix.cpp
    src/files/platform/private_journal_membership_posix.cpp
    src/files/platform/index_file_posix.cpp
    src/files/platform/operation_journal_file_posix.cpp
    src/files/platform/sync_session_posix.cpp
    src/files/platform/home_posix.cpp)
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_sources(ck_files_platform PRIVATE
      src/files/platform/linux_anonymous_staging.cpp
      src/files/platform/linux_mount_root.cpp)
  endif()
endif()
target_link_libraries(ck_files_platform PUBLIC ck_core_fs_engine)
target_include_directories(ck_files_platform PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src/files>)
target_compile_features(ck_files_platform PUBLIC cxx_std_20)

# Native operation composition depends on the platform boundary. Keep it above
# the portable engine so static consumers have a directed dependency graph;
# platform implementations can call portable codecs without an archive cycle.
add_library(ck_core_fs_native STATIC
  src/files/reviewed_tree_plan.cpp
  src/files/native_archive_write_job.cpp
  src/files/native_main_content_job.cpp
  src/files/regular_execution_source.cpp
  src/files/directory_execution_source.cpp
  src/files/directory_metadata_apply.cpp
  src/files/directory_metadata_verify.cpp
  src/files/native_directory_replay_job.cpp
  src/files/native_directory_replay_verifier.cpp
  src/files/retained_target.cpp
  src/files/action_jobs.cpp
  src/files/native_sync_observation.cpp
  src/files/metadata_semantic_digest.cpp
  src/files/native_sync_ledger.cpp
  src/files/native_sync_coordinator.cpp
  src/files/native_sync_resolution.cpp
  src/files/native_sync_hierarchy_binding.cpp
  src/files/verified_copy_retry.cpp)
set_target_properties(ck_core_fs_native PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_link_libraries(ck_core_fs_native PUBLIC ck_files_platform)
target_compile_features(ck_core_fs_native PUBLIC cxx_std_20)

add_library(ck_file_engine_c_objects OBJECT src/c-api/ck_file_engine.cpp src/c-api/preservation_policy_c.cpp
  src/c-api/comparison_plan_c.cpp src/c-api/tree_c.cpp src/c-api/actions_c.cpp src/c-api/session_c.cpp
  src/c-api/retry_c.cpp src/c-api/journal_root_c.cpp src/c-api/search_c.cpp src/c-api/preflight_c.cpp)
set_target_properties(ck_file_engine_c_objects PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_compile_features(ck_file_engine_c_objects PRIVATE cxx_std_20)
target_compile_definitions(ck_file_engine_c_objects PRIVATE CK_FILE_ENGINE_BUILD)
target_link_libraries(ck_file_engine_c_objects PRIVATE ck_core_fs_native)
if(WIN32)
  target_compile_definitions(ck_file_engine_c_objects PRIVATE NOMINMAX)
endif()
add_library(ck_file_engine_c SHARED $<TARGET_OBJECTS:ck_file_engine_c_objects>)
target_compile_features(ck_file_engine_c PUBLIC cxx_std_20)
target_compile_definitions(ck_file_engine_c PRIVATE CK_FILE_ENGINE_BUILD)
target_include_directories(ck_file_engine_c
  PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
         $<INSTALL_INTERFACE:include>)
target_link_libraries(ck_file_engine_c PRIVATE ck_core_fs_native)
if(WIN32)
  target_compile_definitions(ck_file_engine_c PRIVATE NOMINMAX)
endif()
# Each C ABI runtime owns its private C++ implementation and internal calls.
# Public C declarations explicitly retain their default export visibility.
foreach(_ck_private_target ck_core_fs_engine ck_files_platform ck_core_fs_native ck_file_engine_c_objects)
  set_target_properties(${_ck_private_target} PROPERTIES
    CXX_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN YES)
endforeach()
if(CMAKE_EXECUTABLE_FORMAT STREQUAL "ELF")
  include(CheckLinkerFlag)
  # An embedding project may use STATIC_LIBRARY compiler probes. Linker flags
  # must still be checked by a real link, never passed to the archiver. Keep
  # the caller's setting intact and use fresh cache keys after older probes.
  set(_ck_c_exports "${CMAKE_CURRENT_SOURCE_DIR}/cmake/ck_core_fs_exports.map")
  block()
    set(CMAKE_TRY_COMPILE_TARGET_TYPE EXECUTABLE)
    check_linker_flag(CXX "LINKER:-Bsymbolic-functions" CK_FS_LINKER_HAS_BSYMBOLIC_FUNCTIONS)
    check_linker_flag(CXX "LINKER:--exclude-libs,ALL" CK_FS_LINKER_HAS_EXCLUDE_LIBS_ALL)
    check_linker_flag(CXX "LINKER:--version-script,${_ck_c_exports}" CK_FS_LINKER_HAS_C_EXPORT_MAP)
  endblock()
  if(NOT CK_FS_LINKER_HAS_BSYMBOLIC_FUNCTIONS)
    message(FATAL_ERROR "ELF packaging requires local binding of internal SDK function calls")
  endif()
  if(NOT CK_FS_LINKER_HAS_EXCLUDE_LIBS_ALL)
    message(FATAL_ERROR "ELF packaging requires hiding private archive symbols")
  endif()
  if(NOT CK_FS_LINKER_HAS_C_EXPORT_MAP)
    message(FATAL_ERROR "ELF packaging requires an explicit public C export boundary")
  endif()
  target_link_options(ck_file_engine_c PRIVATE "LINKER:-Bsymbolic-functions"
    "LINKER:--exclude-libs,ALL" "LINKER:--version-script,${_ck_c_exports}")
  set_property(TARGET ck_file_engine_c APPEND PROPERTY LINK_DEPENDS "${_ck_c_exports}")
endif()
set_target_properties(ck_file_engine_c PROPERTIES
  OUTPUT_NAME ck-core-fs-lib
  VERSION ${PROJECT_VERSION}
  SOVERSION 0.5)
if(WIN32)
  # An older 0.3 DLL must not satisfy a new consumer's required imports.
  # Keep the import-library/CMake target name stable; version the runtime DLL.
  set_target_properties(ck_file_engine_c PROPERTIES RUNTIME_OUTPUT_NAME ck-core-fs-lib-0.5)
endif()

include(CTest)
if(BUILD_TESTING)
  # Internal failure seams must have one definition across every existing SDK
  # target and every later fixture TU, on POSIX as well as Windows. Directory
  # scope includes targets created above. This is deliberately NOT a PUBLIC or
  # installed usage requirement: production (BUILD_TESTING=OFF) has no storage
  # or loads, and private installed test consumers require a matching cohort.
  add_compile_definitions(CK_FS_INTERNAL_TEST_HOOKS=1)
  add_compile_definitions(CK_FS_LEGACY_NATIVE_TEST_OBSERVERS)
endif()
if(CK_CORE_FS_TEST_JOURNAL_TEMPORARY_CLEANUP)
  if(NOT BUILD_TESTING OR NOT WIN32)
    message(FATAL_ERROR "Journal temporary cleanup regression requires BUILD_TESTING on Windows")
  endif()
  if(CK_CORE_FS_TEST_NATIVE_CLOSE_HOOKS)
    message(FATAL_ERROR "Standalone journal cleanup registration must not enable the separate native-close suite switch")
  endif()
endif()
if(WIN32 AND BUILD_TESTING)
  # The always-registered hierarchy OOM fixture uses the compiled close seam.
  # Directory scope covers every existing SDK target and later C wrapper,
  # Browser and fixture TU, keeping inline hook definitions uniform. Never
  # link this fixture against a prebuilt SDK with different hook/CRT flags.
  # CK_CORE_FS_TEST_NATIVE_CLOSE_HOOKS still controls the separate rename suite;
  # production builds (BUILD_TESTING=OFF) retain the callback-free definitions.
  add_compile_definitions(CK_FS_NATIVE_CLOSE_TEST_HOOKS)
endif()
if(BUILD_TESTING)
  if(CMAKE_EXECUTABLE_FORMAT STREQUAL "ELF")
    add_executable(ck_fs_elf_session_interposition_tests
      tests/elf_session_interposition_tests.c tests/elf_probe_cpp_runtime.cpp)
    target_include_directories(ck_fs_elf_session_interposition_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
    target_link_libraries(ck_fs_elf_session_interposition_tests PRIVATE ${CMAKE_DL_LIBS})
    set_target_properties(ck_fs_elf_session_interposition_tests PROPERTIES ENABLE_EXPORTS ON)
    add_dependencies(ck_fs_elf_session_interposition_tests ck_file_engine_c)
    add_test(NAME elf_session_interposition COMMAND ck_fs_elf_session_interposition_tests $<TARGET_FILE:ck_file_engine_c>)
  endif()
  enable_testing()
  add_executable(ck_fs_publication_preflight_tests tests/publication_preflight_tests.cpp)
  target_link_libraries(ck_fs_publication_preflight_tests PRIVATE ck_files_platform)
  if(MSVC)
    target_compile_options(ck_fs_publication_preflight_tests PRIVATE /UNDEBUG)
  else()
    target_compile_options(ck_fs_publication_preflight_tests PRIVATE -UNDEBUG -Wall -Wextra -Wpedantic -Werror)
  endif()
  add_test(NAME publication_preflight_contract COMMAND ck_fs_publication_preflight_tests)

  add_executable(ck_fs_transfer_reconciliation_tests tests/transfer_reconciliation_tests.cpp)
  target_link_libraries(ck_fs_transfer_reconciliation_tests PRIVATE ck_core_fs_engine)
  if(MSVC)
    target_compile_options(ck_fs_transfer_reconciliation_tests PRIVATE /UNDEBUG)
  else()
    target_compile_options(ck_fs_transfer_reconciliation_tests PRIVATE -UNDEBUG -Wall -Wextra -Wpedantic -Werror)
  endif()
  add_test(NAME transfer_reconciliation_contract COMMAND ck_fs_transfer_reconciliation_tests)

  find_package(Python3 REQUIRED COMPONENTS Interpreter)
  add_test(NAME internal_test_hook_source_guard COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/tools/check_internal_test_hooks.py
    --source ${CMAKE_CURRENT_SOURCE_DIR})
  set_tests_properties(internal_test_hook_source_guard PROPERTIES
    TIMEOUT 30 LABELS "source;internal-test-profile")
  # ELF export surface is checked independently of the interposition probe.
  if(CMAKE_EXECUTABLE_FORMAT STREQUAL "ELF")
    add_test(NAME elf_export_surface COMMAND ${Python3_EXECUTABLE}
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_elf_exports.py
      ${CMAKE_NM} $<TARGET_FILE:ck_file_engine_c> ${CMAKE_CURRENT_SOURCE_DIR}/include)
    add_test(NAME elf_embedded_linker_probes COMMAND ${CMAKE_COMMAND}
      -S ${CMAKE_CURRENT_SOURCE_DIR}/tests/elf_linker_probe
      -B ${CMAKE_CURRENT_BINARY_DIR}/elf-linker-probe
      "-DCMAKE_C_COMPILER=${CMAKE_C_COMPILER}"
      "-DCMAKE_CXX_COMPILER=${CMAKE_CXX_COMPILER}"
      "-DCMAKE_C_FLAGS=${CMAKE_C_FLAGS}"
      "-DCMAKE_CXX_FLAGS=${CMAKE_CXX_FLAGS}"
      "-DCMAKE_EXE_LINKER_FLAGS=${CMAKE_EXE_LINKER_FLAGS}")
    set_tests_properties(elf_embedded_linker_probes PROPERTIES TIMEOUT 60)
  endif()
  set(CK_CORE_FS_SHARED_TSAN_RUNTIME "" CACHE FILEPATH "Exact shared TSan runtime selected by qualification")
  if(CK_CORE_FS_SHARED_TSAN_RUNTIME)
    if(NOT CMAKE_EXECUTABLE_FORMAT STREQUAL "ELF" OR NOT EXISTS "${CK_CORE_FS_SHARED_TSAN_RUNTIME}")
      message(FATAL_ERROR "Shared TSan runtime qualification requires an existing ELF runtime")
    endif()
    add_executable(ck_fs_tsan_allocator_runtime_tests tests/tsan_allocator_runtime_tests.cpp)
    target_compile_features(ck_fs_tsan_allocator_runtime_tests PRIVATE cxx_std_20)
    target_link_libraries(ck_fs_tsan_allocator_runtime_tests PRIVATE Threads::Threads ${CMAKE_DL_LIBS})
    add_test(NAME tsan_allocator_runtime COMMAND ${Python3_EXECUTABLE}
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/run_tsan_allocator_runtime.py
      $<TARGET_FILE:ck_fs_tsan_allocator_runtime_tests> ${CK_CORE_FS_SHARED_TSAN_RUNTIME})
  endif()
  # Mixed C++/C qualification must contain ONE native implementation. Linking
  # the native static archives and the C shared library into the same process
  # duplicates RTTI/state and triggers a genuine ASan ODR violation. Reuse the
  # exact C wrapper objects with the same native archives for these tests.
  # Pure C ABI/job/installed-consumer tests still load the actual shared library.
  add_library(ck_file_engine_c_test_support STATIC $<TARGET_OBJECTS:ck_file_engine_c_objects>)
  target_link_libraries(ck_file_engine_c_test_support PUBLIC ck_core_fs_native)
  target_include_directories(ck_file_engine_c_test_support PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
  target_compile_definitions(ck_file_engine_c_test_support INTERFACE
    CK_FILE_ENGINE_STATIC CK_FS_POLICY_STATIC CK_FS_SESSION_STATIC)
  set(CK_CORE_FS_NATIVE_TEST_ROOT "${CMAKE_CURRENT_BINARY_DIR}/tasks" CACHE PATH
    "Explicit native fixture root; private-store/ownership tests need an ownership-enforcing filesystem")
  if(NOT IS_ABSOLUTE "${CK_CORE_FS_NATIVE_TEST_ROOT}")
    message(FATAL_ERROR "CK_CORE_FS_NATIVE_TEST_ROOT must be absolute")
  endif()
  file(MAKE_DIRECTORY "${CK_CORE_FS_NATIVE_TEST_ROOT}")
  add_executable(ck_fs_preflight_lifetime_tests tests/preflight_lifetime_tests.cpp)
  target_link_libraries(ck_fs_preflight_lifetime_tests PRIVATE ck_file_engine_c_test_support)
  if(MSVC)
    target_compile_options(ck_fs_preflight_lifetime_tests PRIVATE /UNDEBUG)
  else()
    target_compile_options(ck_fs_preflight_lifetime_tests PRIVATE -UNDEBUG -Wall -Wextra -Wpedantic -Werror)
  endif()
  add_test(NAME preflight_nonjoining_lifetime COMMAND ck_fs_preflight_lifetime_tests)
  set_tests_properties(preflight_nonjoining_lifetime PROPERTIES TIMEOUT 30)
  add_executable(ck_fs_preflight_c11 tests/preflight_c11.c)
  target_link_libraries(ck_fs_preflight_c11 PRIVATE ck_file_engine_c)
  if(MSVC)
    target_compile_options(ck_fs_preflight_c11 PRIVATE /UNDEBUG)
  else()
    target_compile_options(ck_fs_preflight_c11 PRIVATE -UNDEBUG -Wall -Wextra -Wpedantic -Werror)
  endif()
  add_test(NAME preflight_c11_native COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/run_preflight.py $<TARGET_FILE:ck_fs_preflight_c11> ${CK_CORE_FS_NATIVE_TEST_ROOT})
  set_tests_properties(preflight_c11_native PROPERTIES TIMEOUT 60
    ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};PYTHONDONTWRITEBYTECODE=1")

  if(CK_CORE_FS_BUILD_BROWSER)
    add_executable(ck_fs_indexed_mark_binding_tests tests/indexed_mark_binding_tests.cpp)
    target_link_libraries(ck_fs_indexed_mark_binding_tests PRIVATE ck_core_fs_browser ck_core_fs_native)
    add_test(NAME indexed_mark_binding
      COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/run_native_fixture.py"
      "$<TARGET_FILE:ck_fs_indexed_mark_binding_tests>" "${CK_CORE_FS_NATIVE_TEST_ROOT}")
    set_tests_properties(indexed_mark_binding PROPERTIES TIMEOUT 180 LABELS "browser;native"
      ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
  endif()
  add_executable(ck_fs_c_api_error_oom_tests tests/c_api_error_oom_tests.cpp)
  target_link_libraries(ck_fs_c_api_error_oom_tests PRIVATE ck_file_engine_c_test_support)
  add_test(NAME c_api_error_oom COMMAND ck_fs_c_api_error_oom_tests)
  set_tests_properties(c_api_error_oom PROPERTIES TIMEOUT 60 LABELS "c-api;allocation-failure"
    ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
  add_executable(ck_fs_operation_batch_finalization_tests tests/operation_batch_finalization_tests.cpp)
  target_link_libraries(ck_fs_operation_batch_finalization_tests PRIVATE ck_core_fs_engine)
  foreach(mode cancel cancel-error cancel-exception cancel-oom uncertain uncertain-oom)
    add_test(NAME operation_batch_finalization_${mode} COMMAND ck_fs_operation_batch_finalization_tests ${mode})
    set_tests_properties(operation_batch_finalization_${mode} PROPERTIES TIMEOUT 60 LABELS "finalization;allocation-failure"
      ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
  endforeach()
  add_executable(ck_fs_operation_execution_oom_tests tests/operation_execution_oom_tests.cpp)
  target_link_libraries(ck_fs_operation_execution_oom_tests PRIVATE ck_core_fs_engine)
  foreach(mode protocol finalizer)
    add_test(NAME operation_execution_oom_${mode} COMMAND ck_fs_operation_execution_oom_tests ${mode})
    set_tests_properties(operation_execution_oom_${mode} PROPERTIES TIMEOUT 60
      LABELS "finalization;allocation-failure"
      ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
  endforeach()
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_executable(ck_fs_native_legacy_batch_drain_linux_tests tests/native_legacy_batch_drain_linux_tests.cpp)
    target_link_libraries(ck_fs_native_legacy_batch_drain_linux_tests PRIVATE ck_core_fs_native)
    target_link_options(ck_fs_native_legacy_batch_drain_linux_tests PRIVATE
      "LINKER:--wrap=close" "LINKER:--wrap=fstat" "LINKER:--wrap=fsync" "LINKER:--wrap=pread"
      "LINKER:--wrap=pwrite" "LINKER:--wrap=openat" "LINKER:--wrap=statx" "LINKER:--wrap=fgetxattr" "LINKER:--wrap=flistxattr")
    foreach(mode cancel-before-start cancel-source-eio cancel-source-eio-oom cancel-journal-eio-oom
        cancel-prior-root-oom cancel-prior-root-source-eio-oom started-cancel started-cancel-source-eio-oom
        uncertain-first-source-eio complete complete-attrs)
      add_test(NAME native_legacy_batch_drain_${mode} COMMAND ck_fs_native_legacy_batch_drain_linux_tests ${mode})
      set_tests_properties(native_legacy_batch_drain_${mode} PROPERTIES TIMEOUT 180 LABELS "linux;native;finalization"
        ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
    endforeach()
    set(CK_CORE_FS_FINALIZATION_TEST_FS "" CACHE STRING "Expected native finalization fixture filesystem (empty probes actual ext4/XFS/Btrfs)")
    set_property(CACHE CK_CORE_FS_FINALIZATION_TEST_FS PROPERTY STRINGS "" ext4 xfs btrfs)
    if(NOT CK_CORE_FS_FINALIZATION_TEST_FS MATCHES "^(|ext4|xfs|btrfs)$")
      message(FATAL_ERROR "CK_CORE_FS_FINALIZATION_TEST_FS must be empty, ext4, xfs or btrfs")
    endif()
    set(_ck_finalization_fixture_args "")
    if(CK_CORE_FS_FINALIZATION_TEST_FS)
      list(APPEND _ck_finalization_fixture_args --expect-filesystem "${CK_CORE_FS_FINALIZATION_TEST_FS}")
    endif()
    add_executable(ck_fs_native_copy_source_close_linux_tests tests/native_copy_source_close_linux_tests.cpp)
    target_link_libraries(ck_fs_native_copy_source_close_linux_tests PRIVATE ck_core_fs_native)
    target_link_options(ck_fs_native_copy_source_close_linux_tests PRIVATE "LINKER:--wrap=pread" "LINKER:--wrap=pwrite" "LINKER:--wrap=close")
    foreach(mode upstream-protocol-oom upstream-finalizer-oom success cancel eio eio-cancel eio-prior eio-prior-oom eio-prior-oom-cancel close-oom close-oom-cancel protocol-oom)
      add_test(NAME native_copy_source_close_linux_${mode} COMMAND ck_fs_native_copy_source_close_linux_tests ${mode} ${_ck_finalization_fixture_args})
      set_tests_properties(native_copy_source_close_linux_${mode} PROPERTIES TIMEOUT 60
        LABELS "linux;native;finalization;allocation-failure"
        ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
    endforeach()
    add_executable(ck_fs_native_copy_source_close_observer_linux_tests tests/native_copy_source_close_observer_linux_tests.cpp)
    target_link_libraries(ck_fs_native_copy_source_close_observer_linux_tests PRIVATE ck_core_fs_native)
    target_link_options(ck_fs_native_copy_source_close_observer_linux_tests PRIVATE "LINKER:--wrap=pread" "LINKER:--wrap=pwrite" "LINKER:--wrap=close")
    foreach(mode upstream-protocol-oom upstream-finalizer-oom success cancel eio eio-cancel eio-prior close-oom close-oom-cancel protocol-oom)
      add_test(NAME native_copy_source_close_observer_linux_${mode} COMMAND ck_fs_native_copy_source_close_observer_linux_tests ${mode} ${_ck_finalization_fixture_args})
      set_tests_properties(native_copy_source_close_observer_linux_${mode} PROPERTIES TIMEOUT 60
        LABELS "linux;native;finalization;allocation-failure"
        ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
    endforeach()
    add_executable(ck_fs_journal_terminal_drain_linux_tests tests/journal_terminal_drain_linux_tests.cpp)
    target_link_libraries(ck_fs_journal_terminal_drain_linux_tests PRIVATE ck_core_fs_native)
    target_link_options(ck_fs_journal_terminal_drain_linux_tests PRIVATE "LINKER:--wrap=fsync" "LINKER:--wrap=close")
    foreach(mode clean flush-file flush-parent close-file close-parent flush-file-close-parent flush-file-oom flush-parent-oom close-file-oom close-parent-oom prior-oom)
      add_test(NAME journal_terminal_drain_linux_${mode} COMMAND ck_fs_journal_terminal_drain_linux_tests ${mode} ${_ck_finalization_fixture_args})
      set_tests_properties(journal_terminal_drain_linux_${mode} PROPERTIES TIMEOUT 60
        LABELS "linux;native;finalization;allocation-failure"
        ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
    endforeach()
  endif()
  add_executable(ck_core_fs_c_abi_tests tests/c_abi_smoke.c)
  target_link_libraries(ck_core_fs_c_abi_tests PRIVATE ck_file_engine_c)
  target_include_directories(ck_core_fs_c_abi_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
  add_test(NAME ck_core_fs_c_abi_tests COMMAND ck_core_fs_c_abi_tests)
  add_executable(ck_fs_retry_c_abi_tests tests/retry_c_smoke.c)
  target_compile_definitions(ck_fs_retry_c_abi_tests PRIVATE CKFER_C_SMOKE_MAIN)
  target_link_libraries(ck_fs_retry_c_abi_tests PRIVATE ck_file_engine_c)
  add_test(NAME retry_c_abi COMMAND ck_fs_retry_c_abi_tests)
  add_executable(ck_fs_journal_root_c_abi_tests tests/journal_root_c_smoke.c)
  target_compile_definitions(ck_fs_journal_root_c_abi_tests PRIVATE CKFJR_C_SMOKE_MAIN)
  target_link_libraries(ck_fs_journal_root_c_abi_tests PRIVATE ck_file_engine_c)
  add_test(NAME journal_root_c_abi COMMAND ck_fs_journal_root_c_abi_tests)
  add_executable(ck_fs_search_c_abi_tests tests/search_c_smoke.c)
  target_link_libraries(ck_fs_search_c_abi_tests PRIVATE ck_file_engine_c)
  target_include_directories(ck_fs_search_c_abi_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
  add_test(NAME search_c_abi COMMAND ck_fs_search_c_abi_tests)
  add_executable(ck_fs_journal_root_c_native_tests tests/journal_root_c_native.c)
  target_link_libraries(ck_fs_journal_root_c_native_tests PRIVATE ck_file_engine_c)
  add_test(NAME journal_root_c_native COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/run_native_fixture.py $<TARGET_FILE:ck_fs_journal_root_c_native_tests>
    ${CK_CORE_FS_NATIVE_TEST_ROOT})
  set_tests_properties(journal_root_c_native PROPERTIES TIMEOUT 180
    ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
  if(UNIX)
    include(cmake/HeldOperationJournalReaderUnixTests.cmake)
  endif()
  add_executable(ck_fs_preservation_policy_tests tests/preservation_policy_tests.cpp)
  target_compile_definitions(ck_fs_preservation_policy_tests PRIVATE CK_FS_POLICY_STATIC)
  target_link_libraries(ck_fs_preservation_policy_tests PRIVATE ck_file_engine_c_test_support)
  add_test(NAME preservation_policy COMMAND ck_fs_preservation_policy_tests)
  add_executable(ck_fs_comparison_plan_tests tests/comparison_plan_tests.cpp)
  target_link_libraries(ck_fs_comparison_plan_tests PRIVATE ck_core_fs_engine)
  if(MSVC)
    target_compile_options(ck_fs_comparison_plan_tests PRIVATE /UNDEBUG)
  else()
    target_compile_options(ck_fs_comparison_plan_tests PRIVATE -UNDEBUG)
  endif()
  add_test(NAME comparison_plan COMMAND ck_fs_comparison_plan_tests)
  add_executable(ck_fs_comparison_metadata_plan_tests tests/comparison_metadata_plan_tests.cpp)
  target_link_libraries(ck_fs_comparison_metadata_plan_tests PRIVATE ck_core_fs_engine)
  if(MSVC)
    target_compile_options(ck_fs_comparison_metadata_plan_tests PRIVATE /UNDEBUG)
  else()
    target_compile_options(ck_fs_comparison_metadata_plan_tests PRIVATE -UNDEBUG)
  endif()
  add_test(NAME comparison_metadata_plan COMMAND ck_fs_comparison_metadata_plan_tests)
  add_executable(ck_fs_windows_acl_codec_tests tests/native_sync_security_semantics_tests.cpp)
  add_executable(ck_fs_metadata_capture_job_tests tests/metadata_capture_job_tests.cpp)
  add_executable(ck_fs_native_main_content_job_tests tests/native_main_content_job_tests.cpp)
  target_link_libraries(ck_fs_native_main_content_job_tests PRIVATE ck_core_fs_native ${CMAKE_DL_LIBS})
  add_test(NAME native_main_content_job COMMAND ck_fs_native_main_content_job_tests)
  set_tests_properties(native_main_content_job PROPERTIES TIMEOUT 180
    ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_executable(ck_fs_verified_copy_retry_drain_linux_tests tests/verified_copy_retry_drain_linux_tests.cpp)
    target_link_libraries(ck_fs_verified_copy_retry_drain_linux_tests PRIVATE ck_file_engine_c_test_support ${CMAKE_DL_LIBS})
    target_include_directories(ck_fs_verified_copy_retry_drain_linux_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src/c-api)
    target_compile_options(ck_fs_verified_copy_retry_drain_linux_tests PRIVATE -UNDEBUG -Wall -Wextra -Wpedantic -Werror)
    target_link_options(ck_fs_verified_copy_retry_drain_linux_tests PRIVATE
      "LINKER:--wrap=close" "LINKER:--wrap=pread" "LINKER:--wrap=openat")
    foreach(retry_case success cancel source-eio candidate-eio source-oom candidate-oom base-oom journal-oom
        cancel-source-oom cancel-candidate-oom cancel-journal-oom prior-source-oom cpp-source-oom cpp-copy-source-oom
        cpp-finish prior-second-journal-oom
        pending-before-finish pending-after-final-journal-check cpp-pending-finish cpp-pending-destructor
        pending-before-finish-second pending-before-finish-second-oom)
      add_test(NAME verified_copy_retry_drain_${retry_case} COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/run_native_fixture.py $<TARGET_FILE:ck_fs_verified_copy_retry_drain_linux_tests>
        ${CK_CORE_FS_NATIVE_TEST_ROOT} ${retry_case})
      set_tests_properties(verified_copy_retry_drain_${retry_case} PROPERTIES TIMEOUT 180
        LABELS "linux;native;c-api;retry;finalization;allocation-failure"
        ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
    endforeach()
    add_executable(ck_fs_verified_copy_retry_scope_linux_tests tests/verified_copy_retry_scope_linux_tests.cpp)
    target_link_libraries(ck_fs_verified_copy_retry_scope_linux_tests PRIVATE ck_file_engine_c_test_support ${CMAKE_DL_LIBS})
    target_include_directories(ck_fs_verified_copy_retry_scope_linux_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src/c-api)
    target_compile_options(ck_fs_verified_copy_retry_scope_linux_tests PRIVATE -UNDEBUG -Wall -Wextra -Wpedantic -Werror)
    foreach(retry_scope_case positive positive-alias positive-legacy source candidate destination
        source-second candidate-second destination-second source-alias candidate-alias source-alias-second
        candidate-alias-second source-legacy destination-legacy late-source-alias late-candidate-alias-second late-destination-second)
      add_test(NAME verified_copy_retry_scope_${retry_scope_case} COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/run_native_fixture.py $<TARGET_FILE:ck_fs_verified_copy_retry_scope_linux_tests>
        ${CK_CORE_FS_NATIVE_TEST_ROOT} ${retry_scope_case})
      set_tests_properties(verified_copy_retry_scope_${retry_scope_case} PROPERTIES TIMEOUT 180
        LABELS "linux;native;c-api;retry;private-root"
        ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
    endforeach()
    add_test(NAME verified_copy_retry_scope_mounts COMMAND ${Python3_EXECUTABLE}
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/run_verified_copy_retry_scope_mounts.py
      $<TARGET_FILE:ck_fs_verified_copy_retry_scope_linux_tests> ${CK_CORE_FS_NATIVE_TEST_ROOT})
    set_tests_properties(verified_copy_retry_scope_mounts PROPERTIES TIMEOUT 180
      LABELS "linux;native;c-api;retry;private-root;namespaces"
      ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
    add_test(NAME archive_layer_dependencies COMMAND ${Python3_EXECUTABLE}
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/audit_archive_layers.py ${CMAKE_NM}
      $<TARGET_FILE:ck_core_fs_engine> $<TARGET_FILE:ck_files_platform> $<TARGET_FILE:ck_core_fs_native>)
    add_executable(ck_fs_native_tree_linux_tests tests/native_tree_execution_tests.cpp)
    target_link_libraries(ck_fs_native_tree_linux_tests PRIVATE ck_file_engine_c_test_support ${CMAKE_DL_LIBS})
    target_compile_options(ck_fs_native_tree_linux_tests PRIVATE -UNDEBUG)
    add_test(NAME native_tree_linux COMMAND ck_fs_native_tree_linux_tests)
    set_tests_properties(native_tree_linux PROPERTIES TIMEOUT 180
      LABELS "linux;native;reviewed-tree"
      ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
    add_executable(ck_fs_native_target_read_seed_linux_tests tests/native_target_read_seed_linux_tests.cpp)
    target_link_libraries(ck_fs_native_target_read_seed_linux_tests PRIVATE ck_files_platform)
    target_compile_options(ck_fs_native_target_read_seed_linux_tests PRIVATE -UNDEBUG)
    add_test(NAME native_target_read_seed_linux COMMAND ck_fs_native_target_read_seed_linux_tests "${CK_CORE_FS_NATIVE_TEST_ROOT}")
    set_tests_properties(native_target_read_seed_linux PROPERTIES TIMEOUT 180
      LABELS "linux;native;metadata"
      ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
    add_executable(ck_fs_native_target_read_seed_fault_linux_tests tests/native_target_read_seed_fault_linux_tests.cpp)
    target_link_libraries(ck_fs_native_target_read_seed_fault_linux_tests PRIVATE ck_core_fs_native ${CMAKE_DL_LIBS})
    target_link_options(ck_fs_native_target_read_seed_fault_linux_tests PRIVATE -Wl,--wrap=close -Wl,--wrap=closedir)
    target_compile_options(ck_fs_native_target_read_seed_fault_linux_tests PRIVATE -UNDEBUG)
    foreach(seed_case source-eio source-oom source-prior clone-eio clone-oom clone-dtor seed-eio cursor-eio)
      add_test(NAME native_target_read_seed_${seed_case} COMMAND ck_fs_native_target_read_seed_fault_linux_tests ${seed_case})
      set_tests_properties(native_target_read_seed_${seed_case} PROPERTIES TIMEOUT 180
        LABELS "linux;native;metadata"
        ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
    endforeach()
    add_executable(ck_fs_native_sync_hierarchy_persistent_oom_tests
      tests/native_sync_hierarchy_persistent_oom_tests.cpp)
    target_link_libraries(ck_fs_native_sync_hierarchy_persistent_oom_tests PRIVATE ck_core_fs_native ${CMAKE_DL_LIBS})
    target_compile_options(ck_fs_native_sync_hierarchy_persistent_oom_tests PRIVATE -UNDEBUG)
    add_test(NAME native_sync_hierarchy_persistent_oom COMMAND ck_fs_native_sync_hierarchy_persistent_oom_tests)
    set_tests_properties(native_sync_hierarchy_persistent_oom PROPERTIES TIMEOUT 180
      LABELS "linux;native;session;memory-failure"
      ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
    add_executable(ck_fs_directory_reader_lifecycle_tests tests/directory_reader_lifecycle_tests.cpp)
    target_link_libraries(ck_fs_directory_reader_lifecycle_tests PRIVATE ck_core_fs_native ${CMAKE_DL_LIBS})
    target_compile_options(ck_fs_directory_reader_lifecycle_tests PRIVATE -UNDEBUG)
    add_test(NAME directory_reader_lifecycle COMMAND ck_fs_directory_reader_lifecycle_tests)
    set_tests_properties(directory_reader_lifecycle PROPERTIES TIMEOUT 180
      LABELS "linux;native;directory"
      ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
    # This fixture creates real ACL/trusted/security metadata before dropping
    # to explicitly restricted credentials. Its dedicated namespace/provider
    # launcher is required; it is not an ordinary cap0 CTest or a skip-as-pass.
    add_executable(ck_fs_linux_complete_metadata_tests tests/linux_complete_metadata_tests.cpp)
    target_link_libraries(ck_fs_linux_complete_metadata_tests PRIVATE ck_core_fs_native ${CMAKE_DL_LIBS})
    target_compile_options(ck_fs_linux_complete_metadata_tests PRIVATE -UNDEBUG)
    add_executable(ck_fs_linux_mount_root_tests tests/linux_mount_root_tests.cpp)
    target_link_libraries(ck_fs_linux_mount_root_tests PRIVATE ck_files_platform)
    target_compile_options(ck_fs_linux_mount_root_tests PRIVATE -UNDEBUG)
    add_test(NAME linux_mount_root COMMAND ck_fs_linux_mount_root_tests ${CK_CORE_FS_NATIVE_TEST_ROOT})
    set_tests_properties(linux_mount_root PROPERTIES TIMEOUT 180
      ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
  endif()
  add_executable(ck_fs_native_regular_metadata_job_tests tests/native_regular_metadata_job_tests.cpp)
  target_link_libraries(ck_fs_native_regular_metadata_job_tests PRIVATE ck_core_fs_native)
  add_test(NAME native_regular_metadata_job COMMAND ck_fs_native_regular_metadata_job_tests)
  set_tests_properties(native_regular_metadata_job PROPERTIES TIMEOUT 180
    ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
  add_executable(ck_fs_regular_execution_source_tests tests/regular_execution_source_tests.cpp)
  target_link_libraries(ck_fs_regular_execution_source_tests PRIVATE ck_core_fs_native)
  add_test(NAME regular_execution_source COMMAND ck_fs_regular_execution_source_tests)
  set_tests_properties(regular_execution_source PROPERTIES TIMEOUT 180
    ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
  add_executable(ck_fs_regular_metadata_review_tests tests/regular_metadata_review_tests.cpp)
  target_link_libraries(ck_fs_regular_metadata_review_tests PRIVATE ck_core_fs_native ${CMAKE_DL_LIBS})
  add_test(NAME regular_metadata_review COMMAND ck_fs_regular_metadata_review_tests --patched)
  set_tests_properties(regular_metadata_review PROPERTIES TIMEOUT 180
    ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
  add_executable(ck_fs_native_directory_replay_job_tests tests/native_directory_replay_job_tests.cpp)
  if(WIN32)
    set(CK_CORE_FS_METADATA_TARGET_NATIVE_FS "NTFS" CACHE STRING
      "Expected NTFS/ReFS provider for native metadata stream target tests")
    if(NOT CK_CORE_FS_METADATA_TARGET_NATIVE_FS MATCHES "^(NTFS|ReFS)$")
      message(FATAL_ERROR "Native metadata stream target fixture must select NTFS or ReFS")
    endif()
    if(CK_CORE_FS_TEST_NATIVE_CLOSE_HOOKS)
      foreach(_close_source src/files/platform/metadata_windows.cpp
          src/files/platform/operation_journal_file_windows.cpp src/files/action_jobs.cpp)
        set_property(SOURCE ${_close_source} APPEND PROPERTY
          COMPILE_DEFINITIONS CK_FS_NATIVE_CLOSE_TEST_HOOKS)
      endforeach()
      set_property(SOURCE src/files/action_jobs.cpp APPEND PROPERTY
        COMPILE_DEFINITIONS CK_FS_ACTION_FINAL_DRAIN_TEST_HOOKS)
      add_executable(ck_fs_native_rename_close_tests tests/native_rename_close_windows_tests.cpp)
      target_compile_definitions(ck_fs_native_rename_close_tests PRIVATE
        CK_FS_NATIVE_CLOSE_TEST_HOOKS CK_FS_ACTION_FINAL_DRAIN_TEST_HOOKS NOMINMAX)
      target_include_directories(ck_fs_native_rename_close_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src/c-api)
      target_link_libraries(ck_fs_native_rename_close_tests PRIVATE ck_file_engine_c_test_support)
      if(MSVC)
        target_compile_options(ck_fs_native_rename_close_tests PRIVATE /UNDEBUG)
        target_link_options(ck_fs_native_rename_close_tests PRIVATE /ENTRY:wmainCRTStartup)
      endif()
      foreach(_close_mode
          direct-positive
          direct-case-positive
          worker-positive
          worker-case-positive
          worker-source
          worker-published
          worker-verify
          worker-input
          worker-parent
          worker-source-oom
          worker-published-oom
          worker-verify-oom
          worker-input-oom
          worker-parent-oom
          worker-source-oom-prior
          direct-source
          direct-published
          direct-source-oom
          direct-case-source
          direct-case-published
          direct-case-source-oom
          direct-case-published-oom
          direct-nativeparent
          direct-nativeparent-oom
          direct-case-nativeparent
          direct-case-nativeparent-oom
          worker-case-source
          worker-case-published
          worker-case-verify
          worker-case-input
          worker-case-parent
          worker-case-source-oom
          worker-case-published-oom
          worker-case-verify-oom
          worker-case-input-oom
          worker-case-parent-oom
          worker-case-source-oom-prior
          worker-positive-raw
          worker-case-positive-raw
          worker-source-oom-raw
          worker-case-source-oom-raw
          direct-positive-raw
          direct-case-positive-raw
          worker-pending
          worker-pending-oom
          worker-late
          worker-late-oom
          worker-case-late
          worker-case-late-oom
          )
        add_test(NAME native_rename_close_${_close_mode}
          COMMAND ck_fs_native_rename_close_tests ${_close_mode})
        set_tests_properties(native_rename_close_${_close_mode} PROPERTIES TIMEOUT 180
          LABELS "windows;native;finalization;allocation-failure"
          ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT};CK_FS_EXPECT_NATIVE_FS=${CK_CORE_FS_METADATA_TARGET_NATIVE_FS}")
      endforeach()
    endif()
    add_executable(ck_fs_native_sync_hierarchy_windows_oom_tests tests/native_sync_hierarchy_windows_oom_tests.cpp)
    target_link_libraries(ck_fs_native_sync_hierarchy_windows_oom_tests PRIVATE ck_core_fs_native dbghelp)
    if(MSVC)
      target_compile_options(ck_fs_native_sync_hierarchy_windows_oom_tests PRIVATE /UNDEBUG)
    endif()
    add_test(NAME native_sync_hierarchy_windows_oom COMMAND ck_fs_native_sync_hierarchy_windows_oom_tests)
    set_tests_properties(native_sync_hierarchy_windows_oom PROPERTIES TIMEOUT 180
      LABELS "windows;native;session;memory-failure"
      ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
    add_executable(ck_fs_native_legacy_batch_drain_windows_tests
      tests/native_legacy_batch_drain_windows_tests.cpp)
    target_link_libraries(ck_fs_native_legacy_batch_drain_windows_tests PRIVATE ck_core_fs_native dbghelp)
    if(MSVC)
      target_compile_options(ck_fs_native_legacy_batch_drain_windows_tests PRIVATE /UNDEBUG)
      target_link_options(ck_fs_native_legacy_batch_drain_windows_tests PRIVATE /ENTRY:wmainCRTStartup)
    endif()
    foreach(mode cancel-before-start cancel-source-error cancel-source-error-oom
        cancel-journal-error-oom cancel-prior-root-oom cancel-prior-root-source-error-oom
        started-cancel started-cancel-source-error-oom uncertain-first-source-error complete)
      add_test(NAME native_legacy_batch_drain_windows_${mode}
        COMMAND ck_fs_native_legacy_batch_drain_windows_tests --mode ${mode}
          --expect-filesystem "${CK_CORE_FS_METADATA_TARGET_NATIVE_FS}")
      set_tests_properties(native_legacy_batch_drain_windows_${mode} PROPERTIES TIMEOUT 180
        LABELS "windows;native;metadata;batch"
        ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
    endforeach()
    # These are native Windows cases. Do not register their non-Windows
    # fallback entry points as positive qualification.
    foreach(suite native_copy_source_close_windows target_read_seed native_tree_execution tree_fixture_native_root native_tree_complete)
      add_executable(ck_fs_${suite}_tests tests/${suite}_tests.cpp)
      target_link_libraries(ck_fs_${suite}_tests PRIVATE ck_core_fs_native)
      if(MSVC)
        target_compile_options(ck_fs_${suite}_tests PRIVATE /UNDEBUG)
        target_link_options(ck_fs_${suite}_tests PRIVATE /ENTRY:wmainCRTStartup)
      else()
        target_compile_options(ck_fs_${suite}_tests PRIVATE -UNDEBUG)
      endif()
    endforeach()
    target_link_libraries(ck_fs_native_copy_source_close_windows_tests PRIVATE dbghelp)
    add_test(NAME native_copy_source_close_windows COMMAND ck_fs_native_copy_source_close_windows_tests
      --expect-filesystem "${CK_CORE_FS_METADATA_TARGET_NATIVE_FS}"
      --fixture-root "${CK_CORE_FS_NATIVE_TEST_ROOT}")
    add_test(NAME target_read_seed COMMAND ${Python3_EXECUTABLE}
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/run_seed_close_fixture_windows.py
      $<TARGET_FILE:ck_fs_target_read_seed_tests> "${CK_CORE_FS_NATIVE_TEST_ROOT}"
      "${CK_CORE_FS_METADATA_TARGET_NATIVE_FS}")
    add_test(NAME native_tree_execution COMMAND ck_fs_native_tree_execution_tests "${CK_CORE_FS_NATIVE_TEST_ROOT}")
    add_test(NAME native_tree_execution_controls COMMAND ck_fs_native_tree_execution_tests "${CK_CORE_FS_NATIVE_TEST_ROOT}" --controls)
    add_test(NAME tree_fixture_native_root COMMAND ck_fs_tree_fixture_native_root_tests "${CK_CORE_FS_NATIVE_TEST_ROOT}")
    # Complete security replay explicitly exercises SeSecurityPrivilege. A
    # machine lacking that native test capability must not count a skip as PASS.
    option(CK_CORE_FS_TEST_PRIVILEGED_METADATA "Run native Complete security replay qualification" OFF)
    if(CK_CORE_FS_TEST_PRIVILEGED_METADATA)
      add_test(NAME target_read_seed_complete COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/run_seed_close_fixture_windows.py
        $<TARGET_FILE:ck_fs_target_read_seed_tests> "${CK_CORE_FS_NATIVE_TEST_ROOT}"
        "${CK_CORE_FS_METADATA_TARGET_NATIVE_FS}" --complete)
      set_tests_properties(target_read_seed_complete PROPERTIES TIMEOUT 300
        LABELS "windows;native;metadata;privileged"
        ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
      add_test(NAME native_tree_complete COMMAND ck_fs_native_tree_complete_tests "${CK_CORE_FS_NATIVE_TEST_ROOT}")
      add_test(NAME native_tree_complete_caller COMMAND ck_fs_native_tree_complete_tests "${CK_CORE_FS_NATIVE_TEST_ROOT}" --caller)
      add_test(NAME native_tree_caller_distinct_owner COMMAND ck_fs_native_tree_complete_tests "${CK_CORE_FS_NATIVE_TEST_ROOT}" --caller-owner-only)
      set_tests_properties(native_tree_complete_caller native_tree_caller_distinct_owner PROPERTIES TIMEOUT 1200
        LABELS "windows;native;metadata;privileged"
        ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
      set_tests_properties(native_tree_complete PROPERTIES TIMEOUT 1200
        LABELS "windows;native;metadata;privileged"
        ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
    endif()
    set_tests_properties(native_copy_source_close_windows target_read_seed tree_fixture_native_root PROPERTIES TIMEOUT 300
      LABELS "windows;native;metadata"
      ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
    # New test budgets follow measured /Od whole-tree runs: 458s NTFS,
    # 697s ReFS; controls 255s/332s. Existing test deadlines are unchanged.
    set_tests_properties(native_tree_execution PROPERTIES TIMEOUT 1200
      LABELS "windows;native;metadata"
      ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
    set_tests_properties(native_tree_execution_controls PROPERTIES TIMEOUT 600
      LABELS "windows;native;metadata"
      ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
    add_executable(ck_fs_native_metadata_stream_target_tests
      tests/native_metadata_stream_target_windows_tests.cpp)
    target_link_libraries(ck_fs_native_metadata_stream_target_tests PRIVATE ck_core_fs_native)
    if(MSVC)
      target_link_options(ck_fs_native_metadata_stream_target_tests PRIVATE /ENTRY:wmainCRTStartup)
    endif()
    add_test(NAME native_metadata_stream_target COMMAND ck_fs_native_metadata_stream_target_tests
      --expect-filesystem "${CK_CORE_FS_METADATA_TARGET_NATIVE_FS}")
    set_tests_properties(native_metadata_stream_target PROPERTIES TIMEOUT 180
      LABELS "windows;native;metadata"
      ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
  endif()
  add_executable(ck_fs_directory_postorder_worker_tests tests/directory_postorder_worker_tests.cpp)
  target_link_libraries(ck_fs_directory_postorder_worker_tests PRIVATE ck_core_fs_native)
  if(MSVC)
    target_link_options(ck_fs_directory_postorder_worker_tests PRIVATE /ENTRY:wmainCRTStartup)
    target_compile_options(ck_fs_directory_postorder_worker_tests PRIVATE /UNDEBUG)
  else()
    target_compile_options(ck_fs_directory_postorder_worker_tests PRIVATE -UNDEBUG)
  endif()
  add_test(NAME directory_postorder_worker COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/run_directory_replay_job.py
    $<TARGET_FILE:ck_fs_directory_postorder_worker_tests> ${CK_CORE_FS_NATIVE_TEST_ROOT})
  set_tests_properties(directory_postorder_worker PROPERTIES TIMEOUT 180
    ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
  target_link_libraries(ck_fs_native_directory_replay_job_tests PRIVATE ck_core_fs_native)
  if(MSVC)
    target_link_options(ck_fs_native_directory_replay_job_tests PRIVATE /ENTRY:wmainCRTStartup)
    target_compile_options(ck_fs_native_directory_replay_job_tests PRIVATE /UNDEBUG)
  else()
    target_compile_options(ck_fs_native_directory_replay_job_tests PRIVATE -UNDEBUG)
  endif()
  add_test(NAME native_directory_replay_job COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/run_directory_replay_job.py
    $<TARGET_FILE:ck_fs_native_directory_replay_job_tests> ${CK_CORE_FS_NATIVE_TEST_ROOT})
  set_tests_properties(native_directory_replay_job PROPERTIES TIMEOUT 180
    ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
  target_link_libraries(ck_fs_metadata_capture_job_tests PRIVATE ck_core_fs_native)
  add_test(NAME metadata_capture_job COMMAND ck_fs_metadata_capture_job_tests)
  add_executable(ck_fs_hardlink_source_capture_tests tests/hardlink_source_capture_tests.cpp)
  target_link_libraries(ck_fs_hardlink_source_capture_tests PRIVATE ck_core_fs_native)
  if(MSVC)
    target_link_options(ck_fs_hardlink_source_capture_tests PRIVATE /ENTRY:wmainCRTStartup)
    target_compile_options(ck_fs_hardlink_source_capture_tests PRIVATE /UNDEBUG)
  else()
    target_compile_options(ck_fs_hardlink_source_capture_tests PRIVATE -UNDEBUG)
  endif()
  add_test(NAME hardlink_source_capture COMMAND ck_fs_hardlink_source_capture_tests --local)
  set_tests_properties(hardlink_source_capture PROPERTIES TIMEOUT 180
    ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
  set_tests_properties(metadata_capture_job PROPERTIES
    ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
  target_link_libraries(ck_fs_windows_acl_codec_tests PRIVATE ck_file_engine_c_test_support)
  add_test(NAME windows_acl_codec COMMAND ck_fs_windows_acl_codec_tests --codec)
  if(WIN32)
    set(CK_CORE_FS_SECURITY_NATIVE_FS "" CACHE STRING "Explicit NTFS/ReFS fixture for native persistent-security qualification")
    if(CK_CORE_FS_SECURITY_NATIVE_FS)
      if(NOT CK_CORE_FS_SECURITY_NATIVE_FS MATCHES "^(NTFS|ReFS)$")
        message(FATAL_ERROR "Native security fixture must explicitly select NTFS or ReFS")
      endif()
      add_test(NAME windows_native_security COMMAND ck_fs_windows_acl_codec_tests)
      set_tests_properties(windows_native_security PROPERTIES
        ENVIRONMENT "TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};CK_SECURITY_SEMANTICS_EXPECT_FS=${CK_CORE_FS_SECURITY_NATIVE_FS}")
    endif()
  endif()
  add_executable(ck_fs_comparison_plan_c_tests tests/comparison_plan_c_tests.c)
  target_link_libraries(ck_fs_comparison_plan_c_tests PRIVATE ck_file_engine_c)
  if(MSVC)
    target_compile_options(ck_fs_comparison_plan_c_tests PRIVATE /UNDEBUG)
  else()
    target_compile_options(ck_fs_comparison_plan_c_tests PRIVATE -UNDEBUG)
  endif()
  add_test(NAME comparison_plan_c COMMAND ck_fs_comparison_plan_c_tests)
  add_executable(ck_fs_tree_diagnostics_cache_tests tests/tree_diagnostics_cache_tests.cpp)
  target_link_libraries(ck_fs_tree_diagnostics_cache_tests PRIVATE ck_file_engine_c_test_support)
  if(MSVC)
    target_compile_options(ck_fs_tree_diagnostics_cache_tests PRIVATE /UNDEBUG)
  else()
    target_compile_options(ck_fs_tree_diagnostics_cache_tests PRIVATE -UNDEBUG)
  endif()
  add_test(NAME tree_diagnostics_cache COMMAND ck_fs_tree_diagnostics_cache_tests)
  add_executable(ck_fs_action_private_scope_tests tests/action_private_scope_tests.cpp)
  target_link_libraries(ck_fs_action_private_scope_tests PRIVATE ck_file_engine_c_test_support)
  if(MSVC)
    target_compile_options(ck_fs_action_private_scope_tests PRIVATE /UNDEBUG)
  else()
    target_compile_options(ck_fs_action_private_scope_tests PRIVATE -UNDEBUG)
  endif()
  add_test(NAME action_private_scope COMMAND ck_fs_action_private_scope_tests)
  set_tests_properties(action_private_scope PROPERTIES TIMEOUT 180
    ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
  if(WIN32)
    set(CK_CORE_FS_ACTION_SCOPE_ROOT "" CACHE STRING "Dedicated NTFS VHD workspace or hosted-guid:<UUID>")
    set(CK_CORE_FS_ACTION_SCOPE_VHD "" CACHE FILEPATH "Exact attached image backing the action-scope workspace")
    add_executable(ck_fs_action_native_scope_tests tests/action_native_scope_tests.cpp)
    target_link_libraries(ck_fs_action_native_scope_tests PRIVATE ck_core_fs_native)
    target_compile_options(ck_fs_action_native_scope_tests PRIVATE /UNDEBUG)
    set(_action_data_roots "${CK_CORE_FS_NATIVE_TEST_ROOT}")
    if(CK_CORE_FS_TEST_READER_CLOSE_WINDOWS)
      list(APPEND _action_data_roots "${CK_CORE_FS_READER_CLOSE_NTFS_ROOT}" "${CK_CORE_FS_READER_CLOSE_REFS_ROOT}")
    endif()
    add_test(NAME action_native_scope COMMAND ${Python3_EXECUTABLE}
      "${CMAKE_CURRENT_SOURCE_DIR}/tests/run_action_scope_fixture_windows.py"
      $<TARGET_FILE:ck_fs_action_native_scope_tests>
      "${CK_CORE_FS_ACTION_SCOPE_ROOT}" "${CK_CORE_FS_ACTION_SCOPE_VHD}" ${_action_data_roots})
    set_tests_properties(action_native_scope PROPERTIES TIMEOUT 180 RUN_SERIAL TRUE)
  endif()
  add_executable(ck_fs_tree_diagnostics_c_tests tests/tree_diagnostics_c_tests.c)
  target_link_libraries(ck_fs_tree_diagnostics_c_tests PRIVATE ck_file_engine_c)
  if(MSVC)
    target_compile_options(ck_fs_tree_diagnostics_c_tests PRIVATE /UNDEBUG)
  else()
    target_compile_options(ck_fs_tree_diagnostics_c_tests PRIVATE -UNDEBUG)
  endif()
  add_test(NAME tree_diagnostics_c COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/run_tree_diagnostics_c.py
    $<TARGET_FILE:ck_fs_tree_diagnostics_c_tests> ${CK_CORE_FS_NATIVE_TEST_ROOT})
  set_tests_properties(tree_diagnostics_c PROPERTIES TIMEOUT 150
    ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
  add_executable(ck_fs_operation_metadata_job_tests tests/operation_metadata_job_tests.cpp)
  target_link_libraries(ck_fs_operation_metadata_job_tests PRIVATE ck_core_fs_engine)
  add_test(NAME operation_metadata_job COMMAND ck_fs_operation_metadata_job_tests)
  add_executable(ck_fs_conflict_rules_tests tests/conflict_rules_tests.cpp)
  target_link_libraries(ck_fs_conflict_rules_tests PRIVATE ck_core_fs_engine)
  add_test(NAME conflict_rules COMMAND ck_fs_conflict_rules_tests)
  add_executable(ck_fs_sync_baseline_tests tests/sync_baseline_tests.cpp)
  target_link_libraries(ck_fs_sync_baseline_tests PRIVATE ck_core_fs_engine)
  add_test(NAME sync_baseline COMMAND ck_fs_sync_baseline_tests)
  foreach(suite io_finalization recovery_evidence metadata_ownership_digest)
    add_executable(ck_fs_${suite}_tests tests/${suite}_tests.cpp)
    target_link_libraries(ck_fs_${suite}_tests PRIVATE ck_core_fs_engine)
    if(MSVC)
      target_compile_options(ck_fs_${suite}_tests PRIVATE /UNDEBUG)
    else()
      target_compile_options(ck_fs_${suite}_tests PRIVATE -UNDEBUG)
    endif()
    add_test(NAME ${suite} COMMAND ck_fs_${suite}_tests)
  endforeach()
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_executable(ck_fs_linux_ordinary_metadata_tests tests/linux_ordinary_metadata_tests.cpp)
    target_link_libraries(ck_fs_linux_ordinary_metadata_tests PRIVATE ck_core_fs_native)
    target_compile_options(ck_fs_linux_ordinary_metadata_tests PRIVATE -UNDEBUG)
    # Native mode needs the explicit capability-bearing qualification fixture;
    # the default policy audit does not stand in for those native runs.
    add_test(NAME linux_ordinary_metadata_policy COMMAND ck_fs_linux_ordinary_metadata_tests --policy)
    add_executable(ck_fs_native_sync_resolution_tests tests/native_sync_resolution_tests.cpp)
    target_link_libraries(ck_fs_native_sync_resolution_tests PRIVATE ck_core_fs_native)
    target_compile_options(ck_fs_native_sync_resolution_tests PRIVATE -UNDEBUG)
    add_test(NAME native_sync_resolution COMMAND ck_fs_native_sync_resolution_tests)
    set_tests_properties(native_sync_resolution PROPERTIES TIMEOUT 180
      ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
    add_executable(ck_fs_native_sync_resolution_posix_close_tests tests/native_sync_resolution_posix_close_tests.cpp)
    target_link_libraries(ck_fs_native_sync_resolution_posix_close_tests PRIVATE ck_core_fs_native ${CMAKE_DL_LIBS})
    target_compile_options(ck_fs_native_sync_resolution_posix_close_tests PRIVATE -UNDEBUG)
    add_test(NAME native_sync_resolution_posix_close COMMAND ck_fs_native_sync_resolution_posix_close_tests)
    set_tests_properties(native_sync_resolution_posix_close PROPERTIES TIMEOUT 180
      LABELS "linux;native;finalization"
      ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
    add_executable(ck_fs_native_sync_resolution_c_tests tests/native_sync_resolution_c_tests.c)
    target_link_libraries(ck_fs_native_sync_resolution_c_tests PRIVATE ck_file_engine_c)
    target_compile_options(ck_fs_native_sync_resolution_c_tests PRIVATE -UNDEBUG)
    add_test(NAME native_sync_resolution_c COMMAND ${Python3_EXECUTABLE}
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/run_sync_resolution_c.py
      $<TARGET_FILE:ck_fs_native_sync_resolution_c_tests> ${CK_CORE_FS_NATIVE_TEST_ROOT})
    set_tests_properties(native_sync_resolution_c PROPERTIES TIMEOUT 180
      ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
    add_executable(ck_fs_journal_root_statx_tests tests/journal_root_statx_tests.cpp)
    target_link_libraries(ck_fs_journal_root_statx_tests PRIVATE ck_core_fs_native)
    target_compile_options(ck_fs_journal_root_statx_tests PRIVATE -UNDEBUG)
    target_link_options(ck_fs_journal_root_statx_tests PRIVATE -Wl,--wrap=statx)
    add_test(NAME journal_root_statx COMMAND ${Python3_EXECUTABLE}
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/run_native_fixture.py
      $<TARGET_FILE:ck_fs_journal_root_statx_tests> ${CK_CORE_FS_NATIVE_TEST_ROOT})
    set_tests_properties(journal_root_statx PROPERTIES TIMEOUT 60
      ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
    add_executable(ck_fs_private_journal_scope_mounts_tests tests/private_journal_scope_mounts.cpp)
    target_link_libraries(ck_fs_private_journal_scope_mounts_tests PRIVATE ck_core_fs_native)
    add_test(NAME private_journal_scope_mounts COMMAND ${Python3_EXECUTABLE}
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/run_private_scope_mounts.py
      $<TARGET_FILE:ck_fs_private_journal_scope_mounts_tests> ${CK_CORE_FS_NATIVE_TEST_ROOT})
    set_tests_properties(private_journal_scope_mounts PROPERTIES TIMEOUT 180
      ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
    add_executable(ck_fs_native_staging_tests tests/native_staging_tests.cpp)
    target_link_libraries(ck_fs_native_staging_tests PRIVATE ck_core_fs_native)
    target_compile_options(ck_fs_native_staging_tests PRIVATE -UNDEBUG)
    add_test(NAME native_staging COMMAND ${Python3_EXECUTABLE}
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/run_native_fixture.py $<TARGET_FILE:ck_fs_native_staging_tests>
      ${CK_CORE_FS_NATIVE_TEST_ROOT})
    set_tests_properties(native_staging PROPERTIES TIMEOUT 180
      ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT};CK_FS_REQUIRE_NATIVE_STAGING=1;CK_FS_REQUIRE_UNPRIVILEGED_STAGING=1;CK_FS_REQUIRE_THREAD_FD_STAGING=1")
  elseif(APPLE)
    add_executable(ck_fs_native_staging_tests tests/native_staging_tests.cpp)
    target_link_libraries(ck_fs_native_staging_tests PRIVATE ck_core_fs_native)
    target_compile_options(ck_fs_native_staging_tests PRIVATE -UNDEBUG)
    add_test(NAME native_staging COMMAND ${Python3_EXECUTABLE}
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/run_native_fixture.py $<TARGET_FILE:ck_fs_native_staging_tests>
      ${CK_CORE_FS_NATIVE_TEST_ROOT})
    set_tests_properties(native_staging PROPERTIES TIMEOUT 180
      ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
  endif()
  add_executable(ck_fs_regular_metadata_tests tests/regular_metadata_preservation_tests.cpp)
  target_link_libraries(ck_fs_regular_metadata_tests PRIVATE ck_files_platform)
  add_test(NAME regular_metadata COMMAND ck_fs_regular_metadata_tests)
  set_tests_properties(regular_metadata PROPERTIES
    ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
  add_executable(ck_fs_job_lifecycle_tests tests/job_lifecycle_tests.cpp)
  target_link_libraries(ck_fs_job_lifecycle_tests PRIVATE ck_file_engine_c)
  add_test(NAME job_lifecycle COMMAND ck_fs_job_lifecycle_tests "${CK_CORE_FS_NATIVE_TEST_ROOT}")
  set_tests_properties(job_lifecycle PROPERTIES TIMEOUT 180
    ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
  # Name-side feedback is an additive C ABI; private assessment DTOs changed.
  add_executable(ck_fs_tree_name_policy_tests tests/tree_name_policy_tests.cpp)
  target_link_libraries(ck_fs_tree_name_policy_tests PRIVATE ck_core_fs_native)
  add_executable(ck_fs_tree_name_feedback_c11 tests/tree_name_feedback_c11.c)
  target_link_libraries(ck_fs_tree_name_feedback_c11 PRIVATE ck_file_engine_c)
  set_target_properties(ck_fs_tree_name_feedback_c11 PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
  foreach(name_target ck_fs_tree_name_policy_tests ck_fs_tree_name_feedback_c11)
    if(MSVC)
      target_compile_options(${name_target} PRIVATE /UNDEBUG)
    else()
      target_compile_options(${name_target} PRIVATE -UNDEBUG -Wall -Wextra -Wpedantic -Werror)
    endif()
  endforeach()
  add_test(NAME tree_name_policy COMMAND ck_fs_tree_name_policy_tests)
  add_test(NAME tree_name_feedback_c11 COMMAND ck_fs_tree_name_feedback_c11)
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_executable(ck_fs_tree_name_feedback_c_tests tests/tree_name_feedback_c_tests.cpp)
    target_link_libraries(ck_fs_tree_name_feedback_c_tests PRIVATE ck_file_engine_c_test_support)
    target_compile_options(ck_fs_tree_name_feedback_c_tests PRIVATE -UNDEBUG -Wall -Wextra -Wpedantic -Werror)
    target_link_options(ck_fs_tree_name_feedback_c_tests PRIVATE
      "LINKER:--wrap=openat" "LINKER:--wrap=fstat" "LINKER:--wrap=statx" "LINKER:--wrap=close" "LINKER:--wrap=pread")
    add_test(NAME tree_name_feedback_native COMMAND ${Python3_EXECUTABLE}
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/run_tree_name_feedback.py
      $<TARGET_FILE:ck_fs_tree_name_feedback_c_tests> ${CK_CORE_FS_NATIVE_TEST_ROOT})
    set_tests_properties(tree_name_feedback_native PROPERTIES TIMEOUT 90
      LABELS "linux;native;c-api;memory-only-polling"
      ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
  endif()
  set_tests_properties(tree_name_policy tree_name_feedback_c11 PROPERTIES TIMEOUT 60)
  add_executable(ck_fs_tree_c_tests tests/tree_c_tests.cpp)
  target_link_libraries(ck_fs_tree_c_tests PRIVATE ck_file_engine_c)
  if(MSVC)
    target_compile_options(ck_fs_tree_c_tests PRIVATE /UNDEBUG)
  else()
    target_compile_options(ck_fs_tree_c_tests PRIVATE -UNDEBUG)
  endif()
  foreach(tree_case copy stale cancel cancelreview keepboth compare prepared_stale)
    add_test(NAME tree_c_${tree_case} COMMAND ${Python3_EXECUTABLE}
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/run_tree_c.py $<TARGET_FILE:ck_fs_tree_c_tests>
      ${CK_CORE_FS_NATIVE_TEST_ROOT} ${tree_case})
    set_tests_properties(tree_c_${tree_case} PROPERTIES TIMEOUT 60
      ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
  endforeach()
  add_executable(ck_fs_sync_session_native_close_tests tests/sync_session_native_close_tests.cpp)
  target_link_libraries(ck_fs_sync_session_native_close_tests PRIVATE ck_core_fs_native ${CMAKE_DL_LIBS})
  if(WIN32)
    target_link_libraries(ck_fs_sync_session_native_close_tests PRIVATE advapi32)
  endif()
  if(MSVC)
    target_compile_options(ck_fs_sync_session_native_close_tests PRIVATE /UNDEBUG)
  else()
    target_compile_options(ck_fs_sync_session_native_close_tests PRIVATE -UNDEBUG)
  endif()
  add_test(NAME sync_session_native_close COMMAND ck_fs_sync_session_native_close_tests)
  set_tests_properties(sync_session_native_close PROPERTIES TIMEOUT 180
    LABELS "native;session;finalization;allocation-failure"
    ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
  foreach(ledger_suite native_sync_hierarchy_ledger native_sync_hierarchy_ledger_storage)
    add_executable(ck_fs_${ledger_suite}_tests tests/${ledger_suite}_tests.cpp)
    target_link_libraries(ck_fs_${ledger_suite}_tests PRIVATE ck_core_fs_native)
    if(MSVC)
      target_compile_options(ck_fs_${ledger_suite}_tests PRIVATE /UNDEBUG)
    else()
      target_compile_options(ck_fs_${ledger_suite}_tests PRIVATE -UNDEBUG)
    endif()
    add_test(NAME ${ledger_suite} COMMAND ck_fs_${ledger_suite}_tests)
    set_tests_properties(${ledger_suite} PROPERTIES TIMEOUT 180
      ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
  endforeach()
  foreach(native_suite metadata_replay reviewed_tree_plan sync_session actions_c retained_target verified_copy_retry prepared_journal_root private_journal_scope private_journal_membership native_sync_channels)
    add_executable(ck_fs_${native_suite}_tests tests/${native_suite}_tests.cpp)
    if(native_suite STREQUAL "verified_copy_retry")
      target_sources(ck_fs_${native_suite}_tests PRIVATE tests/retry_c_smoke.c)
    endif()
    if(native_suite STREQUAL "prepared_journal_root")
      target_sources(ck_fs_${native_suite}_tests PRIVATE tests/journal_root_c_smoke.c)
    endif()
    if(native_suite STREQUAL "actions_c" OR native_suite STREQUAL "sync_session" OR native_suite STREQUAL "verified_copy_retry" OR native_suite STREQUAL "prepared_journal_root")
      target_link_libraries(ck_fs_${native_suite}_tests PRIVATE ck_file_engine_c_test_support)
    else()
      target_link_libraries(ck_fs_${native_suite}_tests PRIVATE ck_core_fs_native)
    endif()
    target_include_directories(ck_fs_${native_suite}_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src/c-api)
    if(MSVC)
      target_compile_options(ck_fs_${native_suite}_tests PRIVATE /UNDEBUG)
    else()
      target_compile_options(ck_fs_${native_suite}_tests PRIVATE -UNDEBUG)
    endif()
    if(native_suite STREQUAL "actions_c" OR native_suite STREQUAL "retained_target" OR native_suite STREQUAL "verified_copy_retry" OR native_suite STREQUAL "prepared_journal_root" OR native_suite STREQUAL "private_journal_scope" OR native_suite STREQUAL "private_journal_membership")
      add_test(NAME ${native_suite} COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/run_native_fixture.py $<TARGET_FILE:ck_fs_${native_suite}_tests>
        ${CK_CORE_FS_NATIVE_TEST_ROOT})
    else()
      add_test(NAME ${native_suite} COMMAND ck_fs_${native_suite}_tests)
    endif()
    set_tests_properties(${native_suite} PROPERTIES TIMEOUT 180
      ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
  endforeach()
  add_test(NAME reviewed_tree_compare COMMAND ck_fs_reviewed_tree_plan_tests --compare-review-only)
  add_executable(ck_fs_reviewed_tree_root_cancel_tests tests/reviewed_tree_root_cancel_tests.cpp)
  target_link_libraries(ck_fs_reviewed_tree_root_cancel_tests PRIVATE ck_core_fs_native ${CMAKE_DL_LIBS})
  if(MSVC)
    target_compile_options(ck_fs_reviewed_tree_root_cancel_tests PRIVATE /UNDEBUG)
  else()
    target_compile_options(ck_fs_reviewed_tree_root_cancel_tests PRIVATE -UNDEBUG)
  endif()
  add_test(NAME reviewed_tree_root_cancel COMMAND ck_fs_reviewed_tree_root_cancel_tests)
  set_tests_properties(reviewed_tree_root_cancel PROPERTIES TIMEOUT 60
    ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
  set_tests_properties(reviewed_tree_compare PROPERTIES TIMEOUT 60
    ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
  add_test(NAME reviewed_tree_changed_receipts COMMAND ck_fs_reviewed_tree_plan_tests --changed-receipts-only)
  set_tests_properties(reviewed_tree_changed_receipts PROPERTIES TIMEOUT 60
    ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
  add_test(NAME reviewed_tree_private_journal_scope COMMAND ck_fs_reviewed_tree_plan_tests --private-journal-scope)
  add_test(NAME reviewed_tree_progressive_metadata COMMAND ck_fs_reviewed_tree_plan_tests --progressive-metadata)
  add_test(NAME reviewed_tree_loss_main COMMAND ck_fs_reviewed_tree_plan_tests --loss-main)
  set_tests_properties(reviewed_tree_loss_main PROPERTIES TIMEOUT 180
    ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
  set_tests_properties(reviewed_tree_progressive_metadata PROPERTIES TIMEOUT 180
    ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
  set_tests_properties(reviewed_tree_private_journal_scope PROPERTIES TIMEOUT 180
    ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_test(NAME reviewed_tree_cancel_writer_finish COMMAND ck_fs_reviewed_tree_plan_tests --cancel-writer-finish)
    set_tests_properties(reviewed_tree_cancel_writer_finish PROPERTIES TIMEOUT 180
      ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
  endif()
endif()

set(CK_CORE_FS_INSTALL_TARGETS ck_core_fs_engine ck_files_platform ck_core_fs_native ck_file_engine_c)
if(CK_CORE_FS_BUILD_BROWSER)
  list(APPEND CK_CORE_FS_INSTALL_TARGETS ck_core_fs_browser)
endif()
install(TARGETS ${CK_CORE_FS_INSTALL_TARGETS}
  EXPORT ck_core_fs_targets
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
  LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
  ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(DIRECTORY src/files/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/ck-core-fs
  FILES_MATCHING PATTERN "*.hpp")
install(EXPORT ck_core_fs_targets
  FILE ck-core-fs-targets.cmake
  NAMESPACE ck::
  DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/ck-core-fs)

if(IS_ABSOLUTE "${CMAKE_INSTALL_LIBDIR}")
  set(CK_CORE_FS_PC_PREFIX "${CMAKE_INSTALL_PREFIX}")
  set(CK_CORE_FS_PC_LIBDIR "${CMAKE_INSTALL_LIBDIR}")
else()
  file(RELATIVE_PATH _ck_prefix_from_pc
    "${CMAKE_INSTALL_PREFIX}/${CMAKE_INSTALL_LIBDIR}/pkgconfig" "${CMAKE_INSTALL_PREFIX}")
  set(CK_CORE_FS_PC_PREFIX "\${pcfiledir}/${_ck_prefix_from_pc}")
  set(CK_CORE_FS_PC_LIBDIR "\${prefix}/${CMAKE_INSTALL_LIBDIR}")
endif()
if(IS_ABSOLUTE "${CMAKE_INSTALL_INCLUDEDIR}")
  set(CK_CORE_FS_PC_INCLUDEDIR "${CMAKE_INSTALL_INCLUDEDIR}")
else()
  set(CK_CORE_FS_PC_INCLUDEDIR "\${prefix}/${CMAKE_INSTALL_INCLUDEDIR}")
endif()
configure_file(cmake/ck-core-fs-lib.pc.in ${CMAKE_CURRENT_BINARY_DIR}/ck-core-fs-lib.pc @ONLY)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/ck-core-fs-lib.pc
  DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)

configure_package_config_file(
  cmake/ck-core-fs-config.cmake.in
  ${CMAKE_CURRENT_BINARY_DIR}/ck-core-fs-config.cmake
  INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/ck-core-fs)
write_basic_package_version_file(
  ${CMAKE_CURRENT_BINARY_DIR}/ck-core-fs-config-version.cmake
  COMPATIBILITY SameMajorVersion)
install(FILES
  ${CMAKE_CURRENT_BINARY_DIR}/ck-core-fs-config.cmake
  ${CMAKE_CURRENT_BINARY_DIR}/ck-core-fs-config-version.cmake
  DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/ck-core-fs)

if(BUILD_TESTING AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
  add_executable(ck_fs_native_archive_write_job_tests tests/native_archive_write_job_tests.cpp)
  target_link_libraries(ck_fs_native_archive_write_job_tests PRIVATE ck_core_fs_native)
  target_compile_options(ck_fs_native_archive_write_job_tests PRIVATE -UNDEBUG)
  target_link_options(ck_fs_native_archive_write_job_tests PRIVATE -Wl,--wrap=ftruncate -Wl,--wrap=pwrite -Wl,--wrap=fsync -Wl,--wrap=close -Wl,--wrap=linkat -Wl,--wrap=pread)
  foreach(archive_case positive partial cancel cancel-before cancel-after-publish occupied resize write flush publish close close-oom observation-close observation-close-oom first-enospc-close-oom invalid root-overlap journal-write post-link-file-flush post-link-parent-flush crash-before-publish crash-after-publish stream-positive stream-mismatch stream-cancel stream-invalid)
    add_test(NAME native_archive_${archive_case} COMMAND ${Python3_EXECUTABLE}
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/run_native_fixture.py $<TARGET_FILE:ck_fs_native_archive_write_job_tests>
      ${CK_CORE_FS_NATIVE_TEST_ROOT} ${archive_case})
    set_tests_properties(native_archive_${archive_case} PROPERTIES TIMEOUT 180
      ENVIRONMENT "TMPDIR=${CK_CORE_FS_NATIVE_TEST_ROOT};TEMP=${CK_CORE_FS_NATIVE_TEST_ROOT};TMP=${CK_CORE_FS_NATIVE_TEST_ROOT}")
  endforeach()
endif()

if(BUILD_TESTING AND WIN32)
  set(CK_CORE_FS_ARCHIVE_TEST_FS "" CACHE STRING "Required native archive fixture filesystem: NTFS or ReFS")
  set_property(CACHE CK_CORE_FS_ARCHIVE_TEST_FS PROPERTY STRINGS NTFS ReFS)
  set(CK_CORE_FS_ARCHIVE_UNC_TEST_ROOT "" CACHE PATH "Optional explicitly reachable native archive UNC refusal fixture")
  include(cmake/NativeArchiveWindowsTests.cmake)
  ck_fs_add_native_archive_windows_tests(
    NATIVE_TARGET ck_core_fs_native SOURCE_ROOT "${CMAKE_CURRENT_SOURCE_DIR}"
    SCRATCH_ROOT "${CK_CORE_FS_NATIVE_TEST_ROOT}" EXPECTED_FS "${CK_CORE_FS_ARCHIVE_TEST_FS}"
    UNC_ROOT "${CK_CORE_FS_ARCHIVE_UNC_TEST_ROOT}")
  if(CK_CORE_FS_TEST_JOURNAL_TEMPORARY_CLEANUP)
    include(cmake/JournalTemporaryCleanupWindowsTests.cmake)
    ck_fs_add_journal_temporary_cleanup_windows_tests(
      NATIVE_TARGET ck_core_fs_native SOURCE_ROOT "${CMAKE_CURRENT_SOURCE_DIR}"
      SCRATCH_ROOT "${CK_CORE_FS_NATIVE_TEST_ROOT}" EXPECTED_FS "${CK_CORE_FS_ARCHIVE_TEST_FS}")
  endif()
endif()

# Explicit focused batch with a pinned real frontend controller; this does not
# unblock or exclude any legacy Windows fixture or its source safety gate.
option(CK_CORE_FS_TEST_READER_CLOSE_WINDOWS "Register coherent reader native close qualification" OFF)
if(CK_CORE_FS_TEST_READER_CLOSE_WINDOWS)
  include(cmake/HeldOperationJournalReaderWindowsTests.cmake)
endif()
