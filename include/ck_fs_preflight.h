// Copyright (c) 2026 C. Klukas. All rights reserved.
// SPDX-License-Identifier: LGPL-2.0-or-later
#ifndef CK_FS_PREFLIGHT_H
#define CK_FS_PREFLIGHT_H
#include "ck_file_engine.h"
#ifdef __cplusplus
extern "C" {
#endif
#define CKFE_PREFLIGHT_VERSION 1u
typedef struct ckfe_preflight ckfe_preflight;
enum { CKFE_PREFLIGHT_COPY=0, CKFE_PREFLIGHT_COPY_BASED_MOVE=1 };
enum { CKFE_PREFLIGHT_POSIX_BYTES=0, CKFE_PREFLIGHT_UTF16=1 };
enum { CKFE_PREFLIGHT_PENDING=0, CKFE_PREFLIGHT_DONE=1, CKFE_PREFLIGHT_CANCELLED=2,
       CKFE_PREFLIGHT_FAILED=3 };
typedef struct ckfe_preflight_options_v1 {
    uint32_t struct_size, version;
    const ckfe_entry* source;
    const ckfe_directory* destination;
    const void* destination_name;
    uint64_t name_bytes;
    uint32_t encoding, operation;
    uint64_t reserved[4];
} ckfe_preflight_options_v1;
typedef struct ckfe_preflight_observation_v1 {
    uint32_t state, value, domain, reserved;
    int64_t code;
    char operation[96];
} ckfe_preflight_observation_v1;
typedef struct ckfe_preflight_snapshot_v1 {
    uint32_t struct_size, version, phase, worker_drained;
    ckfe_preflight_observation_v1 source, destination, destination_absent;
    ckfe_preflight_observation_v1 publication, source_retirement;
    uint64_t reserved[4];
} ckfe_preflight_snapshot_v1;
#define CKFE_PREFLIGHT_PRESERVATION_VERSION 2u
typedef struct ckfe_preflight_options_v2 {
    uint32_t struct_size, version;
    ckfe_preflight_options_v1 transfer;
    ckfe_copy_options_v2 preservation;
    uint64_t reserved[4];
} ckfe_preflight_options_v2;
typedef struct ckfe_preflight_snapshot_v2 {
    uint32_t struct_size, version;
    ckfe_preflight_snapshot_v1 transfer;
    ckfe_copy_options_v2 requested_preservation;
    ckfe_preflight_observation_v1 source_eligibility, destination_replay;
    uint64_t explicitly_excluded_fields;
    uint64_t achieved_fields; /* Always zero: eligibility is not preservation. */
    uint64_t reserved[4];
} ckfe_preflight_snapshot_v2;
// Includes CKFE_PRESERVED_* field bits plus explicit loss of logical channels.
#define CKFE_PREFLIGHT_EXCLUDED_DATA_CHANNELS (UINT64_C(1) << 16)
// V1 functions/layouts/version remain unchanged. V2 is opt-in and preserves
// the exact scope, ownership, privilege and loss choices. Native queries only;
// no main/alternate-stream payload reads, capture, staging or journal writes.
// Source eligibility is preliminary provider/policy eligibility; full catalog,
// security/stream capture and target replay must still qualify at execution.
CK_FILE_ENGINE_API uint32_t ckfe_preflight_preservation_version(void);
CK_FILE_ENGINE_API ckfe_api_status ckfe_preflight_start_v2(const ckfe_preflight_options_v2*,ckfe_preflight**);
CK_FILE_ENGINE_API ckfe_api_status ckfe_preflight_poll_v2(const ckfe_preflight*,ckfe_preflight_snapshot_v2*);
// Additive, independently versioned optional API family. Detect these symbols
// before use with older ABI-0.5 installations. No change to existing layouts.
CK_FILE_ENGINE_API uint32_t ckfe_preflight_version(void);
// Memory-only admission. Retains owners/copies the exact component (1..65536
// bytes, native UTF-16 units on Windows). Requires version, exact struct_size,
// zero reserved. At most eight live worker/handle pairs; returns BUSY at limit.
// No native I/O on the caller thread. Keep retained cursors exclusively on this
// worker until worker_drained; wrappers may be released after start succeeds.
CK_FILE_ENGINE_API ckfe_api_status ckfe_preflight_start(const ckfe_preflight_options_v1*,ckfe_preflight**);
// Cached, bounded, allocation-free poll. Initialize version and struct_size.
// value is meaningful only with AVAILABLE. An absent target is a momentary
// observation. UNKNOWN is not supported. No snapshot authorizes a mutation.
// Preservation, source stability, free space, durability and restart are not
// qualified here. CopyBasedMove excludes the distinct same-volume rename path.
CK_FILE_ENGINE_API ckfe_api_status ckfe_preflight_poll(const ckfe_preflight*,ckfe_preflight_snapshot_v1*);
CK_FILE_ENGINE_API void ckfe_preflight_cancel(ckfe_preflight*);
// Nonjoining. Cancellation is cooperative between native calls; a native call
// can block. Owners are drained on the worker, never by releasing this handle.
// Do not race release against another call using the same handle.
CK_FILE_ENGINE_API void ckfe_preflight_release(ckfe_preflight*);
#ifdef __cplusplus
}
#endif
#endif
