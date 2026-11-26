// Copyright (c) 2026 C. Klukas. All rights reserved.
// SPDX-License-Identifier: LGPL-2.0-or-later
#pragma once
#include "held_child.hpp"
#include "metadata_replay.hpp"

namespace ck::files {
enum class TransferPreflightOperation { Copy, CopyBasedMove };
struct TransferPreflightReport final {
    Observation<bool> source;
    Observation<bool> destination;
    Observation<bool> destination_absent;
    Observation<bool> publication;
    Observation<bool> source_retirement;
    // Metadata preservation, space, source stability and crash recovery remain
    // unknown. No combination of these observations grants execution authority.
};
// Negative platform knowledge only: Unknown on platforms with implementations
// until the actual provider, object and operation have been qualified.
Observation<bool> regular_publication_preflight();
// Worker-only; no staging, content reads, journal, flush or mutating probes.
// A Missing observation is momentary, never a name reservation.
TransferPreflightReport preflight_regular_transfer(const HeldChild& source,
    const DirectoryCursor& destination, const NativeName& name,
    TransferPreflightOperation operation, std::stop_token stop = {});

struct PreservationPreflightReport final {
    // Eligibility only, never captured/achieved preservation. Explicit loss
    // selects portable-basic eligibility and excludes unhandled metadata.
    Observation<bool> source_eligibility;
    // The eventual created target must qualify its own replay boundary.
    Observation<bool> destination_replay;
};
PreservationPreflightReport preflight_preservation(const HeldChild&,const MetadataReplayPolicy&,
    bool allow_unhandled_metadata_loss=false,std::stop_token stop={});
// Admission before journal/retention/namespace effects. Available(true) means
// no known blocker in these checks, NOT execution permission. Unknown native
// source qualification refuses; an unprobed target still needs all runtime
// checks. Same-object rename does not use this copy-based admission path.
Observation<bool> preflight_copy_requirements(const HeldChild&,const MetadataReplayPolicy&,
    bool allow_unhandled_metadata_loss=false,TransferPreflightOperation=TransferPreflightOperation::Copy,
    std::stop_token stop={});
Observation<bool> preflight_directory_requirements(const HeldChild&,const MetadataReplayPolicy&,
    bool allow_unhandled_metadata_loss=false,std::stop_token stop={});
} // namespace ck::files
