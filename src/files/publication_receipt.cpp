// Copyright (c) 2026 C. Klukas. All rights reserved.
// SPDX-License-Identifier: LGPL-2.0-or-later
#include "publication_receipt.hpp"
#include "metadata_capture_job.hpp"

namespace ck::files {
namespace {
using Result = Observation<SameObjectPublicationReceipt>;
Result invalid(ObservationState state, const char* operation) {
    return Result::unavailable(state, {ErrorDomain::Adapter,
        static_cast<std::int64_t>(AdapterError::UnqualifiedIdentity), operation});
}
bool regular(const BasicMetadata& m) {
    return m.identity.value() && m.kind.value() && *m.kind.value()==ObjectKind::RegularFile &&
        compare_identity(*m.identity.value(), *m.identity.value())==IdentityComparison::Same;
}
struct CloseLatch final : MetadataCaptureFailureLatch {
    const MetadataCaptureFailureLatch* upstream=detail::current_metadata_capture_cleanup();
    mutable std::optional<MetadataCaptureCleanupError> failure;
    void record_first(MetadataCaptureCleanupError e) const noexcept override {
        if(upstream)upstream->record_first(e);
        if(!failure)failure=e;
    }
};
}
Result publish_same_object_noreplace(OpenedEntry& staging, const DirectoryCursor& destination,
                                      const NativeName& name) {
    if (!name.is_valid()) return invalid(ObservationState::Failed,"publication_receipt.name");
    auto before=staging.inspect_basic();
    if (!before.value()) return Result::unavailable(before.state(),before.unavailable_detail()->error);
    auto parent=destination.inspect_basic();
    if (!parent.value()) return Result::unavailable(parent.state(),parent.unavailable_detail()->error);
    if (!regular(*before.value()) || !parent.value()->identity.value() ||
        !parent.value()->kind.value() || *parent.value()->kind.value()!=ObjectKind::Directory ||
        compare_identity(*parent.value()->identity.value(),*parent.value()->identity.value())!=IdentityComparison::Same)
        return invalid(ObservationState::Unknown,"publication_receipt.held_identity");
    // Do not allocate receipt storage after an effect. The adapter must still
    // provide object-bound publication; matching later observations alone do not.
    SameObjectPublicationReceipt receipt(*before.value()->identity.value(),*parent.value()->identity.value(),name);
    CloseLatch close;
    detail::MetadataCaptureCleanupScope close_scope(&close);
    try {
        auto published=staging.publish_noreplace(destination,name);
        if (!published.value()) return Result::unavailable(published.state(),published.unavailable_detail()->error);
        if (!*published.value()) return invalid(ObservationState::Unknown,"publication_receipt.false_success");
        auto held=staging.inspect_basic();
        if (!held.value()) return Result::unavailable(ObservationState::Unknown,held.unavailable_detail()->error);
        auto current_parent=destination.inspect_basic();
        if (!current_parent.value()) return Result::unavailable(ObservationState::Unknown,current_parent.unavailable_detail()->error);
        auto lookup=destination.lookup_child(name,ChildLookupMode::NativeDefault);
        if (!lookup.value()) return Result::unavailable(ObservationState::Unknown,lookup.unavailable_detail()->error);
        if (!regular(*held.value()) ||
            compare_identity(receipt.object(),*held.value()->identity.value())!=IdentityComparison::Same ||
            !current_parent.value()->identity.value() || !current_parent.value()->kind.value() ||
            *current_parent.value()->kind.value()!=ObjectKind::Directory ||
            compare_identity(receipt.parent(),*current_parent.value()->identity.value())!=IdentityComparison::Same ||
            !lookup.value()->entry())
            return invalid(ObservationState::Unknown,"publication_receipt.post_effect_identity");
        auto target=lookup.value()->entry()->inspect_basic();
        if (!target.value()) return Result::unavailable(ObservationState::Unknown,target.unavailable_detail()->error);
        if (!regular(*target.value()) ||
            compare_identity(receipt.object(),*target.value()->identity.value())!=IdentityComparison::Same)
            return invalid(ObservationState::Unknown,"publication_receipt.post_effect_target");
        // The observation owns a new read-only native handle. Consume it before
        // issuing the receipt, and retain its close error even without an outer
        // journal observer. Never mistake it for the still-live staging writer.
        lookup=Observation<ChildLookup>{};
        if(close.failure) return Result::unavailable(ObservationState::Unknown,
            {close.failure->domain,close.failure->code,close.failure->operation});
        return Result::available(std::move(receipt));
    } catch (...) {
        // Never turn a failed post-effect observation into a replayable refusal.
        return invalid(ObservationState::Unknown,"publication_receipt.post_effect_exception");
    }
}
} // namespace ck::files
