// Copyright (c) 2026 C. Klukas. All rights reserved.
// SPDX-License-Identifier: LGPL-2.0-or-later
#include "transfer_preflight.hpp"
#include "metadata_capture_job.hpp"

namespace ck::files {
namespace {
Observation<bool> unavailable(ObservationState state,const char* op,AdapterError code=AdapterError::UnsupportedQuery) {
    return Observation<bool>::unavailable(state,{ErrorDomain::Adapter,static_cast<std::int64_t>(code),op});
}
Observation<bool> owner(const Observation<BasicMetadata>& fresh,const Observation<ObjectIdentity>& expected,ObjectKind kind) {
    if (!fresh.value()) return Observation<bool>::unavailable(fresh.state(),fresh.unavailable_detail()->error);
    if (!fresh.value()->kind.value()) return Observation<bool>::unavailable(fresh.value()->kind.state(),fresh.value()->kind.unavailable_detail()->error);
    if (*fresh.value()->kind.value()!=kind) return unavailable(ObservationState::Unsupported,"preflight.kind");
    if (!fresh.value()->identity.value()) return Observation<bool>::unavailable(fresh.value()->identity.state(),fresh.value()->identity.unavailable_detail()->error);
    if (!expected.value()) return Observation<bool>::unavailable(expected.state(),expected.unavailable_detail()->error);
    const auto comparison=compare_identity(*fresh.value()->identity.value(),*expected.value());
    if (comparison!=IdentityComparison::Same) return unavailable(comparison==IdentityComparison::Different?
        ObservationState::Changed:ObservationState::Unknown,"preflight.identity",AdapterError::UnqualifiedIdentity);
    return Observation<bool>::available(true);
}
}
Observation<bool> regular_publication_preflight() {
#if !defined(__linux__) && !defined(_WIN32) && !defined(__APPLE__)
    return unavailable(ObservationState::Unsupported,"preflight.fd_publication_unqualified");
#else
    return unavailable(ObservationState::Unknown,"preflight.publication_requires_execution_checks");
#endif
}
TransferPreflightReport preflight_regular_transfer(const HeldChild& source,const DirectoryCursor& destination,
    const NativeName& name,TransferPreflightOperation operation,std::stop_token stop) {
    TransferPreflightReport r;
    if(operation!=TransferPreflightOperation::Copy && operation!=TransferPreflightOperation::CopyBasedMove) {
        r.publication=unavailable(ObservationState::Failed,"preflight.operation",AdapterError::PlanInvalid);return r;
    }
    r.publication=regular_publication_preflight();
    r.source_retirement=unavailable(ObservationState::Unknown,"preflight.retirement_not_requested",AdapterError::NotApplicable);
    if(operation==TransferPreflightOperation::CopyBasedMove) {
#if !defined(_WIN32) && !defined(__linux__) && !defined(__APPLE__)
        r.source_retirement=unavailable(ObservationState::Unsupported,"preflight.source_exclusion_unqualified");
#else
        r.source_retirement=unavailable(ObservationState::Unknown,"preflight.retirement_requires_execution_checks");
#endif
    }
    auto cancelled=[&] {return unavailable(ObservationState::Unknown,"preflight.cancelled",AdapterError::InterruptedRead);};
    if(stop.stop_requested()) {r.source=cancelled();return r;}
    r.source=owner(source.inspect_basic(),source.metadata().identity,ObjectKind::RegularFile);
    if(r.source.value() && source.parent() && !stop.stop_requested()) {
        r.source=owner(source.parent()->inspect_basic(),source.parent_identity(),ObjectKind::Directory);
        if(r.source.value() && !stop.stop_requested()) {
            auto current=source.parent()->lookup_child(source.name(),ChildLookupMode::NativeDefault);
            if(!current.value()) r.source=Observation<bool>::unavailable(current.state(),current.unavailable_detail()->error);
            else if(current.value()->state()==ChildLookupState::Missing)
                r.source=unavailable(ObservationState::Changed,"preflight.source_name_missing",AdapterError::MetadataChanged);
            else if(current.value()->entry())
                r.source=owner(current.value()->entry()->inspect_basic(),source.metadata().identity,ObjectKind::RegularFile);
            else r.source=unavailable(ObservationState::Unknown,"preflight.source_lookup");
        }
    }
    if(stop.stop_requested()) {r.destination=cancelled();return r;}
    r.destination=owner(destination.inspect_basic(),destination.identity(),ObjectKind::Directory);
    if(stop.stop_requested()) {r.destination_absent=cancelled();return r;}
    if(!name.is_valid()) {r.destination_absent=unavailable(ObservationState::Failed,"preflight.name",AdapterError::InvalidIdentifier);return r;}
    auto lookup=destination.lookup_child(name,ChildLookupMode::NativeDefault);
    if(!lookup.value()) r.destination_absent=Observation<bool>::unavailable(lookup.state(),lookup.unavailable_detail()->error);
    else if(lookup.value()->state()==ChildLookupState::Missing) r.destination_absent=Observation<bool>::available(true);
    else if(lookup.value()->state()==ChildLookupState::Found) r.destination_absent=Observation<bool>::available(false);
    return r;
}

PreservationPreflightReport preflight_preservation(const HeldChild& source,const MetadataReplayPolicy& policy,
    bool allow_loss,std::stop_token stop) {
    PreservationPreflightReport r;
    r.destination_replay=unavailable(ObservationState::Unknown,"preflight.destination_replay_requires_created_owner");
    if(!policy.valid()) {r.source_eligibility=unavailable(ObservationState::Failed,"preflight.preservation_policy",AdapterError::PlanInvalid);return r;}
    if(stop.stop_requested()) {r.source_eligibility=unavailable(ObservationState::Unknown,"preflight.cancelled",AdapterError::InterruptedRead);return r;}
    auto basic=source.inspect_basic();
    if(!basic.value()) {r.source_eligibility=Observation<bool>::unavailable(basic.state(),basic.unavailable_detail()->error);return r;}
    if(stop.stop_requested()) {r.source_eligibility=unavailable(ObservationState::Unknown,"preflight.cancelled",AdapterError::InterruptedRead);return r;}
    if(!basic.value()->kind.value()) {r.source_eligibility=Observation<bool>::unavailable(basic.value()->kind.state(),basic.value()->kind.unavailable_detail()->error);return r;}
    if(*basic.value()->kind.value()!=ObjectKind::RegularFile && *basic.value()->kind.value()!=ObjectKind::Directory) {
        r.source_eligibility=unavailable(ObservationState::Unsupported,"preflight.preservation_kind");return r;
    }
    r.source_eligibility=owner(basic,source.metadata().identity,*basic.value()->kind.value());
    if(!r.source_eligibility.value())return r;
    if(allow_loss) {
        // Match the existing explicit-loss portable-basic contract. This does
        // not turn loss consent into permission for ownership/security replay.
        const auto& m=*basic.value();
        if(!m.accessed.value() || !m.modified.value()
#ifndef _WIN32
            || !m.posix_permissions.value()
#endif
        ) r.source_eligibility=unavailable(ObservationState::Unknown,"preflight.portable_basic_fields");
        return r;
    }
    const auto& m=*basic.value();
    if((*m.kind.value()==ObjectKind::RegularFile && !m.logical_size.value()) ||
       !m.link_count.value() || *m.link_count.value()<1 || !m.accessed.value() ||
       !m.modified.value() || !m.changed.value()) {
        r.source_eligibility=unavailable(ObservationState::Unsupported,"metadata_replay.required_basic",AdapterError::ProviderReviewRequired);return r;
    }
    if(m.posix_permissions.value() && (*m.posix_permissions.value() & 07000U) && !policy.allow_privilege_metadata) {
        r.source_eligibility=unavailable(ObservationState::Unsupported,"metadata_replay.privilege_bits_require_optin",AdapterError::ProviderReviewRequired);return r;
    }
#if defined(__APPLE__)
    // Darwin has no issuer for complete security coverage. Never present its
    // ordinary APFS/HFS query qualifier as complete-policy eligibility.
    if(policy.scope==RegularMetadataScope::CompleteMetadataV1) {
        r.source_eligibility=unavailable(ObservationState::Unsupported,"preflight.complete_security_coverage_unqualified",AdapterError::ProviderReviewRequired);return r;
    }
#endif
    struct Close final:MetadataCaptureFailureLatch {
        const MetadataCaptureFailureLatch* upstream=detail::current_metadata_capture_cleanup();
        mutable std::optional<MetadataCaptureCleanupError> failure;
        void record_first(MetadataCaptureCleanupError e)const noexcept override {
            if(upstream)upstream->record_first(e);
            if(!failure)failure=e;
        }
    } close;
    {
        detail::MetadataCaptureCleanupScope scope(&close);
        auto borrowed=std::shared_ptr<const HeldChild>(&source,[](const HeldChild*){});
        auto latch=std::shared_ptr<const MetadataCaptureFailureLatch>(&close,[](const MetadataCaptureFailureLatch*){});
        auto started=MetadataCaptureJob::begin_inventory(std::move(borrowed),policy,{},std::move(latch));
        if(!started.value()) r.source_eligibility=Observation<bool>::unavailable(started.state(),started.unavailable_detail()->error);
        else {
            auto job=std::move(started).take_value();
            r.source_eligibility=Observation<bool>::available(true);
            while(job->progress().phase!=MetadataCapturePhase::OpenChannels) {
                auto step=job->advance(stop);
                if(!step.value()) {r.source_eligibility=Observation<bool>::unavailable(step.state(),step.unavailable_detail()->error);break;}
            }
            auto finished=job->finish_io();
            if(!finished.value() && r.source_eligibility.value())
                r.source_eligibility=Observation<bool>::unavailable(finished.state(),finished.unavailable_detail()->error);
            job.reset();
        }
    }
    if(close.failure && r.source_eligibility.value())r.source_eligibility=Observation<bool>::unavailable(
        close.failure->state,{close.failure->domain,close.failure->code,close.failure->operation});
    if(r.source_eligibility.value() && !*r.source_eligibility.value())
        r.source_eligibility=unavailable(ObservationState::Unknown,"preflight.source_eligibility_false",AdapterError::ProviderReviewRequired);
    if(stop.stop_requested() && r.source_eligibility.value())
        r.source_eligibility=unavailable(ObservationState::Unknown,"preflight.cancelled",AdapterError::InterruptedRead);
    if(r.source_eligibility.value())
        r.source_eligibility=owner(source.inspect_basic(),source.metadata().identity,*basic.value()->kind.value());
    if(r.source_eligibility.value() && policy.scope==RegularMetadataScope::CompleteMetadataV1)
        r.source_eligibility=unavailable(ObservationState::Unknown,"preflight.complete_security_coverage_requires_capture",AdapterError::ProviderReviewRequired);
    return r;
}

Observation<bool> preflight_directory_requirements(const HeldChild& source,const MetadataReplayPolicy& policy,
    bool allow_loss,std::stop_token stop) {
    if(!policy.valid())return unavailable(ObservationState::Failed,"preflight.preservation_policy",AdapterError::PlanInvalid);
    if(stop.stop_requested())return unavailable(ObservationState::Unknown,"preflight.cancelled",AdapterError::InterruptedRead);
    auto eligibility=preflight_preservation(source,policy,allow_loss,stop).source_eligibility;
    if(!eligibility.value() && eligibility.state()==ObservationState::Unknown &&
       eligibility.unavailable_detail()->error.operation=="preflight.complete_security_coverage_requires_capture")
        return Observation<bool>::available(true);
    return eligibility;
}

Observation<bool> preflight_copy_requirements(const HeldChild& source,const MetadataReplayPolicy& policy,
    bool allow_loss,TransferPreflightOperation operation,std::stop_token stop) {
    if(!policy.valid() || (operation!=TransferPreflightOperation::Copy && operation!=TransferPreflightOperation::CopyBasedMove))
        return unavailable(ObservationState::Failed,"preflight.preservation_policy",AdapterError::PlanInvalid);
    if(stop.stop_requested())return unavailable(ObservationState::Unknown,"preflight.cancelled",AdapterError::InterruptedRead);
    auto publication=regular_publication_preflight();
    if(publication.state()==ObservationState::Unsupported)return publication;
#if !defined(_WIN32) && !defined(__linux__) && !defined(__APPLE__)
    if(operation==TransferPreflightOperation::CopyBasedMove)
        return unavailable(ObservationState::Unsupported,"preflight.source_exclusion_unqualified");
#endif
    return preflight_directory_requirements(source,policy,allow_loss,stop);
}
} // namespace ck::files
