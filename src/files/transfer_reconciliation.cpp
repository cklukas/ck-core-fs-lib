// Copyright (c) 2026 C. Klukas. All rights reserved.
// SPDX-License-Identifier: LGPL-2.0-or-later
#include "transfer_reconciliation.hpp"

#include "sha256.hpp"

#include <algorithm>
#include <map>
#include <new>

namespace ck::files {
namespace {

using Wire = std::span<const std::byte>;
using Digest = std::array<std::byte, 32>;
using State = OperationJournalState;
using Review = TransferRowReview;
using Lineage = TransferLineageStatus;

UnavailableObservation diagnostic(const char* operation, AdapterError code,
                                  ObservationState state = ObservationState::Unknown) {
    return {state, {ErrorDomain::Adapter, static_cast<std::int64_t>(code), operation}};
}

template<class T>
Observation<T> unavailable(const char* operation, AdapterError code,
                           ObservationState state = ObservationState::Unknown) {
    auto failure = diagnostic(operation, code, state);
    return Observation<T>::unavailable(failure.state, std::move(failure.error));
}

template<class T>
Observation<T> interrupted() {
    return unavailable<T>("transfer_reconciliation.cancelled", AdapterError::InterruptedRead);
}

std::uint64_t integer(Wire bytes) noexcept {
    std::uint64_t result = 0;
    for (std::size_t index = 0; index != bytes.size(); ++index)
        result |= std::to_integer<std::uint64_t>(bytes[index]) << (index * 8);
    return result;
}

template<std::size_t Size>
void copy_bytes(Wire bytes, std::size_t offset, std::array<std::byte, Size>& output) noexcept {
    std::copy_n(bytes.data() + offset, Size, output.begin());
}

bool qualified(const NativeDurableIdentity& value) noexcept {
    return (value.scheme == IdentityScheme::PosixDeviceInode ||
            value.scheme == IdentityScheme::WindowsFileId128 ||
            value.scheme == IdentityScheme::WindowsFileIndex64) &&
        value.object != NativeIdentifier{};
}

bool namespace_matches(const NativeDurableIdentity& parent, const NativeName& name) noexcept {
    return qualified(parent) && name.is_valid() && name.encoding() ==
        (parent.scheme == IdentityScheme::PosixDeviceInode ? NameEncoding::PosixBytes : NameEncoding::WindowsUtf16);
}

bool is_retry_provenance(Wire bytes) noexcept {
    return bytes.size() >= 3 && bytes[0] == std::byte{'C'} && bytes[1] == std::byte{'K'} &&
        bytes[2] == std::byte{'R'} && (bytes.size() == 3 || bytes[3] != std::byte{'E'});
}

// CKR v1 has only the common provenance and prefix extent. CKR v2 adds the
// selected candidate's descriptive identity and four metadata policy scalars.
Lineage read_retry_provenance(Wire bytes, TransferJournalInspection& inspection) {
    if (bytes.size() < 4) return Lineage::Malformed;
    const auto version = std::to_integer<std::uint8_t>(bytes[3]);
    if (version != 1 && version != 2) return Lineage::UnsupportedVersion;
    if (bytes.size() != (version == 1 ? 92U : 164U)) return Lineage::Malformed;

    TransferRetryProvenance provenance;
    provenance.version = version;
    copy_bytes(bytes, 4, provenance.parent.bytes);
    copy_bytes(bytes, 20, provenance.parent_journal_digest);
    provenance.parent_item = integer(bytes.subspan(52, 8));
    copy_bytes(bytes, 60, provenance.reviewed_content_digest);
    provenance.candidate_prefix_bytes = integer(bytes.subspan(92 - 8, 8));
    // The v1 common fields end after the reviewed digest.
    if (version == 1) provenance.candidate_prefix_bytes = 0;
    if (version == 2) {
        provenance.candidate_prefix_bytes = integer(bytes.subspan(92, 8));
        const auto scheme = integer(bytes.subspan(100, 4));
        const auto flags = integer(bytes.subspan(104, 4));
        const auto generation = integer(bytes.subspan(140, 8));
        NativeDurableIdentity candidate;
        candidate.scheme = static_cast<IdentityScheme>(scheme);
        copy_bytes(bytes, 108, candidate.volume.bytes);
        copy_bytes(bytes, 124, candidate.object.bytes);
        if (scheme > static_cast<std::uint64_t>(IdentityScheme::WindowsFileIndex64) ||
            flags > 1 || (!flags && generation) ||
            provenance.candidate_prefix_bytes > 4ULL * 1024 * 1024 * 1024)
            return Lineage::Malformed;
        if (flags) candidate.generation = generation;
        if (provenance.candidate_prefix_bytes) {
            if (!qualified(candidate)) return Lineage::Malformed;
            provenance.candidate = candidate;
        } else if (candidate != NativeDurableIdentity{}) {
            return Lineage::Malformed;
        }

        const auto policy_version = integer(bytes.subspan(148, 4));
        const auto scope = integer(bytes.subspan(152, 4));
        const auto ownership = integer(bytes.subspan(156, 4));
        const auto privilege = integer(bytes.subspan(160, 4));
        if (policy_version != 1 || scope > 1 || ownership > 1 || privilege > 1)
            return Lineage::Malformed;
        provenance.preservation = TransferRetryPreservation{
            static_cast<std::uint32_t>(policy_version), static_cast<RegularMetadataScope>(scope),
            static_cast<MetadataOwnership>(ownership), privilege == 1};
    }
    if (provenance.parent == OperationJournalId{}) return Lineage::Malformed;
    inspection.retry = provenance;
    return Lineage::ScopeUnverified;
}

void mark_evidence_error(TransferJournalItem& item, UnavailableObservation failure) {
    if (!item.evidence_error) item.evidence_error = std::move(failure);
}

template<class T>
bool incompatible(const std::optional<T>& left, const std::optional<T>& right) noexcept {
    return left && right && *left != *right;
}

bool inconsistent(const NativeOperationRecoveryEvidence& before,
                  const NativeOperationRecoveryEvidence& after) noexcept {
    return before.source_parent_identity != after.source_parent_identity ||
        before.source_identity != after.source_identity ||
        before.destination_identity != after.destination_identity ||
        before.destination_name != after.destination_name ||
        before.staging_name != after.staging_name ||
        incompatible(before.source_name, after.source_name) ||
        incompatible(before.destination_address, after.destination_address) ||
        incompatible(before.staging_identity, after.staging_identity) ||
        incompatible(before.published_identity, after.published_identity) ||
        incompatible(before.content_digest, after.content_digest) ||
        (before.staging_identity && after.staging_identity && before.staging_namespace != after.staging_namespace);
}

bool suitable_destination_receipt(const TransferJournalItem& item) noexcept {
    return std::any_of(item.evidence.begin(), item.evidence.end(), [&item](const auto& record) {
        return record.sequence == item.destination_commit && record.evidence.published_identity &&
            record.evidence.content_digest;
    });
}

Review row_review(const TransferJournalItem& item, bool uncertain_journal) noexcept {
    if (item.retirement_intent && !item.source_retired)
        return Review::InspectAmbiguousSourceRetirement;
    if (item.publication_intent && !item.destination_commit)
        return Review::InspectAmbiguousPublication;
    if (item.destination_commit)
        return Review::VerifyAndProtectCommittedDestination;
    if (item.last_progress == State::Verified)
        return Review::ReviewVerifiedStaging;
    if (item.last_progress == State::Prepared || item.last_progress == State::Copied)
        return Review::PreserveUnpublishedStaging;
    if (uncertain_journal || item.evidence.empty() || item.evidence_error ||
        item.state == State::RetainedSource || item.state == State::NeedsReconciliation)
        return Review::RequireEvidenceReview;
    return Review::RevalidateOriginalScope;
}

bool may_retry(const TransferJournalItem& item) noexcept {
    return !item.publication_intent && !item.retirement_intent && !item.evidence.empty() &&
        !item.evidence_error && item.state != State::RetainedSource && item.state != State::NeedsReconciliation;
}

void project_record(TransferJournalInspection& inspection, TransferJournalItem& item,
                    const OperationJournalRecord& record) {
    item.state = record.state;
    if (!operation_journal_terminal(record.state)) item.last_progress = record.state;
    switch (record.state) {
    case State::CommitIntended: item.publication_intent = record.sequence; break;
    case State::DestinationCommitted: item.destination_commit = record.sequence; break;
    case State::SourceRemovalIntended: item.retirement_intent = record.sequence; break;
    case State::SourceRetired: item.source_retired = record.sequence; break;
    default: break;
    }

    if (is_retry_provenance(record.evidence)) {
        inspection.lineage = inspection.operation == FileOperation::Copy &&
            record.item == 0 && record.state == State::Planned && record.sequence == 1
            ? read_retry_provenance(record.evidence, inspection) : Lineage::Malformed;
        return;
    }
    if (record.evidence.empty() || inspection.operation == FileOperation::Delete) return;
    auto decoded = decode_native_operation_recovery_evidence(record.evidence, {
        NativeOperationRecoveryEvidenceLimits::hard_max_bytes,
        NativeOperationRecoveryEvidenceLimits::hard_max_name_units});
    if (!decoded.value()) {
        mark_evidence_error(item, *decoded.unavailable_detail());
        return;
    }
    auto evidence = std::move(decoded).take_value();
    if (!namespace_matches(evidence.destination_identity, evidence.destination_name) ||
        !namespace_matches(evidence.destination_identity, evidence.staging_name) ||
        (evidence.source_name && !namespace_matches(evidence.source_parent_identity, *evidence.source_name))) {
        mark_evidence_error(item, diagnostic("transfer_reconciliation.name_namespace",
                                            AdapterError::InvalidNativeResult));
    }
    // A row follows a short, acyclic journal state machine. Compare against
    // every recorded observation so a missing optional field cannot hide a
    // changed identity or digest in a later frame.
    for (const auto& prior : item.evidence) {
        if (!inconsistent(prior.evidence, evidence)) continue;
        mark_evidence_error(item, diagnostic("transfer_reconciliation.inconsistent_evidence",
                                            AdapterError::PlanDecisionStale, ObservationState::Changed));
        break;
    }
    item.evidence.push_back({record.sequence, record.state, std::move(evidence)});
}

const TransferJournalItem* find_item(const TransferJournalInspection& journal, std::uint64_t item) {
    const auto found = std::ranges::lower_bound(journal.items, item, {}, &TransferJournalItem::item);
    return found != journal.items.end() && found->item == item ? &*found : nullptr;
}

bool same_retry_scope(const NativeOperationRecoveryEvidence& origin,
                      const NativeOperationRecoveryEvidence& attempt) noexcept {
    return origin.source_parent_identity == attempt.source_parent_identity &&
        origin.source_identity == attempt.source_identity &&
        origin.destination_identity == attempt.destination_identity &&
        origin.destination_name == attempt.destination_name &&
        !incompatible(origin.source_name, attempt.source_name);
}

bool reviewed_digest_matches(const TransferJournalItem& item, const Digest& digest) noexcept {
    return std::all_of(item.evidence.begin(), item.evidence.end(), [&digest](const auto& record) {
        return !record.evidence.content_digest || record.evidence.content_digest == digest;
    });
}

Lineage check_parent(const TransferJournalInspection& child, const TransferJournalInspection& parent,
                     const Digest& digest) noexcept {
    const auto& retry = *child.retry;
    if (parent.journal_error || child.journal_error || retry.parent_journal_digest != digest)
        return Lineage::ParentBytesUnverified;
    const auto* original = find_item(parent, retry.parent_item);
    if (!original) return Lineage::ParentItemMissing;
    if (parent.operation != FileOperation::Copy || !may_retry(*original))
        return Lineage::ParentItemIneligible;
    const auto* attempt = find_item(child, 0);
    if (child.items.size() != 1 || !attempt || attempt->evidence.empty() || attempt->evidence_error)
        return Lineage::ScopeUnverified;
    if (!same_retry_scope(original->evidence.front().evidence, attempt->evidence.front().evidence) ||
        !reviewed_digest_matches(*original, retry.reviewed_content_digest) ||
        !reviewed_digest_matches(*attempt, retry.reviewed_content_digest))
        return Lineage::ScopeMismatch;
    return Lineage::ParentAndScopeMatched;
}

struct JournalIdIndex final {
    std::size_t first = 0;
    bool duplicate = false;
};

bool check_lineage(TransferJournalCatalog& catalog, std::span<const Digest> digests, std::stop_token stop) {
    auto& journals = catalog.journals;
    std::map<std::array<std::byte, 16>, JournalIdIndex> ids;
    for (std::size_t index = 0; index != journals.size(); ++index) {
        auto& journal = journals[index];
        if (!journal.id) continue;
        auto [found, inserted] = ids.try_emplace(journal.id->bytes, JournalIdIndex{index, false});
        if (!inserted) {
            found->second.duplicate = true;
            journals[found->second.first].lineage = journal.lineage = Lineage::DuplicateJournalId;
        }
    }
    for (auto& child : journals) {
        if (!child.retry || child.lineage != Lineage::ScopeUnverified) continue;
        const auto parent = ids.find(child.retry->parent.bytes);
        if (parent == ids.end()) {
            child.lineage = Lineage::ParentMissing;
            continue;
        }
        if (parent->second.duplicate) {
            child.lineage = Lineage::InvalidAncestor;
            continue;
        }
        child.claimed_parent_index = parent->second.first;
        child.lineage = check_parent(child, journals[parent->second.first], digests[parent->second.first]);
    }

    // Walk the claim graph even when a cycle would also fail digest checks.
    // Use a bounded iterative traversal and finalize ancestor results first.
    enum class Visit { Unseen, Active, Complete };
    std::vector<Visit> visited(journals.size(), Visit::Unseen);
    std::vector<std::size_t> path;
    for (std::size_t start = 0; start != journals.size(); ++start) {
        if (stop.stop_requested()) return false;
        auto cursor = start;
        while (visited[cursor] == Visit::Unseen) {
            visited[cursor] = Visit::Active;
            path.push_back(cursor);
            if (!journals[cursor].claimed_parent_index) break;
            cursor = *journals[cursor].claimed_parent_index;
        }
        if (visited[cursor] == Visit::Active && journals[cursor].claimed_parent_index) {
            const auto cycle = std::find(path.begin(), path.end(), cursor);
            for (auto iter = cycle; iter != path.end(); ++iter)
                journals[*iter].lineage = Lineage::Cycle;
        }
        while (!path.empty()) {
            const auto index = path.back();
            path.pop_back();
            auto& journal = journals[index];
            if (journal.lineage == Lineage::ParentAndScopeMatched && journal.claimed_parent_index) {
                const auto parent = journals[*journal.claimed_parent_index].lineage;
                if (parent != Lineage::Unrecorded && parent != Lineage::ParentAndScopeMatched)
                    journal.lineage = Lineage::InvalidAncestor;
            }
            visited[index] = Visit::Complete;
        }
    }
    return true;
}

bool structurally_unverified(const TransferJournalInspection& journal) noexcept {
    return journal.journal_error ||
        (journal.lineage != Lineage::Unrecorded && journal.lineage != Lineage::ParentAndScopeMatched);
}

bool append_scope_match(const TransferJournalItem& item, const TransferRequestReviewInput& request,
                        TransferScopeMatch& match) {
    for (const auto& record : item.evidence) {
        const auto& evidence = record.evidence;
        match.source_object |= request.source_object == evidence.source_identity ||
            (request.source_object && evidence.published_identity == request.source_object);

        const auto compare = [&](const std::optional<TransferEntryAddress>& candidate) {
            if (!candidate) return;
            const bool source_parent = candidate->parent == evidence.source_parent_identity;
            const bool destination_parent = candidate->parent == evidence.destination_identity;
            match.possible_parent_overlap |= source_parent || destination_parent;
            match.source_name |= source_parent && evidence.source_name == candidate->name;
            match.destination_name |= destination_parent && evidence.destination_name == candidate->name;
            match.named_staging |= destination_parent && evidence.staging_namespace == StagingNamespace::Named &&
                evidence.staging_identity.has_value() && evidence.staging_name == candidate->name;
        };
        compare(request.source);
        compare(request.destination);
    }
    return match.source_object || match.possible_parent_overlap;
}

} // namespace

Observation<TransferJournalCatalog> inspect_transfer_journals(
    std::span<const Wire> snapshots, TransferReconciliationLimits limits, std::stop_token stop) {
    using Result = Observation<TransferJournalCatalog>;
    constexpr auto max_journals = 16'384U;
    constexpr auto max_records_per_journal = 4096U; // The existing decoder validates each frame's history.
    constexpr auto max_total_records = 1'000'000U;
    if (!limits.max_journals || limits.max_journals > max_journals ||
        !limits.max_total_bytes || limits.max_total_bytes > OperationJournalCodecLimits::hard_max_bytes ||
        !limits.max_records_per_journal || limits.max_records_per_journal > max_records_per_journal ||
        !limits.max_total_records || limits.max_total_records > max_total_records)
        return unavailable<TransferJournalCatalog>("transfer_reconciliation.limits", AdapterError::InvalidLimit);
    if (snapshots.size() > limits.max_journals)
        return unavailable<TransferJournalCatalog>("transfer_reconciliation.journals", AdapterError::InventoryLimit);

    std::size_t total_bytes = 0;
    for (const auto snapshot : snapshots) {
        if (snapshot.size() > limits.max_total_bytes - total_bytes)
            return unavailable<TransferJournalCatalog>("transfer_reconciliation.bytes", AdapterError::InventoryLimit);
        total_bytes += snapshot.size();
    }

    try {
        TransferJournalCatalog catalog;
        catalog.journals.reserve(snapshots.size());
        std::vector<Digest> digests(snapshots.size());
        std::size_t total_records = 0;
        for (const auto snapshot : snapshots) {
            if (stop.stop_requested()) return interrupted<TransferJournalCatalog>();
            auto& digest = digests[catalog.journals.size()];
            auto& journal = catalog.journals.emplace_back();
            auto decoded = decode_operation_journal(snapshot, {OperationJournalLimits::hard_max_items,
                limits.max_records_per_journal, NativeOperationRecoveryEvidenceLimits::hard_max_bytes},
                {limits.max_total_bytes});
            if (!decoded.value()) {
                journal.journal_error = *decoded.unavailable_detail();
                continue;
            }
            journal.id = decoded.value()->journal->id();
            journal.operation = decoded.value()->journal->operation();
            journal.journal_error = decoded.value()->tail;
            const auto& records = decoded.value()->journal->records();
            if (records.size() > limits.max_total_records - total_records)
                return unavailable<TransferJournalCatalog>("transfer_reconciliation.records", AdapterError::InventoryLimit);
            total_records += records.size();
            if (!journal.journal_error) {
                Sha256 hash;
                hash.update(snapshot);
                digest = hash.digest();
            }

            std::map<std::size_t, TransferJournalItem> items;
            for (const auto& record : records) {
                if (stop.stop_requested()) return interrupted<TransferJournalCatalog>();
                auto& item = items[record.item];
                item.item = record.item;
                project_record(journal, item, record);
            }
            journal.items.reserve(items.size());
            for (auto& [item_index, item] : items) {
                if (item.evidence.empty() || (item.destination_commit && !suitable_destination_receipt(item)))
                    mark_evidence_error(item, diagnostic("transfer_reconciliation.missing_native_evidence",
                                                        AdapterError::UnqualifiedIdentity));
                item.review = row_review(item, journal.journal_error.has_value());
                journal.items.push_back(std::move(item));
            }
        }
        if (!check_lineage(catalog, digests, stop)) return interrupted<TransferJournalCatalog>();
        return Result::available(std::move(catalog));
    } catch (const std::bad_alloc&) {
        return unavailable<TransferJournalCatalog>("transfer_reconciliation.allocation", AdapterError::InventoryLimit);
    }
}

Observation<TransferRequestReview> review_transfer_request(
    const TransferJournalCatalog& catalog, const TransferRequestReviewInput& input, std::stop_token stop) {
    using Result = Observation<TransferRequestReview>;
    using Disposition = TransferRequestDisposition;
    const bool repeat = input.kind == TransferRequestKind::SubmitAgain;
    const bool retry = input.kind == TransferRequestKind::RetryUnresolved;
    if ((!repeat && !retry && input.kind != TransferRequestKind::ResumeRecorded) ||
        (repeat && (input.recorded_journal || input.recorded_item || (!input.source && !input.destination))) ||
        (!repeat && (!input.recorded_journal || *input.recorded_journal == OperationJournalId{} ||
                     input.source || input.source_object || input.destination || (retry && !input.recorded_item))) ||
        (input.source && !namespace_matches(input.source->parent, input.source->name)) ||
        (input.destination && !namespace_matches(input.destination->parent, input.destination->name)) ||
        (input.source_object && (!input.source || !qualified(*input.source_object))))
        return unavailable<TransferRequestReview>("transfer_reconciliation.request", AdapterError::PlanInvalid);

    try {
        TransferRequestReview result;
        bool retry_eligible = true;
        bool found_recorded_item = false;
        for (std::size_t index = 0; index != catalog.journals.size(); ++index) {
            if (stop.stop_requested()) return interrupted<TransferRequestReview>();
            const auto& journal = catalog.journals[index];
            result.has_unmapped_history |= structurally_unverified(journal);
            if (repeat) {
                for (const auto& item : journal.items) {
                    result.has_unmapped_history |= item.evidence.empty() || item.evidence_error.has_value();
                    TransferScopeMatch match{index, item.item};
                    if (append_scope_match(item, input, match)) result.matches.push_back(match);
                }
                continue;
            }
            if (journal.id == input.recorded_journal) {
                for (const auto& item : journal.items) {
                    if (input.recorded_item && input.recorded_item != item.item) continue;
                    found_recorded_item = true;
                    result.has_unmapped_history |= item.evidence.empty() || item.evidence_error.has_value();
                    result.matches.push_back({index, item.item});
                    retry_eligible &= journal.operation == FileOperation::Copy && may_retry(item) &&
                        !structurally_unverified(journal);
                }
            }
            if (journal.retry && journal.retry->parent == input.recorded_journal &&
                (!input.recorded_item || input.recorded_item == journal.retry->parent_item)) {
                for (const auto& item : journal.items) {
                    TransferScopeMatch match{index, item.item};
                    match.linked_attempt = true;
                    result.matches.push_back(match);
                }
                retry_eligible = false;
            }
        }
        if (repeat) {
            if (!input.source) result.disposition = Disposition::PreserveDestinationOnly;
            else if (!result.matches.empty()) result.disposition = Disposition::ReviewOverlappingAttempts;
            else if (!catalog.journals.empty()) result.disposition = Disposition::ReviewUnknownScope;
            else result.disposition = Disposition::ReviewObservedComparison;
        } else if (!found_recorded_item) {
            result.disposition = Disposition::ReviewUnknownScope;
        } else if (!retry) {
            result.disposition = Disposition::ReviewRecordedAttempt;
        } else {
            result.disposition = retry_eligible && !result.has_unmapped_history
                ? Disposition::ReviewNewLinkedAttempt : Disposition::ReviewBlockedRetry;
        }
        return Result::available(std::move(result));
    } catch (const std::bad_alloc&) {
        return unavailable<TransferRequestReview>("transfer_reconciliation.allocation", AdapterError::InventoryLimit);
    }
}

} // namespace ck::files
