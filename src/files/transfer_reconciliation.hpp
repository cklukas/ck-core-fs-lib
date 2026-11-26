// Copyright (c) 2026 C. Klukas. All rights reserved.
// SPDX-License-Identifier: LGPL-2.0-or-later
#pragma once

#include "metadata_replay.hpp"
#include "native_operation_recovery_evidence.hpp"
#include "operation_journal.hpp"

#include <stop_token>

namespace ck::files {

struct TransferReconciliationLimits final {
    std::size_t max_journals = 4096;
    std::size_t max_total_bytes = 64 * 1024 * 1024;
    std::size_t max_records_per_journal = 4096;
    std::size_t max_total_records = 300'000;
};

struct TransferRetryPreservation final {
    std::uint32_t version = 0;
    RegularMetadataScope scope = RegularMetadataScope::CompleteMetadataV1;
    MetadataOwnership ownership = MetadataOwnership::Original;
    bool allow_privilege_metadata = false;
};

// Existing CKR retry evidence embedded in the first Planned frame of a
// verified-prefix copy retry. The digest is of the exact parent journal bytes.
struct TransferRetryProvenance final {
    std::uint8_t version = 0;
    OperationJournalId parent;
    std::uint64_t parent_item = 0;
    std::array<std::byte, 32> parent_journal_digest{};
    std::array<std::byte, 32> reviewed_content_digest{};
    std::uint64_t candidate_prefix_bytes = 0;
    std::optional<NativeDurableIdentity> candidate;
    std::optional<TransferRetryPreservation> preservation;
};

enum class TransferLineageStatus {
    Unrecorded,
    ParentAndScopeMatched,
    Malformed,
    UnsupportedVersion,
    DuplicateJournalId,
    ParentMissing,
    Cycle,
    ParentBytesUnverified,
    ParentItemMissing,
    ParentItemIneligible,
    ScopeUnverified,
    ScopeMismatch,
    InvalidAncestor
};

enum class TransferRowReview {
    RevalidateOriginalScope,
    PreserveUnpublishedStaging,
    ReviewVerifiedStaging,
    InspectAmbiguousPublication,
    VerifyAndProtectCommittedDestination,
    InspectAmbiguousSourceRetirement,
    RequireEvidenceReview
};

struct TransferRecordEvidence final {
    std::uint64_t sequence = 0;
    OperationJournalState state = OperationJournalState::Planned;
    NativeOperationRecoveryEvidence evidence;
};

struct TransferJournalItem final {
    std::size_t item = 0;
    OperationJournalState state = OperationJournalState::Planned;
    OperationJournalState last_progress = OperationJournalState::Planned;
    std::optional<std::uint64_t> publication_intent;
    std::optional<std::uint64_t> destination_commit;
    std::optional<std::uint64_t> retirement_intent;
    std::optional<std::uint64_t> source_retired;
    std::vector<TransferRecordEvidence> evidence;
    std::optional<UnavailableObservation> evidence_error;
    TransferRowReview review = TransferRowReview::RequireEvidenceReview;
};

struct TransferJournalInspection final {
    std::optional<OperationJournalId> id;
    std::optional<FileOperation> operation;
    std::optional<UnavailableObservation> journal_error;
    std::optional<TransferRetryProvenance> retry;
    TransferLineageStatus lineage = TransferLineageStatus::Unrecorded;
    // The uniquely identified claimed parent, even if linkage is unverified.
    std::optional<std::size_t> claimed_parent_index;
    std::vector<TransferJournalItem> items;
};

struct TransferJournalCatalog final {
    // Same order as the inputs, with unreadable inputs retained as diagnostic
    // rows. A journal may name only one step of a transfer. This catalog never
    // asserts that it discovered every journal or recovered the original scope.
    std::vector<TransferJournalInspection> journals;
};

// Decode bounded, caller-acquired journal snapshots. No native I/O, path/ID
// rebinding, ownership acquisition, or recovery state changes occur here.
Observation<TransferJournalCatalog> inspect_transfer_journals(
    std::span<const std::span<const std::byte>> snapshots,
    TransferReconciliationLimits limits = {}, std::stop_token stop = {});

struct TransferEntryAddress final {
    NativeDurableIdentity parent;
    NativeName name;
};

enum class TransferRequestKind { ResumeRecorded, RetryUnresolved, SubmitAgain };

struct TransferRequestReviewInput final {
    TransferRequestKind kind = TransferRequestKind::SubmitAgain;
    // Required for ResumeRecorded and RetryUnresolved. Review covers the
    // selected original journal rows even when a source is currently absent.
    std::optional<OperationJournalId> recorded_journal;
    std::optional<std::size_t> recorded_item;
    // SubmitAgain uses one row of the caller's freshly observed comparison.
    // Supplying only a destination describes a destination-only row.
    std::optional<TransferEntryAddress> source;
    std::optional<NativeDurableIdentity> source_object;
    std::optional<TransferEntryAddress> destination;
};

enum class TransferRequestDisposition {
    ReviewRecordedAttempt,
    ReviewNewLinkedAttempt,
    ReviewBlockedRetry,
    ReviewOverlappingAttempts,
    ReviewUnknownScope,
    PreserveDestinationOnly,
    ReviewObservedComparison
};

struct TransferScopeMatch final {
    std::size_t journal_index = 0;
    std::size_t item = 0;
    bool source_object = false;
    bool source_name = false;
    bool destination_name = false;
    bool named_staging = false;
    bool linked_attempt = false;
    // Same parent can indicate case/normalization aliases, existing staging,
    // or another entry that might intersect a larger transfer. Crossed source
    // and destination endpoints are included in the comparison.
    bool possible_parent_overlap = false;
};

struct TransferRequestReview final {
    TransferRequestDisposition disposition = TransferRequestDisposition::ReviewUnknownScope;
    std::vector<TransferScopeMatch> matches;
    bool has_unmapped_history = false;
};

// Diagnostic classification only. A nonmatch is not an exclusion proof.
// Native name equivalence, root ancestry, scope completeness and execution
// authority require separately qualified provider contracts.
Observation<TransferRequestReview> review_transfer_request(
    const TransferJournalCatalog& catalog, const TransferRequestReviewInput& input,
    std::stop_token stop = {});

} // namespace ck::files
