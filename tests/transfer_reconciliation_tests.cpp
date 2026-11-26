// Copyright (c) 2026 C. Klukas. All rights reserved.
// SPDX-License-Identifier: LGPL-2.0-or-later
#include "transfer_reconciliation.hpp"

#include "sha256.hpp"

#include <algorithm>
#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <stop_token>
#include <string_view>
#include <vector>

using namespace ck::files;

namespace {

NativeName posix_name(std::string_view text) {
    auto parsed = NativeName::from_posix(std::string{text});
    assert(parsed.has_value());
    return *parsed;
}

NativeName win_name(std::u16string_view text) {
    auto parsed = NativeName::from_windows(std::u16string{text});
    assert(parsed.has_value());
    return *parsed;
}

NativeDurableIdentity posix_id(std::uint64_t dev, std::uint64_t ino) {
    NativeDurableIdentity id;
    id.scheme = IdentityScheme::PosixDeviceInode;
    id.volume = NativeIdentifier::from_u64(dev);
    id.object = NativeIdentifier::from_u64(ino);
    return id;
}

OperationJournalId make_jid(std::uint8_t tag) {
    OperationJournalId id;
    id.bytes.fill(std::byte{0});
    id.bytes[0] = std::byte{tag};
    id.bytes[15] = std::byte{0xA5};
    return id;
}

std::array<std::byte, 32> make_digest(std::uint8_t tag) {
    std::array<std::byte, 32> d{};
    d.fill(std::byte{tag});
    return d;
}

std::vector<std::byte> encode_evidence(const NativeOperationRecoveryEvidence& ev) {
    auto encoded = encode_native_operation_recovery_evidence(ev, {1024 * 1024, 65536});
    assert(encoded.value());
    return std::move(encoded).take_value();
}

NativeOperationRecoveryEvidence make_evidence(std::uint64_t src_parent, std::uint64_t src_obj,
                                              std::string_view src_leaf, std::uint64_t dst_parent,
                                              std::string_view dst_leaf, std::string_view stage_leaf,
                                              std::optional<std::uint64_t> stage_obj = std::nullopt,
                                              std::optional<std::uint64_t> pub_obj = std::nullopt,
                                              std::optional<std::uint8_t> digest_tag = std::nullopt) {
    NativeOperationRecoveryEvidence ev{
        posix_name(stage_leaf), posix_name(dst_leaf),
        posix_id(1, src_parent), posix_id(1, src_obj),
        posix_id(2, dst_parent), std::nullopt, std::nullopt, std::nullopt, std::nullopt};
    ev.source_name = posix_name(src_leaf);
    if (stage_obj) {
        ev.staging_identity = posix_id(2, *stage_obj);
        ev.staging_namespace = StagingNamespace::Named;
    }
    if (pub_obj) ev.published_identity = posix_id(2, *pub_obj);
    if (digest_tag) ev.content_digest = make_digest(*digest_tag);
    return ev;
}

std::vector<std::byte> encode_journal_bytes(FileOperation op, OperationJournalId id,
                                            const std::vector<OperationJournalRecord>& records) {
    auto journal = OperationJournal::create(op, id, {1024, 4096, 1024 * 1024});
    assert(journal.value());
    for (const auto& rec : records) {
        auto appended = (*journal.value())->append(rec);
        assert(appended.value());
    }
    auto bytes = encode_operation_journal(**journal.value(), {4 * 1024 * 1024});
    assert(bytes.value());
    return std::move(bytes).take_value();
}

void push_u32(std::vector<std::byte>& out, std::uint32_t v) {
    for (unsigned i = 0; i < 4; ++i) out.push_back(static_cast<std::byte>((v >> (i * 8)) & 0xFFU));
}

void push_u64(std::vector<std::byte>& out, std::uint64_t v) {
    for (unsigned i = 0; i < 8; ++i) out.push_back(static_cast<std::byte>((v >> (i * 8)) & 0xFFU));
}

std::vector<std::byte> encode_ckr_v2(const OperationJournalId& parent_id,
                                     const std::array<std::byte, 32>& parent_digest,
                                     std::uint64_t parent_item,
                                     const std::array<std::byte, 32>& content_digest,
                                     std::uint64_t prefix_bytes,
                                     std::optional<NativeDurableIdentity> candidate = std::nullopt) {
    std::vector<std::byte> out;
    out.reserve(164);
    out.push_back(std::byte{'C'});
    out.push_back(std::byte{'K'});
    out.push_back(std::byte{'R'});
    out.push_back(std::byte{2});
    out.insert(out.end(), parent_id.bytes.begin(), parent_id.bytes.end());
    out.insert(out.end(), parent_digest.begin(), parent_digest.end());
    push_u64(out, parent_item);
    out.insert(out.end(), content_digest.begin(), content_digest.end());
    push_u64(out, prefix_bytes);
    if (candidate) {
        push_u32(out, static_cast<std::uint32_t>(candidate->scheme));
        push_u32(out, candidate->generation.has_value() ? 1U : 0U);
        out.insert(out.end(), candidate->volume.bytes.begin(), candidate->volume.bytes.end());
        out.insert(out.end(), candidate->object.bytes.begin(), candidate->object.bytes.end());
        push_u64(out, candidate->generation.value_or(0));
    } else {
        for (int i = 0; i < 48; ++i) out.push_back(std::byte{0});
    }
    push_u32(out, 1); // policy_version
    push_u32(out, 0); // CompleteMetadataV1
    push_u32(out, 0); // Original
    push_u32(out, 0); // allow_privilege_metadata
    assert(out.size() == 164);
    return out;
}

std::array<std::byte, 32> sha256_of(std::span<const std::byte> data) {
    Sha256 h;
    h.update(data);
    return h.digest();
}

void test_row_reviews_and_acceptance_scenario() {
    // R-02: Photos/{A, B, C} with destination-only D
    const auto ev_a_plan = make_evidence(10, 101, "A", 20, "A", ".stage-A");
    const auto ev_a_commit = make_evidence(10, 101, "A", 20, "A", ".stage-A", 301, 301, 0x11);
    const auto ev_b_prep = make_evidence(10, 102, "B", 20, "B", ".stage-B", 302, std::nullopt, 0x22);
    const auto ev_c_plan = make_evidence(10, 103, "C", 20, "C", ".stage-C");

    const auto jid = make_jid(1);
    const auto journal_bytes = encode_journal_bytes(FileOperation::Copy, jid, {
        {1, 0, OperationJournalState::Planned, encode_evidence(ev_a_plan)},
        {2, 0, OperationJournalState::Prepared, encode_evidence(ev_a_commit)},
        {3, 0, OperationJournalState::Copied, encode_evidence(ev_a_commit)},
        {4, 0, OperationJournalState::Verified, encode_evidence(ev_a_commit)},
        {5, 0, OperationJournalState::CommitIntended, encode_evidence(ev_a_commit)},
        {6, 0, OperationJournalState::DestinationCommitted, encode_evidence(ev_a_commit)},
        {7, 1, OperationJournalState::Planned, encode_evidence(ev_b_prep)},
        {8, 1, OperationJournalState::Prepared, encode_evidence(ev_b_prep)},
        {9, 2, OperationJournalState::Planned, encode_evidence(ev_c_plan)},
    });

    const std::array<std::span<const std::byte>, 1> snaps{journal_bytes};
    auto cat_obs = inspect_transfer_journals(snaps);
    assert(cat_obs.value());
    const auto& cat = *cat_obs.value();
    assert(cat.journals.size() == 1);
    assert(cat.journals[0].id == jid);
    assert(!cat.journals[0].journal_error);
    assert(cat.journals[0].items.size() == 3);
    assert(cat.journals[0].items[0].review == TransferRowReview::VerifyAndProtectCommittedDestination);
    assert(cat.journals[0].items[1].review == TransferRowReview::PreserveUnpublishedStaging);
    assert(cat.journals[0].items[2].review == TransferRowReview::RevalidateOriginalScope);

    // ResumeRecorded covers all items including already-committed A
    TransferRequestReviewInput resume;
    resume.kind = TransferRequestKind::ResumeRecorded;
    resume.recorded_journal = jid;
    auto resume_obs = review_transfer_request(cat, resume);
    assert(resume_obs.value());
    assert(resume_obs.value()->disposition == TransferRequestDisposition::ReviewRecordedAttempt);
    assert(resume_obs.value()->matches.size() == 3);

    // RetryUnresolved on B (item 1) is eligible; on A (item 0, post-commit) is blocked
    TransferRequestReviewInput retry_b;
    retry_b.kind = TransferRequestKind::RetryUnresolved;
    retry_b.recorded_journal = jid;
    retry_b.recorded_item = 1;
    auto retry_b_obs = review_transfer_request(cat, retry_b);
    assert(retry_b_obs.value());
    assert(retry_b_obs.value()->disposition == TransferRequestDisposition::ReviewNewLinkedAttempt);

    TransferRequestReviewInput retry_a = retry_b;
    retry_a.recorded_item = 0;
    auto retry_a_obs = review_transfer_request(cat, retry_a);
    assert(retry_a_obs.value());
    assert(retry_a_obs.value()->disposition == TransferRequestDisposition::ReviewBlockedRetry);

    // SubmitAgain for destination-only D protects D
    TransferRequestReviewInput dst_only;
    dst_only.kind = TransferRequestKind::SubmitAgain;
    dst_only.destination = TransferEntryAddress{posix_id(2, 20), posix_name("D")};
    auto dst_only_obs = review_transfer_request(cat, dst_only);
    assert(dst_only_obs.value());
    assert(dst_only_obs.value()->disposition == TransferRequestDisposition::PreserveDestinationOnly);

    // SubmitAgain for B detects overlap by source_object, source_name, destination_name
    TransferRequestReviewInput repeat_b;
    repeat_b.kind = TransferRequestKind::SubmitAgain;
    repeat_b.source = TransferEntryAddress{posix_id(1, 10), posix_name("B")};
    repeat_b.source_object = posix_id(1, 102);
    repeat_b.destination = TransferEntryAddress{posix_id(2, 20), posix_name("B")};
    auto repeat_b_obs = review_transfer_request(cat, repeat_b);
    assert(repeat_b_obs.value());
    assert(repeat_b_obs.value()->disposition == TransferRequestDisposition::ReviewOverlappingAttempts);
    assert(!repeat_b_obs.value()->matches.empty());
    bool found_exact_b = false;
    for (const auto& m : repeat_b_obs.value()->matches) {
        if (m.item == 1 && m.source_object && m.source_name && m.destination_name) found_exact_b = true;
    }
    assert(found_exact_b);

    // SubmitAgain for named staging leaf detects staging overlap
    TransferRequestReviewInput repeat_stage;
    repeat_stage.kind = TransferRequestKind::SubmitAgain;
    repeat_stage.source = TransferEntryAddress{posix_id(1, 99), posix_name("X")};
    repeat_stage.destination = TransferEntryAddress{posix_id(2, 20), posix_name(".stage-B")};
    auto repeat_stage_obs = review_transfer_request(cat, repeat_stage);
    assert(repeat_stage_obs.value());
    assert(repeat_stage_obs.value()->disposition == TransferRequestDisposition::ReviewOverlappingAttempts);
    bool found_stage = false;
    for (const auto& m : repeat_stage_obs.value()->matches) {
        if (m.item == 1 && m.named_staging) found_stage = true;
    }
    assert(found_stage);

    // SubmitAgain on unrelated volumes with non-empty catalog yields ReviewUnknownScope; empty catalog yields ReviewObservedComparison
    TransferRequestReviewInput unrelated;
    unrelated.kind = TransferRequestKind::SubmitAgain;
    unrelated.source = TransferEntryAddress{posix_id(9, 900), posix_name("other")};
    unrelated.destination = TransferEntryAddress{posix_id(9, 901), posix_name("other")};
    auto unrelated_obs = review_transfer_request(cat, unrelated);
    assert(unrelated_obs.value());
    assert(unrelated_obs.value()->disposition == TransferRequestDisposition::ReviewUnknownScope);

    TransferJournalCatalog empty_cat;
    auto empty_obs = review_transfer_request(empty_cat, unrelated);
    assert(empty_obs.value());
    assert(empty_obs.value()->disposition == TransferRequestDisposition::ReviewObservedComparison);
}

void test_ambiguous_states_and_missing_receipts() {
    const auto ev = make_evidence(10, 201, "f", 20, "f", ".s", 301, std::nullopt, 0x33);

    // Ambiguous publication (CommitIntended without DestinationCommitted)
    const auto j_ambig_pub = encode_journal_bytes(FileOperation::Copy, make_jid(2), {
        {1, 0, OperationJournalState::Planned, encode_evidence(ev)},
        {2, 0, OperationJournalState::Prepared, encode_evidence(ev)},
        {3, 0, OperationJournalState::Copied, encode_evidence(ev)},
        {4, 0, OperationJournalState::Verified, encode_evidence(ev)},
        {5, 0, OperationJournalState::CommitIntended, encode_evidence(ev)},
    });

    // Ambiguous source retirement (SourceRemovalIntended without SourceRetired)
    const auto ev_pub = make_evidence(10, 202, "g", 20, "g", ".sg", 302, 302, 0x44);
    const auto j_ambig_ret = encode_journal_bytes(FileOperation::Move, make_jid(3), {
        {1, 0, OperationJournalState::Planned, encode_evidence(ev_pub)},
        {2, 0, OperationJournalState::Prepared, encode_evidence(ev_pub)},
        {3, 0, OperationJournalState::Copied, encode_evidence(ev_pub)},
        {4, 0, OperationJournalState::Verified, encode_evidence(ev_pub)},
        {5, 0, OperationJournalState::CommitIntended, encode_evidence(ev_pub)},
        {6, 0, OperationJournalState::DestinationCommitted, encode_evidence(ev_pub)},
        {7, 0, OperationJournalState::SourceRemovalIntended, encode_evidence(ev_pub)},
    });

    // DestinationCommitted missing published_identity -> evidence_error
    const auto j_no_receipt = encode_journal_bytes(FileOperation::Copy, make_jid(4), {
        {1, 0, OperationJournalState::Planned, encode_evidence(ev)},
        {2, 0, OperationJournalState::Prepared, encode_evidence(ev)},
        {3, 0, OperationJournalState::Copied, encode_evidence(ev)},
        {4, 0, OperationJournalState::Verified, encode_evidence(ev)},
        {5, 0, OperationJournalState::CommitIntended, encode_evidence(ev)},
        {6, 0, OperationJournalState::DestinationCommitted, encode_evidence(ev)},
    });

    // Verified staging without publication intent -> ReviewVerifiedStaging
    const auto j_verified = encode_journal_bytes(FileOperation::Copy, make_jid(5), {
        {1, 0, OperationJournalState::Planned, encode_evidence(ev)},
        {2, 0, OperationJournalState::Prepared, encode_evidence(ev)},
        {3, 0, OperationJournalState::Copied, encode_evidence(ev)},
        {4, 0, OperationJournalState::Verified, encode_evidence(ev)},
    });

    const std::array<std::span<const std::byte>, 4> snaps{j_ambig_pub, j_ambig_ret, j_no_receipt, j_verified};
    auto cat = inspect_transfer_journals(snaps);
    assert(cat.value());
    assert(cat.value()->journals[0].items[0].review == TransferRowReview::InspectAmbiguousPublication);
    assert(cat.value()->journals[1].items[0].review == TransferRowReview::InspectAmbiguousSourceRetirement);
    assert(cat.value()->journals[2].items[0].evidence_error.has_value());
    assert(cat.value()->journals[2].items[0].evidence_error->error.operation ==
           "transfer_reconciliation.missing_native_evidence");
    assert(cat.value()->journals[3].items[0].review == TransferRowReview::ReviewVerifiedStaging);
}

void test_retry_lineage_and_graph_validation() {
    const auto ev = make_evidence(10, 501, "big.bin", 20, "big.bin", ".stage-1", 601, std::nullopt, 0x77);
    const auto parent_id = make_jid(10);
    const auto parent_bytes = encode_journal_bytes(FileOperation::Copy, parent_id, {
        {1, 0, OperationJournalState::Planned, encode_evidence(ev)},
        {2, 0, OperationJournalState::Prepared, encode_evidence(ev)},
    });
    const auto parent_digest = sha256_of(parent_bytes);

    // Valid CKR v2 linked retry attempt
    const auto ev_retry = make_evidence(10, 501, "big.bin", 20, "big.bin", ".stage-2", 602, std::nullopt, 0x77);
    const auto ckr_ok = encode_ckr_v2(parent_id, parent_digest, 0, make_digest(0x77), 4096, posix_id(2, 601));
    const auto child_id = make_jid(11);
    const auto child_bytes = encode_journal_bytes(FileOperation::Copy, child_id, {
        {1, 0, OperationJournalState::Planned, ckr_ok},
        {2, 0, OperationJournalState::Prepared, encode_evidence(ev_retry)},
    });

    {
        const std::array<std::span<const std::byte>, 2> snaps{parent_bytes, child_bytes};
        auto cat = inspect_transfer_journals(snaps);
        assert(cat.value());
        assert(cat.value()->journals[0].lineage == TransferLineageStatus::Unrecorded);
        assert(cat.value()->journals[1].lineage == TransferLineageStatus::ParentAndScopeMatched);
        assert(cat.value()->journals[1].claimed_parent_index == 0);
        assert(cat.value()->journals[1].retry.has_value());
        assert(cat.value()->journals[1].retry->candidate_prefix_bytes == 4096);

        // Existing linked attempt blocks another RetryUnresolved on parent item 0
        TransferRequestReviewInput retry_again;
        retry_again.kind = TransferRequestKind::RetryUnresolved;
        retry_again.recorded_journal = parent_id;
        retry_again.recorded_item = 0;
        auto rev = review_transfer_request(*cat.value(), retry_again);
        assert(rev.value());
        assert(rev.value()->disposition == TransferRequestDisposition::ReviewBlockedRetry);
    }

    // Missing parent -> ParentMissing
    {
        const std::array<std::span<const std::byte>, 1> snaps{child_bytes};
        auto cat = inspect_transfer_journals(snaps);
        assert(cat.value());
        assert(cat.value()->journals[0].lineage == TransferLineageStatus::ParentMissing);
    }

    // Wrong parent digest -> ParentBytesUnverified
    {
        auto bad_digest = parent_digest;
        bad_digest[0] ^= std::byte{0xFF};
        const auto ckr_bad = encode_ckr_v2(parent_id, bad_digest, 0, make_digest(0x77), 0);
        const auto bad_child = encode_journal_bytes(FileOperation::Copy, make_jid(12), {
            {1, 0, OperationJournalState::Planned, ckr_bad},
            {2, 0, OperationJournalState::Prepared, encode_evidence(ev_retry)},
        });
        const std::array<std::span<const std::byte>, 2> snaps{parent_bytes, bad_child};
        auto cat = inspect_transfer_journals(snaps);
        assert(cat.value());
        assert(cat.value()->journals[1].lineage == TransferLineageStatus::ParentBytesUnverified);
    }

    // Scope mismatch (different destination name) -> ScopeMismatch
    {
        const auto ev_wrong_dst = make_evidence(10, 501, "big.bin", 20, "other.bin", ".stage-2", 602, std::nullopt, 0x77);
        const auto ckr_scope = encode_ckr_v2(parent_id, parent_digest, 0, make_digest(0x77), 0);
        const auto mismatch_child = encode_journal_bytes(FileOperation::Copy, make_jid(13), {
            {1, 0, OperationJournalState::Planned, ckr_scope},
            {2, 0, OperationJournalState::Prepared, encode_evidence(ev_wrong_dst)},
        });
        const std::array<std::span<const std::byte>, 2> snaps{parent_bytes, mismatch_child};
        auto cat = inspect_transfer_journals(snaps);
        assert(cat.value());
        assert(cat.value()->journals[1].lineage == TransferLineageStatus::ScopeMismatch);
    }

    // Duplicate journal IDs -> DuplicateJournalId
    {
        const std::array<std::span<const std::byte>, 2> snaps{parent_bytes, parent_bytes};
        auto cat = inspect_transfer_journals(snaps);
        assert(cat.value());
        assert(cat.value()->journals[0].lineage == TransferLineageStatus::DuplicateJournalId);
        assert(cat.value()->journals[1].lineage == TransferLineageStatus::DuplicateJournalId);
    }

    // Cycle A -> B -> A -> Cycle
    {
        const auto id_a = make_jid(20);
        const auto id_b = make_jid(21);
        const auto ckr_a_to_b = encode_ckr_v2(id_b, make_digest(1), 0, make_digest(0x77), 0);
        const auto ckr_b_to_a = encode_ckr_v2(id_a, make_digest(2), 0, make_digest(0x77), 0);
        const auto ja = encode_journal_bytes(FileOperation::Copy, id_a, {
            {1, 0, OperationJournalState::Planned, ckr_a_to_b},
            {2, 0, OperationJournalState::Prepared, encode_evidence(ev_retry)},
        });
        const auto jb = encode_journal_bytes(FileOperation::Copy, id_b, {
            {1, 0, OperationJournalState::Planned, ckr_b_to_a},
            {2, 0, OperationJournalState::Prepared, encode_evidence(ev_retry)},
        });
        const std::array<std::span<const std::byte>, 2> snaps{ja, jb};
        auto cat = inspect_transfer_journals(snaps);
        assert(cat.value());
        assert(cat.value()->journals[0].lineage == TransferLineageStatus::Cycle);
        assert(cat.value()->journals[1].lineage == TransferLineageStatus::Cycle);
    }

    // Unsupported CKR version -> UnsupportedVersion
    {
        std::vector<std::byte> bad_ver{std::byte{'C'}, std::byte{'K'}, std::byte{'R'}, std::byte{9}};
        const auto jv = encode_journal_bytes(FileOperation::Copy, make_jid(22), {
            {1, 0, OperationJournalState::Planned, bad_ver},
        });
        const std::array<std::span<const std::byte>, 1> snaps{jv};
        auto cat = inspect_transfer_journals(snaps);
        assert(cat.value());
        assert(cat.value()->journals[0].lineage == TransferLineageStatus::UnsupportedVersion);
    }
}

void test_inconsistent_evidence_bounds_and_cancellation() {
    // Inconsistent evidence across frames
    const auto ev1 = make_evidence(10, 701, "x", 20, "x", ".sx", 801, std::nullopt, 0x11);
    const auto ev2 = make_evidence(10, 701, "x", 20, "x", ".sx", 801, std::nullopt, 0x22);
    const auto j_inconsistent = encode_journal_bytes(FileOperation::Copy, make_jid(30), {
        {1, 0, OperationJournalState::Planned, encode_evidence(ev1)},
        {2, 0, OperationJournalState::Prepared, encode_evidence(ev2)},
    });

    // Namespace mismatch (Windows UTF-16 name with POSIX identity)
    NativeOperationRecoveryEvidence bad_ns{
        win_name(u"x"), posix_name(".sx"),
        posix_id(1, 10), posix_id(1, 702),
        posix_id(2, 20), std::nullopt, std::nullopt, std::nullopt, std::nullopt};
    const auto j_bad_ns = encode_journal_bytes(FileOperation::Copy, make_jid(31), {
        {1, 0, OperationJournalState::Planned, encode_evidence(bad_ns)},
    });

    {
        const std::array<std::span<const std::byte>, 2> snaps{j_inconsistent, j_bad_ns};
        auto cat = inspect_transfer_journals(snaps);
        assert(cat.value());
        assert(cat.value()->journals[0].items[0].evidence_error.has_value());
        assert(cat.value()->journals[0].items[0].evidence_error->error.operation ==
               "transfer_reconciliation.inconsistent_evidence");
        assert(cat.value()->journals[1].items[0].evidence_error.has_value());
        assert(cat.value()->journals[1].items[0].evidence_error->error.operation ==
               "transfer_reconciliation.name_namespace");
    }

    // Limits validation
    {
        const std::array<std::span<const std::byte>, 1> snaps{j_inconsistent};
        TransferReconciliationLimits bad_limits{};
        bad_limits.max_journals = 0;
        auto r = inspect_transfer_journals(snaps, bad_limits);
        assert(!r.value());
        assert(r.unavailable_detail()->error.operation == "transfer_reconciliation.limits");

        TransferReconciliationLimits tight_bytes{};
        tight_bytes.max_total_bytes = 4;
        auto rb = inspect_transfer_journals(snaps, tight_bytes);
        assert(!rb.value());
        assert(rb.unavailable_detail()->error.operation == "transfer_reconciliation.bytes");
    }

    // Cooperative stop_token cancellation
    {
        std::stop_source ss;
        ss.request_stop();
        const std::array<std::span<const std::byte>, 1> snaps{j_inconsistent};
        auto rc = inspect_transfer_journals(snaps, {}, ss.get_token());
        assert(!rc.value());
        assert(rc.unavailable_detail()->error.operation == "transfer_reconciliation.cancelled");
    }

    // Invalid review_transfer_request inputs
    {
        TransferJournalCatalog cat;
        TransferRequestReviewInput bad_req;
        bad_req.kind = TransferRequestKind::RetryUnresolved;
        bad_req.recorded_journal = make_jid(1); // missing recorded_item
        auto r = review_transfer_request(cat, bad_req);
        assert(!r.value());
        assert(r.unavailable_detail()->error.operation == "transfer_reconciliation.request");
    }
}

} // namespace

int main() {
    test_row_reviews_and_acceptance_scenario();
    test_ambiguous_states_and_missing_receipts();
    test_retry_lineage_and_graph_validation();
    test_inconsistent_evidence_bounds_and_cancellation();
    std::puts("transfer_reconciliation_tests: ALL PASSED");
    return 0;
}
