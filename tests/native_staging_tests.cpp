// Copyright (c) 2026 C. Klukas. All rights reserved.
// SPDX-License-Identifier: LGPL-2.0-or-later
#include "directory_cursor.hpp"
#include "native_archive_write_job.hpp"
#include "native_filesystem.hpp"
#include "publication_receipt.hpp"
#include "regular_metadata_preservation.hpp"
#include "sha256.hpp"
#include "staging_file.hpp"
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#ifdef __APPLE__
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif
#ifdef __linux__
#include <cerrno>
#include <fcntl.h>
#include <linux/capability.h>
#include <sched.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <thread>
#include <unistd.h>
#endif

using namespace ck::files;
namespace {
NativeName name(const char* text) { return *NativeName::from_posix(text); }
template<class T> T take(Observation<T> observation) {
    if (!observation.value()) {
        std::fprintf(stderr,"native staging: state=%d code=%lld operation=%s\n",int(observation.state()),
            static_cast<long long>(observation.unavailable_detail()->error.code),observation.unavailable_detail()->error.operation.c_str());
        std::abort();
    }
    return std::move(observation).take_value();
}
[[maybe_unused]] void write(OpenedEntry& entry,const std::string& text) {
    auto bytes=std::span(reinterpret_cast<const std::byte*>(text.data()),text.size());
    assert(take(entry.write_content(0,bytes))==bytes.size());
    assert(take(entry.flush_content()));
}
[[maybe_unused]] std::string read(const DirectoryCursor& directory,const char* text) {
    auto entry=take(directory.open_child(name(text),EntryAccess::ContentRead));
    auto bytes=take(entry->read_content({4096})); assert(bytes.complete);
    return {reinterpret_cast<const char*>(bytes.bytes.data()),bytes.bytes.size()};
}
[[maybe_unused]] bool missing(const DirectoryCursor& directory,const char* text) {
    auto lookup=take(directory.lookup_child(name(text),ChildLookupMode::NativeDefault));
    return lookup.state()==ChildLookupState::Missing;
}
class DefaultCursor final : public DirectoryCursor {
    Observation<DirectoryStep> next_step() override { return Observation<DirectoryStep>::available(DirectoryEnd{}); }
};
#ifdef __linux__
CreatedStagingFile stage(const DirectoryCursor& directory,const char* hint) {
    auto result=take(directory.create_staging_file(name(hint)));
    assert(result.entry && result.staging_namespace==StagingNamespace::Anonymous && !result.name);
    const auto metadata=take(result.entry->inspect_basic());
    assert(metadata.kind.value() && *metadata.kind.value()==ObjectKind::RegularFile);
    assert(metadata.link_count.value() && *metadata.link_count.value()==0);
    return result;
}
void unshared_thread_publication(const std::shared_ptr<const DirectoryCursor>& directory) {
    std::thread worker([&] {
        if (::unshare(CLONE_FILES) != 0) {
            // Some hosted sandboxes deny unshare even without a namespace or
            // privilege change. Qualification hosts must explicitly require it.
            assert(!std::getenv("CK_FS_REQUIRE_THREAD_FD_STAGING"));
            std::fprintf(stderr,"native staging: unshared-thread coverage unavailable: %s\n",std::strerror(errno));
            return;
        }
        auto created=stage(*directory,"thread-hint");
        write(*created.entry,"worker-owned descriptor table");
        assert(take(created.entry->publish_noreplace(*directory,name("thread-published"))));
        assert(read(*directory,"thread-published")=="worker-owned descriptor table");
        assert(missing(*directory,"thread-hint"));
    });
    worker.join();
}
void publication_and_source_substitution(const std::shared_ptr<const DirectoryCursor>& directory,const NativeAbsolutePath& root) {
    {
        auto sentinel=take(directory->create_child_file(name("hint"))); write(*sentinel,"original sentinel");
    }
    auto created=stage(*directory,"hint");
    const auto before=take(created.entry->inspect_basic());
    write(*created.entry,"verified anonymous bytes");
    assert(read(*directory,"hint")=="original sentinel");
    assert(missing(*directory,"published"));
    // Replace every name an old stat-then-rename publisher might use. The
    // anonymous publisher must neither move nor unlink either sentinel.
    const auto hint=take(take(root.child_address(name("hint"))).host_path());
    const auto saved=take(take(root.child_address(name("saved-hint"))).host_path());
    assert(::rename(hint.c_str(),saved.c_str())==0);
    {
        auto unrelated=take(directory->create_child_file(name("hint"))); write(*unrelated,"unrelated replacement");
    }
    assert(take(created.entry->publish_noreplace(*directory,name("published"))));
    assert(created.staging_namespace==StagingNamespace::Anonymous && !created.name);
    const auto after=take(created.entry->inspect_basic());
    assert(compare_identity(*before.identity.value(),*after.identity.value())==IdentityComparison::Same);
    assert(after.link_count.value() && *after.link_count.value()==1);
    assert(read(*directory,"published")=="verified anonymous bytes");
    assert(read(*directory,"hint")=="unrelated replacement");
    assert(read(*directory,"saved-hint")=="original sentinel");
    // Publication cannot be repeated to synthesize unreviewed hard links.
    assert(!created.entry->publish_noreplace(*directory,name("second-publication")).value());
    assert(missing(*directory,"second-publication"));
}
void occupied_and_unpublished_disposal(const std::shared_ptr<const DirectoryCursor>& directory) {
    { auto occupant=take(directory->create_child_file(name("occupied"))); write(*occupant,"do not replace"); }
    auto created=stage(*directory,"never-created-hint"); write(*created.entry,"unpublished data");
    const auto refused=created.entry->publish_noreplace(*directory,name("occupied"));
    assert(!refused.value() && refused.state()==ObservationState::Changed);
    const auto still_anonymous=take(created.entry->inspect_basic());
    assert(still_anonymous.link_count.value() && *still_anonymous.link_count.value()==0);
    created.entry.reset(); // disposal is close, never unlink(recovery_hint)
    assert(read(*directory,"occupied")=="do not replace");
    assert(missing(*directory,"never-created-hint"));
}
void named_publication_refused(const std::shared_ptr<const DirectoryCursor>& directory) {
    auto ordinary=take(directory->create_child_file(name("ordinary-fixture"))); write(*ordinary,"ordinary fixture data");
    auto metadata=take(ordinary->inspect_basic()); assert(*metadata.link_count.value()==1);
    assert(ordinary->publish_noreplace(*directory,name("unsafe-named-publication")).state()==ObservationState::Unsupported);
    assert(read(*directory,"ordinary-fixture")=="ordinary fixture data");
    assert(missing(*directory,"unsafe-named-publication"));
}
void anonymous_metadata(const std::shared_ptr<const DirectoryCursor>& directory) {
    auto created=stage(*directory,"metadata-hint"); write(*created.entry,"metadata bytes");
    assert(take(created.entry->apply_current_caller_ownership()));
    auto desired=take(created.entry->inspect_basic());
    desired.posix_permissions=Observation<std::uint32_t>::available(04750);
    MetadataReplayPolicy policy; policy.scope=RegularMetadataScope::OrdinaryCallerVisibleV1;
    policy.ownership=MetadataOwnership::CurrentCaller; policy.allow_privilege_metadata=true;
    // Exact same inode publication must preserve explicitly requested mode,
    // including SUID, and owner. A clone is not an equivalent implementation.
    assert(take(created.entry->apply_replay_basic(desired,policy)));
    const auto prepared=take(created.entry->inspect_basic()); assert(*prepared.posix_permissions.value()==04750);
    assert(take(created.entry->publish_noreplace(*directory,name("metadata-published"))));
    const auto published=take(created.entry->inspect_basic());
    assert(*published.posix_permissions.value()==04750);
    assert(*prepared.posix_uid.value()==*published.posix_uid.value() && *prepared.posix_gid.value()==*published.posix_gid.value());
    assert(compare_identity(*prepared.identity.value(),*published.identity.value())==IdentityComparison::Same);
}
void strict_zero_link_target(const std::shared_ptr<const DirectoryCursor>& directory) {
    { auto source=take(directory->create_child_file(name("metadata-source"))); write(*source,"strict metadata source"); }
    auto source=take(HeldChild::observe(directory,name("metadata-source")));
    auto preservation=take(RegularMetadataPreservation::create(source,false,RegularMetadataScope::OrdinaryCallerVisibleV1));
    auto created=stage(*directory,"strict-target-hint"); write(*created.entry,"strict metadata source");
    auto metadata=take(preservation->prepare(*created.entry));
    for(unsigned n=0;n<16 && metadata->state()!=OperationMetadataState::Complete && metadata->state()!=OperationMetadataState::Failed;++n) metadata->advance();
    assert(metadata->state()==OperationMetadataState::Complete);
    assert(take(preservation->verify(*created.entry)));
    assert(*take(created.entry->inspect_basic()).link_count.value()==0);
    assert(take(created.entry->publish_noreplace(*directory,name("strict-target"))));
    assert(read(*directory,"strict-target")=="strict metadata source");
    assert(missing(*directory,"strict-target-hint"));
}
void readonly_successor(const std::shared_ptr<const DirectoryCursor>& directory,const NativeAbsolutePath& root) {
    auto created=stage(*directory,"readonly-hint"); write(*created.entry,"readonly linked bytes");
    assert(take(created.entry->publish_noreplace(*directory,name("readonly-published"))));
    const auto expected=take(created.entry->inspect_basic());
    // The copy-job finalizer closes the writer AFTER publication. Validate
    // that the link persists and creation namespace never becomes a fake name.
    assert(take(created.entry->finish_content_writes()));
    assert(created.staging_namespace==StagingNamespace::Anonymous && !created.name);
    auto current=take(directory->open_child(name("readonly-published"),EntryAccess::ContentRead));
    assert(compare_identity(*expected.identity.value(),*take(current->inspect_basic()).identity.value())==IdentityComparison::Same);
    assert(read(*directory,"readonly-published")=="readonly linked bytes");
    (void)root;
}
#elif defined(__APPLE__)
void darwin_staged_publication(const std::shared_ptr<const DirectoryCursor>& directory, const NativeAbsolutePath& root) {
    // 1. Positive staged no-replace publication + same-object receipt + double-publish refusal.
    auto created = take(directory->create_staging_file(name(".darwin-stage-1")));
    assert(created.entry && created.staging_namespace == StagingNamespace::Named &&
           created.name && *created.name == name(".darwin-stage-1"));
    const auto before = take(created.entry->inspect_basic());
    assert(before.kind.value() && *before.kind.value() == ObjectKind::RegularFile);
    assert(before.link_count.value() && *before.link_count.value() == 1);
    write(*created.entry, "darwin option b staged payload");
    auto receipt = take(publish_same_object_noreplace(*created.entry, *directory, name("darwin-published")));
    assert(compare_identity(receipt.object(), *before.identity.value()) == IdentityComparison::Same);
    assert(receipt.name() == name("darwin-published"));
    assert(take(created.entry->finish_content_writes()));
    assert(read(*directory, "darwin-published") == "darwin option b staged payload");
    assert(missing(*directory, ".darwin-stage-1"));
    // Second publication on the same entry must fail closed.
    assert(!created.entry->publish_noreplace(*directory, name("darwin-published-twice")).value());
    assert(missing(*directory, "darwin-published-twice"));

    // 2. Occupied target preservation (EEXIST -> Changed) + discard_child cleanup.
    {
        auto occupant = take(directory->create_child_file(name("darwin-occupied")));
        write(*occupant, "keep-existing-occupant");
        assert(take(occupant->finish_content_writes()));
    }
    auto stage2 = take(directory->create_staging_file(name(".darwin-stage-2")));
    write(*stage2.entry, "should-not-replace");
    const auto stage2_id = *take(stage2.entry->inspect_basic()).identity.value();
    const auto refused = stage2.entry->publish_noreplace(*directory, name("darwin-occupied"));
    assert(!refused.value() && refused.state() == ObservationState::Changed);
    assert(read(*directory, "darwin-occupied") == "keep-existing-occupant");
    assert(take(directory->discard_child(name(".darwin-stage-2"), stage2_id)));
    assert(take(stage2.entry->finish_content_writes()));
    assert(missing(*directory, ".darwin-stage-2"));

    // 3. Ordinary create_child_file still refuses publish_noreplace.
    auto ordinary = take(directory->create_child_file(name("darwin-ordinary")));
    write(*ordinary, "ordinary file");
    assert(ordinary->publish_noreplace(*directory, name("darwin-ordinary-pub")).state() == ObservationState::Unsupported);
    assert(take(ordinary->finish_content_writes()));
    assert(missing(*directory, "darwin-ordinary-pub"));

    // 3b. Dangling symlink at destination is preserved (EEXIST -> Changed), target is never created.
    {
        assert(take(directory->create_symbolic_link(std::string("dangling-target-nonexistent"), name("darwin-dangling"))));
        auto stage_sym = take(directory->create_staging_file(name(".darwin-stage-sym")));
        write(*stage_sym.entry, "must-not-follow-symlink");
        const auto stage_sym_id = *take(stage_sym.entry->inspect_basic()).identity.value();
        const auto sym_refused = stage_sym.entry->publish_noreplace(*directory, name("darwin-dangling"));
        assert(!sym_refused.value() && sym_refused.state() == ObservationState::Changed);
        assert(missing(*directory, "dangling-target-nonexistent"));
        const auto link_entry = take(directory->open_child(name("darwin-dangling"), EntryAccess::MetadataOnly));
        const auto link_meta = take(link_entry->inspect_basic());
        assert(link_meta.kind.value() && *link_meta.kind.value() == ObjectKind::SymbolicLink);
        assert(take(directory->discard_child(name(".darwin-stage-sym"), stage_sym_id)));
        assert(take(stage_sym.entry->finish_content_writes()));
    }

    // 3c. Cross-directory same-volume staged publication (exercises distinct stage_dir/dst_dir fsync path).
    {
        auto sub_dir = std::shared_ptr<const DirectoryCursor>(take(directory->create_child_directory(name("darwin-sub-dst"))));
        auto stage_sub = take(directory->create_staging_file(name(".darwin-stage-sub")));
        write(*stage_sub.entry, "cross-dir-same-vol");
        const auto before_sub = take(stage_sub.entry->inspect_basic());
        auto receipt_sub = take(publish_same_object_noreplace(*stage_sub.entry, *sub_dir, name("published-in-sub")));
        assert(compare_identity(receipt_sub.object(), *before_sub.identity.value()) == IdentityComparison::Same);
        assert(take(stage_sub.entry->finish_content_writes()));
        assert(read(*sub_dir, "published-in-sub") == "cross-dir-same-vol");
        assert(missing(*directory, ".darwin-stage-sub"));
    }

    // 3d. Stage file substituted or unlinked before publish_noreplace fails closed with Changed.
    {
        auto stage_replaced = take(directory->create_staging_file(name(".darwin-stage-replaced")));
        write(*stage_replaced.entry, "original-stage");
        const std::string stage_path = *take(root.child_address(name(".darwin-stage-replaced"))).posix_bytes();
        assert(::unlink(stage_path.c_str()) == 0);
        const auto unlinked_pub = stage_replaced.entry->publish_noreplace(*directory, name("never-published-1"));
        assert(!unlinked_pub.value() && unlinked_pub.state() == ObservationState::Changed);
        assert(missing(*directory, "never-published-1"));
        // Recreate a different inode at the same staging name -> must also refuse with Changed.
        const int imposter = ::open(stage_path.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        assert(imposter >= 0 && ::write(imposter, "imposter", 8) == 8 && ::close(imposter) == 0);
        const auto replaced_pub = stage_replaced.entry->publish_noreplace(*directory, name("never-published-2"));
        assert(!replaced_pub.value() && replaced_pub.state() == ObservationState::Changed);
        assert(missing(*directory, "never-published-2"));
        assert(::unlink(stage_path.c_str()) == 0);
        assert(take(stage_replaced.entry->finish_content_writes()));
    }

    // 4. NativeArchiveWriteJob sparse APFS archive creation + readback + occupied refusal.
    assert(NativeArchiveWriteJob::platform_supports_publication());
    const std::string dest_dir_path = *take(root.child_address(name("archive-dest"))).posix_bytes();
    assert(::mkdir(dest_dir_path.c_str(), 0700) == 0);
    auto archive_dest = std::shared_ptr<const DirectoryCursor>(take(directory->open_directory_child(name("archive-dest"))));
    PreparedJournalRootRequest rr{directory, name(".darwin-journal-root"), JournalRootDisposition::ProvisionChild};
    JournalRootPreparationProgress rp;
    auto journal_root = take(prepare_native_journal_root(std::move(rr), rp));
    const auto to_bytes = [](const char* s) {
        const auto* p = reinterpret_cast<const std::byte*>(s);
        return std::vector<std::byte>(p, p + std::strlen(s));
    };
    // APFS materializes holes below its 16 MiB sparse threshold; use 32 MiB to exercise genuine sparse holes.
    constexpr std::uint64_t archive_size = 32 * 1024 * 1024 + 17;
    OperationJournalId jid{};
    jid.bytes[0] = std::byte{0x42};
    NativeArchiveWriteRequest req{archive_dest, journal_root, name("darwin-sparse.img"),
                                  name(".darwin-sparse.stage"), name("archive-journal"), jid};
    req.logical_size = archive_size;
    req.step_bytes = 64 * 1024;
    req.sparse = true;
    req.minimum_unallocated_bytes = 16 * 1024 * 1024;
    req.extents = {{0, to_bytes("APFS ARCHIVE HDR")}, {archive_size - 4, to_bytes("TAIL")}};
    auto job = take(NativeArchiveWriteJob::begin(std::move(req)));
    NativeArchiveProgress prog;
    for (unsigned i = 0; i < 4000; ++i) {
        prog = job->advance();
        if (prog.phase == NativeArchivePhase::Complete || prog.phase == NativeArchivePhase::NeedsReconciliation ||
            prog.phase == NativeArchivePhase::Cancelled)
            break;
    }
    assert(prog.phase == NativeArchivePhase::Complete && prog.published && prog.drained && !prog.failure);
    assert(prog.verified_bytes == archive_size && prog.unallocated_bytes >= 16 * 1024 * 1024);
    assert(missing(*archive_dest, ".darwin-sparse.stage"));
    const std::string archive_path = dest_dir_path + "/darwin-sparse.img";
    const int afd = ::open(archive_path.c_str(), O_RDONLY | O_CLOEXEC);
    assert(afd >= 0);
    struct stat ast{};
    assert(::fstat(afd, &ast) == 0 && static_cast<std::uint64_t>(ast.st_size) == archive_size);
    assert(static_cast<std::uint64_t>(ast.st_blocks) * 512 < archive_size / 2);
    std::vector<std::byte> actual(archive_size);
    assert(::pread(afd, actual.data(), actual.size(), 0) == static_cast<ssize_t>(actual.size()));
    assert(::close(afd) == 0);
    Sha256 hash;
    hash.update(actual);
    assert(hash.digest() == prog.digest);
    job.reset();
    assert(take(journal_root->finish_io()));

    // 5. B-04 MoveSource | ContentRead stability proof (stable passes, modified/hardlinked fails closed).
    {
        auto src_create = take(directory->create_child_file(name("b04-stable")));
        write(*src_create, "stable-move-source");
        assert(take(src_create->finish_content_writes()));
        auto stable_entry = take(directory->open_child(name("b04-stable"), EntryAccess::MoveSource | EntryAccess::ContentRead));
        assert(take(stable_entry->qualify_stable_content()));

        // Modify source bytes -> qualify_stable_content must fail closed with Changed.
        const std::string stable_path = *take(root.child_address(name("b04-stable"))).posix_bytes();
        const int wfd = ::open(stable_path.c_str(), O_WRONLY | O_APPEND | O_CLOEXEC);
        assert(wfd >= 0 && ::write(wfd, "!", 1) == 1 && ::close(wfd) == 0);
        const auto modified = stable_entry->qualify_stable_content();
        assert(!modified.value() && modified.state() == ObservationState::Changed);

        // Hard-linked source -> open_child(MoveSource) refuses and existing handle detects link_count != 1.
        auto hl_create = take(directory->create_child_file(name("b04-hl")));
        write(*hl_create, "hardlink-move-source");
        const auto hl_id = *take(hl_create->inspect_basic()).identity.value();
        assert(take(hl_create->finish_content_writes()));
        auto hl_entry = take(directory->open_child(name("b04-hl"), EntryAccess::MoveSource | EntryAccess::ContentRead));
        assert(take(hl_entry->qualify_stable_content()));
        assert(take(directory->create_hard_link(name("b04-hl"), hl_id, *directory, name("b04-hl-alias"))));
        const auto linked = hl_entry->qualify_stable_content();
        assert(!linked.value() && linked.state() == ObservationState::Changed);
        const auto reopened_hl = directory->open_child(name("b04-hl"), EntryAccess::MoveSource | EntryAccess::ContentRead);
        assert(!reopened_hl.value() && reopened_hl.state() == ObservationState::Unsupported);

        // Mode change (chmod) and concurrent unlink -> qualify_stable_content fails closed with Changed.
        auto mode_create = take(directory->create_child_file(name("b04-mode")));
        write(*mode_create, "mode-move-source");
        assert(take(mode_create->finish_content_writes()));
        auto mode_entry = take(directory->open_child(name("b04-mode"), EntryAccess::MoveSource | EntryAccess::ContentRead));
        assert(take(mode_entry->qualify_stable_content()));
        const std::string mode_path = *take(root.child_address(name("b04-mode"))).posix_bytes();
        assert(::chmod(mode_path.c_str(), 0640) == 0);
        const auto after_chmod = mode_entry->qualify_stable_content();
        assert(!after_chmod.value() && after_chmod.state() == ObservationState::Changed);
        auto unlinked_create = take(directory->create_child_file(name("b04-unlinked")));
        write(*unlinked_create, "unlinked-move-source");
        assert(take(unlinked_create->finish_content_writes()));
        auto unlinked_entry = take(directory->open_child(name("b04-unlinked"), EntryAccess::MoveSource | EntryAccess::ContentRead));
        assert(take(unlinked_entry->qualify_stable_content()));
        const std::string unlinked_path = *take(root.child_address(name("b04-unlinked"))).posix_bytes();
        assert(::unlink(unlinked_path.c_str()) == 0);
        const auto after_unlink = unlinked_entry->qualify_stable_content();
        assert(!after_unlink.value() && after_unlink.state() == ObservationState::Changed);
    }
}
#endif
} // namespace

int main(int argc,char** argv) {
    assert(argc==2);
    DefaultCursor default_cursor;
    assert(default_cursor.create_staging_file(name("hint")).state()==ObservationState::Unsupported);
    const auto root=take(NativeAbsolutePath::from_host(std::filesystem::path(argv[1])));
#ifdef __APPLE__
    assert(root.posix_bytes() && (root.posix_bytes()->starts_with("/Volumes/PRO-BLADE/tmp/") || root.posix_bytes()->starts_with("/Volumes/S8T/tmp/")));
#endif
    NativeFileSystem filesystem;
    auto directory=std::shared_ptr<const DirectoryCursor>(take(filesystem.open_native_directory(root)));
#ifdef __linux__
    if(const auto* required=std::getenv("CK_FS_REQUIRE_UNPRIVILEGED_STAGING"); required && std::string(required)=="1") {
        struct __user_cap_header_struct header{}; header.version=_LINUX_CAPABILITY_VERSION_3;
        struct __user_cap_data_struct caps[2]{}; assert(::syscall(SYS_capget,&header,caps)==0);
        assert((caps[CAP_DAC_READ_SEARCH/32].effective & (1U<<(CAP_DAC_READ_SEARCH%32)))==0);
    }
    auto probe=directory->create_staging_file(name("probe-hint"));
    if (!probe.value()) {
        std::fprintf(stderr,"native staging unavailable: state=%d operation=%s\n",int(probe.state()),probe.unavailable_detail()->error.operation.c_str());
        if (std::getenv("CK_FS_REQUIRE_NATIVE_STAGING")) return 1;
        return 77; // explicitly incomplete native coverage, never a pass
    }
    probe=Observation<CreatedStagingFile>::unavailable(ObservationState::Unknown);
    unshared_thread_publication(directory);
    publication_and_source_substitution(directory,root);
    occupied_and_unpublished_disposal(directory);
    named_publication_refused(directory);
    anonymous_metadata(directory);
    strict_zero_link_target(directory);
    readonly_successor(directory,root);
    std::puts("native staging: Linux anonymous fd publication, adversarial hints, metadata and disposal passed");
#elif defined(__APPLE__)
    darwin_staged_publication(directory, root);
    std::puts("native staging: Darwin Option B APFS staged publication, sparse archive write, and B-04 move stability passed");
#else
    (void)directory;
    std::puts("native staging: positive suite not run on this host");
    return 77;
#endif
}
