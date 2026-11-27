// Copyright (c) 2026 C. Klukas. All rights reserved.
// SPDX-License-Identifier: LGPL-2.0-or-later
#include "publication_receipt.hpp"
#include "transfer_preflight.hpp"
#include "metadata_capture_job.hpp"
#include "native_operation_move_job.hpp"
#include <cassert>
#include <stdexcept>
#include <type_traits>
using namespace ck::files;
namespace {
ObjectIdentity id(const AdapterScope& scope,uint64_t object) {
    return {scope,IdentityScheme::PosixDeviceInode,NativeIdentifier::from_u64(1),NativeIdentifier::from_u64(object),{}};
}
BasicMetadata metadata(const ObjectIdentity& identity,ObjectKind kind) {
    BasicMetadata m;m.identity=Observation<ObjectIdentity>::available(identity);m.kind=Observation<ObjectKind>::available(kind);
    m.logical_size=Observation<uint64_t>::available(4);m.link_count=Observation<uint64_t>::available(1);
    m.posix_permissions=Observation<uint32_t>::available(0640);
    m.accessed=m.modified=m.changed=Observation<FileTimestamp>::available(*FileTimestamp::from_unix(1,0));return m;
}
struct Entry final:OpenedEntry {
    BasicMetadata m;
    int publications=0;
    bool fail=false, false_success=false, throw_after=false, change_after=false, throw_publish=false;
    bool close_fail=false;
    mutable unsigned qualifications=0,views=0;
    bool qualify_false=false,view_close_fail=false;
    Entry* origin=nullptr;
    bool oversized_attribute=false,oversized_security=false,wrong_view_owner=false;
    mutable unsigned payload_reads=0;
    ObservationState qualify_state=ObservationState::Available;
    explicit Entry(ObjectIdentity identity):m(metadata(identity,ObjectKind::RegularFile)){}
    ~Entry(){if(close_fail)detail::record_metadata_capture_close({ObservationState::Failed,ErrorDomain::Posix,321,"injected.observation_close"});}
    Observation<BasicMetadata> inspect_basic()const override {
        if(publications && throw_after)throw std::runtime_error("post-effect");
        if(publications && change_after)return Observation<BasicMetadata>::unavailable(ObservationState::Changed,{ErrorDomain::Posix,123,"injected.inspect"});
        return Observation<BasicMetadata>::available(m);
    }
    Observation<bool> qualify_metadata_replay(const MetadataReplayPolicy&)const override {
        const auto* p=origin?origin:this;
        ++p->qualifications;
        if(p->qualify_state!=ObservationState::Available)return Observation<bool>::unavailable(p->qualify_state,{ErrorDomain::Posix,13,"injected.preservation"});
        return Observation<bool>::available(!p->qualify_false);
    }
    Observation<std::unique_ptr<OpenedEntry>> open_metadata_replay_view(const MetadataReplayPolicy&)const override {
        ++views;auto view=std::make_unique<Entry>(*m.identity.value());view->m=m;view->origin=const_cast<Entry*>(this);view->close_fail=view_close_fail;
        if(wrong_view_owner)view->m.identity=Observation<ObjectIdentity>::available(id(m.identity.value()->scope,999));
        return Observation<std::unique_ptr<OpenedEntry>>::available(std::move(view));
    }
    Observation<StorageInfo> inspect_storage() const override {
        StorageInfo s;s.model=StorageModel::LinuxStatx;s.owner=m.identity;return Observation<StorageInfo>::available(std::move(s));
    }
    Observation<AttributeCatalog> inspect_attributes(InventoryLimits) const override {
        AttributeCatalog a;a.owner=m.identity;a.coverage=AttributeCoverage::CredentialsVisiblePosix;
        if(origin && origin->oversized_attribute)a.attributes.push_back({*NativeFeatureIdentifier::from_posix("user.large"),AttributeRole::Opaque,Observation<uint64_t>::available(InventoryLimits::hard_native_bytes+1),{}});
        return Observation<AttributeCatalog>::available(std::move(a));
    }
    Observation<NativeSecurityValue> read_security(SecurityPart part,InventoryLimits) const override {
        NativeSecurityValue s;s.part=part;s.owner=m.identity;s.presence=SecurityPresence::Absent;s.encoding=SecurityEncoding::LinuxPosixAclXattrV2;
        if(origin && origin->oversized_security)s.bytes.resize(InventoryLimits::hard_native_bytes+1);
        return Observation<NativeSecurityValue>::available(std::move(s));
    }
    Observation<ContentRead> read_content(ContentReadLimits,std::uint64_t,std::stop_token) const override {
        ++(origin?origin:this)->payload_reads;
        return Observation<ContentRead>::unavailable(ObservationState::Denied,{ErrorDomain::Adapter,0,"injected.payload_forbidden"});
    }
    Observation<bool> publish_noreplace(const DirectoryCursor&,const NativeName&) override {
        ++publications;
        if(throw_publish)throw std::runtime_error("publication effect unknown");
        if(fail)return Observation<bool>::unavailable(ObservationState::Changed,{ErrorDomain::Posix,17,"injected.no_replace"});
        return Observation<bool>::available(!false_success);
    }
};
struct Cursor final:DirectoryCursor {
    ObjectIdentity parent,child;
    mutable int reads=0,lookups=0;
    bool present=true,lookup_fail=false,close_fail=false;
    mutable Entry* opened=nullptr;
    Cursor(ObjectIdentity p,ObjectIdentity c):DirectoryCursor(Observation<ObjectIdentity>::available(p)),parent(p),child(c){}
    Observation<BasicMetadata> inspect_basic()const override {++reads;return Observation<BasicMetadata>::available(metadata(parent,ObjectKind::Directory));}
    Observation<std::unique_ptr<OpenedEntry>> open_child(const NativeName&,EntryAccess)const override {
        auto entry=std::make_unique<Entry>(child);opened=entry.get();
        return Observation<std::unique_ptr<OpenedEntry>>::available(std::move(entry));
    }
    Observation<ChildLookup> lookup_child(const NativeName& name,ChildLookupMode mode)const override {
        ++lookups;
        if(lookup_fail)return Observation<ChildLookup>::unavailable(ObservationState::Denied,{ErrorDomain::Posix,13,"injected.lookup"});
        ChildLookupContext c{name,mode,identity()};
        auto entry=std::make_unique<Entry>(child);entry->close_fail=close_fail;
        return Observation<ChildLookup>::available(present?ChildLookup::found(std::move(c),std::move(entry)):
            ChildLookup::missing(std::move(c),{ErrorDomain::Posix,2,"lookup"}));
    }
    Observation<DirectoryStep> next_step() override {return Observation<DirectoryStep>::available(DirectoryEnd{});}
};
}
int main() {
    static_assert(!std::is_default_constructible_v<SameObjectPublicationReceipt>);
    static_assert(!std::is_constructible_v<SameObjectPublicationReceipt,ObjectIdentity,ObjectIdentity,NativeName>);
    AdapterScope scope;auto name=*NativeName::from_posix("target");
    Cursor destination(id(scope,1),id(scope,2));
    Entry stage(id(scope,2));
    auto success=publish_same_object_noreplace(stage,destination,name);
    assert(success.value() && stage.publications==1);
    assert(compare_identity(success.value()->object(),id(scope,2))==IdentityComparison::Same);
    assert(success.value()->name()==name);
    assert(success.value()->durability()==PublicationDurability::NativeFlushAcknowledged);
    // An observed byte-identical clone would have another object identity.
    destination.child=id(scope,3);
    auto substituted=publish_same_object_noreplace(stage,destination,name);
    assert(substituted.state()==ObservationState::Unknown);
    destination.child=id(scope,2);destination.present=false;
    assert(publish_same_object_noreplace(stage,destination,name).state()==ObservationState::Unknown);
    destination.present=true;stage.fail=true;
    const auto lookups=destination.lookups;
    auto refused=publish_same_object_noreplace(stage,destination,name);
    assert(refused.state()==ObservationState::Changed && refused.unavailable_detail()->error.code==17 && destination.lookups==lookups);
    stage.fail=false;stage.false_success=true;
    assert(publish_same_object_noreplace(stage,destination,name).state()==ObservationState::Unknown);
    stage.false_success=false;stage.publications=0;stage.throw_after=true;
    assert(publish_same_object_noreplace(stage,destination,name).state()==ObservationState::Unknown);
    stage.throw_after=false;stage.publications=0;stage.change_after=true;
    auto changed=publish_same_object_noreplace(stage,destination,name);
    assert(changed.state()==ObservationState::Unknown && changed.unavailable_detail()->error.code==123);
    stage.change_after=false;destination.lookup_fail=true;
    auto denied=publish_same_object_noreplace(stage,destination,name);
    assert(denied.state()==ObservationState::Unknown && denied.unavailable_detail()->error.code==13);
    destination.lookup_fail=false;
    destination.close_fail=true;
    auto close=publish_same_object_noreplace(stage,destination,name);
    assert(close.state()==ObservationState::Unknown && close.unavailable_detail()->error.code==321);
    struct Outer final:MetadataCaptureFailureLatch {
        mutable unsigned calls=0;
        void record_first(MetadataCaptureCleanupError e)const noexcept override {assert(e.code==321);++calls;}
    } outer;
    {detail::MetadataCaptureCleanupScope scope_guard(&outer);
        close=publish_same_object_noreplace(stage,destination,name);assert(!close.value() && outer.calls==1);}
    destination.close_fail=false;
    stage.throw_publish=true;
    assert(publish_same_object_noreplace(stage,destination,name).state()==ObservationState::Unknown);
    stage.throw_publish=false;
    stage.m.kind=Observation<ObjectKind>::available(ObjectKind::Directory);
    const auto publications=stage.publications;
    assert(!publish_same_object_noreplace(stage,destination,name).value() && stage.publications==publications);

    auto source_parent=std::make_shared<Cursor>(id(scope,5),id(scope,6));
    auto held=HeldChild::observe(source_parent,name);assert(held.value());
    MetadataReplayPolicy policy;policy.scope=RegularMetadataScope::OrdinaryCallerVisibleV1;policy.ownership=MetadataOwnership::CurrentCaller;
    auto& entry=*source_parent->opened;
    auto preservation=preflight_preservation(**held.value(),policy);
    assert(preservation.source_eligibility.value() && *preservation.source_eligibility.value());
    assert(preservation.destination_replay.state()==ObservationState::Unknown && entry.qualifications==1 && entry.views==1);
    assert(entry.payload_reads==0);
    entry.oversized_attribute=true;
    auto limited=preflight_preservation(**held.value(),policy);
    assert(limited.source_eligibility.state()==ObservationState::Unknown && limited.source_eligibility.unavailable_detail()->error.code==static_cast<int64_t>(AdapterError::InventoryLimit));
    entry.oversized_attribute=false;entry.wrong_view_owner=true;
    assert(preflight_preservation(**held.value(),policy).source_eligibility.state()==ObservationState::Changed);
    entry.wrong_view_owner=false;entry.oversized_security=true;
    limited=preflight_preservation(**held.value(),policy);
    assert(limited.source_eligibility.state()==ObservationState::Unknown && limited.source_eligibility.unavailable_detail()->error.code==static_cast<int64_t>(AdapterError::InventoryLimit));
    entry.oversized_security=false;
    for(auto state:{ObservationState::Unknown,ObservationState::Unsupported,ObservationState::Denied,ObservationState::Changed,ObservationState::Failed}) {
        entry.qualify_state=state;preservation=preflight_preservation(**held.value(),policy);
        assert(preservation.source_eligibility.state()==state && preservation.source_eligibility.unavailable_detail()->error.code==13);
    }
    // Explicit loss tests only portable basics, never upgrades a denied strict query.
    const auto prior_views=entry.views;
    preservation=preflight_preservation(**held.value(),policy,true);assert(preservation.source_eligibility.value() && entry.views==prior_views);
    entry.qualify_state=ObservationState::Available;entry.qualify_false=true;
    assert(preflight_preservation(**held.value(),policy).source_eligibility.state()==ObservationState::Unknown);
    entry.qualify_false=false;entry.view_close_fail=true;
    {detail::MetadataCaptureCleanupScope guard(&outer);
        auto failed=preflight_preservation(**held.value(),policy);assert(failed.source_eligibility.state()==ObservationState::Failed && failed.source_eligibility.unavailable_detail()->error.code==321 && outer.calls==2);}
    entry.view_close_fail=false;entry.m.posix_permissions=Observation<uint32_t>::available(04750);
    assert(preflight_preservation(**held.value(),policy).source_eligibility.state()==ObservationState::Unsupported);
    policy.allow_privilege_metadata=true;assert(preflight_preservation(**held.value(),policy).source_eligibility.value());
    policy.allow_privilege_metadata=false;entry.m.posix_permissions=Observation<uint32_t>::available(0640);
    std::stop_source cancelled;cancelled.request_stop();const auto count=entry.qualifications;
    assert(preflight_preservation(**held.value(),policy,false,cancelled.get_token()).source_eligibility.unavailable_detail()->error.code==static_cast<int64_t>(AdapterError::InterruptedRead));
    assert(entry.qualifications==count && entry.publications==0);
    auto invalid=policy;invalid.version=2;assert(preflight_preservation(**held.value(),invalid).source_eligibility.state()==ObservationState::Failed);
    const auto original=entry.m.identity;entry.m.identity=Observation<ObjectIdentity>::available(id(scope,123));
    assert(preflight_preservation(**held.value(),policy).source_eligibility.state()==ObservationState::Changed);entry.m.identity=original;
    destination.present=false;
    auto report=preflight_regular_transfer(**held.value(),destination,name,TransferPreflightOperation::Copy);
    assert(report.source.value() && *report.source.value());
    assert(report.destination.value() && *report.destination.value());
    assert(report.destination_absent.value() && *report.destination_absent.value());
    assert(!report.publication.value());
    destination.present=true;
    report=preflight_regular_transfer(**held.value(),destination,name,TransferPreflightOperation::CopyBasedMove);
    assert(report.destination_absent.value() && !*report.destination_absent.value());
#if !defined(_WIN32) && !defined(__linux__) && !defined(__APPLE__)
    assert(report.source_retirement.state()==ObservationState::Unsupported);
    assert(report.publication.state()==ObservationState::Unsupported);
#else
    assert(report.source_retirement.state()==ObservationState::Unknown);
    assert(report.publication.state()==ObservationState::Unknown);
#endif
    std::stop_source stop;stop.request_stop();const auto reads=destination.reads;
    report=preflight_regular_transfer(**held.value(),destination,name,TransferPreflightOperation::Copy,stop.get_token());
    assert(report.source.unavailable_detail()->error.code==static_cast<int64_t>(AdapterError::InterruptedRead));
    assert(destination.reads==reads);
    source_parent->child=id(scope,7);
    report=preflight_regular_transfer(**held.value(),destination,name,TransferPreflightOperation::Copy);
    assert(report.source.state()==ObservationState::Changed);
    source_parent->present=false;
    report=preflight_regular_transfer(**held.value(),destination,name,TransferPreflightOperation::Copy);
    assert(report.source.state()==ObservationState::Changed);

    // A later cross-volume refusal must precede even an earlier rename's
    // journal. These are synthetic owners, never native success evidence.
    auto rename_parent=std::make_shared<Cursor>(id(scope,20),id(scope,21));
    auto rename_source=HeldChild::observe(rename_parent,name);assert(rename_source.value());
    auto other_parent_id=id(scope,30),other_child_id=id(scope,31);
    other_parent_id.volume=other_child_id.volume=NativeIdentifier::from_u64(2);
    auto other_parent=std::make_shared<Cursor>(other_parent_id,other_child_id);
    auto copy_source=HeldChild::observe(other_parent,name);assert(copy_source.value());
    NativeOperationMoveBatchRequest move;move.sources={*rename_source.value(),*copy_source.value()};
    move.destination=rename_parent;move.destination_names={name,*NativeName::from_posix("second")};
    move.journal_root=std::move(NativeAbsolutePath::from_posix("/preflight-model-only")).take_value();move.journal_id.bytes[0]=std::byte{1};
    unsigned journals=0;move.open_journal=[&](const auto&,const auto&,bool){++journals;return Observation<std::unique_ptr<OperationJournalFile>>::unavailable(ObservationState::Denied,{ErrorDomain::Posix,13,"injected.journal"});};
    auto blocked=create_native_operation_move_batch(move);assert(!blocked.value()&&journals==0);
    assert(blocked.unavailable_detail()->error.operation=="native_operation_move.metadata_loss_consent");
#if !defined(_WIN32) && !defined(__linux__) && !defined(__APPLE__)
    move.allow_unhandled_metadata_loss=true;blocked=create_native_operation_move_batch(move);assert(!blocked.value()&&journals==0);
    assert(blocked.state()==ObservationState::Unsupported);
#else
    move.allow_unhandled_metadata_loss=true;
#endif
    move.sources.pop_back();move.destination_names.pop_back();
    auto rename=create_native_operation_move_batch(move);assert(!rename.value()&&journals==1);
    assert(rename.unavailable_detail()->error.operation=="injected.journal");
}
