// Copyright (c) 2026 C. Klukas. All rights reserved.
// SPDX-License-Identifier: LGPL-2.0-or-later
#include "ck_fs_preflight.h"
#include "../src/c-api/native_handles.hpp"
#include <cassert>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <thread>
using namespace ck::files;
namespace {
struct Control {
    std::mutex mutex;std::condition_variable cv;
    bool block=false,entered=false,unblock=false,closed=false;
    std::thread::id close_thread;
};
BasicMetadata metadata(ObjectIdentity id,ObjectKind kind) {
    BasicMetadata result;result.identity=Observation<ObjectIdentity>::available(std::move(id));
    result.kind=Observation<ObjectKind>::available(kind);return result;
}
struct Entry final:OpenedEntry {
    std::shared_ptr<Control> control;ObjectIdentity id;
    Entry(std::shared_ptr<Control> c,ObjectIdentity i):control(std::move(c)),id(std::move(i)){}
    Observation<BasicMetadata> inspect_basic()const override {
        std::unique_lock lock(control->mutex);
        if(control->block){control->entered=true;control->cv.notify_all();control->cv.wait(lock,[&]{return control->unblock;});}
        return Observation<BasicMetadata>::available(metadata(id,ObjectKind::RegularFile));
    }
};
struct Cursor final:DirectoryCursor {
    std::shared_ptr<Control> control;ObjectIdentity id;
    Cursor(std::shared_ptr<Control> c,ObjectIdentity i):DirectoryCursor(Observation<ObjectIdentity>::available(i)),control(std::move(c)),id(std::move(i)){}
    ~Cursor(){std::lock_guard lock(control->mutex);control->closed=true;control->close_thread=std::this_thread::get_id();control->cv.notify_all();}
    Observation<std::unique_ptr<OpenedEntry>> open_child(const NativeName&,EntryAccess)const override {
        auto child=id;child.object=NativeIdentifier::from_u64(2);
        return Observation<std::unique_ptr<OpenedEntry>>::available(std::make_unique<Entry>(control,child));
    }
    Observation<DirectoryStep> next_step() override {return Observation<DirectoryStep>::available(DirectoryEnd{});}
};
}
void lifetime(bool preservation) {
    auto control=std::make_shared<Control>();AdapterScope scope;
    ObjectIdentity id{scope,IdentityScheme::PosixDeviceInode,NativeIdentifier::from_u64(1),NativeIdentifier::from_u64(1),{}};
    auto cursor=std::make_shared<Cursor>(control,id);
    auto observed=HeldChild::observe(cursor,*NativeName::from_posix("source"));assert(observed.value());
    auto entry=new ckfe_entry{std::move(observed).take_value(),{}};
    auto directory=new ckfe_directory{cursor,{}};cursor.reset();
    {std::lock_guard lock(control->mutex);control->block=true;}
    ckfe_preflight_options_v1 o{};o.version=1;o.struct_size=sizeof(o);o.source=entry;o.destination=directory;
    o.destination_name="target";o.name_bytes=6;
    ckfe_preflight_options_v2 p{};p.version=2;p.struct_size=sizeof(p);p.transfer=o;
    p.preservation.version=2;p.preservation.struct_size=sizeof(p.preservation);p.preservation.metadata_scope=1;p.preservation.ownership=1;
    ckfe_preflight* job=nullptr;assert((preservation?ckfe_preflight_start_v2(&p,&job):ckfe_preflight_start(&o,&job))==CKFE_API_OK);
    {std::unique_lock lock(control->mutex);assert(control->cv.wait_for(lock,std::chrono::seconds(5),[&]{return control->entered;}));}
    ckfe_preflight_snapshot_v1 s{};s.version=1;s.struct_size=sizeof(s);
    assert(ckfe_preflight_poll(job,&s)==CKFE_API_OK && s.phase==CKFE_PREFLIGHT_PENDING && !s.worker_drained);
    // A joining release or caller-thread native work deadlocks this fixture.
    ckfe_preflight_cancel(job);ckfe_preflight_release(job);
    ckfe_entry_destroy(entry);ckfe_directory_destroy(directory);
    {std::lock_guard lock(control->mutex);assert(!control->closed);control->unblock=true;control->cv.notify_all();}
    {std::unique_lock lock(control->mutex);assert(control->cv.wait_for(lock,std::chrono::seconds(5),[&]{return control->closed;}));
        assert(control->close_thread!=std::this_thread::get_id());}
}
int main(){lifetime(false);lifetime(true);}
