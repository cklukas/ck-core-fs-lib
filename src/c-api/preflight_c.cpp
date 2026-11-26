// Copyright (c) 2026 C. Klukas. All rights reserved.
// SPDX-License-Identifier: LGPL-2.0-or-later
#include "ck_fs_preflight.h"
#include "native_handles.hpp"
#include "transfer_preflight.hpp"
#include <algorithm>
#include <atomic>
#include <cstring>
#include <mutex>
#include <thread>
using namespace ck::files;
namespace {
std::atomic<unsigned> live{0};
struct State {
    std::mutex mutex;
    std::stop_source stop;
    std::atomic<int> launch{0};
    ckfe_preflight_snapshot_v1 snapshot{};
    ckfe_preflight_snapshot_v2 preservation{};
    bool has_preservation=false;
    ~State(){--live;}
};
template<class T> bool header(const T* p) {return p && p->version==CKFE_PREFLIGHT_VERSION && p->struct_size==sizeof(T);}
void project(ckfe_preflight_observation_v1& out,const Observation<bool>& in) noexcept {
    out={};out.state=static_cast<uint32_t>(in.state());
    if(in.value())out.value=*in.value();
    else {const auto& e=in.unavailable_detail()->error;out.domain=static_cast<uint32_t>(e.domain);out.code=e.code;
        std::memcpy(out.operation,e.operation.data(),std::min(e.operation.size(),sizeof(out.operation)-1));}
}
void run(std::shared_ptr<State> state,HeldChild::Pointer source,
         std::shared_ptr<const DirectoryCursor> destination,NativeName name,TransferPreflightOperation operation, std::optional<MetadataReplayPolicy> policy, bool allow_loss) noexcept {
    // No native work until the caller has successfully detached the thread.
    state->launch.wait(0);
    if(state->launch.load()<0)return;
    ckfe_preflight_snapshot_v1 result=state->snapshot;
    auto preservation=state->preservation;
    try {
        auto report=preflight_regular_transfer(*source,*destination,name,operation,state->stop.get_token());
        project(result.source,report.source);project(result.destination,report.destination);
        project(result.destination_absent,report.destination_absent);project(result.publication,report.publication);
        project(result.source_retirement,report.source_retirement);
        if(policy) {
            auto assessment=preflight_preservation(*source,*policy,allow_loss,state->stop.get_token());
            project(preservation.source_eligibility,assessment.source_eligibility);
            project(preservation.destination_replay,assessment.destination_replay);
        }
        result.phase=state->stop.stop_requested()?CKFE_PREFLIGHT_CANCELLED:CKFE_PREFLIGHT_DONE;
    } catch(...) {result.phase=CKFE_PREFLIGHT_FAILED;}
    source.reset();destination.reset(); // close on worker before publishing drain
    result.worker_drained=1;
    std::lock_guard lock(state->mutex);state->snapshot=result;
    preservation.transfer=result;state->preservation=preservation;
}
}
struct ckfe_preflight {std::shared_ptr<State> state;};
extern "C" {
uint32_t ckfe_preflight_version(void){return CKFE_PREFLIGHT_VERSION;}
static ckfe_api_status start(const ckfe_preflight_options_v1* o,ckfe_preflight** out,
    const ckfe_copy_options_v2* requested) {
    if(out)*out=nullptr;
    if(!out || !header(o) || !o->source || !o->source->child || !o->destination || !o->destination->cursor ||
       !o->destination_name || !o->name_bytes || o->name_bytes>65536 || o->encoding>1 || o->operation>1 ||
       (o->encoding==1 && (o->name_bytes&1))) return CKFE_API_INVALID_ARGUMENT;
    for(auto r:o->reserved)if(r)return CKFE_API_INVALID_ARGUMENT;
    try {
        std::optional<MetadataReplayPolicy> policy;
        if(requested) {
            if(requested->version!=2 || requested->struct_size!=sizeof(*requested) || requested->metadata_scope>1 ||
               requested->ownership>1 || requested->allow_metadata_loss>1 || requested->allow_privilege_metadata>1)
                return CKFE_API_INVALID_ARGUMENT;
            for(auto r:requested->reserved)if(r)return CKFE_API_INVALID_ARGUMENT;
            policy.emplace();policy->scope=static_cast<RegularMetadataScope>(requested->metadata_scope);
            policy->ownership=static_cast<MetadataOwnership>(requested->ownership);
            policy->allow_privilege_metadata=requested->allow_privilege_metadata!=0;
            if(!policy->valid())return CKFE_API_INVALID_ARGUMENT;
        }
        std::optional<NativeName> name;
        if(o->encoding==0)name=NativeName::from_posix(std::string(static_cast<const char*>(o->destination_name),static_cast<size_t>(o->name_bytes)));
        else {std::u16string units(static_cast<size_t>(o->name_bytes/2),u'\0');std::memcpy(units.data(),o->destination_name,static_cast<size_t>(o->name_bytes));
            name=NativeName::from_windows(std::move(units));}
        if(!name)return CKFE_API_INVALID_ARGUMENT;
        unsigned count=live.load();
        do {if(count>=8)return CKFE_API_BUSY;}while(!live.compare_exchange_weak(count,count+1));
        std::shared_ptr<State> state;
        try {state=std::make_shared<State>();}catch(...){--live;throw;}
        state->snapshot.struct_size=sizeof(state->snapshot);state->snapshot.version=CKFE_PREFLIGHT_VERSION;
        for(auto p:{&state->snapshot.source,&state->snapshot.destination,&state->snapshot.destination_absent,
                    &state->snapshot.publication,&state->snapshot.source_retirement})p->state=CKFE_OBSERVATION_UNKNOWN;
        if(requested) {
            state->has_preservation=true;
            auto& p=state->preservation;p.struct_size=sizeof(p);p.version=CKFE_PREFLIGHT_PRESERVATION_VERSION;
            p.transfer=state->snapshot;p.requested_preservation=*requested;
            p.source_eligibility.state=p.destination_replay.state=CKFE_OBSERVATION_UNKNOWN;
            p.explicitly_excluded_fields=CKFE_PRESERVED_BIRTH_CHANGE_TIMES|CKFE_PRESERVED_STORAGE_REPRESENTATION;
            if(requested->ownership==1 || requested->allow_metadata_loss)p.explicitly_excluded_fields|=CKFE_PRESERVED_SOURCE_OWNER;
            if(!requested->allow_privilege_metadata || requested->allow_metadata_loss)p.explicitly_excluded_fields|=CKFE_PRESERVED_PRIVILEGE_BITS;
            if(requested->allow_metadata_loss)p.explicitly_excluded_fields|=CKFE_PRESERVED_ACL|CKFE_PRESERVED_XATTRS|
                CKFE_PRESERVED_LABELS_CAPABILITIES|CKFE_PREFLIGHT_EXCLUDED_DATA_CHANNELS;
#ifdef _WIN32
            p.explicitly_excluded_fields|=CKFE_PRESERVED_ORDINARY_MODE|CKFE_PRESERVED_PRIVILEGE_BITS;
#endif
        }
        auto handle=std::make_unique<ckfe_preflight>();handle->state=state;
        std::thread worker(run,state,o->source->child,o->destination->cursor,std::move(*name),static_cast<TransferPreflightOperation>(o->operation),policy,requested && requested->allow_metadata_loss);
        try {worker.detach();}catch(...){
            state->launch.store(-1);state->launch.notify_one();
            if(worker.joinable())worker.join();throw;
        }
        state->launch.store(1);state->launch.notify_one();
        *out=handle.release();return CKFE_API_OK;
    } catch(const std::bad_alloc&){return CKFE_API_OUT_OF_MEMORY;}
      catch(const std::invalid_argument&){return CKFE_API_INVALID_ARGUMENT;}
      catch(...){return CKFE_API_EXCEPTION;}
}
ckfe_api_status ckfe_preflight_start(const ckfe_preflight_options_v1* o,ckfe_preflight** out) {return start(o,out,nullptr);}
uint32_t ckfe_preflight_preservation_version(void){return CKFE_PREFLIGHT_PRESERVATION_VERSION;}
ckfe_api_status ckfe_preflight_start_v2(const ckfe_preflight_options_v2* o,ckfe_preflight** out) {
    if(out)*out=nullptr;
    if(!o || o->version!=CKFE_PREFLIGHT_PRESERVATION_VERSION || o->struct_size!=sizeof(*o))return CKFE_API_INVALID_ARGUMENT;
    for(auto r:o->reserved)if(r)return CKFE_API_INVALID_ARGUMENT;
    return start(&o->transfer,out,&o->preservation);
}
ckfe_api_status ckfe_preflight_poll_v2(const ckfe_preflight* handle,ckfe_preflight_snapshot_v2* out) {
    if(!handle || !out || out->version!=CKFE_PREFLIGHT_PRESERVATION_VERSION || out->struct_size!=sizeof(*out) || !handle->state->has_preservation)
        return CKFE_API_INVALID_ARGUMENT;
    try {std::lock_guard lock(handle->state->mutex);*out=handle->state->preservation;return CKFE_API_OK;}
    catch(...){return CKFE_API_EXCEPTION;}
}
ckfe_api_status ckfe_preflight_poll(const ckfe_preflight* handle,ckfe_preflight_snapshot_v1* out) {
    if(!handle || !header(out))return CKFE_API_INVALID_ARGUMENT;
    try {std::lock_guard lock(handle->state->mutex);*out=handle->state->snapshot;return CKFE_API_OK;}
    catch(...){return CKFE_API_EXCEPTION;}
}
void ckfe_preflight_cancel(ckfe_preflight* handle){if(handle)handle->state->stop.request_stop();}
void ckfe_preflight_release(ckfe_preflight* handle){if(handle){handle->state->stop.request_stop();delete handle;}}
}
