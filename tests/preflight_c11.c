// Copyright (c) 2026 C. Klukas. All rights reserved.
// SPDX-License-Identifier: LGPL-2.0-or-later
#define _POSIX_C_SOURCE 200809L
#include "ck_fs_preflight.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
static void pause_poll(void){Sleep(1);}
#else
#include <time.h>
static void pause_poll(void){struct timespec t={0,1000000};nanosleep(&t,NULL);}
#endif
static ckfe_preflight_snapshot_v1 wait_done(ckfe_preflight* job) {
    ckfe_preflight_snapshot_v1 s={0};s.struct_size=sizeof(s);s.version=CKFE_PREFLIGHT_VERSION;
    for(unsigned i=0;i<10000;++i){assert(ckfe_preflight_poll(job,&s)==CKFE_API_OK);if(s.worker_drained)return s;pause_poll();}
    assert(0 && "preflight drain timeout");return s;
}
static ckfe_preflight_snapshot_v2 wait_preservation(ckfe_preflight* job) {
    ckfe_preflight_snapshot_v2 s={0};s.struct_size=sizeof(s);s.version=CKFE_PREFLIGHT_PRESERVATION_VERSION;
    for(unsigned i=0;i<10000;++i){assert(ckfe_preflight_poll_v2(job,&s)==CKFE_API_OK);if(s.transfer.worker_drained)return s;pause_poll();}
    assert(0 && "preservation preflight drain timeout");return s;
}
int main(int argc,char** argv) {
    assert(argc==2);assert(ckfe_preflight_version()==CKFE_PREFLIGHT_VERSION);
    ckfe_engine* engine=NULL;ckfe_directory* parent=NULL;ckfe_entry* source=NULL;ckfe_error error;
    ckfe_error_init(&error);
    assert(ckfe_engine_create(&engine)==CKFE_API_OK);
    assert(ckfe_directory_open_utf8(engine,argv[1],0,&parent,&error)==CKFE_API_OK);
    assert(ckfe_entry_open_utf8(parent,"source",&source,&error)==CKFE_API_OK);
    const char name[]="absent";
    ckfe_preflight_options_v1 o={0};o.struct_size=sizeof(o);o.version=CKFE_PREFLIGHT_VERSION;
    o.source=source;o.destination=parent;o.destination_name=name;o.name_bytes=sizeof(name)-1;
    ckfe_preflight* job=NULL;
    o.reserved[0]=1;assert(ckfe_preflight_start(&o,&job)==CKFE_API_INVALID_ARGUMENT && !job);o.reserved[0]=0;
    o.version=2;assert(ckfe_preflight_start(&o,&job)==CKFE_API_INVALID_ARGUMENT && !job);o.version=1;
    o.destination_name="../bad";assert(ckfe_preflight_start(&o,&job)==CKFE_API_INVALID_ARGUMENT && !job);o.destination_name=name;
    o.encoding=CKFE_PREFLIGHT_UTF16;o.name_bytes=3;assert(ckfe_preflight_start(&o,&job)==CKFE_API_INVALID_ARGUMENT);o.encoding=0;o.name_bytes=sizeof(name)-1;
#ifdef _WIN32
    const uint16_t absent_w[]={ 'a','b','s','e','n','t' };
    const uint16_t source_w[]={ 's','o','u','r','c','e' };
    o.encoding=CKFE_PREFLIGHT_UTF16;o.destination_name=absent_w;o.name_bytes=sizeof(absent_w);
#endif
    assert(ckfe_preflight_start(&o,&job)==CKFE_API_OK);
    ckfe_preflight_snapshot_v1 bad={0};assert(ckfe_preflight_poll(job,&bad)==CKFE_API_INVALID_ARGUMENT);
    ckfe_preflight_snapshot_v1 s=wait_done(job);
    ckfe_preflight_snapshot_v2 not_v2={0};not_v2.struct_size=sizeof(not_v2);not_v2.version=2;
    assert(ckfe_preflight_poll_v2(job,&not_v2)==CKFE_API_INVALID_ARGUMENT);
    assert(s.phase==CKFE_PREFLIGHT_DONE);
    assert(s.source.state==CKFE_OBSERVATION_AVAILABLE && s.source.value==1);
    assert(s.destination.state==CKFE_OBSERVATION_AVAILABLE && s.destination.value==1);
    assert(s.destination_absent.state==CKFE_OBSERVATION_AVAILABLE && s.destination_absent.value==1);
#if !defined(__linux__) && !defined(_WIN32) && !defined(__APPLE__)
    assert(s.publication.state==CKFE_OBSERVATION_UNSUPPORTED);
    assert(strcmp(s.publication.operation,"preflight.fd_publication_unqualified")==0);
#else
    assert(s.publication.state==CKFE_OBSERVATION_UNKNOWN);
#endif
    ckfe_preflight_release(job);
    assert(ckfe_preflight_preservation_version()==2 && ckfe_preflight_version()==1);
    ckfe_preflight_options_v2 p={0};p.struct_size=sizeof(p);p.version=2;p.transfer=o;
    p.preservation.version=2;p.preservation.struct_size=sizeof(p.preservation);
    p.preservation.metadata_scope=1;p.preservation.ownership=1;
    p.struct_size--;assert(ckfe_preflight_start_v2(&p,&job)==CKFE_API_INVALID_ARGUMENT && !job);p.struct_size=sizeof(p);
    p.preservation.version=1;assert(ckfe_preflight_start_v2(&p,&job)==CKFE_API_INVALID_ARGUMENT);p.preservation.version=2;
    p.reserved[1]=1;assert(ckfe_preflight_start_v2(&p,&job)==CKFE_API_INVALID_ARGUMENT && !job);p.reserved[1]=0;
    p.preservation.reserved[0]=1;assert(ckfe_preflight_start_v2(&p,&job)==CKFE_API_INVALID_ARGUMENT);p.preservation.reserved[0]=0;
    p.preservation.allow_privilege_metadata=2;assert(ckfe_preflight_start_v2(&p,&job)==CKFE_API_INVALID_ARGUMENT);p.preservation.allow_privilege_metadata=0;
    p.transfer.version=2;assert(ckfe_preflight_start_v2(&p,&job)==CKFE_API_INVALID_ARGUMENT);p.transfer.version=1;
    p.preservation.metadata_scope=2;assert(ckfe_preflight_start_v2(&p,&job)==CKFE_API_INVALID_ARGUMENT);p.preservation.metadata_scope=1;
    assert(ckfe_preflight_start_v2(&p,&job)==CKFE_API_OK);
    ckfe_preflight_snapshot_v2 v=wait_preservation(job);
    assert(v.transfer.phase==CKFE_PREFLIGHT_DONE && v.achieved_fields==0);
#if defined(__APPLE__) || defined(__linux__)
    assert(v.source_eligibility.state==CKFE_OBSERVATION_AVAILABLE && v.source_eligibility.value);
#endif
    assert(memcmp(&v.requested_preservation,&p.preservation,sizeof(p.preservation))==0);
    assert(v.destination_replay.state==CKFE_OBSERVATION_UNKNOWN);
    assert(v.explicitly_excluded_fields & CKFE_PRESERVED_SOURCE_OWNER);
    assert(v.explicitly_excluded_fields & CKFE_PRESERVED_PRIVILEGE_BITS);
    assert(!(v.explicitly_excluded_fields & CKFE_PREFLIGHT_EXCLUDED_DATA_CHANNELS));
    s=wait_done(job);assert(s.phase==v.transfer.phase);ckfe_preflight_release(job);
    p.preservation.metadata_scope=0;p.preservation.ownership=0;p.preservation.allow_privilege_metadata=1;
    assert(ckfe_preflight_start_v2(&p,&job)==CKFE_API_OK);v=wait_preservation(job);
#ifdef __APPLE__
    assert(v.source_eligibility.state==CKFE_OBSERVATION_UNSUPPORTED);
    assert(strcmp(v.source_eligibility.operation,"preflight.complete_security_coverage_unqualified")==0);
#endif
    assert(v.achieved_fields==0 && !(v.explicitly_excluded_fields & CKFE_PRESERVED_SOURCE_OWNER));
    ckfe_preflight_release(job);
    p.preservation.allow_metadata_loss=1;
    assert(ckfe_preflight_start_v2(&p,&job)==CKFE_API_OK);v=wait_preservation(job);
    assert(v.source_eligibility.state==CKFE_OBSERVATION_AVAILABLE && v.source_eligibility.value);
    assert(v.destination_replay.state==CKFE_OBSERVATION_UNKNOWN && v.achieved_fields==0);
    assert(v.explicitly_excluded_fields & CKFE_PREFLIGHT_EXCLUDED_DATA_CHANNELS);
    assert(v.explicitly_excluded_fields & CKFE_PRESERVED_SOURCE_OWNER);
    assert(v.explicitly_excluded_fields & CKFE_PRESERVED_PRIVILEGE_BITS);
    assert(v.explicitly_excluded_fields & CKFE_PRESERVED_ACL);
    ckfe_preflight_release(job);
    o.destination_name="source";o.name_bytes=6;o.operation=CKFE_PREFLIGHT_COPY_BASED_MOVE;
#ifdef _WIN32
    o.destination_name=source_w;o.name_bytes=sizeof(source_w);
#endif
    assert(ckfe_preflight_start(&o,&job)==CKFE_API_OK);s=wait_done(job);
    assert(s.destination_absent.state==CKFE_OBSERVATION_AVAILABLE && !s.destination_absent.value);
#if !defined(_WIN32) && !defined(__linux__) && !defined(__APPLE__)
    assert(s.source_retirement.state==CKFE_OBSERVATION_UNSUPPORTED);
#else
    assert(s.source_retirement.state==CKFE_OBSERVATION_UNKNOWN);
#endif
    ckfe_preflight_release(job);
    // Completed handles also occupy their bounded slot until released.
    ckfe_preflight* jobs[8]={0};
    for(unsigned i=0;i<8;++i){assert(ckfe_preflight_start(&o,&jobs[i])==CKFE_API_OK);wait_done(jobs[i]);}
    assert(ckfe_preflight_start(&o,&job)==CKFE_API_BUSY && !job);
    for(unsigned i=0;i<8;++i)ckfe_preflight_release(jobs[i]);
    assert(ckfe_preflight_start(&o,&job)==CKFE_API_OK);ckfe_preflight_cancel(job);
    ckfe_entry_destroy(source);ckfe_directory_destroy(parent);ckfe_engine_destroy(engine);
    s=wait_done(job);assert(s.phase==CKFE_PREFLIGHT_DONE || s.phase==CKFE_PREFLIGHT_CANCELLED);
    ckfe_preflight_release(job);ckfe_error_free(&error);
    puts("preflight C11 v1/v2: input/policy validation, exclusions without achieved claims, unknown destination replay, slot bound, cancel/drain passed");
    return 0;
}
