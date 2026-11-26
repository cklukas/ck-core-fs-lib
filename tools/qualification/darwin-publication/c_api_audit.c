/* SPDX-License-Identifier: LGPL-2.0-or-later
 * Installed public C consumer: no private C++ headers or fabricated owners.
 */
#include <ck_file_engine.h>
#include <ck_fs_preflight.h>
#include <ck_fs_actions.h>
#include <ck_fs_diagnostics.h>
#include <ck_fs_journal_root.h>
#include <ck_fs_plan.h>
#include <ck_fs_retry.h>
#include <ck_fs_session.h>
#include <ck_fs_tree.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"FAIL line=%d errno=%d: %s\n",__LINE__,errno,#x); exit(1); } } while (0)
static void ok(ckfe_api_status status, const ckfe_error *error) {
    if(status!=CKFE_API_OK){fprintf(stderr,"API status=%d operation=%s code=%lld\n",status,
        error&&error->operation?error->operation:"",error?(long long)error->code:0);exit(1);}
}
static double now(void){struct timespec t;CHECK(clock_gettime(CLOCK_MONOTONIC,&t)==0);return (double)t.tv_sec+(double)t.tv_nsec/1e9;}
static void tick(double deadline){CHECK(now()<deadline);struct timespec t={0,1000000};CHECK(nanosleep(&t,NULL)==0);}
static char *join(const char *a,const char *b){size_t n=strlen(a)+strlen(b)+2;char *p=malloc(n);CHECK(p);CHECK(snprintf(p,n,"%s/%s",a,b)>0);return p;}
static void payload(int fd){char b[32];CHECK(pread(fd,b,sizeof(b),0)==12);CHECK(memcmp(b,"source-data\n",12)==0);}
int main(int argc,char **argv){
    CHECK(argc==2&&argv[1][0]=='/'&&geteuid()!=0);
    int rootfd=open(argv[1],O_RDONLY|O_DIRECTORY|O_NOFOLLOW);CHECK(rootfd>=0);
    struct statfs fs;CHECK(fstatfs(rootfd,&fs)==0);CHECK(strcmp(fs.f_fstypename,"apfs")==0);
    CHECK(!(fs.f_flags&MNT_IGNORE_OWNERSHIP));struct stat private_root;CHECK(fstat(rootfd,&private_root)==0);
    CHECK(private_root.st_uid==getuid()&&(private_root.st_mode&077)==0);
    CHECK(mkdirat(rootfd,"source",0700)==0);CHECK(mkdirat(rootfd,"destination",0700)==0);
    CHECK(mkdirat(rootfd,"journal",0700)==0);
    char *srcpath=join(argv[1],"source"),*dstpath=join(argv[1],"destination"),*journalpath=join(argv[1],"journal");
    int srcfd=openat(rootfd,"source",O_RDONLY|O_DIRECTORY|O_NOFOLLOW);CHECK(srcfd>=0);
    int dstfd=openat(rootfd,"destination",O_RDONLY|O_DIRECTORY|O_NOFOLLOW);CHECK(dstfd>=0);
    int input=openat(srcfd,"input",O_RDWR|O_CREAT|O_EXCL,0600);CHECK(input>=0);
    CHECK(write(input,"source-data\n",12)==12);CHECK(fsync(input)==0);
    struct stat source_before;CHECK(fstat(input,&source_before)==0);
    ckfe_error error;ckfe_error_init(&error);ckfe_engine *engine=NULL;
    ckfe_directory *source_dir=NULL,*destination=NULL,*journal_dir=NULL;ckfe_entry *source=NULL;
    CHECK(ckfe_abi_version_major()==0&&ckfe_abi_version_minor()>=5);
    printf("ABI %u.%u library=%s\n",ckfe_abi_version_major(),ckfe_abi_version_minor(),ckfe_version());
    ok(ckfe_engine_create(&engine),&error);
    ok(ckfe_directory_open_utf8(engine,srcpath,0,&source_dir,&error),&error);
    ok(ckfe_directory_open_utf8(engine,dstpath,0,&destination,&error),&error);
    ok(ckfe_directory_open_utf8(engine,journalpath,0,&journal_dir,&error),&error);
    ok(ckfe_entry_open_utf8(source_dir,"input",&source,&error),&error);
    ckfe_metadata before;ok(ckfe_entry_metadata(source,&before,&error),&error);
    CHECK((before.available_fields&CKFE_METADATA_IDENTITY)&&before.logical_size==12);
    CHECK(renameat(srcfd,"input",srcfd,"held-input")==0);
    int replacement=openat(srcfd,"input",O_RDWR|O_CREAT|O_EXCL,0600);CHECK(replacement>=0);
    CHECK(write(replacement,"foreign\n",8)==8);
    ckfe_metadata after;ok(ckfe_entry_metadata(source,&after,&error),&error);
    CHECK(after.logical_size==12&&memcmp(before.identity_object,after.identity_object,16)==0);
    puts("PASS installed_C_held_entry_survives_same_name_substitution");

    ckfe_preflight_options_v1 po={0};po.struct_size=sizeof(po);po.version=CKFE_PREFLIGHT_VERSION;
    po.source=source;po.destination=destination;po.destination_name="output";po.name_bytes=6;
    ckfe_preflight *assessment=NULL;ok(ckfe_preflight_start(&po,&assessment),&error);
    ckfe_preflight_snapshot_v1 ps={0};ps.struct_size=sizeof(ps);ps.version=CKFE_PREFLIGHT_VERSION;
    double preflight_deadline=now()+30;
    do{ok(ckfe_preflight_poll(assessment,&ps),&error);if(ps.worker_drained)break;tick(preflight_deadline);}while(1);
    CHECK(ps.phase==CKFE_PREFLIGHT_DONE&&ps.source.state==CKFE_OBSERVATION_CHANGED);
    CHECK(ps.publication.state==CKFE_OBSERVATION_UNSUPPORTED);
    CHECK(ps.destination_absent.state==CKFE_OBSERVATION_AVAILABLE&&ps.destination_absent.value);
    ckfe_preflight_release(assessment);
    puts("PASS installed_C_preflight_detects_substituted_source_without_mutation");

    /* Exercise symbols from each additive public surface, without confusing
     * initialized structures with native capability qualification. */
    ckfet_options_v1 tree;ckfet_options_init_v1(&tree);CHECK(tree.version==1&&tree.struct_size==sizeof(tree));
    ckfet_failure_details_v1 details;ckfet_failure_details_init_v1(&details);
    CHECK(ckfet_get_failure_details_v1(NULL,&details)==CKFE_API_INVALID_ARGUMENT);
    ckfer_options_v1 retry;ckfer_options_init_v1(&retry);CHECK(retry.version==1);
    ckfss_options session;ckfss_options_init(&session);
    ckfsp_input plan;ckfsp_input_init(&plan);
    puts("PASS installed_C_additive_headers_and_symbols_link_no_native_support_inferred");

    ckfjr_options_v1 ro;ckfjr_options_init_v1(&ro);ro.parent=journal_dir;ro.disposition=CKFJR_ADOPT_HELD;
    ckfjr_root *held_root=NULL;ok(ckfjr_start_v1(&ro,&held_root),&error);
    ckfjr_snapshot_v1 rs;ckfjr_snapshot_init_v1(&rs);double deadline=now()+30;
    for(;;){ok(ckfjr_poll_v1(held_root,&rs),&error);if(rs.state!=CKFJR_PREPARING)break;tick(deadline);}
    if(rs.state!=CKFJR_READY)fprintf(stderr,"root state=%u error=%s code=%lld\n",rs.state,rs.failure_operation,(long long)rs.failure_code);
    CHECK(rs.state==CKFJR_READY);ok(ckfjr_finish_v1(held_root),&error);
    uint32_t drained=0;deadline=now()+30;
    while(!drained){ok(ckfjr_worker_drained_v1(held_root,&drained),&error);if(!drained)tick(deadline);}
    ok(ckfjr_poll_v1(held_root,&rs),&error);CHECK(rs.state==CKFJR_COMPLETE);ckfjr_release(held_root);
    puts("PASS installed_C_private_journal_root_preparation_finish_and_drain");

    ckfe_entry_destroy(source);source=NULL;
    ok(ckfe_entry_open_utf8(source_dir,"held-input",&source,&error),&error);
    /* Loss consent is deliberately true ONLY to reach the existing publication
     * refusal. It must never override missing mutation authority. */
    ckfe_copy_options_v2 options={2,sizeof(options),CKFE_METADATA_ORDINARY_CALLER_VISIBLE_V1,
        1,CKFE_OWNERSHIP_CURRENT_CALLER,0,{0,0,0,0}};
    ckfe_job *job=NULL;
    ok(ckfe_job_start_copy_regular_v2(source,destination,"output",journalpath,&options,&job,&error),&error);
    ckfe_job_snapshot snapshot;deadline=now()+30;
    do{ok(ckfe_job_poll(job,&snapshot,&error),&error);
       if(snapshot.state!=CKFE_JOB_READY&&snapshot.state!=CKFE_JOB_RUNNING)break;tick(deadline);
    }while(1);
    CHECK(snapshot.state==CKFE_JOB_UNSUPPORTED&&snapshot.processed_bytes==0);
    CHECK(error.domain==CKFE_ERROR_ADAPTER&&error.code==CKFE_ADAPTER_UNSUPPORTED_QUERY&&error.operation);
    CHECK(strcmp(error.operation,"preflight.fd_publication_unqualified")==0);
    ckfe_job_preservation_report_v1 report;
    ok(ckfe_job_get_preservation_report_v1(job,&report,sizeof(report),&error),&error);
    CHECK(report.source_preserved_fields==0&&report.provider_qualification!=CKFE_OBSERVATION_AVAILABLE);
    ckfe_job_destroy(job); /* legacy API joins: never invoke on a GUI main actor */
    struct stat st;errno=0;CHECK(fstatat(dstfd,"output",&st,AT_SYMLINK_NOFOLLOW)==-1&&errno==ENOENT);
    payload(input);CHECK(fstat(input,&st)==0&&st.st_ino==source_before.st_ino&&st.st_size==12);
    char foreign[16];CHECK(pread(replacement,foreign,sizeof(foreign),0)==8&&memcmp(foreign,"foreign\n",8)==0);
    puts("PASS installed_C_Mac_copy_refuses_publication_without_source_loss_or_false_preservation_claim");

    DIR *journals=opendir(journalpath);CHECK(journals);struct dirent *de;unsigned records=0;
    while((de=readdir(journals))){if(!strcmp(de->d_name,".")||!strcmp(de->d_name,".."))continue;
        CHECK(fstatat(dirfd(journals),de->d_name,&st,AT_SYMLINK_NOFOLLOW)==0);
        if(!S_ISREG(st.st_mode))continue;
        ckfe_recovery *recovery=NULL;ok(ckfe_recovery_open_utf8(journalpath,de->d_name,&recovery,&error),&error);
        ckfe_recovery_summary summary;ok(ckfe_recovery_get_summary(recovery,&summary,&error),&error);
        CHECK(summary.items==1&&!summary.untrusted_tail&&!summary.untrusted_evidence);
        ckfe_recovery_item row;size_t count=0;ok(ckfe_recovery_read_page(recovery,0,&row,1,&count,&error),&error);
        CHECK(count==1);ckfe_recovery_destroy(recovery);++records;
    }
    CHECK(closedir(journals)==0);CHECK(records==0);
    puts("PASS installed_C_preflight_refusal_creates_no_copy_journal");
    ckfe_entry_destroy(source);ckfe_directory_destroy(source_dir);ckfe_directory_destroy(destination);
    ckfe_directory_destroy(journal_dir);ckfe_engine_destroy(engine);ckfe_error_free(&error);
    CHECK(close(replacement)==0);CHECK(close(input)==0);CHECK(close(srcfd)==0);CHECK(close(dstfd)==0);CHECK(close(rootfd)==0);
    free(srcpath);free(dstpath);free(journalpath);
    puts("RESULT 6 checks passed; no positive Mac copy/move/resume qualification");return 0;
}
