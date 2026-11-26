/* SPDX-License-Identifier: LGPL-2.0-or-later
 * Native conformance/counterexample fixture, not a production copy adapter.
 * All namespace substitutions below are confined to newly created test data.
 */
#include <sys/acl.h>
#include <sys/clonefile.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <errno.h>
#include <fcntl.h>
#include <membership.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"FAIL line=%d errno=%d: %s\n",__LINE__,errno,#x); exit(1); } } while (0)
static const char bytes[]="verified transfer fixture\n";
static const char marker[]="native-marker";
static const char fork_bytes[]="resource-fork-data";
static void done(const char *name) { printf("PASS %s\n",name); }
static void close_fd(int fd) { CHECK(close(fd)==0); }
static int open_child(int parent,const char *name) {
    int fd=openat(parent,name,O_RDONLY|O_NOFOLLOW|O_CLOEXEC); CHECK(fd>=0); return fd;
}
static int create_file(int parent,const char *name,const char *data) {
    int fd=openat(parent,name,O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600); CHECK(fd>=0);
    size_t left=strlen(data);const char *p=data;
    while(left){ssize_t n=write(fd,p,left);CHECK(n>0);p+=n;left-=(size_t)n;}
    return fd;
}
static int make_dir(int parent,const char *name) {
    CHECK(mkdirat(parent,name,0700)==0);
    int fd=openat(parent,name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);CHECK(fd>=0);return fd;
}
static void content(int fd,const char *want) {
    char data[128];ssize_t n=pread(fd,data,sizeof(data),0);
    CHECK(n==(ssize_t)strlen(want));CHECK(memcmp(data,want,(size_t)n)==0);
}
static struct stat info(int fd) { struct stat s;CHECK(fstat(fd,&s)==0);return s; }
static int same(int a,int b){struct stat x=info(a),y=info(b);return x.st_dev==y.st_dev&&x.st_ino==y.st_ino;}
static void attribute(int fd,const char *name,const char *want) {
    char data[128];ssize_t n=fgetxattr(fd,name,data,sizeof(data),0,0);
    CHECK(n==(ssize_t)strlen(want));CHECK(memcmp(data,want,(size_t)n)==0);
}
static void set_acl(int fd,acl_perm_t permission,int inherit) {
    uuid_t id;CHECK(mbr_uid_to_uuid(getuid(),id)==0);
    acl_t acl=acl_init(1);CHECK(acl!=NULL);acl_entry_t entry;
    CHECK(acl_create_entry(&acl,&entry)==0);CHECK(acl_set_tag_type(entry,ACL_EXTENDED_ALLOW)==0);
    CHECK(acl_set_qualifier(entry,id)==0);acl_permset_t perms;
    CHECK(acl_get_permset(entry,&perms)==0);CHECK(acl_add_perm(perms,permission)==0);
    CHECK(acl_set_permset(entry,perms)==0);
    if(inherit){acl_flagset_t flags;CHECK(acl_get_flagset_np(entry,&flags)==0);
        CHECK(acl_add_flag_np(flags,ACL_ENTRY_FILE_INHERIT)==0);
        CHECK(acl_add_flag_np(flags,ACL_ENTRY_DIRECTORY_INHERIT)==0);
        CHECK(acl_set_flagset_np(entry,flags)==0);}
    CHECK(acl_set_fd_np(fd,acl,ACL_TYPE_EXTENDED)==0);CHECK(acl_free(acl)==0);
}
static int acl_has(int fd,acl_perm_t permission) {
    acl_t acl=acl_get_fd_np(fd,ACL_TYPE_EXTENDED);CHECK(acl!=NULL);
    acl_entry_t entry;int selector=ACL_FIRST_ENTRY,found=0,rc;
    while((rc=acl_get_entry(acl,selector,&entry))==0){selector=ACL_NEXT_ENTRY;
        acl_permset_t perms;CHECK(acl_get_permset(entry,&perms)==0);
        int has=acl_get_perm_np(perms,permission);CHECK(has>=0);found|=has;}
    CHECK(rc==-1);CHECK(acl_free(acl)==0);return found;
}
int main(int argc,char **argv) {
    CHECK(argc==2&&argv[1][0]=='/');CHECK(geteuid()!=0);
    int root=open(argv[1],O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);CHECK(root>=0);
    struct statfs fs;CHECK(fstatfs(root,&fs)==0);
    CHECK(strcmp(fs.f_fstypename,"apfs")==0);CHECK(!(fs.f_flags&MNT_IGNORE_OWNERSHIP));
    CHECK(info(root).st_uid==getuid());CHECK((info(root).st_mode&077)==0);
    int sources=make_dir(root,"sources"),dest=make_dir(root,"destination");
    int source=create_file(sources,"input",bytes);
    CHECK(fsetxattr(source,"com.ck.fs.probe",marker,strlen(marker),0,0)==0);
    CHECK(fsetxattr(source,"com.apple.ResourceFork",fork_bytes,strlen(fork_bytes),0,0)==0);
    set_acl(source,ACL_READ_DATA,0);CHECK(fchmod(source,04640)==0);
    set_acl(dest,ACL_READ_ATTRIBUTES,1);
    CHECK(renameat(sources,"input",sources,"held-original")==0);
    int substitute=create_file(sources,"input","substituted source\n");
    CHECK(fclonefileat(source,dest,"copy",0)==0);
    int copy=open_child(dest,"copy");CHECK(!same(source,copy));content(copy,bytes);
    attribute(copy,"com.ck.fs.probe",marker);attribute(copy,"com.apple.ResourceFork",fork_bytes);
    CHECK((info(copy).st_mode&07777)==0640);CHECK(acl_has(copy,ACL_READ_ATTRIBUTES));
    CHECK(!acl_has(copy,ACL_READ_DATA));content(substitute,"substituted source\n");
    done("held_source_clone_survives_source_name_substitution_and_preserves_test_channels");
    CHECK(fclonefileat(source,dest,"copy-acl",CLONE_ACL)==0);
    int copy_acl=open_child(dest,"copy-acl");CHECK(acl_has(copy_acl,ACL_READ_DATA));
    CHECK(acl_has(copy_acl,ACL_READ_ATTRIBUTES));CHECK((info(copy_acl).st_mode&07777)==0640);
    done("clone_changes_privilege_bits_and_inherits_acl_even_with_CLONE_ACL");
    CHECK(pwrite(source,"X",1,0)==1);content(copy,bytes);content(copy_acl,bytes);
    CHECK(pwrite(source,bytes,1,0)==1);
    done("clone_copy_on_write_isolation");

    errno=0;CHECK(fclonefileat(source,dest,"copy",0)==-1&&errno==EEXIST);content(copy,bytes);
    CHECK(symlinkat("copy",dest,"occupied-link")==0);
    errno=0;CHECK(fclonefileat(source,dest,"occupied-link",0)==-1&&errno==EEXIST);
    char target[16];CHECK(readlinkat(dest,"occupied-link",target,sizeof(target))==4);
    CHECK(memcmp(target,"copy",4)==0);content(copy,bytes);
    int occupied=make_dir(dest,"occupied-directory");
    errno=0;CHECK(fclonefileat(source,dest,"occupied-directory",0)==-1&&errno==EEXIST);
    CHECK(S_ISDIR(info(occupied).st_mode));done("occupied_file_symlink_directory_are_not_replaced");

    CHECK(renameat(root,"destination",root,"moved-destination")==0);
    int new_dest=make_dir(root,"destination");
    CHECK(fclonefileat(source,dest,"held-parent-output",0)==0);
    int held_output=open_child(dest,"held-parent-output");content(held_output,bytes);
    struct stat missing;errno=0;
    CHECK(fstatat(new_dest,"held-parent-output",&missing,AT_SYMLINK_NOFOLLOW)==-1&&errno==ENOENT);
    done("held_destination_parent_does_not_retarget_to_replacement_path");

    /* The oracle handle belongs only to this fixture. fclonefileat does not
     * return it to a production caller. A same-user actor substitutes a fully
     * byte-identical clone before the caller's first open. Bytes/xattrs agree,
     * but the opened object is not the object created by the first syscall. */
    CHECK(fclonefileat(source,dest,"reopen-gap",CLONE_ACL)==0);
    int oracle=open_child(dest,"reopen-gap");
    CHECK(renameat(dest,"reopen-gap",dest,"original-publication")==0);
    CHECK(fclonefileat(source,dest,"reopen-gap",CLONE_ACL)==0);
    int observed=open_child(dest,"reopen-gap");CHECK(!same(oracle,observed));
    content(oracle,bytes);content(observed,bytes);
    attribute(observed,"com.ck.fs.probe",marker);attribute(observed,"com.apple.ResourceFork",fork_bytes);
    CHECK(acl_has(observed,ACL_READ_DATA)&&acl_has(observed,ACL_READ_ATTRIBUTES));
    done("COUNTEREXAMPLE_equal_bytes_and_metadata_do_not_prove_created_destination_identity");

    /* Deliberately unsafe candidate, only in the isolated fixture: even a
     * private 0700 stage directory and RENAME_EXCL do not bind the source inode. */
    int private_stage=make_dir(root,"private-stage");
    int intended=create_file(private_stage,"stage",bytes);
    CHECK(renameat(private_stage,"stage",private_stage,"intended-retained")==0);
    int foreign=create_file(private_stage,"stage","foreign stage\n");
    CHECK(renameatx_np(private_stage,"stage",new_dest,"rename-output",RENAME_EXCL)==0);
    int renamed=open_child(new_dest,"rename-output");CHECK(same(renamed,foreign));CHECK(!same(renamed,intended));
    content(intended,bytes);content(renamed,"foreign stage\n");
    done("COUNTEREXAMPLE_private_stage_plus_RENAME_EXCL_can_publish_substituted_inode");

    CHECK(fsync(copy)==0);errno=0;int full=fcntl(copy,F_FULLFSYNC),full_error=errno;
    errno=0;int dirsync=fsync(dest),dir_error=errno;
    errno=0;int dirfull=fcntl(dest,F_FULLFSYNC),dirfull_error=errno;
    printf("OBSERVATION file_fullsync=%d errno=%d directory_fsync=%d errno=%d directory_fullsync=%d errno=%d; not power_loss_qualification\n",
        full,full_error,dirsync,dir_error,dirfull,dirfull_error);
    CHECK(full==0&&dirsync==0&&dirfull==0);
    done("native_flush_calls_accepted_without_claiming_physical_durability");
    int descriptors[]={renamed,foreign,intended,private_stage,observed,oracle,held_output,new_dest,
        occupied,copy_acl,copy,substitute,source,dest,root};
    for(size_t i=0;i<sizeof(descriptors)/sizeof(descriptors[0]);++i)close_fd(descriptors[i]);
    puts("RESULT 8 checks passed; strong publication NOT qualified; fixture retained for independent inspection");
    return 0;
}
