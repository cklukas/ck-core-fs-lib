#define _DARWIN_C_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static void require(int condition, const char *description)
{
    if (!condition) {
        fprintf(stderr, "FAIL %s (errno=%d)\n", description, errno);
        exit(EXIT_FAILURE);
    }
}

static struct stat attributes(int fd)
{
    struct stat result;
    require(fstat(fd, &result) == 0, "fstat");
    return result;
}

static int same_object(struct stat left, struct stat right)
{
    return left.st_dev == right.st_dev && left.st_ino == right.st_ino;
}

static int open_directory_at(int parent, const char *name)
{
    int fd = openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    require(fd >= 0, name);
    return fd;
}

static int new_file(int dir, const char *name)
{
    int fd = openat(dir, name, O_RDWR | O_EXCL | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    require(fd >= 0, name);
    return fd;
}

static void wait_success(pid_t pid)
{
    int status;
    require(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0,
            "child finished successfully");
}

static void same_uid_stage_substitution(int fixture)
{
    int stage = open_directory_at(fixture, "stage");
    int held = new_file(stage, "payload");
    require(write(held, "original", 8) == 8 && flock(held, LOCK_EX | LOCK_NB) == 0,
            "write and exclusively flock the held staging object");
    require(fchmod(held, 0400) == 0 && fchflags(held, UF_IMMUTABLE) == 0,
            "set read-only mode and user immutable flag");
    require(renameat(stage, "payload", stage, "displaced") == -1 && errno == EPERM,
            "user immutable flag initially blocks rename");
    struct stat expected = attributes(held);

    pid_t child = fork();
    require(child >= 0, "fork separate same-UID process");
    if (child == 0) {
        require(close(held) == 0 && close(stage) == 0, "close inherited stage and file handles");
        stage = open_directory_at(fixture, "stage");
        int own_view = openat(stage, "payload", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        require(own_view >= 0, "same UID can reopen the read-only staging object");
        require(fchflags(own_view, 0) == 0 && close(own_view) == 0,
                "same UID independently clears user immutable flag");
        require(renameat(stage, "payload", stage, "displaced") == 0,
                "same UID renames old stage despite flock and sticky directory");
        int replacement = new_file(stage, "payload");
        require(write(replacement, "replaced", 8) == 8 && close(replacement) == 0,
                "same UID writes and closes substitute");
        require(close(stage) == 0, "close attacker directory");
        _exit(0);
    }
    wait_success(child);

    require(renameatx_np(stage, "payload", fixture, "published-substitute", RENAME_EXCL) == 0,
            "exclusive rename of substituted staging name");
    struct stat observed;
    require(fstatat(fixture, "published-substitute", &observed, AT_SYMLINK_NOFOLLOW) == 0 &&
                !same_object(expected, observed),
            "exclusive rename selected a different object");
    printf("same-UID substitution despite 01700, flock, mode 0400 and user immutable: "
           "held_ino=%ju selected_ino=%ju\n",
           (uintmax_t)expected.st_ino, (uintmax_t)observed.st_ino);
    require(close(held) == 0 && close(stage) == 0, "close original held staging handles");
}

static void existing_writer_remains_authorized(int fixture)
{
    int held = new_file(fixture, "writer-control");
    int writer = openat(fixture, "writer-control", O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
    require(writer >= 0 && write(held, "initial", 7) == 7, "obtain pre-existing writer");
    require(fchmod(held, 0400) == 0, "remove write mode");
    require(openat(fixture, "writer-control", O_WRONLY | O_NOFOLLOW | O_CLOEXEC) == -1 && errno == EACCES,
            "new writer is denied after mode restriction");
    pid_t child = fork();
    require(child >= 0, "fork pre-existing writer");
    if (child == 0) {
        require(close(held) == 0 && pwrite(writer, "changed", 7, 0) == 7 && close(writer) == 0,
                "previously acquired writer remains effective");
        _exit(0);
    }
    require(close(writer) == 0, "parent closes second writer");
    wait_success(child);
    char observed[7];
    require(pread(held, observed, sizeof(observed), 0) == (ssize_t)sizeof(observed) &&
                memcmp(observed, "changed", sizeof(observed)) == 0,
            "closed write mode did not freeze held content");
    printf("pre-existing writer survives chmod: ino=%ju\n", (uintmax_t)attributes(held).st_ino);
    require(close(held) == 0, "close writer control");
}

static void destination_membership_changes(int fixture)
{
    int stage = open_directory_at(fixture, "stage");
    int held = new_file(stage, "membership");
    require(write(held, "original", 8) == 8 && fsync(held) == 0, "write and sync stage");
    struct stat expected = attributes(held);
    int occupied = new_file(fixture, "occupied");
    struct stat occupied_before = attributes(occupied);
    require(renameatx_np(stage, "membership", fixture, "occupied", RENAME_EXCL) == -1 && errno == EEXIST,
            "occupied destination rejects no-replace publication");
    struct stat occupied_after;
    require(fstatat(fixture, "occupied", &occupied_after, AT_SYMLINK_NOFOLLOW) == 0 &&
                same_object(occupied_before, occupied_after),
            "occupied destination identity survives refusal");
    require(renameatx_np(stage, "membership", fixture, "final", RENAME_EXCL) == 0,
            "uncontended rename publishes the held stage");
    int witness = openat(fixture, "final", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    require(witness >= 0 && same_object(expected, attributes(witness)), "same-object destination observation");

    pid_t child = fork();
    require(child >= 0, "fork destination mutator after observation");
    if (child == 0) {
        require(close(witness) == 0 && close(held) == 0 && close(stage) == 0,
                "close inherited witness, stage and owner");
        require(renameat(fixture, "final", fixture, "moved-final") == 0,
                "untrusted writable parent permits moving observed leaf");
        int replacement = new_file(fixture, "final");
        require(write(replacement, "original", 8) == 8 && close(replacement) == 0,
                "replace published leaf with matching bytes");
        _exit(0);
    }
    wait_success(child);
    struct stat current;
    require(fstatat(fixture, "final", &current, AT_SYMLINK_NOFOLLOW) == 0 &&
                !same_object(expected, current) && same_object(expected, attributes(witness)),
            "witness still holds original while final name selects another object");
    printf("no-replace EEXIST preserved occupied_ino=%ju; later destination substitution "
           "witness_ino=%ju current_ino=%ju\n", (uintmax_t)occupied_before.st_ino,
           (uintmax_t)expected.st_ino, (uintmax_t)current.st_ino);
    require(close(witness) == 0 && close(occupied) == 0 && close(held) == 0 && close(stage) == 0,
            "close destination control handles");
}

int main(int argc, char **argv)
{
    require(argc == 2 && argv[1][0] == '/' && geteuid() != 0,
            "usage: staging_boundary_controls_probe <absolute fresh private fixture> (ordinary UID)");
    int parent = open_directory_at(AT_FDCWD, argv[1]);
    struct stat root = attributes(parent);
    require(root.st_uid == geteuid() && (root.st_mode & 0777) == 0700, "private fixture");
    struct statfs fs;
    require(fstatfs(parent, &fs) == 0 && strcmp(fs.f_fstypename, "apfs") == 0 &&
                (fs.f_flags & MNT_IGNORE_OWNERSHIP) == 0,
            "ownership-enabled APFS required");
    require(mkdirat(parent, "staging-boundary-controls", 0700) == 0, "exclusive child fixture");
    int fixture = open_directory_at(parent, "staging-boundary-controls");
    require(mkdirat(fixture, "stage", 0700) == 0, "exclusive stage directory");
    int stage = open_directory_at(fixture, "stage");
    require(fchmod(stage, 01700) == 0 && (attributes(stage).st_mode & 07777) == 01700 && close(stage) == 0,
            "verify sticky private directory");
    printf("fixture dev=%ju uid=%u mount=%s\n", (uintmax_t)root.st_dev, geteuid(), fs.f_mntonname);

    same_uid_stage_substitution(fixture);
    existing_writer_remains_authorized(fixture);
    destination_membership_changes(fixture);

    require(close(fixture) == 0 && close(parent) == 0, "close fixture directory handles");
    puts("PASS staging boundary controls (separate UID untested)");
    return 0;
}
