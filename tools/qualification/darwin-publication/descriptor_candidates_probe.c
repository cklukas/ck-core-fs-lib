#define _DARWIN_C_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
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

static struct stat named_attributes(int dir, const char *name)
{
    struct stat result;
    require(fstatat(dir, name, &result, AT_SYMLINK_NOFOLLOW) == 0, name);
    return result;
}

static void require_absent(int dir, const char *name)
{
    struct stat ignored;
    require(fstatat(dir, name, &ignored, AT_SYMLINK_NOFOLLOW) == -1 && errno == ENOENT, name);
}

static int new_file(int dir, const char *name)
{
    int fd = openat(dir, name, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    require(fd >= 0, name);
    return fd;
}

static void report_candidate(int result, const char *description, int dir,
                             const char *name, struct stat expected)
{
    int error = result == 0 ? 0 : errno;
    printf("%s rc=%d errno=%d", description, result, error);
    if (result == 0) {
        struct stat observed = named_attributes(dir, name);
        printf(" expected_ino=%ju observed_ino=%ju\n",
               (uintmax_t)expected.st_ino, (uintmax_t)observed.st_ino);
        require(same_object(expected, observed), "candidate published a different object");
    } else {
        putchar('\n');
        require_absent(dir, name);
    }
}

int main(int argc, char **argv)
{
    require(argc == 2 && argv[1][0] == '/' && geteuid() != 0,
            "usage: descriptor_candidates_probe <absolute fresh private fixture> (ordinary UID)");
    int parent = open(argv[1], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    require(parent >= 0, "open fixture directory");
    struct stat fixture = attributes(parent);
    require(fixture.st_uid == geteuid() && (fixture.st_mode & 0777) == 0700, "private fixture");
    struct statfs fs;
    require(fstatfs(parent, &fs) == 0 && strcmp(fs.f_fstypename, "apfs") == 0 &&
                (fs.f_flags & MNT_IGNORE_OWNERSHIP) == 0,
            "ownership-enabled APFS required");
    require(mkdirat(parent, "descriptor-candidates", 0700) == 0, "exclusive child fixture");
    int dir = openat(parent, "descriptor-candidates", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    require(dir >= 0, "open new child fixture");
    printf("fixture dev=%ju uid=%u mount=%s\n", (uintmax_t)fixture.st_dev, geteuid(), fs.f_mntonname);

    int staging = new_file(dir, "staging");
    require(write(staging, "original", 8) == 8, "write held staging");
    struct stat original = attributes(staging);

    report_candidate(linkat(staging, "", dir, "empty-path", 0),
                     "linkat held regular fd / empty path", dir, "empty-path", original);
#ifdef AT_FDONLY
    require(fstatat(staging, "", &fixture, AT_FDONLY) == 0 && same_object(original, fixture),
            "AT_FDONLY is usable by fstatat");
    report_candidate(linkat(staging, "", dir, "fdonly", AT_FDONLY),
                     "linkat held regular fd / AT_FDONLY", dir, "fdonly", original);
#endif
    report_candidate(renameatx_np(staging, "", dir, "empty-rename", RENAME_EXCL),
                     "renameatx_np held regular fd / empty path", dir, "empty-rename", original);
    char fd_path[64];
    int length = snprintf(fd_path, sizeof(fd_path), "/dev/fd/%d", staging);
    require(length > 0 && (size_t)length < sizeof(fd_path), "build devfd path");
    int fd_alias = open(fd_path, O_RDONLY | O_CLOEXEC);
    require(fd_alias >= 0 && same_object(original, attributes(fd_alias)), "open devfd alias control");
    require(close(fd_alias) == 0, "close devfd alias");
    report_candidate(linkat(AT_FDCWD, fd_path, dir, "devfd", AT_SYMLINK_FOLLOW),
                     "linkat /dev/fd/<fd>", dir, "devfd", original);

    require(renameat(dir, "staging", dir, "relocated") == 0, "relocate held staging");
    int replacement = new_file(dir, "staging");
    require(write(replacement, "replacement", 11) == 11, "write substitute");
    struct stat substituted = attributes(replacement);
    int flags = AT_SYMLINK_NOFOLLOW_ANY | AT_RESOLVE_BENEATH;
#ifdef AT_UNIQUE
    flags |= AT_UNIQUE;
#endif
    require(linkat(dir, "staging", dir, "path-selected", flags) == 0, "link with lookup flags");
    struct stat path_selected = named_attributes(dir, "path-selected");
    require(same_object(path_selected, substituted) && !same_object(path_selected, original),
            "lookup flags still select a regular substitute");
    printf("linkat lookup flags selected substitute flags=%#x held_ino=%ju observed_ino=%ju\n",
           flags, (uintmax_t)original.st_ino, (uintmax_t)path_selected.st_ino);

    char id_path[128];
    length = snprintf(id_path, sizeof(id_path), "/.vol/%u/%ju",
                      (unsigned)fs.f_fsid.val[0], (uintmax_t)original.st_ino);
    require(length > 0 && (size_t)length < sizeof(id_path), "build legacy file-ID path");
    int by_id = open(id_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    printf("open legacy file-ID after name substitution rc=%d errno=%d\n", by_id, by_id < 0 ? errno : 0);
    if (by_id >= 0) {
        require(same_object(attributes(by_id), original), "legacy file-ID open selects held object");
        require(close(by_id) == 0, "close legacy file-ID open");
    }
    report_candidate(linkat(AT_FDCWD, id_path, dir, "by-id", AT_SYMLINK_NOFOLLOW_ANY),
                     "linkat legacy file-ID after name substitution", dir, "by-id", original);
    report_candidate(renameatx_np(AT_FDCWD, id_path, dir, "by-id-rename", RENAME_EXCL | RENAME_NOFOLLOW_ANY),
                     "renameatx_np legacy file-ID after name substitution", dir, "by-id-rename", original);

    int unlinked = new_file(dir, "last-link");
    struct stat unlinked_stat = attributes(unlinked);
    length = snprintf(id_path, sizeof(id_path), "/.vol/%u/%ju",
                      (unsigned)fs.f_fsid.val[0], (uintmax_t)unlinked_stat.st_ino);
    require(length > 0 && (size_t)length < sizeof(id_path), "build unlinked file-ID path");
    require(unlinkat(dir, "last-link", 0) == 0 && attributes(unlinked).st_nlink == 0,
            "unlink last name while holding descriptor");
    report_candidate(linkat(AT_FDCWD, id_path, dir, "relinked", AT_SYMLINK_NOFOLLOW_ANY),
                     "linkat legacy file-ID after last unlink", dir, "relinked", unlinked_stat);

    int direct = new_file(dir, "direct-final");
    struct stat visible = named_attributes(dir, "direct-final");
    require(same_object(visible, attributes(direct)) && visible.st_size == 0,
            "exclusive final creation exposes held object before writing");
    require(write(direct, "finished", 8) == 8, "fill final directly");
    printf("openat O_CREAT|O_EXCL exposes the held final inode before writing: ino=%ju size=%jd\n",
           (uintmax_t)visible.st_ino, (intmax_t)visible.st_size);

    require(close(direct) == 0 && close(unlinked) == 0 && close(replacement) == 0 &&
                close(staging) == 0 && close(dir) == 0 && close(parent) == 0,
            "close held descriptors");
    puts("PASS descriptor candidate observations (no production receipt)");
    return 0;
}
