# Darwin same-object publication and protected staging

2026-11-27 (Option B update). `ck-core-fs-lib` implements **Option B** on macOS
for qualified local APFS mounts (`MNT_LOCAL`, non-read-only,
`VOL_CAP_INT_RENAME_EXCL`):

- **B-01 (Darwin staged no-replace publication)**:
  `PosixDirectoryCursor::create_staging_file` creates a private `0600` named
  staging file (`O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`) on a
  qualified local mount supporting `VOL_CAP_INT_RENAME_EXCL`.
  `PosixOpenedEntry::publish_noreplace` verifies the held descriptor and stage
  entry identity, flushes file data durably with `fsync` and `F_FULLFSYNC`,
  publishes atomically without overwriting an occupied destination via
  `renameatx_np(stage_dir_fd, stage_name, dst_dir_fd, dst_name, RENAME_EXCL | RENAME_NOFOLLOW_ANY)`
  (preserving occupied targets with `EEXIST` -> `ObservationState::Changed`),
  verifies post-publish identity via `fstat` and `fstatat(..., AT_SYMLINK_NOFOLLOW)`,
  and flushes both file and parent directory descriptors. Sparse archive writes
  (`NativeArchiveWriteJob`) additionally verify `VOL_CAP_FMT_SPARSE_FILES`
  (note that APFS materializes holes below its 16 MiB sparse threshold).
- **B-04 (Darwin cross-volume Move source-retirement stability check)**:
  `PosixOpenedEntry::qualify_stable_content()` for `MoveSource | ContentRead`
  verifies before/after `BasicMetadata` (`identity`, `kind == RegularFile`,
  `link_count == 1`, `logical_size`, `modified`, `changed`, `posix_permissions`,
  `posix_uid`, `posix_gid`) and fails closed with `ObservationState::Changed`
  if the source was modified or hard-linked during the transfer.

### Documented macOS XNU same-UID threat-model limitation

Option B explicitly operates under a **non-adversarial same-UID** threat model
on macOS:

- XNU provides no public held-descriptor `linkat(fd, "", ...)` or `O_TMPFILE`
  equivalent and no kernel-enforced same-UID writer/rename exclusion primitive
  comparable to Linux `O_TMPFILE`+`linkat`+`F_SETLEASE` or Windows
  `FILE_SHARE_READ`+`FileRenameInfoEx`.
- Consequently, a **concurrent adversarial process running under the same UID**
  can still tamper with or substitute a named staging file between pre-rename
  verification and `renameatx_np`, or mutate a cross-volume move source between
  stability checks without a kernel lease break.
- Cross-UID isolation (separate-UID broker) remains unimplemented; Option B
  protects against accidental overwrites (`RENAME_EXCL`), symlink traversal
  (`O_NOFOLLOW` / `RENAME_NOFOLLOW_ANY`), non-local or non-`RENAME_EXCL`
  mounts, and observable concurrent source mutations/hard-links while keeping
  ordinary `create_child_file` handles unable to call `publish_noreplace`.

---

## Historical 2026-11-14 audit and mechanism table

2026-11-14. Original Darwin staging and publication investigation. A separately
provisioned non-root broker can be investigated for cross-UID strong isolation
if ever required. This note supplements the [native audit](macos-publication-audit.md)
and the [same-object receipt contract](transfer-preflight-and-publication-receipts.md#same-object-receipt).

## Decision by mechanism

| Mechanism | Evidence | Decision |
| --- | --- | --- |
| `linkat` or `renameatx_np` with a held regular file descriptor | No supported public source-FD operation according to Apple DTS. Empty-path calls returned `ENOTDIR`. `AT_FDONLY` worked for `fstatat` and returned `EINVAL` for `linkat`. Opening `/dev/fd/N` acquired the original inode, but using it as a `linkat` source returned `EPERM`. [Apple DTS](https://developer.apple.com/forums/thread/850377), [XNU `linkat`](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/vfs/vfs_syscalls.c#L5851-L5858), [XNU flags](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/sys/fcntl.h#L190-L208) | No-go for a supported held-FD adapter. |
| `/.vol/<fsid>/<fileid>` as source | `open`, `linkat` and `renameatx_np` selected the original inode after its old name was replaced. After removal of the original inode's last name the link returned `ENOENT` with the descriptor still held. The published XNU source translates a legacy ID path to a path, compares a retained ID-selected vnode with the resulting vnode, and explicitly leaves future support open. [XNU legacy lookup and comparison](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/vfs/vfs_lookup.c#L431-L498), [XNU vnode comparison](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/vfs/vfs_lookup.c#L707-L714) | No-go for production. This identifies useful observed behavior on one mount, with no supported contract for provider-specific mutation, retries, or all hard-link cases. The probes did not schedule a race within lookup. |
| Exact leaf with `AT_SYMLINK_NOFOLLOW_ANY`, `AT_RESOLVE_BENEATH`, `AT_UNIQUE`, or `RENAME_EXCL` | A regular single-link substitute passed the `linkat` lookup restrictions. Exclusive rename selected a substitute in the private staging directory. `RENAME_EXCL` preserved an occupied target with `EEXIST`. [Apple `rename(2)`](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/man/man2/rename.2) | No-go when the same UID can mutate the selected source entry. |
| Private stage, sticky bit, mode restrictions, `flock`, user immutable flag, FD guard or file lease | A second same-UID process cleared the user immutable flag and moved the locked staged object in a sticky private directory. A pre-existing writer remained effective after chmod. Public FD guard semantics apply to operations on the guarded descriptor. XNU allows breaking directory leases at rename. [XNU guarded descriptors](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/sys/guarded.h), [XNU rename lease handling](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/vfs/vfs_syscalls.c#L9437-L9453) | No-go as a same-UID exclusion mechanism. |
| `fclonefileat` followed by observation | The clone has a new inode and the call returns status. The earlier audit demonstrated a byte- and metadata-matching replacement before reopen. [Apple `clonefile(2)`](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/man/man2/clonefile.2), [native audit](macos-publication-audit.md#native-findings) | No-go for this receipt. Any clone observation requires a separate contract. |
| `openat` with `O_CREAT | O_EXCL` at the final leaf | The returned FD owned the exact newly created inode, and the destination name exposed that inode at size zero before the write. | No-go for publication of a completed stage. |
| Separate-UID protected stage and `renameatx_np(RENAME_EXCL)` | Apple documents UID, ownership and ACL boundaries. Exclusive rename can atomically change a name on a supporting filesystem. The premise that a specific installation enforces namespace, content and broker isolation still needs two-UID qualification. [Apple permission model](https://developer.apple.com/library/archive/documentation/Security/Conceptual/AuthenticationAndAuthorizationGuide/Permissions/Permissions.html), [Apple `rename(2)`](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/man/man2/rename.2) | Go for a bounded disposable prototype after separate test principals and fixtures are available. No-go for production admission and source retirement. |

The source audit uses Apple's published tag `xnu-12377.121.6`. The runtime
reports `xnu-13432.41.4~25/RELEASE_ARM64_T6000`. Source review explains the
interfaces and informs the inference. The standalone run measures the host
directly and covers only the recorded filesystem and cases.

## Broker boundary and ordering

The contender is an ordinary process under the interactive client's UID. It
can act anywhere that UID is authorized. The prototype assumes a trusted
kernel, mount administrator and broker implementation running under another
non-root UID. The broker owns its executable, launch environment, IPC endpoint,
staging root, and journal through trusted provisioning. A per-user process or
an embedded XPC service with the client's effective UID does not establish this
filesystem boundary. Authentication of the executable over IPC is independent
of filesystem ownership. [Apple XPC peer requirements](https://developer.apple.com/documentation/xpc/xpc_connection_set_peer_code_signing_requirement%28_%3A_%3A%29)

1. Provision two ordinary UIDs in a disposable qualification system. Give the
   broker a protected, ancestry-validated staging root and a managed destination
   parent on the same local, ownership-enforcing APFS mount. Mount topology,
   capability (`VOL_CAP_INT_RENAME_EXCL`), both identities and root policy must
   be established before admission. A stage nested beneath an interactive
   user's mutable path does not establish the root's provenance. Supported
   setup also excludes shared writer groups, permissive inherited ACLs and
   client control of broker code, credentials or open-file access. S8T on this
   host has `noowners` and cannot qualify principal separation.
2. Bind one authorized IPC request to a preconfigured destination cursor, one
   validated native leaf, and bounded file/data-channel inputs. Admit regular
   files and an absent target only. Use an explicit managed destination grant
   and a peer code-signing requirement if exposing XPC. Bind authorization to
   the job and exact held owners. A UID check identifies the contender as the
   same principal as the client. Passing a directory FD can bind the parent
   identity, but a passed descriptor alone grants neither broker search/add
   rights nor permission to use the broker's existing rights outside its
   configured destination. For the first prototype, retain the destination
   yourself and accept data over bounded IPC. Avoid a general file-operation
   endpoint and avoid granting the client any stage namespace or writable FD.
3. Create the stage with `O_CREAT | O_EXCL | O_NOFOLLOW` below the broker-only
   held directory. Keep that resulting write FD in the broker. Check provider,
   regular-file type, UID, link count and access policy on the held object.
   The stage does not start as a client file later restricted with chmod. Reject
   untrusted hard-link aliases, writable mappings and prior writable handles
   by construction. Finish data, metadata allowed for this capability, and
   verification through the owner while the staging path remains inaccessible.
   Reserve journal intent and obtain the qualified pre-effect file and journal
   flush acknowledgements under broker control.
4. Keep broker ownership and exclusion of client writes through the receipt.
   The initial prototype can publish a broker-owned regular file with at most
   client read permission under the managed parent. If read access is required,
   set its non-inheriting read-only policy while the object is still under the
   inaccessible stage directory and verify the resulting ACL, mode and owner.
   Reject metadata policies requesting unqualified ACLs, client write grants,
   privileged flags or requester/source ownership. Standard non-root `fchown`
   cannot assign an arbitrary owner, and ownership changes can clear privilege
   bits. Prove that any future handoff preserves the isolation interval before
   offering it. [Apple `chown(2)`](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/man/man2/chown.2)
5. With stage and destination parents retained, the broker serializes writes
   and calls `renameatx_np(stage_fd, stage_leaf, destination_fd, leaf,
   RENAME_EXCL | RENAME_NOFOLLOW_ANY)`. If the stage namespace is protected,
   its leaf still names the exact held inode selected at exclusive creation.
   The successful exclusive rename therefore publishes that same inode at its
   effect point, without an overwrite. Identity checks are additional
   verification. Confirm the expected destination policy, same object and
   membership through the held parents, observe required file and both-directory
   flushes for the cross-directory effect, and preserve observation-handle and
   writer close errors according to the receipt/finalization contract. Any
   ownership or access changes after publication would need their own flush and
   verification sequence. File and directory flush acknowledgements are a
   separate qualification gate.
6. Record committed evidence only after the qualified publication and receipt
   checks. Classify permission, provider or collision failures as pre-effect
   only where the stage and effect state are established. A crash, ambiguous
   reply, missing or substituted leaf, or any failure after possible effect
   requires reconciliation. No replay at the destination, no source deletion,
   and no adoption or cleanup from a stale pathname, hash, or journal identity.
   Keep the live owner separate from any data returned to the client over IPC.

Protection of the stage proves source selection at the instant of rename. A
destination parent writable by the client can allow it to remove or rename
the finished entry immediately, even if the file itself is broker-owned and
read-only. A sticky client-owned parent still grants its owner this ability.
The control below demonstrates the distinction using an open witness and a
same-byte replacement after observation. Require a managed parent that
excludes client changes through receipt/finalization for the first capability.
Adding arbitrary user directories or writable/ownership handoff needs a
separate design and qualification. Commit evidence provides no future delete
authority over the final name. [Apple file system permissions](https://developer.apple.com/library/archive/documentation/FileManagement/Conceptual/FileSystemProgrammingGuide/FileSystemDetails/FileSystemDetails.html)

This boundary does not protect a held source supplied by the client from an
existing writer or an external source-name mutation. Existing source-stability,
preservation, retention, and source-retirement gates still apply. A source
digest or broker publication receipt alone cannot authorize copy-based move.

### Qualification before an adapter

First exercise a broker-owned stage and destination with an independent
process as the client UID. At deterministic pause points try path traversal,
mkdir, rename, unlink, link, ACL/flag/mode changes and writable FD acquisition.
Verify those actions are denied in the protected namespace and work as
expected in the deliberately unprotected control. Independently verify stage
data and metadata through the original owner before and after publication.
Use independent controls for attempts against the destination parent, process
and IPC boundary. Exercise wrong peer, revoked destination grant, unexpected
ACL, prior writer, replaced stage root, unqualified/noowners mount, and
cross-device refusal. Test occupied regular, symlink and directory entries,
case normalization, stage/destination parent rename, cancellation, process
termination around intent/rename/flush/close/commit, and uncertainty after
reconnect. Record provider, exact inputs, source snapshot and expected evidence
for each case. Keep staging refusal in ordinary Darwin builds. Reconsider an
opt-in managed copy capability only after the independent two-UID tests and
fault cases pass. No account, root process, service, or installation was
created for this investigation.

## Native evidence

Standalone probes
[descriptor candidates](../tools/qualification/darwin-publication/descriptor_candidates_probe.c)
and [staging boundary controls](../tools/qualification/darwin-publication/staging_boundary_controls_probe.c)
both exited 0 in the initial run and in a fresh comparison build/run. The
probe files already contain the expected controls. Success means those
controls passed and the candidate calls did not publish a mismatched object
where tested. It does not assert legacy file-ID mutation support elsewhere.

Host macOS 27.2.1 `26B131`, arm64, SDK 27.2, Apple Clang 21.0.0
`clang-2100.4.1.1`. Fixture UID 501, device `16777244`, case-sensitive APFS on
`/Volumes/PRO-BLADE`, ownership enabled per `diskutil info` and `fstatfs`.
Repository base on `master` was `f329b3cb3b90d078079eb8084f03471e811ad232`.
The tested source is the two standalone translation units identified below.
They use the platform SDK and have no project assets, SDK library, or project
cache dependency. No existing publication-probe process was found before
building. The previous native audit's two-target CMake build was 0.577 s under
different conditions. The first descriptor build took 4.44 s, including the
first `xcrun` invocation for these builds. A clean verbose repeat took 0.27 s,
showed compilation and linking of the exact file, and produced the same bytes.
The staging control builds took 0.30 s and 0.23 s with byte-identical output.

The clean comparison output directory was
`/Volumes/S8T/tmp/ckfs-darwin-publication-v2-build.kKnlIs8J/comparison.7lSyihDJ`.
Both comparison executables had mtime `1794669987`. Both initial executables
had mtime `1794669898`. The initial fixture path was
`/Volumes/PRO-BLADE/tmp/ckfs-darwin-publication-v2-fixture.B977PX9q`. The comparison
fixture path was `/Volumes/PRO-BLADE/tmp/ckfs-darwin-publication-v2-comparison.dNSYeEkB`.

| Target | Initial build UTC and wall seconds | Comparison build UTC and wall seconds | Run wall seconds, initial / comparison | Source SHA-256 | Output SHA-256 |
| --- | --- | --- | --- | --- | --- |
| `descriptor_candidates_probe` | `15:24:53Z` to `15:24:58Z`, 4.44 | `15:26:27Z` to `15:26:27Z`, 0.27 | 0.19 / 0.08 | `029260906d3ca2b753e74053d8ceafbdd0bb717378f4eca977f6b691e9aaefd6` | `d7ef6240396ee5f1b85bd4c9f8f02b0302797c4ca86654d28685172c1cd2c8a7` |
| `staging_boundary_controls_probe` | `15:24:58Z` to `15:24:58Z`, 0.30 | `15:26:27Z` to `15:26:27Z`, 0.23 | 0.17 / 0.05 | `b5992b899884d47e976989b81936b517444b4c7ca7612a216c94007c1907bc82` | `486112b9026957bc8652e9088addc74384b54cca80e2b8fb4a4690856e28c0f8` |

Before reproducing, verify that both volumes are mounted and PRO-BLADE has
ownership enabled. From the repository root run the following. The comparison
used `clang -v` with the same build flags and fresh output/fixture directories.

```sh
umask 077
build=$(mktemp -d /Volumes/S8T/tmp/ckfs-darwin-publication-v2-build.XXXXXXXX) || exit 1
export TMPDIR="$build"
fixture=$(mktemp -d /Volumes/PRO-BLADE/tmp/ckfs-darwin-publication-v2-fixture.XXXXXXXX) || exit 1
for probe in descriptor_candidates_probe staging_boundary_controls_probe; do
  source="$PWD/tools/qualification/darwin-publication/$probe.c"
  shasum -a 256 "$source"
  date -u '+start=%FT%TZ'
  /usr/bin/time -p xcrun --sdk macosx clang -std=c11 -O2 -g0 -Wall -Wextra -Werror \
    "$source" -o "$build/$probe" || exit 1
  date -u '+end=%FT%TZ'
  stat -f 'mtime=%m bytes=%z %N' "$build/$probe"
  shasum -a 256 "$build/$probe"
  /usr/bin/time -p "$build/$probe" "$fixture" || exit 1
done
```

Independent inspection of the initial fixture found both legacy file-ID
outputs (`relocated` and `by-id-rename`) on inode `102474614`. The same-name
replacement and `path-selected` shared inode `102474615`. The same-UID stage
control held inode `102474624` and published `102474625`. The post-observation
destination had inode `102474629`; its displaced original kept `102474627`.
Both final payloads had SHA-256
`0682c5f2076f099c34cfdd15a9e063849ed437a49677e6fcc5b4198c76575be5`.
The occupied inode `102474628` remained present and empty. On the comparison
run every check gave the same result with fresh file IDs. No active production
build, historical source snapshot, privilege setting, or production directory
was used for these tests.
