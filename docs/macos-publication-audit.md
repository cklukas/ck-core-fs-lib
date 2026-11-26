# B-00 / B-01 — Mac capability audit and publication decision

Date: 2026-11-14. B-00 source/API audit and focused installed-consumer checks
performed. B-01 native conformance/counterexamples performed; strong publication
**remains unqualified**. No production capability has been enabled.

The shared requirement is safe file transfer and restart across consumers.
This document contains backend engineering only. See
[native contracts](native-contracts.md) and [operation planning](operation-planning.md).

## Audited baseline and evidence scope

Production snapshot: `82264fe16d39434f62b236175d65a8f044842758` (master).
Source manifest SHA-256:
`4ab7ad7af71ecdb974e29221e93c785bc1629c1303a67673b51ab99c0befca6b`.
Production SDK 0.5.0 / C ABI 0.5 was built with browser models and testing OFF,
then installed. The C audit consumes only installed public headers and the
installed shared library. It does not mix private headers with another SDK.

Native host: macOS arm64; fixtures use case-sensitive APFS with ownership
enabled, ordinary UID, private task directories. The exact host/toolchain,
build commands/times, source/output hashes and logs are retained in
[qualification evidence](../qualification/macos-publication-audit-20261114.json).
The [reproducible probes](../tools/qualification/darwin-publication/README.md)
include eight primitive checks/counterexamples and five installed-C checks.
These are not full app, cross-volume transfer, case-insensitive APFS, sanitizer,
power-loss, or successful move/restart qualification.

## B-00: public API and capability matrix

| Requirement | Installed public surface / implementation | Audit result and next work |
| --- | --- | --- |
| Version negotiation | `ckfe_version`, `ckfe_abi_version_major/minor`; versioned size/reserved fields | 0.5.0/0.5 checked through installed C consumer. Each additive surface still needs its own minimum-version gate. |
| Exact native names and held inputs | `ckfe_directory_open_utf8/utf16`, `ckfe_entry_open_utf8/utf16`; byte-counted text in later headers | POSIX `*_utf8` actually preserves arbitrary non-NUL bytes. Installed test proves held metadata survives same-name substitution. Display strings cannot be round-tripped into authority. |
| Preservation policy | `ck_fs_policy.h`; `ckfe_copy_options_v1/v2`, achieved report | Requested/unknown/achieved are distinct. No complete Mac metadata replay qualification. Clone ACL/privilege-bit differences require review, not generic metadata-loss consent. |
| Comparison/planning | `ck_fs_plan.h` caller-fact model; `ck_fs_tree.h` native inventory/review | Use native worker planning for authorization, not caller-supplied comparison facts. Field/enum availability does not qualify execution. |
| Review receipts and exact conflict names | `ckfet_review_v1`, `ckfet_review_names_v1`, name feedback, generation/receipt IDs | Live, bounded, one-use review exists. Persisted UI selections cannot recreate authority after restart. No generic folder replacement semantics. |
| Regular copy/move | Legacy `ckfe_job_start_*`; native staging and commit worker | Real Mac copy reaches exact `create_staging_file.fd_publication_unqualified`, with zero copied bytes and no preserved-field claim. Move remains gated separately. |
| Native tree jobs | `ckfet_start_v1`, `ckfet_start_with_journal_root_v1`, paged outcomes/diagnostics | Inventory/review APIs exist. Mac directory-atime and strong publication gaps are additional execution gates; native tree receipt is not successful execution. |
| Operation-specific preflight | Session capability masks and tree choice feedback cover narrower domains | No unified public admission query for regular-file strong publication/preservation/retirement. Add a worker-owned, held-input, versioned preflight before a consumer queues a doomed job. A positive preflight must remain revocable at execution. Do not expose an OS-wide `safe_copy=true`. |
| Journal ownership/durability | `ck_fs_journal_root.h` asynchronous retained root capability | Installed test prepares, finishes and drains a real private Mac root. Root authority covers its journals, not arbitrary staging or source ownership. |
| Recovery inspection | `ckfe_recovery_open/get_summary/read_page` | Installed test reopens the actual refused-copy journal read-only. No mutation/cleanup authority follows. |
| Retry/prefix reuse | `ck_fs_retry.h`, `ckfer_start[_with_journal_roots]_v1` | Existing worker creates a NEW reviewed operation; candidate stays read-only. Current contract caps content at 4 GiB and journal at 4 MiB. Publication intent/occupied target requires review. It is not whole-tree interrupted-move resume. |
| Session/reconciliation | `ck_fs_session.h`: baseline, ledger, two-way and resolution interfaces | Scoped development work exists. Session recovery does not imply ordinary transfer recovery, and session locks do not exclude external writers. |
| Retained replacements and restore | `RetainedTarget`, tree retention rows, live Trash receipt APIs | Generic replacement restoration after process restart is not established by live Trash restore or exposed retention IDs. Requires fresh authority, durable version catalog and reviewed disposal. |
| Cancellation/lifetime | Legacy job destroy cancels and joins; newer tree/retry/root surfaces expose drain + nonjoining release | Wrapper must distinguish families. Do not call legacy destroy/native opens/session destruction on a GUI main actor. Drain before final release/exit; preserve close/flush errors. |
| Events and diagnostics | Fixed legacy 64-event queue; native paged snapshots and bounded failure details | Coalesced events are notifications, not durable history. Poll/pages and journals are authoritative. |
| Cross-consumer ownership / repeated transfer | Per-family bounds, held inputs and some session leases | No unified ordinary transfer admission/recovery catalog proven across consumers. Repeated jobs require reconciliation and overlap checks before mutation. |

Focused linkage/initialization checks were run for additive planning, tree,
diagnostics, retry and session symbols; this does not qualify their native
success paths. Action/header contracts were inspected, not exhaustively tested.

B-00 audit deliverable is available. Consumer-readiness remains open for the
preflight query, asynchronous wrapper rules, per-family version checks and
native success evidence. Do not implement duplicate frontend policy to hide
these gaps. Keep any next C ABI addition additive and exception-free.

## B-01: distinguish three publication guarantees

1. **Held-source effect:** the syscall uses the intended opened input and does
   not overwrite an existing destination entry.
2. **Created-object ownership:** the caller possesses an authoritative handle
   to the precise object created by that syscall, suitable for further writes,
   deletion, or issuing an ownership receipt.
3. **Observed destination equivalence:** a later read of an opened destination
   has the expected bytes/metadata. This can be true of a replacement object.

The current staging/commit contract requires more than (1) or (3). It must not
accept a later matching hash as (2). Recovery/source retirement needs additional
proof beyond any of these. Object identity also does not freeze content.

## Native findings

- `fclonefileat` follows the held source even after its old name is replaced;
  the tested clone has a different inode, matching bytes/resource fork/xattr,
  and copy-on-write isolation. It operates through the retained destination
  directory even if that directory's old path is repopulated.
- Occupied regular-file, symlink and directory destinations returned `EEXIST`
  without replacing them in the fixture.
- The clone loses setuid/setgid bits. Default ACL behavior inherits destination
  entries; `CLONE_ACL` adds the source ACL while still inheriting destination
  entries. Therefore it is not exact metadata preservation by default.
- The syscall returns status, not a destination descriptor. A deterministic
  substitution between creation and caller reopen produces identical bytes
  and tested metadata at a different inode. The fixture's original handle is
  an oracle for this counterexample, not a handle available from the syscall.
- A private 0700 directory does not exclude another process of the same user.
  Substituting its named staging entry before `renameatx_np(..., RENAME_EXCL)`
  publishes the substitute. No-clobber protects the destination, not the
  identity of the source selected by its name.
- File fsync/F_FULLFSYNC and directory fsync/F_FULLFSYNC succeeded on the tested
  mount. Acceptance of calls does not prove persistence after physical power loss.

The race fixtures schedule the substitution deterministically in one process;
they demonstrate a legal same-user namespace ordering without depending on
probabilistic thread timing. They do not claim to reproduce a kernel-internal
race or establish behavior on every macOS/provider version.

## Decision and safe next implementation boundary

**Keep `create_staging_file` and strong publication disabled on Darwin.**
Do not implement fclonefileat by returning `true` from the existing
`publish_noreplace` method: it creates another object, while callers journal
and finalize through the original staging handle. That would bind the receipt,
metadata checks and durability to the wrong object even without an attacker.
The [current adapter](../src/files/platform/metadata_posix.cpp) correctly refuses.

The plausible next primitive is an explicitly different **held-source clone
with read-only destination observation**, not same-object publication. Its
design must return separate effect, observation and ownership fields:

1. Retain source and destination-parent handles; validate a single exact native
   leaf, known provider support, reviewed metadata/ACL consequences, and a
   destination-side verified source for cross-volume copying. A clone cannot
   directly copy across filesystems.
2. Durably journal clone intent and expected content/metadata before the effect.
   Use the held source and no-replace destination leaf. Do not repair ACLs,
   chown, unlink, rename or retry a potentially occupied output afterward.
3. Acquire the output read-only/no-follow. Independently verify agreed streams,
   metadata and parent membership through held owners. Record the observed
   object separately from the staging/source identity. A matching observation
   is never a creator-ownership receipt. Source writes must not be ignored.
4. Define and qualify a durability sequence for that observed object and parent,
   including changed membership, flush/close error and crash-before-receipt.
   A pathname reopen for write access is not an allowed durability fallback.
5. Any ambiguity preserves the original and all candidate outputs and yields
   reconciliation. Restart cannot adopt or delete the clone by name/hash.
   Occupied destinations and interrupted effects are inspected, never replayed
   automatically. No source retirement is granted by observation-only evidence.

This is a **candidate contract**, not an enabled API or a completed copy/move
implementation. An observation-only result cannot be promoted to current
strong-completion semantics. Its usefulness for a conservative copy-only scope
needs an explicit reviewed guarantee and native qualification before coding
the production adapter. Existing source-retirement/recovery guards remain.

For the current stronger guarantee, further work needs an actual created-object
capability or a proven namespace/write-exclusion mechanism covering the entire
publication interval. The inspected public APIs do not provide that mechanism.
Random names, flock/advisory locks, chmod 0700, before/after stats, matching
digests and rename-exclusive flags do not supply it. A privileged broker or
Endpoint Security integration would be a different deployment/trust model;
neither is assumed, implemented or requested here. Do not weaken the existing
contract silently or describe this result as proof that every Mac copy is unsafe.

Directories require a separate protocol: do not clone a tree and infer atomic
verified publication of all descendants. Link topology, postorder metadata,
live writers, names and recovery remain separate work. No positive tree or
cross-volume source-retirement gate closes from the regular-file probe.

## Preflight/receipt implementation checkpoint

The [development contract](transfer-preflight-and-publication-receipts.md)
adds a held-input asynchronous C preflight and a typed same-object publication
receipt. The legacy regular-copy batch now refuses the known Mac publication
blocker before creating a journal. Regular copy and archive publication require
the typed receipt. Clone observations cannot create one. This is partial B-00
and B-01 contract work, not a positive Darwin publication gate.

The earlier installed-C logs in this audit describe the frozen `82264fe`
behavior (a late staging refusal and inspectable journal). Current probe source
expects the earlier preflight refusal and no new journal; do not reinterpret
the old logs as evidence for that changed behavior.

## Remaining concrete work


1. The additive V2 preservation assessment and consumer admission pass are
   implemented; see the [coverage table](transfer-preflight-and-publication-receipts.md#preservation-preflight-and-consumer-admission).
   Complete source inventory, destination replay qualification, space and
   stability preflight remain open. Preliminary source eligibility and explicit
   exclusions never become achieved preservation or mutation authority.
2. Qualify the typed same-object receipt on every supported provider, including
   existing native fault suites. Preserve the distinction between live native
   ownership and descriptive output observations/durability acknowledgements.
3. Decide whether the observation-only clone contract is an acceptable separate
   copy capability. If so, qualify it behind a new explicit capability; never
   use it to authorize move retirement, retained replacement or restart cleanup.
   If the stronger contract remains required, retain the blocker until an
   enforceable ownership/exclusion mechanism is demonstrated.
4. Only then implement the chosen adapter and run fault-injection/real-process
   tests across creation, acquire, verify, flush, close and journal boundaries.
   Add case-insensitive APFS and removable-volume cohorts, source writers,
   permission revocation and unsupported-provider refusals before admission.

## Primary references

Reviewed Apple sources, not third-party filesystem folklore:

- [Apple clonefile manual, pinned XNU revision](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/man/man2/clonefile.2)
  documents descriptor input, new-object metadata differences, no-replace,
  provider/cross-volume limits, status return and directory limitations.
- [Apple public clonefile declarations](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/sys/clonefile.h)
  expose no returned destination handle.
- [Apple DTS discussion of held-descriptor publication](https://developer.apple.com/forums/thread/850377)
  confirms the lack of descriptor-based same-object hard-link publication and
  explains the remaining source substitution risk with pathname rename/link.

The candidate contract and go/no-go decision above are our engineering
inferences from those APIs, current backend contracts, and the native fixtures.


The preservation/admission follow-up has a separate
[source-bound receipt](../qualification/preservation-preflight-20261114.json).
It retains the strong Mac publication refusal and the narrower preliminary
source-policy contract; it does not close the native Mac publication gate.
