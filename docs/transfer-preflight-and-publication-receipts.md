# Transfer preflight and publication receipts

Development contract, 2026-11-14. No new Darwin mutation capability.

## Read-only preflight

`include/ck_fs_preflight.h` provides the independently versioned, additive
`ckfe_preflight_*` family. Discover its symbols and require family version 1;
ABI 0.5 alone does not imply that an older installation exports it. Existing
ABI layouts, SONAME and methods are unchanged. Unknown families disable the
consumer feature; do not fall back to pathname copy/move.

Start retains the existing entry/directory owners and copies one exact native
component. Options require exact structure size/version and zero reserved
fields. Admission is memory-only; eight worker/handle pairs bound concurrency.
Native reads occur on the worker. Poll copies a fixed cached snapshot without
allocation or filesystem calls. Cancellation is cooperative between calls;
release requests cancellation without joining. `worker_drained` means native
references owned by that worker have been released. Do not use retained cursors
concurrently elsewhere before drain. Native acquisition of the initial owners
remains a separate worker operation.

The report distinguishes held-source/parent identity and current source-name
membership, held-destination identity, and destination-name absence. Found
includes links and other existing objects and never authorizes replacement.
Missing is a momentary native observation, not a reservation. Errors preserve
their native domain/code. Unknown cannot be treated as supported. Name spelling
and normalization follow the provider's native lookup; there is no display-text
or case-folding fallback.

Publication reports the known Unsupported result on Darwin/other platforms
without an implementation. Linux/Windows remain Unknown because filesystem,
object, sharing and native operation checks must still run. Copy-based move
reports the known POSIX source-exclusion refusal; it does not describe the
separate same-volume rename path. V1 does not qualify metadata preservation,
source stability, available space, persistence or restart. V2 adds the
preliminary preservation assessment described below. A
DONE preflight means assessment finished, never permission to execute.

## Preservation preflight and consumer admission

The additive `ckfe_preflight_start_v2` / `ckfe_preflight_poll_v2` symbols use
`CKFE_PREFLIGHT_PRESERVATION_VERSION == 2`. V1 layouts, functions and its version
query remain unchanged. Detect the optional V2 symbols separately; ABI 0.5 or
V1 availability does not imply V2. Options embed the exact existing V1 transfer
request and V2 copy policy. Both nested headers, enums, booleans and reserved
fields are validated before starting a worker.

V2 echoes scope, ownership, privilege opt-in and explicit-loss consent. It
reports source eligibility separately from destination replay, plus policy
exclusions. `achieved_fields` is always zero. Explicit loss selects the existing
portable-basic policy and explicitly excludes owner, privilege, ACL, xattr,
label/capability and additional-channel preservation. It cannot turn excluded
fields into achieved fields. The extra `CKFE_PREFLIGHT_EXCLUDED_DATA_CHANNELS`
bit describes non-main channels; it never waives main-data verification.
Birth/change times and physical representation
retain the legacy report's explicit exclusions; Windows additionally excludes
POSIX mode/privilege fields. An excluded bit never permits deletion.

Source eligibility checks fresh held identity/type, required basic fields,
privilege-bit consent, the native provider qualifier and acquisition of held
metadata query rights. Darwin complete security coverage is explicitly
Unsupported. Query-view close failures are latched before a positive result and
forwarded to an enclosing cleanup observer. Error states/domain/codes survive
unchanged. This is preliminary eligibility, **not a complete preservation
inventory**: it does not read main/alternate-stream payloads, hash metadata
channels, freeze the source, capture a replay proof or create a target.
Destination replay remains Unknown until the actual created owner qualifies.
Full catalog/security/channel capture and verification still run at execution;
newly discovered metadata, changed permissions or changed objects may still
refuse then. Cancellation never upgrades unavailable evidence.

All native queries stay on the worker; V2 shares V1's eight-slot bound, cached
polling, cooperative cancellation and nonjoining release. A V1 poll can inspect
a V2 job's transfer fields; a V2 poll rejects a V1 job. DONE means assessment
finished. Neither Available source eligibility nor the absence of a known
publication blocker authorizes mutation. Linux/Windows publication remains
Unknown in this read-only assessment, not promoted to supported.

| Consumer | Gate before new operation effects |
| --- | --- |
| Legacy regular-copy batch | Check every source's selected policy before the first journal. A later known eligibility blocker prevents earlier items starting. |
| Legacy C copy/move wrappers | Defer journal-root mode/security preparation until batch admission passes; it was itself a premature side effect. |
| Legacy recursive copy / copy-based move | Assess all selected held sources before the tree journal/root creation, retaining explicit metadata-loss consent and source-exclusion gates. |
| Legacy move batch | Assess every cross-volume item before any item journal; strict cross-volume metadata replay remains unsupported. Same-volume native rename retains its separate existing guards. |
| Verified-prefix retry | Assess the revalidated readable source before a new attempt journal; preserve the original recovery journal and partial candidate. |
| Native sync coordinator and named resolution | Assess all selected copies before the transaction ledger, retention or row effects. Existing session/lease acquisition and history inspection remain separate. |
| Reviewed tree execution | Assess one selected source row per advance and finish the entire admission pass before any row's journal, directory, retention or removal. Directory replay uses its separate existing provider gate. |
| Archive writer | Already checks known publication refusal before its journal. Generated archive bytes do not use a source metadata replay policy. |

Lower-level copy/move constructors accepting caller-owned journals and metadata
callbacks are execution primitives: callers must perform admission before
supplying those journals. Preflight cannot undo a supplied journal or external
side effect. Hierarchy binding is read-only; it does not itself publish copies.
Delete-only and retention/recovery primitives keep their separate authority
contracts. No preflight result recreates authority from a journal.

On Mac, known regular publication refusal is `preflight.fd_publication_unqualified`
and precedes new transfer journals. This intentional early refusal may replace
an older late RecoveryRequired outcome. Unresolved existing journals remain
intact. Source stability, free space, complete destination preservation,
durability and interrupted/repeated-transfer reconciliation remain open B-00 /
B-03 work. The Mac GUI stays deferred in its separate internal repository.

## Same-object receipt

`SameObjectPublicationReceipt` is created only by
`publish_same_object_noreplace`. It binds the held staging/published object,
destination parent, exact requested component, and native flush acknowledgement.
The receipt has no public constructor, serialized importer, or conversion from
an observed identity, pathname, content hash or cloned output. It is evidence;
it is not a transferable handle or authority to mutate.

The wrapper relies on the existing native `publish_noreplace` contract:
object-bound, atomic no-replace publication with the provider's required
flushes. Before/after identity checks do not implement that contract. After
native success it additionally checks the held object, parent and read-only
destination lookup. Any post-effect failure, missing/substituted output,
false-success value or exception yields Unknown; native diagnostic codes are
preserved where available. The read-only verification handle is closed before
issuing the receipt. Its allocation-free close latch forwards the first error
to an enclosing observer and also refuses a receipt when no observer exists. An adapter's proven pre-effect refusal remains its
original state. Once a retained destination was moved aside, the copy engine
continues to promote failures to reconciliation.

The regular-copy engine and archive writer both consume typed receipts.
Regular-copy committed journal evidence is derived from the receipt and checked
against the live owner; finalization still uses that owner. Archive completion
cannot be journaled without a receipt. Existing close-error handling, source
stability, retirement, retention, journal and cleanup guards remain in force.
The low-level virtual primitive remains for adapter compatibility and native
tests; it must never return success for clone-then-reopen publication.

Native flush acknowledgement is narrower than power-loss qualification.
Serialized journal identity remains descriptive recovery evidence and cannot
reconstruct a live receipt or grant cleanup/retirement authority after restart.

## Darwin clone candidate remains separate

`fclonefileat` creates another object and returns no output owner. Even matching
bytes/metadata after a read-only reopen cannot establish creator ownership.
A future clone capability therefore needs distinct effect, observed-object,
ownership and durability results. It cannot return this same-object receipt,
authorize source removal, or drive current strong completion. No such adapter
or observation-to-mutation conversion is enabled by this change. Keep Darwin
staging/publication guards until an enforceable ownership protocol is qualified.

See [the native audit](macos-publication-audit.md) and the task's qualification
receipt for the exact tested source cohort and remaining native gates.

## Validation checkpoint

The [source-bound receipt](../qualification/preflight-publication-receipts-20261114.json)
records identical Mac/Linux source bytes: 7/7 Mac CTests, 37/37 Linux CTests,
the installed production-SDK C consumer 1/1, installed preflight C11 checks,
and six installed Mac audit checks. Independent fixture inspection confirmed
original/substituted-source preservation and empty destination/journal folders.
Linux exercised successful archive/copy publication, no-clobber, cancellation,
writer and observation-handle close errors (including OOM), flush failures and
crashes around publication. The observation reader has its own close-failure
fixtures; writer fault injection still targets the exact writer descriptor.

Existing Mac lifecycle, metadata and hard-link regressions now assert early
Unsupported/no-journal behavior. Cancellation may lose to an already terminal
preflight refusal; it cannot rewrite that outcome. The Complete preservation
guard is still tested directly. This is focused development qualification,
not Windows, sanitizer, GUI, full-transfer restart or power-loss acceptance.


## Preservation increment qualification

The [source-bound preservation receipt](../qualification/preservation-preflight-20261114.json)
records the matching Mac/Linux implementation, headers, fixtures and tools.
Thirteen selected Mac CTests passed across the initial run and focused fixture
reruns; installed C consumers passed 2/2 and the installed Mac audit passed 6/6.
Linux passed 48/49 CTests; the full reviewed-tree suite hit its 180-second limit.
The unchanged executable subsequently passed all 796 checks in a serialized
240-second run with a longer outer window. Its internal assertions and step
bounds were unchanged. The timeout and an intervening journal-root witness
refusal during overlapping fixtures remain in the evidence, not hidden as
clean CTest acceptance. No native Windows, sanitizer, power-loss or positive
Darwin transfer/restart qualification follows from these results.
