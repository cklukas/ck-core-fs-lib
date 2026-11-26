# Darwin publication and installed-C audit

These standalone native probes support [B-00/B-01](../../../docs/macos-publication-audit.md).
They do not alter the production adapter or turn its safe refusal into success.

Build a fresh production SDK with `BUILD_TESTING=OFF`, install it to an explicit
task SDK directory, then configure this directory with
`-DCMAKE_PREFIX_PATH=<task-sdk>` and `-DCMAKE_BUILD_TYPE=Release`. Use a unique
build directory under the approved temporary volume, set TMPDIR and module/cache
paths there, and follow the repository freshness/evidence requirements.

Run `darwin_publication_probe <absolute-empty-private-fixture-directory>` and
`darwin_c_api_audit <another-absolute-empty-private-fixture-directory>`.
Both require an ordinary user, case-sensitive APFS qualification input with
ownership enabled, and a root owned by that user with mode 0700. They create
their own exclusive children. Fixtures deliberately remain after the test for
independent inspection; remove only the task-owned fixtures after preserving
concise evidence. Do not use a production transfer directory.

S8T is preferred for builds. If it is mounted with ownership ignored, it is
not suitable for these private fixtures; use the approved PRO-BLADE temporary
root when ownership is enabled there. Never use `/tmp` or `/private/tmp`.

The primitive test includes two deliberately unsafe *candidate algorithms*
inside test data: reopening after clone and renaming a substituted stage. Their
counterexamples are expected test successes, not product success. The C audit
uses metadata-loss consent only to reach the existing strong-publication
refusal and requires that consent cannot bypass it. It validates the exact
error, unchanged source, no public output, no achieved preservation claim,
and no new journal after the early publication refusal. It also checks that
read-only preflight detects a substituted source name. The older `82264fe`
qualification logs retain the previous late-refusal/journal-inspection result;
those logs are not evidence for the revised six-check consumer.

The probe currently tests single-volume primitives; it does not qualify
cross-volume transfer, restart mutation, directory publication, GUI behavior,
physical power-loss durability or arbitrary future OS/provider combinations.
