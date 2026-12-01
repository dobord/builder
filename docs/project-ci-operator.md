# Local operator project qualification (schema 2)

Schema 2 supports authoritative project qualification entirely in
`dobord/builder` (repository ID `1372874997`) while source Actions remain disabled.
It is an explicit transport protocol, not a fallback for schema 1. Schema 1 still
requires its original source Actions run, attempt and artifact provenance.

## Ownership and admission

The Linux local client `secure_release.project_ci_operator` owns packaging,
transport publication, dispatch and final status mirroring. It executes Git data
operations only, never source scripts, builds or tests. Builder prepare owns
signature, source-policy, baseline and automated OSV admission. Native builder
jobs own all authoritative qualification. Local tests are diagnostic evidence.

### Public dependency metadata authentication

Trusted prepare passes its already provisioned `BUILDER_READ_TOKEN` (the job's
`github.token`, with existing `contents: read` / `actions: read` permissions)
only to the public GitHub metadata stage. It does not use the private source-read
credential. This avoids sharing the hosted runner's anonymous 60-request quota.
There is no new secret, permission expansion or credential rotation.

The credential is lexical/context-local, never discovered from ambient
environment by the scanner and never placed in metadata cache keys, receipts,
diagnostics or Git/build/test subprocess environments. Only HTTPS GETs to
`api.github.com` for the scanner's existing public repository allowlist and its
exact tag-ref, annotated-tag and matching-tag paths can carry Authorization.
The existing `mymindstorm/setup-emsdk` identity transferred to
`emscripten-core/setup-emsdk`; its reviewed immutable public repository ID
`203863565` selects the same three paths under `/repositories/203863565/git/`.
This is a builder-owned identity mapping, never a response-derived redirect
exception, and preserves the historical OSV query identity.
Ports, query/fragment/userinfo, escaped paths and other API paths are rejected.
Authenticated metadata requests reject every redirect, including same-host
redirects. OSV queries and raw public vcpkg baseline downloads remain anonymous.

HTTP 401/403/429, malformed data, unresolved versions and vulnerability findings
still fail admission. There is no anonymous retry fallback or quota waiver;
existing bounded transient retries and encrypted numeric diagnostics remain.
The public synthetic workflow tests actual read-token capability against fixed
public upstream identities on both native platforms, without source input or
private credentials. Local diagnostic callers may explicitly scope their
existing operator token via `github_metadata_credentials` or the `github_token`
argument to `verify`; leaving it unset performs anonymous diagnostics only.

The independently configured policy JSON in builder is stored as opaque Base64
under `PROJECT_CI_SOURCE_POLICY_B64`, passed as `CI_SOURCE_POLICY_B64` and
decoded only inside trusted prepare. This prevents Actions' structured-secret masking from
classifying short schema values such as `2` as secrets in the public matrix.
Masking remains enabled; no private policy data is exposed through job outputs.
The policy must
retain its repository, repository ID, authorizer branch and legacy schema-1 CI
approval boundaries, and explicitly add:

```json
{"operator_origin":"local-operator","operator_id":5323024,"request_schemas":[2]}
```

These fields extend the existing policy; this fragment is not a replacement
policy. The client receives a protected local copy for preflight. Builder checks
its own policy, the signed operator identity, workflow actor ID, run actor and
triggering actor. A PR must be open, same-repository on both sides, and match the
exact current head/base; its base branch must match the policy's authorizer
branch. A non-PR must name exact current source main as both
head/base. Schema 2 queries no source Actions or PR review API. The authenticated
local operator signature authorizes CI and all other qualification profiles,
including sensitive changes, without external manual or independent PR approval.
It does not authorize merging or publishing a release. Legacy schema-1 ordinary
CI retains its existing current-head independent review gate. Cryptographic,
source identity, dependency and complete exact-SHA qualification checks remain
mandatory.
The optional `request_schemas` field is a nonempty, unique list drawn from
`[1, 2]`. Setting `[2]` denies legacy source Actions origins before any admission
API call, both in prepare and local policy preflight. Policies omitting the field
retain legacy admission behavior. Candidate requests cannot override this policy.

### Owner-approved performance baseline exceptions

Published stable release tags remain the default baseline. Only schema-2
`performance` and `release` requests may instead name
`--baseline-tag owner-approved-<40-lowercase-hex-commit-SHA>`. This is an explicit
signed-request selector, not a Git tag, a published release or permission by
itself. No release tag is created to admit an unqualified candidate.

Before use, the owner must approve the exact candidate SHA, baseline SHA and
reason in private source PR/release review notes. Provision the same bounded
`baseline_exceptions` list in the protected local policy and independently in
builder's `PROJECT_CI_SOURCE_POLICY_B64`. For example, using synthetic revisions:

```json
{
  "baseline_exceptions": [{
    "candidate_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "baseline_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "suites": ["performance", "release"],
    "approved_by": 5323024,
    "reason": "Owner approved resetting this exact candidate's baseline"
  }]
}
```

The field extends the existing policy; never replace its source identity,
operator, schema or legacy admission fields. At most eight exact, unique
candidate/baseline pairs are accepted. There are no wildcard SHAs or suites.
`approved_by` must equal the configured operator ID; the nonempty reason is
bounded to 1024 characters without control characters. Unknown fields, malformed
or duplicate approvals fail closed. The candidate request cannot supply or
change this list. A local preflight policy cannot authorize prepare when the
independently configured builder policy lacks the exact approval.

Prepare still checks the operator signature and actor, source repository ID,
current main or exact PR head/base, and immutable builder revision. It resolves
the approved baseline commit independently through the authorized source
repository's Git API and verifies that exact commit again in the authenticated
bundle. An approved pair may use the candidate as baseline, but does not waive
any recipe, dependency, encryption, complete-lane or exact-SHA evidence check.
Both trees are still built and measured on the same allocation with unchanged
sampling, variance and regression thresholds (except the separate explicit
release timing approval below). Historical failed comparisons
stay failed; the fresh request is new evidence, not a rerun or reclassification.
Remove the narrowly scoped policy exception after its approved use.

### Owner-approved release timing regressions

An owner may explicitly direct publication of a named release despite confirmed
performance regressions. This is separate from baseline selection: it changes
neither the baseline nor any sampling, workload, variance or uncertainty rule.
Provision a bounded `release_regression_approvals` list in the protected operator
policy and independently in builder's `PROJECT_CI_SOURCE_POLICY_B64`:

```json
{
  "release_regression_approvals": [{
    "candidate_sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "baseline_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "baseline_tag": "v1.1.0",
    "release_tag": "v1.2.0",
    "approved_by": 5323024,
    "reason": "Owner explicitly directs this release despite measured timing regressions"
  }]
}
```

The owner instruction must name the release. Record the exact candidate SHA,
affected comparisons, measured deltas and reason in private release review notes.
The operator must publish only the approved release tag at that qualified SHA.
The candidate, baseline SHA and selector are exact; no wildcard or implicit latest
is supported. At most eight unique candidate/baseline/selector entries are
accepted. Approver and reason constraints match baseline exceptions. Unknown,
malformed or duplicate entries fail closed. An absent or unmatched approval grants
no exception. This approval applies only to schema-2 `release`, not `ci` or
standalone `performance`; the signed request schema is unchanged.

The optional field `allow_timing_inconclusive` defaults to `false`. It accepts
only a JSON boolean, never strings or numeric truthy values. Setting it to `true`
requires a separate explicit owner instruction accepting CV/budget-interval timing
uncertainty for the named release, recorded with the candidate, affected
comparisons, measured dispersion and reason. A regression-only owner instruction
does not grant this permission. Provision the flag independently in builder's
protected policy; neither the request nor local policy alone can enable it.

When the owner approves **only** inconclusive timing, set both
`"allow_timing_regression": false` and `"allow_timing_inconclusive": true` in
the exact release entry. A confirmed regression, including a report that also
contains inconclusive rows, remains a failure. The optional
`allow_timing_regression` is a strict JSON boolean; omitting it preserves the
historical regression-approval behavior and is not an uncertainty-only approval.
Use a reviewed Builder revision that implements both flags before provisioning
such an entry.

After normal signature, actor, source, baseline, dependency and recipe admission,
prepare distributes the selected approval inside the existing encrypted input,
bound to request ID, repository, builder SHA, digest, run and attempt. Native
commands receive no policy secret or approval environment variable. The trusted
runner accepts only an exact reviewed timing-comparator command's exit code 1
(regression) when regression approval is present, or exit code 2 (uncertainty)
with the separately approved flag.
A fresh bounded schema-3 report must retain ten raw pairs, at least five retained
pairs, finite nonnegative CVs and finite timing samples, with no inventory gaps.
Without the flag, acceptable CVs and conclusive passed/regressed rows remain
mandatory. With it, only `excessive_cv` and `budget_interval_overlap` findings may
be accepted; insufficient retained pairs and unknown findings still fail. The exit
code must match the report's original overall status. It never waives
allocation/leak/layout contracts, missing or
malformed reports, comparator errors, timeouts, build/test/control failures or
other commands. All fourteen comparisons and all forty release lanes remain
required; a waived comparator cannot clear a prior or subsequent failure.

Original reports and statistical decisions remain unchanged. A separate private
`release-regression-audit` record preserves the approval, request/run context,
report SHA-256, original exit code, measured regressions and uncertainty in encrypted
diagnostics. Public output contains no source identity or measurement. The normal
successful complete exact-SHA aggregate and local evidence verifier remain the
publication gate. Historical failed runs remain failed. Deploy the reviewed new
builder revision and matching policy before dispatching a fresh request, and
remove the scoped approval after use.

The reviewed performance recipe attempts each of its fourteen comparators in an
independent `always()` step. A nonzero submission or timer comparison cannot
suppress subsequent reports, and variant comparator control validation is a
separate step. Failure is retained in the overall lane result; no budget, metric,
workload, repetition count or lane is waived by comparison completeness. Its byte contract requires a newly
reviewed builder pin; changing a source recipe cannot authorize its own admission.

For the explicitly approved same-source A/A case only, native execution first
requires all six independently built benchmark products to be regular,
nonlinked, bounded files with stable fingerprints and identical SHA-256 values
between builds. Any mismatch fails qualification; it cannot fall back to a
different baseline. The exact reviewed paired-measurement command then binds
both roles to the verified candidate products, giving both roles the same
physical executable paths and file identities. This is an identical-artifact
calibration, not evidence of improvement over a previous release. Both builds,
their lifecycle controls and all twenty alternating executions per test remain.

An exclusive owner-private `owner-self-baseline.json` records the authenticated
request/source/baseline/builder identities, both build-product fingerprints and
hashes, and the original/executed command hashes. Existing encrypted diagnostics
carry this record; native per-launch bindings still authenticate the actual
physical executable and raw output. No source file, binary or sample is rewritten
or copied. Cross-revision/default-baseline commands remain byte-for-byte
unchanged. Sampling, raw data, comparisons, thresholds, complete lane inventory
and exact-SHA publication evidence remain mandatory, including calibration
failures or inconclusive results.

The source-read token in builder reads only source identity, PR identity (and
legacy schema-1 review policy), published stable baseline metadata or an exactly
approved baseline commit. The builder read token fetches the public
input Git objects. Native build commands retain their credential-free contract.
The local authenticated GitHub CLI account needs source metadata/content read,
source commit-status write, and builder contents/actions read/write permission.
Its token is captured in memory and never printed, saved or passed to build/test
commands. Existing cryptographic roles and SDK backups are unchanged.

### Bounded ciphertext HTTP transport

GitHub JSON responses are assembled through bounded reads to EOF, rather than
assuming a single sized read returns the complete body. The existing response
byte limit still applies, a declared Content-Length must be valid and match the
complete body, and the read loop has a 180-second deadline in addition to the
90-second socket timeout.

The ciphertext itself is read in raw 4 MiB-or-smaller `Range` GETs from the
canonical Git Blob API, with identity encoding, exact `206`/range/length checks
and no redirects. Only the already public ciphertext ranges use unauthenticated
GETs; ref, commit and tree lookups remain authenticated. The authenticated raw
GET can ignore `Range` and return the whole object, so it is not used. The
90 MiB object cap requires at most 23 GETs for a successful pass without retries.
A short read or a transient failure repeats only the current range, with at
most four attempts per range, bounded backoff and a 600-second download budget.
A protocol mismatch, changed ref, or exhausted retry budget
fails closed. No CDN, cached-response, or digest-verification fallback is used.
Completed ranges are retained only within the current operation. The isolated
commit/tree/blob, ciphertext size, Git SHA-1, signed SHA-256 and before/after
input-ref checks remain mandatory before the output path is created.

The reviewed release CI recipe digest now includes the JSON development
dependency and the maintained Windows tool-installer calls. The other four
profile digests and complete 40-lane release inventory are unchanged. Deploy
the newly reviewed immutable revision and matching repository SHA/ref selectors
before signing new requests. No source, operator, baseline or cryptographic
policy exception is needed for this byte-contract update.

## Noninteractive execution and Windows compiler diagnostics

The shared public synthetic Windows host probe validates actual fingerprint
collection against native OS/Python/LLVM sources and tests historical checkpoint
admission separately. A mutable `windows-2022` host need not equal a historical
CEF producer: an unsupported fingerprint or migration image must be rejected by
the unchanged admission policy. Probe failure remains a test failure. Neither a
successful probe nor generic project-CI tests qualify a new CEF host, restore a
checkpoint or prove private codec identity. Actual SDK/checkpoint restoration
still requires its exact reviewed image/fingerprint policy and independent
producer/codec evidence; the legacy same-image rule is not expanded by this test.

Approved source commands always receive null stdin. Output remains in private
files. Wait errors and interruption trigger retirement while preserving the
original exception, even when cleanup or cleanup logging fails. A bounded timeout
observer may collect private diagnostics before retirement; observer failure
cannot bypass the retirement attempt or expose its exception text.

On Windows, both project CI and SDK supervision own each command through a
non-inherited kill-on-close Job Object. An absolute trusted launcher runs under
the official Python runtime with `-I -S` and blocks on a private one-byte handoff.
The supervisor assigns the launcher to the job before sending that byte; only
then may the launcher execute the approved command, with null stdin. The handoff
contains no environment, keys or credentials. No breakaway permission is granted.
Nested-job support requires Windows 8 or newer, including the hosted Windows
runners. Failed assignment fails closed; it never launches source unowned.

Job ownership survives root/launcher exit and timeout observers. Retirement
terminates the job, bounds observation of its active-process count, closes the
job handle, and reaps the parent. Normal Windows command completion also retires
remaining background nodes. An external unowned `Popen` compatibility path still
uses `taskkill`; its failures are reported and parent reaping is always attempted
with a bounded wait. This PID-based path does not guarantee descendants after
parent exit. Admitted
commands use the owned-job path. Real nested-job, parent-exit and SDK-consumer
behavior requires native Windows qualification; synthetic mocks are insufficient.

Every Windows `qualify` lane has a mandatory pre-materialization native ownership
gate. It uses only the standard library and the reviewed public
`NativeWindowsOwnershipTests`, under an allowlisted credential-free environment.
Exactly the two required tests must run and succeed: cancellation before first
wait (including source stdin EOF), and grandchild retirement after parent exit.
Skips, expected failures, missing tests and other failures block materialization
and qualification. No extra job is introduced; the required 40-lane inventory
and existing lane names remain unchanged. The added ARM64 Linux lane brings
the complete release inventory to 40; normal CI contains 29 native lanes plus
three async lanes.

The gate's unittest output and summary stay under
`runner.temp/project-ci-native-contract/`, separate from source staging so failed
preflight does not create or decrypt a source checkout. Existing always-run
encrypted diagnostics collect this directory, and existing cleanup removes it.
Public output is limited to fixed gate status. The gate has a three-minute step
deadline and cannot silently substitute mocked results for native execution.

Before recognized PowerShell Visual Studio configuration steps, the admitted
runner performs one public synthetic C++ compiler-identification smoke check per
generator/architecture. Generator and architecture come from the admitted command
and bounded local preset inheritance; the unqualified default is selected only
for `windows-2022`. MinGW, Ninja and non-Windows commands retain their own paths.
Preset includes, external architectures and toolset overrides require explicit
probe support before use; they are not silently replaced by another toolchain.

The primary smoke check has a 90-second cap. On failure, controls compare
`WINDIR`, explicitly allowlisted Windows host inputs, and direct CMake execution;
successful host-input controls permit bounded single-variable comparisons.
All use null stdin. Controls have 45-second caps, single-variable checks 10 seconds,
and the complete probe shares a 300-second budget within the existing lane
deadline, reserving 130 seconds for snapshot and worst-case process-tree retirement
(30 seconds for each native killer and each child wait). Controls may be omitted
or shortened when this reserve would otherwise be consumed. A failed
primary check always fails the lane, even if a control succeeds. Controls never
modify the original recipe environment, feature options, recipe bytes or pins.

The private `project-ci/windows-compiler-<step>/` directory retains a summary,
configure logs, installed-CMake compiler-module tracing without expression
expansion, and timeout process names/PIDs/parent PIDs. No environment dump,
process command line or owner is queried. Existing authenticated encrypted-log
collection carries these files; no plaintext artifact or public report is added.
This is diagnostic hardening, not proof that a historical Windows hang is fixed.
Native exact-SHA qualification and all 40 release lanes remain mandatory.

## Private prepare-failure diagnostics

Prepare failures retain a bounded owner-private record before the fixed public
stage-failure marker. It contains exception type, an exact allowlisted reason,
and at most 16 sanitized module/function/line entries from a bounded stack walk.
An HTTP error may add only an integer status from 400 through 599. No arbitrary
exception string, chained exception, local, source line, path, URL, header, body,
request, environment or key bytes are recorded. Unknown/invalid strings use fixed
placeholders. These code identifiers are metadata, not DLP/content inspection.

Fresh exclusive staging uses POSIX directory/file modes `0700`/`0600`; Windows
inherits the trusted runner temporary directory's ACLs. Links, overwrites,
hardlinked records and broadened POSIX permissions are rejected. Recording errors
cannot replace admission failure or expose diagnostic exceptions publicly.

The same reviewed Tink encrypted-log context and public log recipient encrypt
prepare diagnostics in always-run steps; only `.enc` is uploaded before always-run
plaintext cleanup. A fixed `no-prepare-error-record` header covers absent records
(including pre-prepare installer failure) without asserting successful admission.
If the reviewed crypto runtime itself is unavailable, encryption/upload fail
closed: no plaintext or alternate cipher is published. Failure still blocks all
qualification lanes; source/input uploads retain their implicit success guard.
Diagnostics do not authorize replay: retry needs a fresh signed request/nonce and
any implementation change needs a newly reviewed immutable builder revision.

## Source-backed coverage report names
Report collection keeps the credential-like filename guard. A narrow exception
admits direct-child `coverage.<C/C++ basename>.<gcovr MD5>.html` pages only when
bounded gcovr format `0.6` metadata maps the exact name to an existing, nonlinked
C/C++ source inside the materialized source tree. Missing, malformed or unsupported
metadata grants no exception; raw credential-like files, key-source extensions,
unmapped/wrong-hash HTML, nested pages, links and escaping paths remain rejected.
Metadata is capped at 64 MiB and 20,000 records; archive bounds are unchanged.

The approved recipe output and materialized source are trusted inputs. This is
filename classification for private source-coverage reports, not HTML body/DLP
inspection. The MD5 is only gcovr's existing filename identifier, explicitly not a
security digest. SHA-256 archive manifests, source/lane binding, recipient roles,
authenticated context and ciphertext-only publication remain unchanged.

## Source-backed coverage report names

Report collection keeps the credential-like filename guard. A narrow exception
admits direct-child `coverage.<C/C++ basename>.<gcovr MD5>.html` pages only when
bounded gcovr format `0.6` metadata maps the exact name to an existing, nonlinked
C/C++ source inside the materialized source tree. Missing, malformed or unsupported
metadata grants no exception; raw credential-like files, key-source extensions,
unmapped/wrong-hash HTML, nested pages, links and escaping paths remain rejected.
Metadata is capped at 64 MiB and 20,000 records; archive bounds are unchanged.

The approved recipe output and materialized source are trusted inputs. This is
filename classification for private source-coverage reports, not HTML body/DLP
inspection. The MD5 is only gcovr's existing filename identifier, explicitly not a
security digest. SHA-256 archive manifests, source/lane binding, recipient roles,
authenticated context and ciphertext-only publication remain unchanged.

## Signed transport

The strict schema-2 field set is:

```text
schema request_id source source_id source_sha base_sha builder_sha suite pr
created expires origin operator_id baseline_tag baseline_sha
input_commit input_blob input_ref source_cipher_digest
```

There are no source run, attempt, event or artifact placeholders. The exact
reviewed builder SHA must resolve from an operator-supplied immutable builder
tag; both package/dispatch and final verification revalidate that ref.
The previous-release baseline must be published, non-draft and stable; its
peeled commit SHA is independently revalidated by builder. Release/performance
cannot compare the candidate against itself.

Private staging holds a full Git bundle fetched into a fresh bare repository,
with system/global config, hooks and credential helpers disabled. There is no
checkout or attribute-filter execution locally. Inert recipe YAML supplies the
expected lane inventory. Plaintext bundles and Git objects are removed on
successful packaging; failed staging remains private for operator cleanup.

### Builder-owned release recipe contract

The reviewed builder code pins SHA-256 of the exact recipe bytes for all five
release profiles: `ci`, `wasm-async`, `nightly-stress`, `performance`, and
`vcpkg-port`. Local packaging and builder `recipes()` share the same admission
helper: all five must be present and match the builder-owned pins before any
YAML parsing or lane expansion. Every native job also rechecks this contract.
The 40-lane count remains a secondary consistency check; it cannot authorize
replacement commands, omitted profiles or altered runner platforms.

The reviewed native Windows recipe additionally configures a dependency-light
exit-contract project before the full platform build. Separate matrix-selected
MSVC and LLVM-MinGW steps use literal generator identities, preserving trusted
compiler-probe selection. Three mandatory process-exit/reentrant-handler cases
run through CTest ten times with explicit deadlines and fail-on-missing/skip
behavior. This is an additional fail-fast check within the existing lanes, not a
replacement for the complete native tests; all forty release lanes remain.

Pins are neither candidate-provided nor policy/environment/CLI overrides. Any
recipe-byte change, including comments or line endings, requires review and a
new builder revision containing updated pins. The public contract contains only
generic profile names and digests, not private recipe content or package names.
It authenticates recipe bytes, not all source code or scripts invoked by those
recipes; normal exact-source admission and complete hosted qualification remain
necessary. Non-release profiles retain policy-authorized recipe flexibility. Standalone
`ci` and `performance` requests qualify tests and paired measurements without
authorizing release publication; complete release qualification remains distinct.

The reviewed performance recipe additionally runs the common-value adapter
benchmarks alongside the existing previous-release regression workload. Its
expanded raw reports remain within the unchanged 20,000-file / 2-GiB encrypted
report limits; path, recipient, manifest and authenticated-context checks remain
mandatory.

All profiles use bounded matrix parsing: validated dictionaries/lists/scalars,
at most 16 dimensions or include-row fields, at most 100 values/include rows,
and Cartesian cardinality checked against the remaining lane budget before
calling `itertools.product`. The cumulative budget is 100 across jobs and
profiles; recipe input is at most 1 MiB per profile. Both local packaging and
prepare use these same bounds.

Existing official Tink HPKE plus Streaming AEAD encrypts the bundle. Only
`sources.enc` is sent to the fixed builder Git Data API. It is at most 90 MiB,
below the 100 MB API limit. A parentless commit has a root tree containing
exactly one `100644` blob named `sources.enc`. Its message is generic, and the
ref is `refs/tags/project-ci-input-UUID`. No source repository name, source
revision, baseline metadata or plaintext archive enters public Git.

The signed payload binds the exact commit, blob, opaque ref and ciphertext
SHA-256 digest. Prepare checks both ref snapshots, commit identity/no parents,
tree identity/no truncation/single entry, blob mode/type/SHA and size, exact raw
range responses, recomputed Git blob SHA and SHA-256 digest before publishing
staging output.
The public file-envelope context contains only schema, distinct operator purpose,
opaque request UUID, public builder ID and reviewed builder SHA. The signed
metadata is HPKE sealed with a distinct schema-2 request context. The workflow
receives `request_schema=2`; it never tries another schema after a failed decrypt.

Replay detection requires exactly one request-digest run, this current run, and
attempt 1. Dispatch failure or an Actions rerun requires a fresh package/request;
there is no context override. Prepare re-encrypts sources and the signed request
for this builder run/attempt before distributing to native jobs as usual.

## CLI stages (paths only for keys)

Use the existing hash-pinned project-CI Python environment, authenticated `gh`,
an owner-only staging parent, and regular owner-only policy/private signing files
outside Git (normally `0600`). Public input and signing key files may be `0644`:
they must be owned by the operator, regular, non-symlink, bounded, and not writable
by group/others. `--work` must be a new directory at package time. The example is deliberately
not executable until the operator supplies the exact reviewed revisions/paths:

```sh
/tmp/opencode/project-review-venv/bin/python -m secure_release.project_ci_operator package \
  --work /private/staging/project-ci-fresh-request \
  --policy /private/config/source-policy.json \
  --pr 151 --suite release --baseline-tag v0.4.0 \
  --source-sha EXACT_40_HEX_SOURCE_HEAD --base-sha EXACT_40_HEX_PR_BASE \
  --builder-sha EXACT_40_HEX_REVIEWED_BUILDER_SHA \
  --builder-ref refs/tags/IMMUTABLE_REVIEWED_BUILDER_TAG \
  --signing-private /private/keys/request-signing-private.json \
  --input-public /private/keys/builder-input-public.json

/tmp/opencode/project-review-venv/bin/python -m secure_release.project_ci_operator dispatch \
  --work /private/staging/project-ci-fresh-request \
  --signing-public /private/keys/request-signing-public.json

/tmp/opencode/project-review-venv/bin/python -m secure_release.project_ci_operator wait \
  --work /private/staging/project-ci-fresh-request \
  --signing-public /private/keys/request-signing-public.json
```

Package publishes encrypted input transport but does not dispatch. Dispatch
uses the sealed request in owner-only `state.json`, and refuses an existing
matching run or local dispatch marker. The lane inventory, payload, request
digest and builder ref have an additional local Ed25519 signature; dispatch/wait
verify it against the separately supplied signing public key.

Wait verifies exact builder repository/workflow/SHA/request digest, actor,
attempt 1, completed successful run, exact expected native job inventory and
successful `prepare` plus `Encrypted qualification required` aggregate. Release
requires all 40 native lanes. It rechecks input provenance, immutable builder
ref and the current run attempt before writing source status
`Builder release Required` (or `Builder ci Required` for CI). Missing, skipped,
cancelled or failed qualification cannot produce a success status. Only this
local tool holds status-write credentials; builder jobs do not mirror status.

Output is bounded stage outcome, request digest and verified builder run URL.
Detailed qualification evidence is saved locally in owner-only
`qualification.json`. No automatic input-tag deletion occurs before or after
qualification; retention/removal is an operator responsibility. Six-hour signed
request expiry is enforced throughout; expired work needs a fresh request.

Dependency metadata remains mandatory. The anonymous public metadata client
retries timeouts, connection resets and HTTP 502/503/504 at most twice per
request. Missing, denied, malformed or oversized responses still fail prepare.
The encrypted prepare diagnostic records only the endpoint class, failure
class and a bounded HTTP status; it does not record URLs, headers or bodies.

## Validation and handoff

```sh
/tmp/opencode/project-review-venv/bin/python -m unittest \
  tests.test_project_ci_contract tests.test_project_ci_operator tests.test_project_ci \
  tests.test_project_dependency_review -v
git diff --check
```

The reviewed builder revision containing this implementation, its immutable ref,
enabled builder qualification configuration and extended source policy must be
established by the owning operator before a real dispatch. This client never
enables source Actions, provisions secrets, creates a source release tag or
publishes release artifacts. Full hosted synthetic qualification and final
exact-source release evidence remain required.
