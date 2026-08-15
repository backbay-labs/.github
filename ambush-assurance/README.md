# Ambush external assurance policy

This package is the trust root for the fail-closed semantic ID ratchet in
`backbay-labs/ambush` (repository ID `1205258890`). It must remain outside the
Ambush repository and must be protected by separate ownership and review.

## What it proves

The verifier reads the approved base commit and proposed head commit through
Git object plumbing. It requires the mapping, negative registry, omission
registry, and local universe to agree on their stable IDs. The candidate must
retain every base-owned invariant and omission ID unless this repository
contains an unexpired transition bound to the exact repository, base commit,
head commit, and external-policy digest. The PR number is retained
only as audit metadata; it is not authorization.

The external policy also anchors the current Phase 285 floor of 59 invariant
IDs and 5 omission IDs. Additive IDs are monotonic and may pass ordinary Ambush
review. Function names, line numbers, production function bodies, and test
binary hashes are deliberately not part of the semantic floor. The two scripts
that implement MAPPING-05/FALSIFY-04 and the exact CI workflow that executes
them are different: their SHA-256 digests are externally pinned execution
authority and change only through separate review here.

Candidate changes to any of these files cannot authorize a removal:

- `tools/check-mapping.sh`
- `tools/check-negative-registry.sh`
- `.github/workflows/**`
- `docs/assurance/MAPPING.md`
- `docs/assurance/universe.toml`
- `docs/assurance/negative-registry.toml`
- `docs/assurance/omissions.toml`

The four semantic artifacts must remain internally consistent, but their
agreement is evidence, not authority. Authority comes from the approved base
and this external repository.

## Candidate bytes are never executed

Two host adapters use the same verifier. The required-workflow adapter uses
`pull_request`, a read-only `GITHUB_TOKEN`, no secrets, no cache, and a
GitHub-generated PR merge ref. Its verifier invokes only the trusted system
`git` executable with fixed object-reading subcommands. The GitHub App adapter
reads the exact current PR base and head commits through the Git database REST
API. It binds commit to tree SHA, rejects a truncated recursive tree, binds each
blob response to its requested SHA and declared byte length, and parses those
bytes in memory.

Neither adapter runs Cargo, tests, hooks, filters, local Actions, shell scripts,
Python modules, build scripts, or commands found in either Ambush tree.

Symlinks and submodule/gitlink entries are rejected anywhere under protected
paths. A repository-local workflow containing the reserved check context
`ambush-external-assurance` is also rejected. That lexical reservation is a
backstop. A required-workflow rule pinned to this repository can anchor the
static proof, but it does not prove that Ambush's two actual gate scripts ran.
The corrected end-to-end provenance boundary is the required status check
pinned to the dedicated GitHub App ID and promoted only from exact Actions run
evidence. A same-name check from GitHub Actions App `15368` cannot satisfy that
App-pinned rule.

## GitHub App service

`service.py` is the supported GitHub Free fallback when a repository-level
`workflows` rule is unavailable. It is standard-library-only, including its
PEM/DER parser and RS256 GitHub App JWT signer. It:

- verifies `X-Hub-Signature-256` with a constant-time HMAC comparison;
- accepts only `pull_request` `opened`, `reopened`, and `synchronize` deliveries
  for repository ID `1205258890` targeting `main`;
- treats PR deliveries as read-only validation: they never create, patch,
  complete, fail, or demote the required context;
- refetches the PR and requires its current base/head/test-merge SHAs to equal
  immutable GitHub objects before logging validation;
- requires the candidate's CI workflow, mapping script, and negative-registry
  script to match externally reviewed SHA-256 digests;
- requires two distinct unconditional workflow jobs, one for each gate, and
  requires each job to have exactly credential-free commit-pinned checkout then
  its gate on a fresh `ubuntu-24.04` runner;
- pins each gate's executable-mode `100755` script, exact run scalar, and exact
  absolute `env -i` Bash shell; rejects job/step `if`, `continue-on-error`,
  runtime-name overrides, extra/preparatory steps, and duplicate workflow
  surfaces for either command;
- re-queries every signed `workflow_run:completed` by exact run ID and binds the
  payload and API response to the same `run_attempt`, pinned path,
  `pull_request` event, repository, conclusion, and synthetic test-merge SHA;
- derives the authoritative base/head pair from the test merge's two ordered
  parents, then requires the merge's protected workflow/script blobs to equal
  the exact PR-head artifacts;
- resolves at least one matching live open PR by the queried run's head
  repository owner/ID and branch. This works when a fork run's real payload has
  `pull_requests: []`;
- queries every page of the exact attempt-specific jobs endpoint and requires
  exactly one successful, non-skipped mapping job and one successful,
  non-skipped negative-registry job, with every returned job bound to that
  attempt;
- reruns the full static proof before any check write. Only a fully verified
  success creates `ambush-external-assurance` as `completed/success` on the PR
  head; failure, cancellation, invalid evidence, truncation, and API errors
  create no required check;
- fully paginates check runs, selects only the exact name/external-ID/App-ID
  tuple, ignores same-name Actions checks, and converges concurrent App-owned
  duplicates to the same success state;
- exposes unauthenticated `GET /healthz` without reading candidate data.

The service is stateless and remote-monotone. Event order, delivery IDs,
restarts, and same-head PR redeliveries cannot demote a success because PR and
invalid workflow events never write. Concurrent successful deliveries may
create duplicate checks, but every such check is an identical success and a
valid redelivery converges all exact App-owned duplicates.

The branch rule pins the required context to this App's numeric ID, so a forged
same-name Actions check is irrelevant. `Dockerfile` pins the multi-architecture
Python image index digest, runs as UID/GID 65534, and installs no packages.
`railway.toml` declares the health check and restart policy.

Runtime variables are `GITHUB_APP_ID`, `GITHUB_WEBHOOK_SECRET`, and
`GITHUB_APP_PRIVATE_KEY`; Railway supplies `PORT`. The private key may contain
literal newlines or escaped `\n`. `GITHUB_API_URL` exists only for GitHub
Enterprise/fake-server testing and defaults to `https://api.github.com`. The
service rejects non-HTTPS API URLs; HTTP is available only with the explicit
`ASSURANCE_ALLOW_INSECURE_LOOPBACK_TESTS=1` test switch and a literal loopback
host.

## Current activation blocker

The Phase 285 reference workflow hash and both script hashes are recorded in
`policy.toml`, but the current Ambush workflow is not activatable under the
corrected MAPPING-05/FALSIFY-04 contract. Both scripts still run inside
`panic-contract`; the negative step has `if: ${{ !cancelled() }}`. There is no
dedicated negative-registry job. The external policy deliberately requires
distinct `mapping-contract` and `negative-registry-contract` jobs, so it fails
closed until an Ambush PR creates that topology and a separately reviewed
`.github` PR updates `workflow_sha256` to the exact final workflow bytes.

## Reviewed non-monotonic transition

Renames, deletions, and invariant/omission reclassification require a policy PR
here before the Ambush PR can pass. Add one exact record to `transitions.toml`:

```toml
[[transition]]
id = "ambush-pr-123-rename-runtime-guard"
repository_id = 1205258890
pull_request = 123
base_commit = "0123456789abcdef0123456789abcdef01234567"
head_commit = "89abcdef0123456789abcdef0123456789abcdef"
policy_digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
expires_at = "2026-09-01T00:00:00Z"
reason = "Rename the stable ID after splitting one decision into two guards."
review = "https://github.com/backbay-labs/.github/pull/45"
remove_invariants = ["RUNTIME-OLD-GUARD"]
add_invariants = ["RUNTIME-NEW-GUARD"]
remove_omissions = []
add_omissions = []
```

The actual removal sets must exactly equal the record, and every declared
replacement must exist in the candidate. The record cannot be reused for
another base, head, or policy digest; the PR number is audit prose only. The
`policy_digest` is the SHA-256 of the exact trusted `policy.toml` bytes. After
the Ambush PR merges, update the external
minimum if the change intentionally replaces a floor ID, then delete the
transition. Until that follow-up lands, unrelated Ambush PRs fail closed because
their approved base is below the old external floor.

## Local review

Run the standard-library-only adversarial suite:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover \
  -s ambush-assurance/tests -v
```

The suite constructs temporary Git repositories and covers:

- a monotonic invariant addition;
- a coherent candidate rewrite of checker, map, registry, and universe;
- a same-name Actions check spoof;
- deletion/rename with and without a reviewed transition;
- transition replay against another base;
- symlink and submodule substitution on protected paths;
- executable candidate bytes that must never run;
- the 59-invariant/5-omission external reference and workflow safety contract.

It also runs a fake GitHub HTTP service and covers invalid signatures,
repository/event/action/base/head binding, stale deliveries, sequential
idempotence, PR-event read-only behavior, an Actions App same-name check, wrong
workflow/head/run-event rejection, exact-attempt two-job success, missing/
duplicate/skipped/mixed-attempt job rejection, workflow failure/cancel with no
write, workflow-before-PR delivery, real fork payloads with an empty PR array,
synthetic-merge parent/blob binding, check/job pagination beyond 100,
synchronized duplicate creation, and truncated-tree fail-closed behavior. Crypto
tests generate both PKCS#1 and PKCS#8 RSA keys, verify emitted JWT signatures
with system OpenSSL, and reject malformed DER, wrong algorithms, and small keys.

See `RULESETS.md` for the current Free-plan capability probe and the active
repository ruleset payload.
