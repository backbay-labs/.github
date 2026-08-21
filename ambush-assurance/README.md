# Ambush external assurance policy

This package is the trust root for the fail-closed semantic ID ratchet in
`backbay-labs/ambush` (repository ID `1205258890`). It must remain outside the
Ambush repository and must be protected by separate ownership and review.

## What it proves

The verifier reads the approved base commit and proposed head commit through
bounded Git object plumbing. It requires the mapping, negative registry, omission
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
them are different: their bytes are externally pinned execution authority and
change only through separate review here. `canonical/ci.yml` is the trusted
whole-workflow byte fixture; `workflow_sha256` is derived metadata, not an
independent authorization mechanism.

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
`pull_request`, a read-only `GITHUB_TOKEN`, no secrets, and no cache. Its
verifier invokes only the trusted system `git` executable with fixed
object-reading subcommands, an absolute timeout, and an aggregate output cap.
The GitHub App adapter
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
- subscribes only to `workflow_run`; redundant `pull_request` deliveries are
  not accepted because they cannot issue the proof and would spend installation
  API quota without changing enforcement;
- validates the RSA key and signs a JWT during startup, then uses the hardened
  API client to require `GET /app` to return the configured App ID and
  `GET /repos/backbay-labs/ambush/installation` to return that App's exact,
  unsuspended repository installation before reporting ready. The installation
  ID is pinned from this authenticated lookup, never trusted on first use from
  a signed delivery;
- disables environment proxies, rejects redirects, pins the final response
  origin, bounds response bodies, and permits plaintext API traffic only to an
  explicitly enabled literal loopback test host;
- resolves the live PR from the exact workflow run and requires its current
  base/head/test-merge SHAs to equal immutable GitHub objects;
- requires the candidate's entire CI workflow to equal the separately reviewed
  canonical bytes and both executable-mode `100755` scripts to match their
  external SHA-256 pins. A policy-hash edit alone cannot approve altered YAML;
- re-queries every signed `workflow_run:completed` by exact run ID and binds the
  payload and API response to the same `run_attempt`, pinned path,
  `pull_request` event, repository, conclusion, and PR-head SHA;
- resolves the current test merge from the matching live PR, requires its two
  ordered parents to be the exact base then head, and requires the merge's
  protected workflow/script blobs to equal the exact PR-head artifacts;
- resolves at least one matching live open PR by the queried run's head
  repository owner/ID and branch. This works when a fork run's real payload has
  `pull_requests: []`;
- queries every page of the exact attempt-specific jobs endpoint and requires
  exactly one successful, non-skipped mapping job and one successful,
  non-skipped negative-registry job, with every returned job bound to that
  attempt. Their runtime names must be `mapping-contract (<merge SHA>)` and
  `negative-registry-contract (<merge SHA>)`, produced by job-level
  `name: ... (${{ github.sha }})` expressions in the canonical workflow;
- reruns the full static proof before any check write. Only a fully verified
  success creates the generation-specific
  `ambush-external-assurance / g-<digest>` as `completed/success` on the PR
  head; failure, cancellation, invalid evidence, budget exhaustion, truncation,
  and API errors create no required check;
- fully paginates check runs, selects only the exact name/external-ID/App-ID
  tuple, ignores same-name Actions checks, and converges concurrent App-owned
  duplicates to the same success state;
- admits at most 16 connection workers with one-second header, two-second body,
  and two-second write deadlines. At saturation it evicts the oldest incomplete
  request before admitting a newer connection, so replenished slow headers
  cannot monopolize every slot;
- verifies HMAC and JSON shape in the bounded I/O worker, then enqueues at most
  16 accepted deliveries for exactly two expensive verifier workers. A `202`
  means bounded in-process queue acceptance, not successful assurance;
- deduplicates the exact run-ID/attempt while pending and permits at most two
  queued-or-active items per signed head-repository ID. One noisy fork therefore
  cannot fill the global queue; an unrelated head progresses when either bounded
  verifier finishes its current item;
- shares one deadline/API-call/response-byte/tree-entry/blob/decoded-byte work
  budget across each verification. The API-call ceiling is 96: the fake
  end-to-end success path uses exactly 25 requests, retaining more than
  threefold headroom without the previous 512-call exhaustion surface;
- requires valid `core` rate-limit resource/limit/remaining/reset headers on
  every GitHub response. Only installation-token responses update the pinned
  installation's conservative primary counter; App-JWT startup cannot poison
  it. Token mint is nevertheless explicitly scoped to the already authenticated
  repository installation, so a `403` or `429` opens the correct secondary
  circuit before another call. `Retry-After` is authoritative; a primary-zero
  response uses `X-RateLimit-Reset`; otherwise GitHub's documented one-minute
  minimum applies. Primary remaining/reset evidence and the secondary throttle
  deadline are independent: expiry of either clears only its own circuit, and
  preflight refuses while either remains active. Unscoped App-JWT throttles open
  a process-global circuit. A circuit transition atomically makes `/readyz`
  false and closes new webhook admission. Readiness reopens only after App-JWT
  proof of the exact App and repository installation plus an installation-token
  lookup of the exact Ambush repository whose response proves the current
  installation `core` bucket above the reserve.
  Token fingerprints are reference-counted only while an event uses them and
  are removed in `finally`. Requests stop before the installation's
  authoritative remaining count crosses the 1,000-request reserve;
- exposes unauthenticated liveness at `GET /healthz` and authenticated-startup
  readiness state at `GET /readyz`, without reading candidate data. Transient
  startup API or rate failures leave liveness available and readiness false;
  one bounded background probe per minute retries through the same rate circuit.
  A signed installation mismatch never changes or revokes the currently
  authenticated binding. It starts at most one background App-JWT repository-
  installation recheck while current traffic remains available. If GitHub proves
  the binding unchanged, that mismatch installation ID is disqualified for the
  rest of the authenticated binding's lifetime so captured old deliveries
  cannot spend two API calls per replay. Only the authenticated recheck may
  atomically replace or demote the binding. The triggering delivery remains
  ignored and must be manually redelivered if the recheck proves a genuine new
  installation;

The service is stateless and remote-monotone. Event order, delivery IDs, and
restarts cannot demote a success because invalid workflow events never write.
Concurrent successful deliveries may
create duplicate checks, but every such check is an identical success and a
valid redelivery converges all exact App-owned duplicates.

The production envelope is intentionally a singleton. The sole Railway
config-as-code owner, `railway.json`, pins exactly one `us-east4-eqdc4a`
replica, zero old/new deployment overlap, 512 MiB memory, `/readyz`, the exact
service start command, no pre-deploy or cron command, no sleep, and zero drain;
horizontal scaling is outside the reviewed quota model. It separates 16 cheap I/O workers from exactly two
expensive verification workers and 16 queued verifications. Each GitHub
response is capped at 8 MiB; one verification is capped at 24 MiB of aggregate
API responses, 25,000 tree entries across all snapshots, 512 decoded blobs, and
8 MiB of decoded blob bytes. The 2026-08-15 Ambush `main` tree was 3,938 entries
and its recursive-tree response was 1,088,054 bytes. Three base/head/test-merge
snapshots consume 11,814 observed entries, so the aggregate entry cap retains
more than twofold headroom. Three observed tree responses consume 3,264,162
bytes, so the aggregate response cap retains more than sevenfold headroom; the
single-response cap also retains more than sevenfold headroom. Deploy with at
least 512 MiB memory; smaller containers are outside this reviewed concurrency
and queue envelope.

GitHub App installation rate limits have a documented minimum of 5,000 requests
per hour. The 1,000-request reserve is one fifth of that minimum and is enforced
from GitHub's response headers rather than only process-local event counts.
Primary/secondary circuit state is process-local, so a genuine process crash
and Railway `ON_FAILURE` restart can make one new authenticated readiness probe.
API throttling itself does not terminate the process: a repeated `403`/`429`
reinstates backoff, leaves `/readyz` false, and cannot write a check. The pinned
single replica and zero deployment overlap prevent independent live counters;
after every deployment, operators must verify the effective Railway scale
still matches the source-controlled configuration. See
[GitHub REST rate limits](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api?apiVersion=2022-11).

GitHub expects a 2xx webhook response within roughly 10 seconds and does not
automatically redeliver failures. The I/O path therefore returns `202` only
after bounded queue admission. If accepted work discovers a rate circuit, it
keeps its queue slot and is retained in bounded process memory without sleeping
a verifier worker. Every peer already accepted before that circuit opened also
defers before candidate work. A secondary-limit observation remains authoritative
even if its untrusted error body cannot be read or exhausts the response budget.
Later deliveries receive `503`; after authenticated capacity reproof, every
retained item resumes exactly once, and an explicit duplicate redelivery is
idempotent. A full queue, process crash before retained work finishes, or outage
stays fail-closed and requires an operator to use GitHub's recent-delivery
redelivery UI/API; the required check remains absent until a delivery is
reprocessed. See
[handling failed webhook deliveries](https://docs.github.com/en/webhooks/using-webhooks/handling-failed-webhook-deliveries).

The branch rule pins the generation-specific required context to this App's
numeric ID, so an old generation or forged same-name Actions check is
irrelevant. The generation digest binds exact `policy.toml`, `transitions.toml`,
`check.py`, `service.py`, `generation.py`, canonical workflow bytes, both
executable ruleset/branch-protection renderers, `Dockerfile`,
`Dockerfile.dockerignore`, the effective-deployment verifier, `railway.json`,
and the GitHub App manifest. The
Docker image copies the deployment files it hashes and executes
`generation_digest()` during the build, so a real ignored/missing generation
input fails the image build and local rendering matches deployed derivation.
`Dockerfile.dockerignore` is the sole Docker ignore owner and is itself
generation-bound. Its context is deny-all with exact file exceptions, and
every `COPY` source is an individual generation-bound file. Unreviewed modules
such as `json.py`, `sitecustomize.py`, `.pth` files, auxiliary configuration,
tests, documentation, and the disabled capability probe are absent from the
runtime image rather than merely untrusted.
`Dockerfile` pins the multi-architecture
Python image index digest, runs as UID/GID 65534, and installs no packages.
`railway.json` declares `/readyz` as the deployment health check with a
180-second timeout, single-region/single-replica scale, 512 MiB, zero
overlap/drain, the exact start command, null pre-deploy/cron commands, disabled
sleep, and bounded on-failure restart policy. `/healthz` is liveness, not
deployment readiness. Railway config-as-code overrides dashboard deployment
values for that release; there is deliberately no second `railway.toml` owner.
After deployment, `rulesets/verify_railway_effective_config.py` consumes exact
read-only `railway service list --json` and newest `railway deployment list
--json` captures plus an isolated runtime-identity command from the only active
replica. It requires the exact `backbay-labs/.github` GitHub source on `main`,
the externally accepted full commit, no image/local source, null root directory,
no volumes or migration, exact source/effective manifests and property mapping,
and a separately authenticated observation of the deployed image digest. The
runtime result must bind the same deployment ID to the local accepted
generation; the same Railway config deployed from older code cannot pass.
`railway service status --json` is explicitly insufficient because it does not
expose these effective fields.

Railway's authenticated source-builder and control plane is the
deployment-provenance trust root. That assumption is unavoidable here because
Railway owns the source connection, build, deployment metadata, runtime
environment, and secrets. The verifier checks separately authenticated CLI,
Deployment Details, and live-runtime observations for consistency; it does not
prove a cryptographic source-to-image theorem. A compromised or dishonest
Railway control plane can fabricate self-consistent evidence that this verifier
accepts. Stronger independent build provenance would require another trust
domain, such as a separately operated builder plus registry transparency or a
signature/attestation verified outside Railway. This package deliberately does
not invent that unavailable authority. The pinned base-image digest and exact
Docker context/COPY allowlist still constrain the reviewed build definition.

Runtime variables are `GITHUB_APP_ID`, `GITHUB_WEBHOOK_SECRET`, and
`GITHUB_APP_PRIVATE_KEY`; Railway supplies `PORT` and the system
`RAILWAY_DEPLOYMENT_ID` used only by the isolated post-deployment artifact
proof. The private key may contain
literal newlines or escaped `\n`. Production hard-pins
`https://api.github.com`; environment variables cannot replace that origin or
enable insecure loopback before the App JWT is sent. Tests inject a fake origin
and explicit loopback permission directly through `Config`, never through the
production environment loader. GitHub Enterprise base paths are not supported.

## Current activation state

This activation generation pins the exact complete Ambush `ci.yml` and both
executable assurance scripts from accepted Ambush head
`59515fd470f247ea16c1ae98102891d50d0228b3`. Hosted run `32514337541`
completed all 14 jobs successfully, including the dedicated mapping and
negative-registry jobs. The manifest webhook is bound to the reserved Railway
service origin. The remaining activation sequence is to register and install
the private App, create the App-pinned generation ruleset, merge this external
policy, connect Railway to that exact accepted external commit, and prove the
deployed generation before issuing a required check.

## One-shot initial-floor bootstrap

The first Ambush PR that introduces the protected semantic ledger has no
ledger-bearing base to compare. That is not an excuse to treat a missing base
as an empty trusted floor. Initial establishment requires a separately reviewed
and short-lived `[[bootstrap]]` record in `transitions.toml`, bound to the exact
repository ID, base SHA, head SHA, and `policy.toml` digest.

```toml
[[bootstrap]]
id = "ambush-pr-2-initial-phase-285-floor"
repository_id = 1205258890
pull_request = 2
base_commit = "0123456789abcdef0123456789abcdef01234567"
head_commit = "89abcdef0123456789abcdef0123456789abcdef"
policy_digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
expires_at = "2026-09-01T00:00:00Z"
reason = "Establish the first externally reviewed semantic floor."
review = "https://github.com/backbay-labs/.github/pull/46"
```

The bootstrap path proves that the base contains no file under the configured
semantic-artifact parents and neither protected gate script. A partial ledger
fails closed. The candidate must exactly equal the externally reviewed minimum
sets, match the canonical workflow and script bytes, and satisfy every ordinary
candidate-side structural check. A bootstrap cannot authorize extra IDs, a
different head, a different base, a different policy, or a check written after
its issuance deadline. Delete the spent record and rotate the generation after
the establishing Ambush PR merges.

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
`policy_digest` is the SHA-256 of the exact trusted `policy.toml` bytes.
`expires_at` is an issuance deadline: the App rechecks host time after all
attacker-amplifiable reads and immediately before every check write, requiring
enough remaining TTL for the bounded outbound request. A success issued before
that deadline is intentionally irrevocable for the same head and generation;
wall-clock expiry does not demote it. Deleting or changing the transition and
rotating the generated ruleset context revokes that generation. After the
Ambush PR merges, update the external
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
- exact first-floor bootstrap plus missing, partial, expired, and replayed
  bootstrap failures;
- deletion/rename with and without a reviewed transition;
- transition replay against another base;
- symlink and submodule substitution on protected paths;
- executable candidate bytes that must never run;
- the 59-invariant/5-omission external reference and workflow safety contract.

It also runs a fake GitHub HTTP service and covers invalid signatures,
repository/event/action/base/head binding, sequential idempotence, ignored
non-workflow events, an Actions App same-name check, wrong
workflow/head/run-event rejection, exact-attempt two-job success, missing/
duplicate/skipped/mixed-attempt job rejection, workflow failure/cancel with no
write, workflow-before-any-other-event delivery, real fork payloads with an empty PR array,
test-merge parent/blob binding, check/job pagination beyond 100, synchronized
duplicate creation, redirect/proxy rejection, request-work exhaustion,
transition expiry during publication, generation rotation, installation-scoped
rate-limit headers/reserve, replenished slow-header eviction, bounded post-HMAC
queue admission/shutdown, and truncated-tree fail-closed behavior. Crypto
tests generate both PKCS#1 and PKCS#8 RSA keys, verify emitted JWT signatures
with system OpenSSL, reject malformed DER, wrong algorithms, and small keys,
and require the signed startup identity to match `GET /app`.

See `RULESETS.md` for the current Free-plan capability probe and the active
repository ruleset payload.
