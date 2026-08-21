# Hosted enforcement and exact payloads

Live state observed on 2026-08-15, before this package was created:

- `backbay-labs/ambush` repository ID: `1205258890`
- `backbay-labs/.github` repository ID: `1151961085`
- GitHub Actions App ID: `15368`
- organization/repository visibility and plan: public, GitHub Free
- authenticated repository role: admin
- existing Ambush rulesets and main branch protection: none

No payload in this directory has been sent. No App, Railway project, ruleset,
or branch protection was created by this work.

## Supported GitHub Free rule: App-pinned check

GitHub documents repository rulesets and protected branches as available for
public repositories on GitHub Free. Both APIs can bind a required check to a
numeric GitHub App ID. This is the supported external trust anchor: Ambush PR
authors cannot obtain the App private key, alter the deployed verifier, or make
GitHub Actions App `15368` satisfy a check pinned to the assurance App.

Primary references:

- [available rules and App-owned status checks](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets)
- [repository ruleset REST schema](https://docs.github.com/en/rest/repos/rules?apiVersion=2026-03-10)
- [branch protection `checks[].app_id`](https://docs.github.com/en/rest/branches/branch-protection?apiVersion=2026-03-10)
- [GitHub App manifest schema](https://docs.github.com/en/apps/sharing-github-apps/registering-a-github-app-from-a-manifest)
- [Checks API](https://docs.github.com/en/rest/checks/runs?apiVersion=2026-03-10)

The App manifest requests only the repository permissions needed by this path:

- `actions:read` to bind a completed run ID and attempt to its fully paginated,
  attempt-specific job inventory and require both dedicated gate jobs;
- `contents:read` to fetch immutable Git commits, trees, and blobs;
- `pull_requests:read` to resolve the queried run to a live PR whose exact
  base/head/test-merge context matches;
- `checks:write` to create and converge the required successful check run.

It subscribes only to `workflow_run` and is private. `pull_requests:read`
remains necessary to resolve each exact run to a live base/head/test-merge
identity. Install it only on Ambush. No OAuth user authorization is requested.

## Activation bytes accepted

This activation generation carries Ambush's complete CI workflow and scripts
from exact accepted head `59515fd470f247ea16c1ae98102891d50d0228b3`:

- canonical workflow SHA-256:
  `d2efb24c6c1c167c40483e6b1587c16dc9e8e6439a44ecd6b81d9d2557f55d4c`
- mapping script SHA-256:
  `afec972367a89f528f246858eaca42411f954ee8ba5c73a20c5c141b2ebb6b19`
- negative-registry script SHA-256:
  `fadae82f358aba789bd505f52d0ee991d7318353e8f693d78f3b8963f85bfce9`

Activation requires Ambush's exact complete `ci.yml`, including distinct
`mapping-contract` and `negative-registry-contract` job IDs. Their job-level
display names must be `mapping-contract (${{ github.sha }})` and
`negative-registry-contract (${{ github.sha }})`, so the attempt-specific Jobs
API binds both successes to the live PR test-merge SHA. Each job must have
exactly a commit-pinned, credential-free checkout followed by its
executable-mode script, on a fresh `ubuntu-24.04` runner, using this exact shell:

```text
/usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin /bin/bash --noprofile --norc -e -o pipefail {0}
```

The exact run scalars are `tools/check-mapping.sh` and
`tools/check-negative-registry.sh`. The accepted Ambush workflow contains both
dedicated unconditional jobs and hosted run `32514337541` proved them on the
exact accepted head. This separate activation change replaces the scaffold,
updates the derived digest, and pins both final executable scripts.

## Deployment and activation order

These are future authorized steps, not commands executed by this package:

1. Reserve an otherwise empty Railway project, service, and domain without
   connecting a source or deploying the assurance image. Do not use
   `railway up`: a local/CLI deployment has no GitHub commit identity. The
   production environment must contain only this service and no volume.
2. The manifest now names the reserved Railway public origin plus `/webhook`
   and uses `/manifest-callback` on the same origin for the one-hour manifest
   exchange. Register the private App and record the returned numeric App `id`,
   PEM, and webhook secret. Install it only on `backbay-labs/ambush`.
3. After the topology blocker is fixed and its exact bytes are pinned, render
   and review the G2-only ruleset from the exact activation commit. Create that
   App-pinned ruleset on `main` before deploying G2. This intentionally blocks
   merges: no old service can issue the new generation-specific context.

   ```bash
   python3 -I -B ambush-assurance/rulesets/render_app_ruleset.py \
     --app-id RETURNED_GITHUB_APP_ID > /tmp/ambush-g2-only.json
   jq . /tmp/ambush-g2-only.json
   gh api --method POST \
     -H "X-GitHub-Api-Version: 2026-03-10" \
     repos/backbay-labs/ambush/rulesets \
     --input /tmp/ambush-g2-only.json
   ```

   The exact initial-activation endpoint is
   `POST /repos/backbay-labs/ambush/rulesets`. Initial activation is G2-only;
   there is no G1 service or context to bridge.
4. Deploy the exact matching G2 image from the accepted
   `backbay-labs/.github` `main` commit with `GITHUB_APP_ID`,
   `GITHUB_WEBHOOK_SECRET`, and `GITHUB_APP_PRIVATE_KEY` sealed. Require
   `/healthz` for liveness and `/readyz` for successful local key proof plus a
   hardened `GET /app` response whose ID equals `GITHUB_APP_ID` and the exact
   authenticated Ambush repository installation. The reviewed Railway config
   requires exactly one `us-east4-eqdc4a` replica, zero deployment overlap,
   512 MiB memory, the sealed service start command, no pre-deploy or cron
   command, no sleep, zero drain delay, and bounded `ON_FAILURE` restart. The
   Railway deployment health check is `/readyz` with a timeout exceeding one
   bounded identity-probe/retry interval; `/healthz` remains process liveness
   only. Do not configure `GITHUB_API_URL`: production code ignores that
   environment name and hard-pins `https://api.github.com`.

   Capture the exact accepted external commit before connecting the source,
   then connect the empty service to that repository and branch. Connecting
   the source is the deployment action; do not upload the local checkout:

   ```bash
   EXPECTED_COMMIT=$(gh api \
     repos/backbay-labs/.github/git/ref/heads/main --jq .object.sha)
   test "${#EXPECTED_COMMIT}" -eq 40
   railway service source connect \
     --repo backbay-labs/.github \
     --branch main \
     --project EXACT_PROJECT_ID \
     --environment EXACT_ENVIRONMENT_ID \
     --service EXACT_SERVICE_ID \
     --json
   ```

   Wait until the source-connected deployment is `SUCCESS`. A commit movement
   after capture fails verification; accept and review the new commit before
   retrying rather than substituting it silently.

   Railway CLI 5.20.0 `railway service status --json` is not evidence for this
   contract: its JSON has only service/deployment identity, status, and stopped
   state. Capture the complete environment service inventory and the newest
   deployment metadata instead, always with explicit scope:

   ```bash
   railway service list --json \
     --project EXACT_PROJECT_ID \
     --environment EXACT_ENVIRONMENT_ID \
     > /tmp/ambush-railway-services.json
   railway deployment list --json --limit 1 \
     --project EXACT_PROJECT_ID \
     --environment EXACT_ENVIRONMENT_ID \
     --service EXACT_SERVICE_ID \
     > /tmp/ambush-railway-deployment.json
   # Copy this literal from the separate authenticated Railway Deployment
   # Details view for EXACT_DEPLOYMENT_ID. Do not derive it from either JSON
   # file passed to the verifier.
   OBSERVED_DEPLOYED_IMAGE_DIGEST=sha256:EXACT_64_LOWERCASE_HEX_FROM_DEPLOYMENT_DETAILS
   G2_GENERATION_DIGEST=$(python3 -I -B ambush-assurance/generation.py)
   railway ssh \
     --project EXACT_PROJECT_ID \
     --environment EXACT_ENVIRONMENT_ID \
     --service EXACT_SERVICE_ID \
     python3 -I -B /app/ambush-assurance/generation.py \
       --runtime-identity \
     > /tmp/ambush-railway-runtime-identity.json
   python3 -I -B \
     ambush-assurance/rulesets/verify_railway_effective_config.py \
     --service-list /tmp/ambush-railway-services.json \
     --deployment-list /tmp/ambush-railway-deployment.json \
     --runtime-identity /tmp/ambush-railway-runtime-identity.json \
     --service-id EXACT_SERVICE_ID \
     --generation "$G2_GENERATION_DIGEST" \
     --commit "$EXPECTED_COMMIT" \
     --observed-image-digest "$OBSERVED_DEPLOYED_IMAGE_DIGEST"
   ```

   The standard-library verifier requires the service source to be exactly
   `{repo: backbay-labs/.github, image: null}`, the deployment metadata to bind
   that repo, `main`, the caller-pinned 40-hex commit, null root directory, and
   a separately authenticated observation of the deployed image digest. All
   service/deployment volume surfaces must be empty and non-migrating. It
   compares `fileServiceManifest`, `serviceManifest`, and
   `propertyFileMapping` as exact reviewed objects and binds the only live
   replica's deployment ID and generation. The observed digest must come from
   the separate authenticated Deployment Details view, never the deployment
   JSON being checked. Railway's authenticated source-builder and control plane
   is the deployment-provenance trust root because it owns the source
   connection, build, metadata, runtime, and secrets. These cross-surface checks
   establish consistency only; they do not prove independent build provenance
   or a cryptographic source-to-image theorem. A compromised Railway control
   plane can fabricate self-consistent evidence that this verifier accepts.
   Stronger provenance requires an external builder or independently verified
   registry attestation and transparency system, which this minimal package
   does not have. The exact source/commit/config, no-volume/runtime bindings,
   pinned base image, and Docker allowlist remain required within that explicit
   trust boundary.
5. Run a harmless Ambush PR. Confirm the App has no `pull_request` subscription
   and incomplete/failed runs create no required context, then confirm only the exact successful
   `pull_request` attempt with both dedicated jobs creates
   `completed/success` on the PR head. Confirm its `app.id` equals the returned
   App ID and that its context exactly equals the ruleset's G2 requirement.
   `render_app_ruleset.py` emits an integer `integration_id` equal to the
   returned App ID and the exact generation-specific check context derived from
   policy, transitions, verifier, service, generation helper, canonical
   workflow, both enforcement renderers, Dockerfile, Docker ignore rules,
   Railway config, and App-manifest bytes; it rejects zero or placeholder IDs.

6. If repository rulesets unexpectedly fail during initial activation, render
   and apply the equivalent legacy G2-only
   public-Free branch protection instead:

   ```bash
   python3 -I -B ambush-assurance/rulesets/render_branch_protection.py \
     --app-id RETURNED_GITHUB_APP_ID > /tmp/ambush-app-branch-protection.json
   jq . /tmp/ambush-app-branch-protection.json
   gh api --method PUT \
     -H "X-GitHub-Api-Version: 2026-03-10" \
     repos/backbay-labs/ambush/branches/main/protection \
     --input /tmp/ambush-app-branch-protection.json
   ```

   The exact endpoint is
   `PUT /repos/backbay-labs/ambush/branches/main/protection`; its
   `required_status_checks.checks[0].app_id` is the returned App ID and
   `enforce_admins` is true.

Do not enable both payloads without reviewing their combined rule behavior.
The ruleset is preferred because it is explicit, inspectable, and does not
replace an entire legacy branch-protection document.

### No-gap generation rotation

Every later G1-to-G2 rollout uses one existing ruleset ID and this exact order.
The rule moves first; the image moves second.
Never deploy G2 before the bridge rule is active.

1. Render the G1+G2 bridge payload from the reviewed G2 package, passing the
   exact 64-hex G1 generation digest. Both contexts are pinned to the same App
   ID:

   ```bash
   python3 -I -B ambush-assurance/rulesets/render_app_ruleset.py \
     --app-id RETURNED_GITHUB_APP_ID \
     --prior-generation G1_GENERATION_DIGEST > /tmp/ambush-g1-g2-bridge.json
   jq . /tmp/ambush-g1-g2-bridge.json
   ```

2. PUT the bridge payload to the exact existing ruleset ID, then GET that same
   object and verify both exact contexts and App IDs before proceeding:

   ```bash
   gh api --method PUT \
     -H "X-GitHub-Api-Version: 2026-03-10" \
     repos/backbay-labs/ambush/rulesets/EXACT_RULESET_ID \
     --input /tmp/ambush-g1-g2-bridge.json
   gh api \
     -H "X-GitHub-Api-Version: 2026-03-10" \
     repos/backbay-labs/ambush/rulesets/EXACT_RULESET_ID
   ```

   The exact update endpoint is
   `PUT /repos/backbay-labs/ambush/rulesets/EXACT_RULESET_ID`. GitHub's update
   verb is `PUT`, not `PATCH`. G1 success alone no longer satisfies all required
   checks, so the safe bridge state is blocked until G2 succeeds.
3. Deploy the G2 image with the identical generation digest and sealed
   configuration. G1 may continue to issue G1 while replacement occurs, but it
   cannot satisfy the bridge by itself.
4. Verify G2 `/readyz` and an exact-head G2 success while the bridge is still
   active. Confirm both required contexts, both App IDs, and the deployed
   generation digest.
5. PUT the G2-only payload to the same exact ruleset ID and GET it again to
   verify that only G2 remains. Never delete/recreate the rule during rotation.

The executable renderer rejects malformed or same-as-current prior digests.
The state-machine contract is: G1-only before the rollout; G1+G2 before and
during deploy; G2-only only after readiness and a real G2 check. An old G1
success cannot satisfy either intermediate bridge requirements or the final
G2-only rule. The legacy branch-protection renderer supports the same
`--prior-generation` bridge if that fallback is already the active mechanism.

The quota circuit has no cross-replica coordinator. Horizontal scaling is
therefore prohibited by the generation-bound `railway.json`: exactly one
`us-east4-eqdc4a` replica, zero deployment overlap, and 512 MiB memory are part
of the reviewed release identity. API throttling does not terminate the process;
liveness stays up, readiness stays false, and a bounded background
identity probe honors the same circuit; backoff state is process-local. A
genuine crash followed by the configured bounded `ON_FAILURE` restart may make
one new readiness request, but a continued `403`/`429` immediately restores the
server-directed backoff and cannot issue a required check. Do not scale or
override the effective deployment without first designing and
generation-binding shared quota coordination.

## Consequences of the minimal active rule

The generated rule has no bypass actors. It applies only to `main` and has two
rules: one pull-request-only change path, and the exact generation-specific
App-owned required check under strict base-current policy. Therefore:

- direct pushes to `main`, including administrator pushes, are rejected;
- the live organization membership on 2026-08-15 contains only `bb-connor`, so
  the rule requires zero approving reviews and does not require approval by
  someone other than the latest pusher. Manufacturing a second identity is not
  an acceptable merge mechanism. All review conversations must still be
  resolved;
- the head must be current with `main`; updating it emits `synchronize`, which
  leaves the new head blocked until its exact successful workflow attempt is
  externally revalidated;
- optional, scheduled, nightly, and unrelated Actions jobs are not required;
- GitHub Actions App `15368` is execution evidence only: its check or job name
  cannot satisfy the rule; only the external App promotes the required context
  after it binds the exact run/path/event/head and both required jobs;
- the zero-review sole-maintainer setting does not weaken the external gate:
  only the generation-specific required context from the exact configured App
  ID can authorize the strictly current head;
- fork PRs receive no secret. GitHub calls the external webhook, and the App
  reads their Git objects as bytes using its base-repository installation;
- if Railway or GitHub's API is unavailable, or verification fails, the check
  remains absent. Merge is blocked, which is the intended failure mode.
- any reviewed policy, transition, verifier, service, generation-helper,
  enforcement-renderer, canonical-workflow, Dockerfile, Docker-ignore,
  Railway-config, or App-manifest byte change produces a new required context.
  Apply the G1+G2 bridge first, deploy the new image second, prove it third, and
  remove G1 last. The safe interim state is blocked, never acceptance via an old
  success.

If a second trusted maintainer joins and human review becomes an intended
authority, change both renderers and rotate the generation using the G1+G2
bridge. Do not edit only the live rule: renderer and deployed generation bytes
are part of the required context.

The service handles only `workflow_run:completed`, not `merge_group`. Do not
enable GitHub merge queue without adding and testing a separate merge-group
binding design.

## One-shot initial-floor activation path

The first protected Ambush change must use an exact `[[bootstrap]]` record in
`transitions.toml`. Merge that external authorization before deploying its
generation. The record binds the repository ID, exact pre-ledger base, exact
candidate head, exact policy digest, and expiry. The verifier additionally
requires the base semantic-artifact parents and both protected gate scripts to
be absent, then requires the candidate semantic sets to equal the external
minimum exactly. Any partial base, byte mismatch, extra semantic ID, replay,
or expired authorization leaves the required check absent. After the Ambush
change merges, remove the record and rotate the generation with the same G1+G2
bridge sequence used for other generation changes.

## Two-step non-monotonic review path

An invariant deletion or rename cannot be authorized in the Ambush PR. First:

1. Merge a separately reviewed `.github` PR adding an exact, expiring
   `transitions.toml` record bound to the Ambush repository ID, current base
   SHA, exact candidate head SHA, and SHA-256 of the trusted `policy.toml`, then
   apply its G1+G2 bridge ruleset before deploying that reviewed policy image.
   Verify G2 readiness and success before reducing the same rule to G2-only. A
   PR number may be stored only as audit metadata.
2. Synchronize the Ambush PR. The App permits only the record's exact removals
   and requires its declared replacement IDs to exist.
3. After the Ambush PR merges, immediately merge a `.github` PR that updates the
   minimum floor when appropriate and deletes the spent transition. Again apply
   its bridge first, deploy second, verify third, and reduce to G2-only last.

If `main` or the candidate head advances before step 2, the commit-bound
authorization stops matching; review a new external transition for the new
pair. `expires_at` is a check-issuance deadline, not passive revocation: the App
rechecks it immediately before each write and requires bounded-write TTL, but a
success already issued for the same exact head/generation remains valid until
an operator rotates the generation/ruleset context. This friction is
deliberate and explicit.

## Required-workflow capability probe (optional)

GitHub's REST schema exposes a repository `workflows` rule, while product
documentation describes required workflows as organization/enterprise
enforcement. There is no read-only entitlement endpoint and no no-op POST.
`disabled` and `evaluate` both create external state.

`rulesets/disabled-capability-probe.json` is the smallest later probe. It is
disabled and targets a deliberately nonexistent branch. It has not been sent:

```bash
gh api --method POST \
  -H "X-GitHub-Api-Version: 2026-03-10" \
  repos/backbay-labs/ambush/rulesets \
  --input ambush-assurance/rulesets/disabled-capability-probe.json
```

An HTTP `201` creates a disabled object and proves repository acceptance; it
must then be reviewed and explicitly deleted. An HTTP `422` with a plan/rule
diagnostic rejects this path. The App-pinned rule does not depend on this probe.

## Required hosted falsification

Local tests do not prove hosted enforcement. Before calling the P1 closed, use
a fork PR and verify all of the following at the exact head SHA:

- coherent checker/map/registry/universe removal leaves the App-owned required
  context absent;
- local Actions emits the same name but cannot satisfy the App-pinned rule, and
  a success from an older assurance generation cannot satisfy the newly
  rendered context;
- a `pull_request` event is unsubscribed/ignored and performs no API work;
- wrong workflow path, head SHA, or run event cannot promote it;
- missing, duplicate, mixed-attempt, failed, cancelled, or skipped gate jobs
  leave it absent;
- a real fork payload with `pull_requests: []` resolves through the queried run
  owner/branch and matching live PR;
- a live PR test merge whose ordered parents or protected blobs do not match the
  exact base/head leaves it absent;
- the exact successful attempt creates success only after the full static proof
  reruns;
- a protected symlink, gitlink, API fault, or truncated tree leaves it absent;
- an exact reviewed base/head/policy-bound transition permits only its declared
  rename and cannot initiate a success after its issuance deadline;
- an exact reviewed bootstrap establishes only the first exact floor from an
  empty ledger; partial, expanded, expired, or replayed bootstraps leave it
  absent;
- moving `main` or the PR head requires a new exact workflow success.
