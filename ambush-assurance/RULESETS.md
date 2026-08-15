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

It subscribes only to `pull_request` and `workflow_run` and is private. Install
it only on Ambush. No OAuth user authorization is requested.

## Activation blocker: canonical whole-workflow bytes are not final

This generic package deliberately carries a minimal topology fixture rather
than Ambush's complete CI workflow:

- canonical scaffold SHA-256:
  `b4b50e17fb35c73333dd091515c8b2242431f852850b085b67c292ce51f2d269`
- mapping script SHA-256:
  `ef84337e1c46b418951a2b2f085e7cbec911c9c4e65b9e0eef0c84925586c6c3`
- negative-registry script SHA-256:
  `9ad402a3a5031f1d67686633d0804cab48dee17ff5766e5c264d0381b7fe4723`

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
`tools/check-negative-registry.sh`. Therefore the package is intentionally
fail-closed and must not be activated until:

1. an Ambush PR creates those two dedicated, unconditional jobs; and
2. a separately reviewed `.github` activation commit replaces
   `canonical/ci.yml` with the exact complete resulting workflow, updates the
   derived SHA-256, and repins scripts only if their bytes intentionally move.

## Deployment and activation order

These are future authorized steps, not commands executed by this package:

1. Reserve the Railway service/domain without activating the branch rule.
2. Replace `https://ambush-assurance.example.invalid/webhook` in
   `github-app-manifest.json` with the Railway public origin plus `/webhook`,
   register the private App, and record the returned numeric App `id`, PEM, and
   webhook secret. Install it only on `backbay-labs/ambush`.
3. Deploy the exact reviewed activation commit with `GITHUB_APP_ID`,
   `GITHUB_WEBHOOK_SECRET`, and `GITHUB_APP_PRIVATE_KEY` sealed. Require
   `/healthz` for liveness and `/readyz` for successful local key proof plus a
   hardened `GET /app` response whose ID equals `GITHUB_APP_ID`.
4. After the topology blocker is fixed and its exact bytes are pinned, run a
   harmless Ambush PR. Confirm that PR deliveries and incomplete/failed runs
   create no required context, then confirm only the exact successful
   `pull_request` attempt with both dedicated jobs creates
   `completed/success` on the PR head. Confirm its `app.id` equals the returned
   App ID. GitHub requires a recent check before it can be selected as the
   expected source.
5. Render and review one protection payload. Prefer the repository ruleset:

   ```bash
   python3 ambush-assurance/rulesets/render_app_ruleset.py \
     --app-id RETURNED_GITHUB_APP_ID > /tmp/ambush-app-ruleset.json
   jq . /tmp/ambush-app-ruleset.json
   gh api --method POST \
     -H "X-GitHub-Api-Version: 2026-03-10" \
     repos/backbay-labs/ambush/rulesets \
     --input /tmp/ambush-app-ruleset.json
   ```

   The exact endpoint is `POST /repos/backbay-labs/ambush/rulesets`.
   `render_app_ruleset.py` emits an integer `integration_id` equal to the
   returned App ID and the exact generation-specific check context derived from
   policy, transitions, verifier, service, generation helper, canonical
   workflow, Dockerfile, Docker ignore rules, Railway config, and App-manifest
   bytes; it rejects zero or placeholder IDs.

6. If repository rulesets unexpectedly fail, render the equivalent legacy
   public-Free branch protection instead:

   ```bash
   python3 ambush-assurance/rulesets/render_branch_protection.py \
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

## Consequences of the minimal active rule

The generated rule has no bypass actors. It applies only to `main` and has two
rules: one reviewed pull request, and the exact generation-specific App-owned
required check under strict base-current policy. Therefore:

- direct pushes to `main`, including ordinary admin pushes, are rejected;
- each change needs one approval, all threads resolved, and latest-push
  approval by someone other than the latest pusher;
- the head must be current with `main`; updating it emits `synchronize`, which
  leaves the new head blocked until its exact successful workflow attempt is
  externally revalidated;
- optional, scheduled, nightly, and unrelated Actions jobs are not required;
- GitHub Actions App `15368` is execution evidence only: its check or job name
  cannot satisfy the rule; only the external App promotes the required context
  after it binds the exact run/path/event/head and both required jobs;
- fork PRs receive no secret. GitHub calls the external webhook, and the App
  reads their Git objects as bytes using its base-repository installation;
- if Railway or GitHub's API is unavailable, or verification fails, the check
  remains absent. Merge is blocked, which is the intended failure mode.
- any reviewed policy, transition, verifier, service, generation-helper,
  canonical-workflow, Dockerfile, Docker-ignore, Railway-config, or App-manifest
  byte change produces a new required context. Deploy the new image and
  review/update the ruleset payload; the safe interim state is blocked, never
  acceptance via an old success.

The service handles `opened`, `reopened`, and `synchronize`, not `merge_group`.
Do not enable GitHub merge queue without adding and testing a separate
merge-group binding design.

## Two-step non-monotonic review path

An invariant deletion or rename cannot be authorized in the Ambush PR. First:

1. Merge a separately reviewed `.github` PR adding an exact, expiring
   `transitions.toml` record bound to the Ambush repository ID, current base
   SHA, exact candidate head SHA, and SHA-256 of the trusted `policy.toml`, then
   deploy that reviewed policy image and update the ruleset to its newly
   rendered generation-specific context. A PR number may be stored only as
   audit metadata.
2. Synchronize the Ambush PR. The App permits only the record's exact removals
   and requires its declared replacement IDs to exist.
3. After the Ambush PR merges, immediately merge and deploy a `.github` PR that
   updates the minimum floor when appropriate, deletes the spent transition,
   and rotates the ruleset to that next generated context.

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
- the PR event alone creates or patches no required check;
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
- moving `main` or the PR head requires a new exact workflow success.
