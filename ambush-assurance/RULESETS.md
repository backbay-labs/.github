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

- `actions:read` to bind a completed run ID to its full, non-paginated job
  inventory and require both dedicated gate jobs;
- `contents:read` to fetch immutable Git commits, trees, and blobs;
- `pull_requests:read` to bind a delivery to the PR's current exact base/head;
- `checks:write` to create and update the required check run;
- `statuses:write` because GitHub's ruleset UI/documentation requires it before
  an App can be selected as the expected source of a required status check.

It subscribes only to `pull_request` and `workflow_run` and is private. Install
it only on Ambush. No OAuth user authorization is requested.

## Activation blocker: current CI topology is insufficient

The current reviewed Phase 285 bytes are recorded, but they cannot satisfy the
corrected MAPPING-05/FALSIFY-04 execution contract:

- CI workflow SHA-256:
  `7e880a0c7eeec71da6d37f19589d30f7095990db08198198e047d3c19fe92d4c`
- mapping script SHA-256:
  `ef84337e1c46b418951a2b2f085e7cbec911c9c4e65b9e0eef0c84925586c6c3`
- negative-registry script SHA-256:
  `9ad402a3a5031f1d67686633d0804cab48dee17ff5766e5c264d0381b7fe4723`

Both scripts currently run inside `panic-contract`; the negative step is
conditional on `${{ !cancelled() }}`. There is no distinct negative-registry
job. `policy.toml` requires distinct `mapping-contract` and
`negative-registry-contract` jobs. Each must have exactly a commit-pinned,
credential-free checkout followed by its executable-mode script, on a fresh
`ubuntu-24.04` runner, using this exact shell:

```text
/usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin /bin/bash --noprofile --norc -e -o pipefail {0}
```

The exact run scalars are `tools/check-mapping.sh` and
`tools/check-negative-registry.sh`. Therefore the package is intentionally
fail-closed and must not be activated until:

1. an Ambush PR creates those two dedicated, unconditional jobs; and
2. a separately reviewed `.github` PR pins the exact resulting CI workflow
   SHA-256 (and new script hashes only if the script bytes intentionally move).

## Deployment and activation order

These are future authorized steps, not commands executed by this package:

1. Deploy this reviewed `.github` commit to Railway using `Dockerfile` and
   `railway.toml`. Set `GITHUB_APP_ID`, `GITHUB_WEBHOOK_SECRET`, and
   `GITHUB_APP_PRIVATE_KEY` as sealed variables after the App exists.
2. Replace `https://ambush-assurance.example.invalid/webhook` in
   `github-app-manifest.json` with the Railway public origin plus `/webhook`,
   register the private App, and record the returned numeric App `id`, PEM, and
   webhook secret. Install it only on `backbay-labs/ambush`.
3. After the topology blocker is fixed and its exact bytes are pinned, open,
   reopen, or synchronize a harmless Ambush PR. Confirm the App check remains
   `in_progress` after static proof, then is promoted only after the exact
   `pull_request` workflow completes and both dedicated jobs are successful.
   Confirm its `app.id` equals the returned App ID. GitHub requires a recent
   check before it can be selected as the expected source.
4. Render and review one protection payload. Prefer the repository ruleset:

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
   returned App ID; it rejects zero or placeholder IDs.

5. If repository rulesets unexpectedly fail, render the equivalent legacy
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
rules: one reviewed pull request, and the exact App-owned required check under
strict base-current policy. Therefore:

- direct pushes to `main`, including ordinary admin pushes, are rejected;
- each change needs one approval, all threads resolved, and latest-push
  approval by someone other than the latest pusher;
- the head must be current with `main`; updating it emits `synchronize`, which
  causes the App to re-evaluate the new exact head against the new exact base;
- optional, scheduled, nightly, and unrelated Actions jobs are not required;
- GitHub Actions App `15368` is execution evidence only: its check or job name
  cannot satisfy the rule; only the external App promotes the required context
  after it binds the exact run/path/event/head and both required jobs;
- fork PRs receive no secret. GitHub calls the external webhook, and the App
  reads their Git objects as bytes using its base-repository installation;
- if Railway or GitHub's API is unavailable, the check remains absent/pending
  or is completed as failure. Merge is blocked, which is the intended failure
  mode.

The service handles `opened`, `reopened`, and `synchronize`, not `merge_group`.
Do not enable GitHub merge queue without adding and testing a separate
merge-group binding design.

## Two-step non-monotonic review path

An invariant deletion or rename cannot be authorized in the Ambush PR. First:

1. Merge a separately reviewed `.github` PR adding an exact, expiring
   `transitions.toml` record bound to the Ambush repository ID, PR number, and
   current base SHA, then deploy that reviewed policy image.
2. Synchronize the Ambush PR. The App permits only the record's exact removals
   and requires its declared replacement IDs to exist.
3. After the Ambush PR merges, immediately merge and deploy a `.github` PR that
   updates the minimum floor when appropriate and deletes the spent transition.

If `main` advances before step 2, the base-bound authorization stops matching;
review a new external transition for the new base. This friction is deliberate.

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

- coherent checker/map/registry/universe removal produces the App-owned failure;
- local Actions emits the same name but cannot satisfy the App-pinned rule;
- the PR event alone leaves the App-owned check pending;
- wrong workflow path, head SHA, or run event cannot promote it;
- missing, duplicate, failed, cancelled, or skipped gate jobs produce failure;
- the exact successful run promotes only after the full static proof reruns;
- a protected symlink or gitlink produces failure;
- an API/truncation fault produces failure or leaves the check unsatisfied;
- an exact reviewed base/PR-bound transition permits only its declared rename;
- moving `main` makes the PR out of date, and synchronization reruns the App.
