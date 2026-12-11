# Daystrom production releases

The production lane is GitHub Actions → salt-master → `daystrom.blaklabz.io`.
Pushes to `main` run the isolated Python 3.10/3.12 regression suites before the
runner labeled `daystrom-deployer` invokes the root-owned, fixed-target Salt
wrapper with exactly that tested commit SHA. Pull requests only run tests.

Bootstrap was verified on December 11, 2026: the first changed Salt rollout checked
running revision and a database read; the subsequent manual Actions deployment
verified the dedicated runner and sudo wrapper. Repository variable
`DAYSTROM_AUTO_DEPLOY=true` enables the push-triggered lane. Ordinary code releases
now use this lane rather than manual pulls on the node.

## Check a rollout

From the administrator account on salt-master:

```sh
sudo salt daystrom.blaklabz.io cmd.run \
  'tail -n 3 /var/lib/daystrom-deploy/history.jsonl'
```

On Daystrom, the existing private environment file supplies the token for a
read-only coverage check without printing it:

```sh
python3 /opt/daystrom/daystrom-ml/scripts/check-attention.py --show-items
```

A healthy deployment is not an all-clear for every telemetry feed. Unconfigured,
quiet, stale or unavailable feeds remain visible in that coverage output.

The API's authenticated `/healthz` identifies startup revision and tracked source
cleanliness; the rollout helper separately verifies a database-backed API read.
A failed changed-commit rollout attempts safe code rollback and restores the
previously active timer state. Recovery failures leave paused timers for inspection.
Private command diagnostics are on the node at
`/var/lib/daystrom-deploy/last-command.log`; CI-wrapper failures are recorded on
salt-master at `/var/log/daystrom-ci-deploy.log`.

For the root helper contract, runner provisioning, rollback limits and manual
commit-pinned recovery, see the Salt repository's
[Daystrom deployment guide](https://github.com/blaklabz/salt/blob/master/daystrom/README.md).
No automatic dependency installation or database migrations are performed. Changes
to the root-owned wrapper/helper installation remain an administrator operation.
Setting `DAYSTROM_AUTO_DEPLOY=false` disables future push-triggered deployments;
it does not cancel a rollout already running.

## #blaklabz release notices

Verified healthy deployments publish root-controlled public feature metadata.
The read-only `/v1/releases/latest` route uses the existing API authentication and
serves a notice only for the currently running verified revision. Sable polls this
route and posts the feature notes and Daystrom build in #blaklabz in her own voice.
Daystrom holds no Discord webhook credentials. Failed rollouts do not announce a
new build. The root helper on salt-master must be updated once to enable notice
production; Sable's relay has separate durable duplicate/retry tracking.
