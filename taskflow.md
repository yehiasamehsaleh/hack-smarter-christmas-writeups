# Taskflow (Medium) - Web -> Host

**HackSmarter lab:** https://www.hacksmarter.org/courses/e29f58a3-73bf-4290-a12c-e6c801a3042f/take

> **Chain:** unauth register -> a Node `vm`-module "automation sandbox" is escaped via an injected host-realm **object** (`obj.constructor.constructor("return process")()`) for RCE -> loot the app DB and find service credentials pasted into a task comment -> log into an adjacent Gitea, commit a workflow through the REST contents API -> the self-hosted Actions runner executes it **on the host** (host-executor mode) as a `docker`-group user -> `docker --user 0:0` bind-mount = host root.
> Flags/credentials are per-deployment and redacted.

## Recon

nginx fronts `taskflow.hsm` and a subdomain `gitea.taskflow.hsm`; only 80 + 22 are exposed. The stack (from `/blog/*` and the NestJS swagger at `/api/docs-json`): an Astro frontend, a NestJS + Prisma (bun) backend, a **Node `vm`-module automation microservice**, and Postgres on an internal-only Docker network. `POST /api/register` + login yields a JWT cookie.

## Node `vm` sandbox escape -> RCE

`POST /api/automations/test {"code": <JS>}` runs your JS in a `vm.runInContext` sandbox and returns `log()` output (5s timeout). It's hardened: `contextCodeGeneration:{strings:false}` (no string code-gen *in* the context), `process` removed, a null-prototype context, and the injected helper **functions** frozen. That stops the obvious gadgets - but the host passes two kinds of bindings:

- injected **functions** (`log`, `getTask`, ...) carry the hardened *context* `Function` (blocked), but
- injected **objects** (`user`, `tasks`, `now`, `console`, even the error object a host helper throws) carry the **host realm**, where string code-gen is still allowed.

So reach the constructor off an injected object:

```js
const p = user.constructor.constructor("return process")();   // builds a fn in the HOST realm
log(p.mainModule.require("child_process").execSync("id").toString());  // uid=100, RCE in the sandbox container
```

`node:vm` is explicitly "not a security mechanism" - null-proto + frozen helpers + no-string-codegen don't stop the object-constructor-chain escape.

## Pivot: app-content credential leak -> Gitea

The sandbox container itself was locked down (`cap_drop ALL`, no SUID, no docker.sock, no host mount) - a dead end for a container escape. The real bridge was **data**: env gave `DATABASE_URL`, and querying Postgres (the `pg` driver required by absolute path from the RCE) showed an admin **task comment** containing plaintext Gitea credentials ("push access, Gitea Actions"). *After any app DB/RCE access, grep the free-text fields - comments, tickets, notes - for adjacent-service creds, not just the users table.*

## Gitea Actions RCE on the host

Gitea 1.27.3; the leaked user has push to a private repo. Git-over-HTTP is disabled, but the **REST contents API** works: read `.env` (a forgeable `JWT_SECRET`) and the existing `.gitea/workflows/ci.yml` (Actions on push). Then commit a new workflow through the API:

```
PUT /api/v1/repos/<owner>/<repo>/contents/.gitea/workflows/x.yml   (base64 content, branch:main)
```

The `act_runner` executes it in **host-executor** mode - steps run directly on the host `TaskFlow` as user `echoes` (uid 1000, groups **docker** + wheel), not in a job container. Read-back pattern for the output: have the workflow base64 its result and `PUT` it to a **non-main** branch, then `GET .../raw/<file>?ref=<branch>` (the contents API already base64-decodes the stored file - don't double-decode). Gotcha: steps run under `bash -e -o pipefail`, so a single failing command aborts the step before your exfil line - prepend `set +e`; and use `$GITHUB_SERVER_URL` inside the workflow for the runner-reachable URL.

- **USER flag:** `/home/echoes/user.txt` (`-r--r----- root echoes`, group-readable by `echoes`).

## Root via the `docker` group

`echoes` is in group `docker` with `/run/docker.sock` present:

```
docker run --rm --user 0:0 -v /:/host:ro node:20-alpine cat /host/root/root.txt
```

The `--user 0:0` is the catch: the image's default user (uid 100) got `Permission denied` on the mode-400 host `/root`; forcing container uid 0 maps to host root. (`sudo` was wheel-but-password-required, so docker-group was the clean path.)

## Why it works / root cause

- **`node:vm` is not a sandbox.** Any injected value whose prototype chain reaches a host constructor is an escape; hardening flags don't change that. Use `isolated-vm` or a separate process/container.
- **Secrets in free-text app data** bridged app-RCE to the CI system.
- **Write to a repo + an online Actions runner = RCE**, and a **host-executor** runner makes that *host* RCE.
- **`docker` group / an accessible `docker.sock` is root-equivalent.**

## Defence

- Don't use `vm`/`vm2` as a trust boundary; isolate untrusted scripting in a separate process/container with seccomp + no host mounts (the sandbox container here was correctly locked down - the leak was the data path).
- Never store service credentials in task/ticket/comment text; scope DB access; rotate the leaked creds.
- Run CI jobs in ephemeral job containers, not host-executor; least-privilege the runner user (no `docker`/wheel); require review for workflow changes.
- Treat `docker` group membership as equivalent to root and restrict it.
