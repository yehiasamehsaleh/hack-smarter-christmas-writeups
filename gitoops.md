# GitOops (Easy) - CI/CD / GitOps

**HackSmarter lab:** https://www.hacksmarter.org/courses/d6c75815-8e7b-4d90-9ebf-c619176ae2d9/take

> **Chain:** a self-hosted Gitea behind an nginx reverse proxy exposes a public Terraform repo whose git history still contains a committed-then-deleted state file. Default infrastructure-as-code credentials give write access to a private repo that an Atlantis GitOps runner auto-plans on every pull request - and Atlantis runs as root. A Terraform `data "external"` block in a PR executes an arbitrary program at `plan` time, as root, before any human approves an apply.
> Per-deployment credentials, secrets, and flags are redacted.

## Recon

nginx on 443 reverse-proxies two vhosts (add both to your hosts file): a Gitea instance and an Atlantis instance, each bound to localhost and reachable only through nginx. 22 / 80 / 443 / 2222 open; Gitea's own port is closed externally. One Gitea org is public.

## Git history leaks a deleted state file

The public repo's commit history shows a Terraform state file added, then "moved to S3" and deleted. A deleted file still lives in history - fetch it via Gitea's API at the specific commit:

```
GET /api/v1/repos/<org>/<repo>/commits
GET /<org>/<repo>/raw/commit/<sha>/terraform.tfstate
```

(In this instance the recovered state held only an encrypted value, so it demonstrates the technique rather than being the foothold - but a committed-then-deleted `terraform.tfstate` or an old backend config is a reliable source of backend creds and keys.)

## Foothold - default IaC credentials

The infrastructure-as-code defaults ship a Gitea user whose credentials are still live; that user has write access to a private repo (an admin default also exists). Confirm with `GET /api/v1/user`.

## Root RCE - Atlantis plan-time code execution

Atlantis auto-runs `terraform plan` on pull requests for an allowlisted repo, with fork PRs allowed, the `external` provider pre-cached, and the server process running **as root**. Push a `.tf` to a new branch of the private repo containing a `data "external"` block whose program reads the flag files and base64-encodes them, then open a PR. The Gitea webhook triggers Atlantis; because an external data source resolves at **plan** time, the program runs as root and its result lands in the plan's "Changes to Outputs", which Atlantis posts back as a PR comment.

```
output "d" = base64( cat <user flag> ; cat /root/<root flag> )
-> PR plan comment:  id = uid=0(root) ...,  d = <REDACTED user + root flags>
```

A planted SSH key in `/root/.ssh/authorized_keys` is an alternate shell, but the output channel is enough. (The webhook HMAC secret was recoverable from the IaC, but simply opening the PR triggers the webhook natively.)

## Why it works / root cause

`terraform plan` is **not** read-only: the `external` data source and some providers run programs during plan. A CI runner that auto-plans attacker-writable pull requests therefore grants code execution before the "apply approval" gate everyone assumes protects them - and here the runner is root.

## Defence

- Never run the plan/apply runner as root; give it a least-privilege service account.
- Require plan approval and restrict which repos and branches auto-plan; never auto-plan fork or untrusted PRs.
- Disable or allowlist Terraform providers; lock repo config server-side (`repos.yaml`), not in-repo.
- Scrub secrets from git history (they persist after deletion) and rotate anything ever committed.
