# IAM Enumeration (Easy, Guided) - AWS IAM read-only enumeration

**HackSmarter lab:** https://www.hacksmarter.org/courses/b6ead7c6-6e3a-4d12-b9fa-fcd58b037147/take

> **Technique:** with only `IAMReadOnlyAccess`, map a user's full effective permissions and find the flags hidden in IAM metadata - a managed-policy Description, an inline-policy Sid, a group Path, a role's Tags, and a managed-policy version's Resource. No exploitation here; this is the read-only recon every AWS engagement starts with.
> No VM / no VPN - you are handed an access key + secret. Per-deployment values (flags, account id, keys) are redacted or shown as format only.

## Starting point

Launch the lab -> it returns an Access Key + Secret for the `bob` user. Confirm identity (and note `bob` holds `IAMReadOnlyAccess`, which lets you read everything but change nothing):

```
$ aws sts get-caller-identity
Arn: arn:aws:iam::<acct>:user/<bob>
```

## The enumeration - where each flag hides

A principal's effective permissions come from four places: directly-attached managed policies, inline policies, group membership, and assumable roles. Walk all four.

1. Attached managed policies, then the policy metadata (Description holds Flag 1):

```
$ aws iam list-attached-user-policies --user-name <bob>
# -> cg-flag1-managed-policy (custom) + IAMReadOnlyAccess
$ aws iam get-policy --policy-arn arn:aws:iam::<acct>:policy/cg-flag1-managed-policy
# Description: HSM{...}          <- Flag 1
# also note DefaultVersionId (v1) for step 5
```

2. Inline policies - the kind embedded directly into one user and often forgotten. The Statement `Sid` is the flag:

```
$ aws iam list-user-policies --user-name <bob>              # -> cg-flag2-inline-policy
$ aws iam get-user-policy --user-name <bob> --policy-name cg-flag2-inline-policy
# "Sid": "HSM..."               <- Flag 2
```

3. Group membership - permissions are inherited from groups, and the group's **Path** carries the flag:

```
$ aws iam list-groups-for-user --user-name <bob>
# Path: /HSM..._f0und/          <- Flag 3 (read it out of the Path / ARN)
```

4. Assumable roles - list every role, find the custom one, read its **Tags**:

```
$ aws iam list-roles                                       # -> cg-flag4-role
$ aws iam get-role --role-name cg-flag4-role
# Tags: Flag = HSM...           <- Flag 4
```

5. The policy **document** (not just metadata). Managed policies are versioned, so request the default version and read the Resource block:

```
$ aws iam get-policy-version --policy-arn arn:aws:iam::<acct>:policy/cg-flag1-managed-policy --version-id v1
# "Resource": "arn:aws:s3:::HSM{...}"    <- Flag 5
```

## Concepts the lab reinforces

- IAM decides who (authentication) can do what (authorization) to which resource.
- Roles use **temporary** STS credentials; users use long-term keys (AKIA...).
- Permissions to hunt on a real engagement: `iam:PutUserPolicy` / `iam:AttachUserPolicy` (grant yourself admin), `iam:CreateAccessKey` (mint keys for a stronger user), `iam:PassRole` (hand a role to a service you control). A `*` in Action or Resource means all actions / all resources.

## Defence

- Keep `IAMReadOnlyAccess` off anything that does not need account-wide read; it is a complete map for an attacker.
- Never store a secret in IAM metadata (descriptions, tags, paths, Sids) - all of it is readable by anyone with `iam:Get*` / `iam:List*`.
- Alert on `GetAccountAuthorizationDetails` and broad `iam:List*` bursts from a non-admin principal.
