# Permissions each cloud needs

CloudShield only reads configuration. These roles grant what the collectors call and nothing else; none of them can read objects, rows or secret values.

**None of this has been run against a real cloud account.** The AWS policy is checked against the code: `tests/test_readonly.py` fails if the policy, the allow-list in `backend/cloudshield/collectors/readonly.py` and the calls seen against moto drift apart. The Azure and Google roles were written by hand from the calls in the collectors, and no test or cloud has confirmed the permission names. If one is missing, the scan is marked partial and names the call that was refused.

| Cloud | File | How to use it |
|---|---|---|
| AWS | [`aws-policy.json`](aws-policy.json) | Attach to a role CloudShield assumes. Require an external ID in the trust policy when the role is in another account. |
| Azure | [`azure-role.json`](azure-role.json) | Put your subscription in `AssignableScopes`, then `az role definition create --role-definition @azure-role.json` and assign it at subscription scope. |
| Google Cloud | [`gcp-role.yaml`](gcp-role.yaml) | `gcloud iam roles create cloudshieldReader --project PROJECT_ID --file gcp-role.yaml`, then bind it to a service account on the project. |

The process that assumes the AWS role also needs `sts:AssumeRole` on that role's ARN. `sts:GetCallerIdentity` needs no permission.

## Connecting an account

Live collection is off by default. Start with `CLOUDSHIELD_ENABLE_LIVE=true` and give the process credentials the way each SDK expects (an instance role, a workload identity, or a named profile). Then add the account under Cloud accounts. CloudShield stores references only, such as a role ARN, profile name, subscription or project. It never stores a key.

## The guard in the process

The role is one of two protections. The other sits at the transport boundary of each SDK and refuses anything that is not a known read before a byte is sent:

- AWS: a `before-call` handler with an allow-list of operations.
- Azure: a pipeline policy that lets only `GET` through.
- Google: an HTTP wrapper that lets through `GET` and one read that uses `POST`, `projects.getIamPolicy`.
