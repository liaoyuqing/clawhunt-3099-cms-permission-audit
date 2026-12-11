# Permission matrix

## Roles

| Role | Purpose |
| --- | --- |
| `site_editor` | drafts and submits content |
| `site_reviewer` | reviews, publishes and rolls back content |
| `site_admin` | every write action, including administration |

## Actions

| Action | editor | reviewer | admin |
| --- | --- | --- | --- |
| `content.draft.create` | yes | no | yes |
| `content.draft.update` | yes | no | yes |
| `content.media.upload` | yes | no | yes |
| `content.submit` | yes | no | yes |
| `content.approve` | no | yes | yes |
| `content.reject` | no | yes | yes |
| `content.publish` | no | yes | yes |
| `content.rollback` | no | yes | yes |
| `admin.visit_slot.update` | no | no | yes |
| `admin.lead_sync.retry` | no | no | yes |
| `admin.application.delete` | no | no | yes |
| `admin.privacy_policy.publish` | no | no | yes |

The matrix is defined once in `app/permissions.py` (`ROLE_PERMISSIONS`) and seeded
into `site_role`, `site_permission` and `site_role_permission` by the migration.
`tests/test_permission_matrix.py` asserts that the seeded rows match the Python
constant for every role and action.

## Denial contract

A missing action raises HTTP 403 before the request body is processed:

```json
{
  "detail": {
    "code": "permission_denied",
    "required_action": "content.approve",
    "roles": ["site_editor"]
  }
}
```

Roles come from the signed `X-IAM-Token` claim set; the same token supplies
`org_id` and `site_id`, and every query filters on both. Cross-org and cross-site
identifiers therefore resolve to 404 rather than leaking existence.

## Self-review rule

`_enforce_self_review` in `app/routers/content.py` compares the actor with
`content_version.submitted_by`:

- different actor: allowed, `self_review=false`;
- same actor and `SITE_ALLOW_SELF_REVIEW=1`: allowed, `self_review=true`;
- same actor and the flag off: HTTP 403 `self_review_forbidden`.

The check runs for approve and reject, after the permission check, so an editor
still gets `permission_denied` rather than `self_review_forbidden`. `site_admin`
holds every action and is therefore subject to the same self-review rule.

Permission separation is independent of role stacking: `site_admin` holds
`content.approve`, yet `test_admin_cannot_approve_own_submission` and
`test_admin_with_stacked_editor_role_still_cannot_self_review` both receive HTTP 403
`self_review_forbidden`. Only a different actor, or the operator flag, allows the
review to progress.
