# Handoff
_Updated by the last agent session. Keep under 40 lines._

## Current state
- v0.3.0 on PyPI. Branch `feat/attack-paths` adds `iam-audit paths` (unreleased).
- 111 tests pass; total coverage 85.0% (was 82% and failing the 85% gate before this branch).

## What changed last session
- New `cloud_iam_auditor/attack_paths.py`: loads authorization-details exports, builds
  privilege-escalation edges, BFS to admin, table/JSON/Mermaid output.
- New `paths` command in `main.py`, fixtures `tests/fixtures/authz_account_{a,b}.json`,
  `tests/test_attack_paths.py`, README section, CHANGELOG entry.

## Next steps
- Owner: review/merge the draft PR, then bump version and publish if wanted.
- Possible: evaluate common Condition keys, permission boundaries and SCPs.

## Open questions / gotchas
- Condition blocks are not evaluated; edges relying on them are marked `conditional`.
- AWS-managed policies are only known if present in the export, except
  AdministratorAccess and IAMFullAccess, which are built in.
- `ruff format --check` was already failing on 30 files before this branch; not touched.
