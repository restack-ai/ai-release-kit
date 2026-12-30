# Deployment record

Keep one restricted record per rollout, region and traffic cohort.

| Item | Approved value | Observed value | Evidence or action |
| --- | --- | --- | --- |
| Release version, source commit and workflow run | | | |
| Image digest per service and target platform | | | |
| Image export SHA-256 and export receipt if used | | | |
| Model provider, revision and loaded weight hash | | | |
| Tokenizer, adapter and runtime versions | | | |
| Prompt template and retrieval index revisions | | | |
| External API route, data terms and fallback | | | |
| Infrastructure commit and configuration version | | | |
| Public inventory, private evidence and rollback target | | | |
| Monitor scan time, open findings and VEX version if used | | | |

Record the operator, approver, UTC observation time, rollout percentage,
monitoring owner and decision to continue, pause or roll back. Record references
to access-controlled settings only. Never paste credentials or live user data.
