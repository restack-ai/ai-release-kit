# Who owns a release?

Begin with one decision. What bytes will a user receive, or which immutable builds will serve traffic? Assign owners to those items. A product may use one repository or twenty.

For an independently versioned runtime and model, [select their reviewed commits](multi-repo.md) in the product repository. The product maintainer owns that combination and the shared policy.

## Responsibility by decision

| Decision | Person doing the work | Accountable reviewer | Evidence |
| --- | --- | --- | --- |
| Choose the release boundary and support window | Release maintainer | Product owner or lead maintainer | Release record and support index |
| Resolve software inventory and notices | Application maintainer | Component lead | Review of exact package versions and licenses |
| Explain model origin, evaluation and permitted use | Model maintainer | ML lead | Model card, weight digest, source revision and any private registry pin |
| Verify rights and privacy for data and retrieval indexes | Data steward | Data owner | Restricted lineage and redistribution decision |
| Maintain scanners, builds and workflow permissions | AI platform engineer | Platform lead | Version pins, reviewed workflow changes and test results |
| Assess exposure and approve temporary exceptions | Security reviewer | Designated risk owner | Expiring exception and follow-up task |
| Verify candidate, approve publication and enable rollback | Release maintainer | Release approver | Tag, commit, ZIP digest, approvals and destination |
| Triage a new advisory | Security contact and affected maintainer | Incident lead | Affected releases, mitigation, retest and communication |
| Review findings in supported releases | Security reviewer and component maintainer | Designated risk owner | Approved VEX version, review notes and remediation task |

**Small projects.** One maintainer can own code, model and packaging. Ask a second maintainer to review exceptions and workflow changes when possible. If working solo, document who made the decision, disclose the absence of an independent review and arrange an external review for high-impact exceptions. A name in JSON is a declaration. Repository controls and signed decisions establish who approved it.

**Larger teams.** Platform engineers provide reusable build steps and access controls. Component owners resolve inventory gaps and vulnerabilities. Security manages policy and incident response. Release maintainers verify the final combination. Name a backup contact for each supported component.

## Map deliverables to the inventory

| Example | Put in the release inventory | Keep in the supporting record |
| --- | --- | --- |
| Python SDK in a download | Exact shipped package and bundled dependencies | Build environment, optional extras and source commits |
| API and worker from a monorepo | One component for each independently shipped image | Build target, platform, export receipt and CI run |
| One library assembled from multiple repositories | One component for the delivered build | Each contributing repository, immutable commit and scan result |
| Shipped model | Exact weight bytes, version, supplier, rights and card | Training runs, evaluation report, base model, dataset evidence and any private registry pin |
| Shipped retrieval index | Versioned data component with a file digest | Chunking versions, source rights, privacy and deletion process |
| Hosted third-party model API | Record a service dependency in the deployment ledger | Provider, offered identifier, pinned revision if available, retention terms and fallback |
| Build-only tooling and infrastructure | Include it when delivered as a product | Otherwise retain separate build and deployment evidence |

### Example change

The same application now uses a new model. Assign the model a new version, assess its license and card, lock its new digest and create a new product version. Keep the application version if its bytes did not change. Rescan that application with current vulnerability data. Validate the exact app and model together, including compatibility and rollback. The previous model remains discoverable under the previous release.

## Hosted AI platforms

For a hosted service, take a snapshot of the running configuration after rollout. Match observed image digests, model revisions, prompt and retrieval configuration, region and fallback route to the approved deployment plan. Reconcile partial rollouts and canaries separately. Record an unresolved provider revision as unknown. Do not invent a model digest for a remote API. A registry pin covers the file you downloaded. It gives no evidence of the model version that a service loads.

Use the [deployment record](../templates/deployment-record.md) in a restricted system. A production integration should collect the observed state through read-only APIs, produce a service inventory, and flag unexpected changes. This starter handles the local file and Docker archive part only. Keep restricted weights and customer data out of public Actions runs.

## Model and data review

1. Confirm supplier, immutable source revision, base model license, attribution, redistribution rights, and rights for adapters and derived weights. Keep sensitive contracts and dataset records private.
2. Compare the supplied digest with an independently trusted reference. For a [registry pin](registry.md), check `digest_basis`. The value `first-download` means that the digest came from the download itself. Confirm it with the publisher. Treat weights, tokenizers and custom loading code as untrusted inputs. Use isolated, resource-limited evaluation with no production credentials. Review any required loader code separately.
3. Evaluate the actual served model for the intended task. Record metrics, regressions, safety limitations and a rollback target. For retrieval or agent applications, test data isolation, prompt injection resistance and tool authorization.
4. Check training and evaluation data for prohibited material and personal information. Check whether embeddings or model artifacts can expose restricted data. Publish only approved summaries.
5. Document the decision in a [model card](../templates/model-card.md). A successful hash check only identifies bytes. It gives no evidence about accuracy, poisoning, bias, privacy or safe execution.

## Registry access and offline work

Give registry credentials only to the people who run `pin-model` or `fetch-models`. Reviewers and build machines can work from a copy of the [model store](registry.md).

| Command | Contacts a model registry | Needs for a pinned model |
| --- | --- | --- |
| `pin-model` | Yes | A store it can write to |
| `fetch-models` | Only if weights are missing from the store | The reviewed pin files |
| `check`, `scan` | No | The weights. If you supply a store, both commands require the pin file too. Otherwise they warn that the pin was not checked. |
| `candidate` | No | The weights and pin files |
| `attest` | No | The weights and the candidate's private evidence |
| `demo`, `lock`, `export-component`, `verify`, `verify-attestation` | No | The weights |
| `monitor` | No | Neither. It reads enrolled SBOMs. |
| `dashboard` | No | Neither. It reads saved monitor evidence and uses no network. |

The weights can be in the payload directory or the store. `scan`, `candidate` and `monitor` still update the Grype database over the network, and `fetch-sources` still contacts GitHub.

## After publication

Track supported versions and designate a primary and backup security contact. Route CI failures to maintainers through existing notification channels. Test that route following ownership changes. Rescan stored public SBOMs weekly and after urgent alerts. Retain native scanner reports privately when more matching context is needed.

### Work through the findings

`monitor` writes a private `dashboard.html` beside its evidence. Read it after every run. A passing run can still contain findings below the threshold.

1. Fix incomplete releases first. Their findings are unknown.
2. Handle blocking and unreviewed findings, then reviews that are stale or close to their 90-day limit.
3. Record each decision in the [VEX draft](vex.md#review-a-draft) and have the risk owner approve it. A `not_affected` statement needs evidence from the shipped build.
4. For an `affected` finding, assign an owner and a due date in your tracker. Check the suggested fix versions, then patch, rebuild, retest and publish a new version. Start before the review expires.
5. Enroll the new release and review its findings separately. A statement applies to one SBOM, so earlier decisions do not carry over.
6. Tell users of the old release to upgrade. Its findings stay visible until you [end its support](../supported/README.md).

A VEX statement records a decision about a finding. It does not lower the threshold, replace a [policy exception](profile.md#handle-a-vulnerability) or approve a release.

### Respond to an incident

For a newly reported problem, open a restricted incident record. Record the first awareness time in UTC, affected versions and digests, exposure, fix availability and active exploitation indicators. Confirm receipt with the incident lead and escalate through a backup channel if needed. Pause affected distribution when warranted. Assess reporting duties with qualified reviewers. Patch, rebuild, retest and publish a new immutable version. Notify affected users and link the advisory to the corrected release.

### Keep the records

Choose a retention period from support commitments, contracts and applicable obligations. Record where evidence is kept and who can retrieve it. Keep each approved VEX version with the monitor evidence it was checked against. A short-lived CI artifact expires independently of the support window.

For a registry-pinned model, keep the pin file and the weights in restricted storage for the whole support window. The registry can delete or restrict the model. With the pin file, `fetch-models` can restore lost weights while the registry still serves the same model record and bytes at the same address. A lost pin file cannot be recreated because it contains a random value. Recover it from your backup or the candidate's private evidence. Otherwise pin and review the model again. `verify` needs the weights but does not need the pin file.
