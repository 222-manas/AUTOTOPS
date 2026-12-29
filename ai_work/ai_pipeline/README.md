# AI Work — Incident Response Pipeline

This component consumes durable incidents or normalized incident JSON from the observability Watcher and runs diagnosis, validation, remediation proposal, approval handoff, recovery-result handling, and reporting.

## Modules

- `api.py`, `api_store.py`, `manage_api_users.py` — versioned FastAPI, persistent scoped accounts, revocable sessions, review decisions and audit. See [API guide](API_GUIDE.md).
- `approval_store.py` — durable reviewer authorization, decisions, expiry and audit. See [human approval guide](HUMAN_APPROVAL.md).
- `execution_store.py` / `execute_remediation.py` — persistent claims and explicitly invoked Kubernetes eviction, with server dry-run by default. See [controlled remediation](CONTROLLED_REMEDIATION.md).
- `incident_loader.py` — loads and validates the shared incident JSON contract.
- `diagnoser/` — diagnostic context, exact evidence references, mock/Ollama diagnosis, and strict output validation.
- `fixer/` — deterministic remediation policy, legacy approval manager, dry-run execution handoff, and the restricted Kubernetes adapter. See [policy guide](REMEDIATION_POLICY.md).
- `recovery/` — legacy synthetic recovery-result validation.
- `recovery_store.py`, `recovery_worker.py`, `recovery_probe.py`, `recovery_task.py` — persistent automatic read-only recovery verification and safe workload hold release. See [recovery monitoring](RECOVERY_MONITORING.md).
- `reporter/` — incident report generation.
- `analysis_worker.py` / `analysis_task.py` — durable automatic background analysis, deadline isolation, bounded retries and restart recovery. See [worker guide](ANALYSIS_WORKER.md).
- `runner.py` — CLI entry point that processes a Watcher incident into a validated diagnosis and proposed remediation.
- `tests/` — end-to-end, loader, schema, runner, and pipeline tests.

## Install and test from repository root

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest .\observability\watcher\tests -v
python -m pytest .\ai_work\ai_pipeline -v --ignore=ai_work/ai_pipeline/diagnoser/test_ollama.py --ignore=ai_work/ai_pipeline/tests/test_ai_pipeline.py --ignore=ai_work/ai_pipeline/tests/test_all_incidents.py
```

The ignored tests require Ollama at `http://localhost:11434` with `llama3.2:3b`. To run those tests, start Ollama, pull the model, and run the full AI pipeline test command. Sample incidents are in `ai_work/examples/`; schemas are in `ai_work/schemas/`.

## Run the integrated incident runner

Deterministic local smoke test:

```powershell
python -m ai_work.ai_pipeline.runner .\ai_work\examples\incident-CrashLoopBackOff.json --diagnoser mock --output .\artifacts\incident-analysis.json
```

Use the local LLM:

```powershell
ollama pull llama3.2:3b
python -m ai_work.ai_pipeline.runner .\ai_work\examples\incident-CrashLoopBackOff.json --diagnoser ollama --output .\artifacts\incident-analysis.json
```

The result includes the incident, validated diagnosis, and remediation proposal. Its status is `AWAITING_HUMAN_APPROVAL`. The runner does not approve, execute, or claim recovery. Authoritative approvals require the persistent store and scoped reviewer flow; the JSON runner alone does not authorize anything.

**Execution boundary:** the analysis pipeline prepares handoffs only. The separate Part 6 executor can submit a controlled single-pod eviction after current approval and live safeguards. See the [operator guide](CONTROLLED_REMEDIATION.md). Tests simulate execution and recovery; they do not prove real Kubernetes resources were changed.
