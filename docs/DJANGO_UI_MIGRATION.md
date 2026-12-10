# Django UI migration — phase 1

This branch introduces a local, opt-in Django operator console without changing the existing REST API or hosted gateway. The existing Next.js dashboard remains available during migration. Do not delete or archive it yet.

## Run locally

1. Rotate all credentials previously committed to the public repository, especially the Django signing key. Generate a new key locally with `python -c "import secrets; print(secrets.token_urlsafe(48))"`; store it outside source control.
2. Install dependencies with `python -m pip install -r requirements.txt`. Set the database and other runtime environment variables for your existing installation.
3. Set `OPSHUB_DJANGO_UI_ENABLED=1`, `DJANGO_SECRET_KEY` to the new key, and `DJANGO_DEBUG=1` for local HTTP development only.
4. Run `python manage.py migrate`, then `python manage.py createsuperuser` (or provision an active staff operator securely).
5. Start `python manage.py runserver 127.0.0.1:8000`. Visit http://127.0.0.1:8000/ui/ and sign in.
6. Run the existing collector separately in production using `python manage.py collect_telemetry`. Never start duplicate collectors for the same installation.

The console is deliberately disabled by default and disabled on a workspace-bound runtime. For production use HTTPS, DEBUG=0, a private ingress, login rate limits and managed secrets. Secure session/CSRF cookies are enabled when the UI is enabled in production. Docker collects static files at build time; WhiteNoise serves them under Gunicorn. When using a reverse proxy, configure trusted proxy headers and allowed hosts appropriately. Existing Jenkins deployment is not migrated in this phase.

## Verification

```sh
python manage.py check
python manage.py test apps.dashboard --noinput
python manage.py collectstatic --noinput
```

Phase 1: login/logout, staff-only access, shared responsive shell, read-only telemetry with 15-second non-overlapping refresh, source freshness, Docker and Jenkins tables, raw Prometheus samples, filtered/paginated incident list, incident details and event history. No browser API keys or Node build step.

## Remaining migration gates

- Incident handoff and operator roles; share domain services with the REST API.
- Knowledge collection/document CRUD, upload and search.
- AI chat and reports; explicitly separate remediation approval and isolated execution.
- Settings and service probes; preserve secret masking and endpoint policies.
- Feature/visual parity, accessibility and browser tests.
- Hosted account/workspace UI, connector boundary and deployment topology.
- Security hardening of the legacy REST API, credential rotation/removal from Git history and runtime configuration.
- Deployment validation, rollback rehearsal and retirement of Next.js only after acceptance.

Do not merge or deploy before CI and manual verification. The new console does not fix legacy API authorization or sandbox vulnerabilities.

## Phase 2 — incident handoff and knowledge base

The UI now supports authenticated handoffs and changes to acknowledged/investigating only, using the same transactional domain operation as the REST API. Staff accounts need the specific Django permission `incidents.change_incident`. Knowledge writes use `knowledge.add_knowledgedocument` and `knowledge.change_knowledgedocument` for ingestion (deduplication can update existing content), change for editing, delete for archival, and add/change collection permissions. Superusers have these permissions; grant only required permissions to staff through Django groups. No manual resolve or collection deletion in the new UI. Text and hybrid search, collection selection, PDF/text/Markdown ingestion, edit and confirmed soft archive are available. SQL is authoritative; indexing failure is reported without discarding the saved runbook. The UI does not execute any AI remediation. Hosted integration remains pending.

Run `python manage.py test apps.dashboard apps.incidents.test_api apps.knowledge.tests --noinput` before merge. Real Chroma, PDF parsing and browser verification are still required.

## Phase 3 — AI Lab and MCP catalog

Run migrations, then start the diagnostic worker separately from Gunicorn and the collector: `python manage.py run_diagnostics_worker`. The command requires the same enabled local UI and database configuration. A single worker is recommended initially; `--once` processes at most one queued job. The queue is persisted in SQL; one active job per operator, compare-and-swap claim, owner-only results, up to three prior completed turns in a follow-up chain, and permission checks before execution. Grant `dashboard.add_diagnosticjob` only to trusted staff. The worker always requests diagnosis with remediation disabled, including when the old automatic remediation setting is enabled. The report displays bounded plain text, evidence, recommendations, verification, engine state and trace identifier. A crashed worker can leave a running job; an administrator must investigate and clear it manually before retrying. No automatic retry or timeout recovery is implemented yet. Reports persist until administrative deletion; define a retention policy before production.

MCP catalog: `mcp.view_mcptool` for viewing and versions, add/change for draft management and delete for confirmed archival. New/edited tools are drafts; active tools are not editable in the new UI. No activation, manual execution or automatic remediation path is added here. The legacy API remains outside this permission boundary and must be secured before enabling production access. Existing collector auto-remediation remains independent; disable it for diagnostic-only installations. Human approval and isolated executor redesign are a separate security gate, not completed by this phase.

## Phase 4 — System settings

Grant staff `mcp.view_systemsetting` for viewing and additionally `mcp.change_systemsetting` for writing and testing. Settings are saved per integration, with atomic writes, actor audit, masked password inputs, validation and saved-target-only probes. Configure an exact destination allowlist in the runtime environment (same environment on the web/worker/collector):

```json
{"ollama_host":["http://ollama:11434"],"docker_host":["http://docker-proxy:2375"],"jenkins_url":["https://jenkins.example.internal"],"prometheus_url":["http://prometheus:9090"],"alertmanager_url":["http://alertmanager:9093"],"chroma_host":["chroma:8001"],"langfuse_base_url":["https://langfuse.example.internal"]}
```

Set the JSON string as `OPSHUB_UI_ALLOWED_ENDPOINTS`. Replace examples with your real deployment-owned, trusted addresses. Do not allow arbitrary hosts. The allowlist applies to new console changes and probes, not the legacy API or downstream networking. Enforce network egress restrictions and trusted DNS in production; hostname checks alone do not prevent DNS rebinding. Credential writes require a separate `OPSHUB_CREDENTIAL_KEY` (generate securely with `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`). Store in a secret manager, never Git. All processes need the same key. New writes use authenticated Fernet encryption when this key is configured; legacy v1 remains readable with the original Django signing key, so rotate/re-enter existing credentials deliberately. Do not lose the credential key; no automatic bulk migration or rotation is implemented. Changing a credential endpoint requires re-entering an existing credential. Connection tests reject redirects, use saved settings only and do not save changes. The UI allows disabling but not enabling automatic remediation; embedding model changes, destructive index rebuild, sample trace writes and legacy API access control remain separate work. Real network and browser verification still required.
