# OpsHub hosted mode

The Next.js dashboard can use a hosted account service. Each GitHub identity gets one personal workspace. A paired connector opens an outbound WSS connection from a dedicated existing OpsHub runtime. Its Django database, collector, runbooks, Chroma collection and diagnostic engine belong to that workspace. The hosted service persists account and billing identifiers, sessions, monthly analysis counts and completed report text. Incident lists, settings, evidence and document uploads travel through the relay and are not queued or stored there. The existing self-hosted entry points continue to work independently.

## Run the hosted stack

Check out both SaaS changes with the backend and Frontened repositories alongside one another. Configure DNS, OPSHUB_DOMAIN and the GitHub OAuth app credentials described below. From the backend root, run `docker compose -f hosted/compose.yaml up --build -d`. Use OPSHUB_FRONTEND_DIR if the frontend checkout is elsewhere. Caddy terminates HTTPS and only the proxy publishes host ports. Keep the named volumes when upgrading. Each customer's private runtime and connector are deployed separately.

## Start the control plane

1. Build the dashboard with `NEXT_PUBLIC_OPSHUB_HOSTED=1` in the **build** environment. Keep server secrets out of frontend build variables. Start Next.js normally.
2. From the backend root, install `pip install -r hosted/requirements.txt`. Define `OPSHUB_PUBLIC_ORIGIN=https://ops.example.org` and `OPSHUB_ACCOUNT_DB=/persistent/accounts.sqlite3`. The database directory must exist and be writable only to the service account. Alternatively build `docker build -f hosted/Dockerfile -t opshub-gateway .` and mount a persistent volume at `/data`.
3. Register a GitHub OAuth app with callback `https://ops.example.org/account/callback`. Supply its `GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET` to the gateway. Users sign up and sign in through the same button. GitHub manages account recovery. Repository access is not requested.
4. Run `uvicorn hosted.app:app --port 8080 --workers 1 --no-access-log --ws-max-size 41943040`. Run **one gateway process/replica** because connector sessions are in memory. Frontend and API must share an HTTPS origin. An example Caddyfile forwards both HTTP and WebSocket requests. In containers bind the gateway to 0.0.0.0 on the private proxy network; publish the reverse proxy only. Limit unauthenticated login traffic at the ingress. Do not log request bodies, cookies, OAuth callback queries or authorization headers.
5. Use `GET /account/health` for readiness. Back up the account database using SQLite's online backup API (including restore testing); back up each dedicated runtime separately. A gateway restart drops in-flight requests. The connector reconnects and recorded history persists.

## Pair a workspace

Sign in, open Workspace settings, and choose **Create connector token**. Use one exclusive runtime installation per workspace, including its private SQL database, vector store, source credentials, local model configuration and traces. To onboard existing data the installation owner must explicitly pair that runtime. A connector with a different token must never be placed in front of the same runtime for another customer.

Set the same OPSHUB_WORKSPACE_ID and OPSHUB_API_KEY on the dedicated Django service, collector and connector. Restart the runtime after changing these deployment variables. The API requires both values on hosted requests and pins the workspace ID in SQL on the first successful handshake. A different workspace cannot use that database through the API. Chroma uses a workspace-named collection; for an explicitly adopted installation run `python manage.py rebuild_knowledge_index` with the workspace environment to populate it from that installation's documents. An unconfigured local installation keeps its original collection. Hosted readiness probes to the Django runtime must include the workspace and API key headers.

Run the collector as usual in the customer network. Run the following outbound connector beside Django; the dashboard and hosted service need no network route to Jenkins, Docker or Prometheus. Use read-only infrastructure credentials and disable background automatic remediation. Configure HTTPS/private transport if the connector and worker are on different machines.

```sh
export OPSHUB_RELAY_URL=wss://ops.example.org/account/connect
export OPSHUB_RUNTIME_ORIGIN=http://127.0.0.1:8000
export OPSHUB_WORKSPACE_ID="your-workspace-id"
export OPSHUB_BINDING_DIR=/persistent/opshub-connector
install -d -m 700 "$OPSHUB_BINDING_DIR"
# Supply OPSHUB_CONNECTOR_TOKEN and the runtime's OPSHUB_API_KEY via a secret manager.
# For authenticated incident updates also supply OPSHUB_OPERATOR_TOKEN, issued for the
# dedicated personal runtime's Django operator with manage.py drf_create_token USERNAME.
export OPSHUB_ALLOWED_ENDPOINTS='{"jenkins_url":["https://jenkins.internal"],"prometheus_url":["http://prometheus:9090"],"docker_host":["http://docker-proxy:2375"],"ollama_host":["http://ollama:11434"],"chroma":[["chroma","8000"]]}'
python -m hosted.connector
```

Supply the workspace ID as a literal value in the shell. Keep the connector binding directory with its runtime for the lifetime of that deployment. Endpoint allowlists apply to remote changes and probes. Configure additional per-service endpoints for Langfuse or Alertmanager before changing them from the dashboard. No operator token or private service API key is delivered to the hosted browser. Token rotation disconnects the existing connector immediately. To remove a runtime, revoke its token and stop the connector. Cloud users cannot submit executable tools, invoke tool execution, or request remediation through this gateway. Incident-linked diagnosis uses the paired runtime's existing knowledge retrieval.

## Plans and billing

By default each workspace gets a 14-day trial with up to 20 successful AI analyses per UTC calendar month. Configure `OPSHUB_TRIAL_DAYS`, `OPSHUB_TRIAL_LIMIT` and `OPSHUB_PAID_LIMIT` (default 500). Expiration prevents runtime access but retains account, billing and prior reports. Completed reports appear under Workspace settings; users can clear the history. `OPSHUB_REPORT_DAYS` defaults to 30; history is pruned on account activity. The past 100 reports are displayed. Retention of the runtime's own audit data is managed separately.

For payments configure Stripe Checkout, a monthly recurring Price, and the Stripe customer portal (enable cancellation). Set `STRIPE_SECRET_KEY`, `STRIPE_PRICE_ID`, and `STRIPE_WEBHOOK_SECRET`. Use a dedicated price and webhook endpoint `/account/webhook` for checkout.session.completed and customer.subscription.created/updated/deleted. Entitlements are reconciled against the provider's active subscriptions. Configure and exercise the complete lifecycle using test credentials before live mode. Price and currency are set on the Stripe Price. Without these credentials the trial works and checkout is hidden.

## Verification

Run `python -m unittest -v hosted.test_hosted` from the backend root. With real test services, pair two dedicated runtimes with matching incident IDs; sign in as each owner, observe its own telemetry, save a runbook, invoke an incident investigation, then verify history after sign-out/sign-in. Exercise live checkout, cancellation and restore in staging before production. This implementation targets a single-node pilot; team roles and horizontally distributed relays would need separate implementation.
