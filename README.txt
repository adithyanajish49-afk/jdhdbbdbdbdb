# XENORA Hosting — XENORA AI integration

This is an update to the existing XENORA Telegram hosting project. It retains the
existing Telegram bot, SQLite database, approval flow, process manager, deployment
worker pool, Railway `Procfile`, and `railway.toml`.

## XENORA AI

XENORA AI is an opt-in internal project editor, not a general-purpose bot chat.
It is opened from **✨ XENORA AI** on an owner's individual hosted-bot management
screen. Ordinary messages to the main hosting bot do not start AI processing.
Sessions are bound to the Telegram owner ID and deployment ID, expire, and can
be cancelled with `/cancel`.

The AI provider returns structured file changes only. The editor:
- Reads bounded text source files from the selected deployment only.
- Excludes `.env`, secret-named files, binary files, dependency caches and common
  build directories from AI context.
- Rejects absolute paths, traversal paths, unsupported extensions and oversized edits.
- Applies edits to a staging copy and validates Python syntax (plus Node/PHP syntax
  when the relevant local runtime is installed).
- Runs the existing source-inspection agents and mandatory threat checks on the
  modified candidate before execution.
- Creates a persistent backup, replaces only the selected deployment, then invokes
  the existing process manager and checks its real startup-grace result.
- Attempts rollback and restart of the prior files if the updated process fails.

Automatic deployment repair is attempted only after the existing approval workflow
has authorized deployment and the normal startup plus existing narrow Python
missing-module recovery have failed. AI repair attempts are bounded. The edited
candidate is checked by the mandatory source security policy before it is started.
AI never approves a pending deployment.

## Provider configuration

XENORA AI is enabled and configured directly in `config.py`; no new XENORA AI
Railway Variables are required. The source-configured provider chain uses the
Kilo AI Gateway's anonymous-access mode with model IDs tagged `:free`, with a
second configured free-model fallback. The gateway documents anonymous access
for free models only and applies per-IP rate limits. Availability and limits are
controlled by the provider and may change.

The provider requests use the documented OpenAI-compatible
`/chat/completions` endpoint and structured JSON response format. To change the
provider or models, edit `XENORA_AI_PROVIDERS` in `config.py`. No existing
BOT_TOKEN, FamGateway API, UPI, database, storage, or other hosting configuration
has been removed or renamed. Existing required platform configuration remains
unchanged; this change only removes the need to add AI-specific Railway variables.

## Credential handling

XENORA AI is instructed not to receive `.env` and secret-named files, and source
content is redacted for common inline credential patterns. Existing hosting token
storage remains encrypted by the platform's existing Fernet mechanism. Do not ask
the model to handle secret values. Configure secrets through protected platform
environment variables or the existing authorized hosting configuration workflow.
The current AI file editor deliberately does not write secret files or expose
stored tokens to the provider.

## Security and deployment limitations

- This platform's existing process manager is process-level, not a per-customer
  container/VM boundary. Uploaded customer code runs with the Railway service's
  operating-system privileges. Static inspection is not a malware-proof sandbox.
  Run mutually untrusted workloads in separate isolated services/containers.
- Existing approval remains authoritative. AI cannot approve uploads. AI-edited
  candidates are rechecked against mandatory threat indicators before restart;
  the heuristic scanner is not a complete malware classifier.
- The AI editor does not run arbitrary model-supplied shell commands or install
  arbitrary packages. It can update source and dependency manifests; a package
  change may require a later controlled deployment/install cycle.
- Process health verification uses the existing process manager's startup grace
  check, not an application-specific health endpoint. A process can still fail
  after the grace period and is handled by the existing watcher.
- The current editor is intended for text source/configuration edits, not binary
  assets or secret-store mutation. Existing token-change and admin configuration
  paths remain separate.
- Multi-replica deployments sharing one Telegram token and SQLite volume need a
  distributed lock; use one Railway worker replica unless you add that control.
- Live AI provider calls, Telegram callback behavior, customer deployment, and
  Railway process lifecycle cannot be certified from an offline archive.

## Files

- `main.py` — existing Telegram bot, approval workflow, deployment manager and AI UI.
- `config.py` — environment-driven configuration including AI limits.
- `deployment_agents.py` — existing read-only source inspection agents.
- `xenora_ai.py` — restricted provider client, source context, staged editing,
  validation and project replacement.
- `requirements.txt` — existing required Python dependencies.
- `Procfile`, `railway.toml` — preserved Railway worker configuration.
- `owner_qr.jpg`, `xenora_logo.png` — root-level branding/payment assets.
- `database_migration.sql` — preserved idempotent XENORA AI metadata migration.

## Validation report for this archive

Performed offline:
- Python compilation of `main.py`, `config.py`, `deployment_agents.py` and
  `xenora_ai.py`.
- Source-editor smoke test covering staging, backup preservation, Python syntax
  validation and traversal-path rejection.
- Static review of the existing approval claim, owner-scoped bot lookup, process
  start/stop functions and callback routing.
- Confirmed that the XENORA AI message handler is restricted to an active,
  owner/deployment-bound session and that random messages return without AI calls.

Not performed:
- Live Telegram `/start` and callback tests.
- Live provider authentication or AI source-edit call (no provider credentials
  supplied).
- Live Railway deployment, runtime process restart or real customer project repair.
- End-to-end rollback against a running hosted Telegram bot.
These require the deployment environment, persistent volume, Telegram credentials,
provider key/model and representative customer projects.

## GitHub upload (flat root layout)

1. Extract `XENORA_HOSTING_WITH_AI_FLAT.zip` on your device.
2. Open the existing XENORA GitHub repository.
3. Click **Add file → Upload files**.
4. Select **all files inside the extracted directory** (including hidden
   `.gitignore` if your file picker allows it).
5. Upload those files directly into the repository root.
6. Commit the changes.
7. Connect or redeploy the existing Railway service.

Important: select the files *inside* the extracted directory. Do not upload the
extracted directory itself as a nested folder. Keep the Railway Volume mounted at
the existing `/app/storage` path (or preserve your current `STORAGE_DIR` setting)
and retain the existing protected service variables such as `BOT_TOKEN` and
`FAMGATEWAY_API_KEY`.

## Flat archive notes

All application and deployment files are at the archive root. `owner_qr.jpg` and
`xenora_logo.png` are root-level assets; `main.py` already checks these root paths
before its legacy `assets/` fallback. `database_migration.sql` preserves the
original idempotent XENORA AI metadata migration; normal startup continues to
create/upgrade these tables through `init_db()` in `main.py`.

The Python modules are intentionally kept separate. `main.py` imports
`config.py`, `deployment_agents.py`, and `xenora_ai.py`; keeping those modules
separate avoids a risky merge of configuration, deployment orchestration, and
source-editing responsibilities while preserving their existing import names.
