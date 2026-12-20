# FindIt.AI Automation Workflows (`workflows/`)

This directory holds n8n workflow templates and authenticated webhook contracts for FindIt.AI Stage 7 notifications and recovery reminders.

## Architecture & Security Principles

- **Server-side dispatch only**: Frontend code never sees `N8N_WEBHOOK_URL` or `N8N_API_KEY`.
- **Authentication**: Every webhook call includes `X-N8N-API-Key` and an HMAC-SHA256 signature header `X-FindIt-Signature: sha256=<hex>` computed over the exact JSON request body using `N8N_API_KEY`.
- **Idempotency**: Every payload includes a deterministic `event_id` and `X-Idempotency-Key` header (`EVT-...`) so background retries never send duplicate notifications.
- **Privacy scrubbing**: `private_traits`, `private_details`, `private_identifying_details`, `verification_answers`, emails, phone numbers, tokens, and exact coordinates are stripped before leaving the backend.
- **Authority boundary**: n8n is used strictly for outbound workflow automation and reminders — never for authorization decisions, claim approvals, or marking items recovered.
- **Graceful unavailability**: If `N8N_WEBHOOK_URL` is blank, FindIt.AI continues functioning normally and reports `n8n_configured: false` via `/api/v1/items/services-status`.

## Supported Workflow Events (8)

1. `lost_report_created` — Triggered when a lost report is created (`report_id`, `category`, `public_location`).
2. `found_report_created` — Triggered when a found report is created (`report_id`, `category`, `public_location`).
3. `potential_match_found` — Triggered when the Stage 5/7 matching engine persists a new match above threshold.
4. `claim_submitted` — Triggered when a claimant submits an ownership claim (`claim_id`, `found_report_id`).
5. `claim_info_requested` — Triggered when the finder or admin requests additional ownership clarification (`claim_id`).
6. `claim_decided` — Triggered when an ownership claim is approved or rejected (`claim_id`, `decision`, `status`).
7. `recovery_handoff_reminder` — Triggered when a recovery handoff window is scheduled or updated (`recovery_id`, `claim_id`, `recovery_status`, `handoff_location`, `scheduled_time_utc`).
8. `admin_security_alert` — Triggered when FraudShield opens a human-review security alert (`alert_type`, `severity`).

## Template File

- `findit-notification-router.json`: Importable n8n workflow template containing the authenticated Webhook Trigger, payload normalizer, and 8-branch Switch node keyed on `event_type`.

## Required Environment Variables

```env
N8N_WEBHOOK_URL=https://your-n8n-instance.example/webhook/findit-events
N8N_API_KEY=your-long-random-shared-webhook-secret
N8N_TIMEOUT_SECONDS=5.0
N8N_MAX_RETRIES=2
```
