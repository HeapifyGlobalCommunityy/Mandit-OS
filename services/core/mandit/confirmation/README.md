# confirmation

Local design notes for this module. Spec: see docs/modules/.

## Status (2026-12-04)

Implemented: display payload rendered by Mandit, challenge, signed approval, expiry, `GET /v1/confirmations/{id}` and `POST /v1/confirmations/{id}/respond` (module 04 R5). Tests: `tests/test_confirmation_service.py`, `test_confirmation_api.py`.

Not yet: the console confirmation screen (R6); the console app does not exist.
