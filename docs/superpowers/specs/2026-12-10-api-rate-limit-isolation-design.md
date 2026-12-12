# API Rate Limit Isolation

Admin mutation and enrollment quotas should be independent for each authenticated bearer credential so one operator cannot exhaust another operator's quota. Identify credentials by a SHA-256 fingerprint, keep per-class sliding fixed-window buckets in a bounded map, and fail closed with 503 if the map is full. Raw credentials must never be retained.

Approaches considered: preserve one shared bucket (simple but permits cross-credential throttling); use per-credential buckets without a capacity (isolated but unbounded); use per-credential, per-class buckets with fixed capacity and expired-entry cleanup (selected because credentials are finite and memory remains bounded).

The implementation changes the API limiter and authorization middleware, adds unit/API regression coverage for isolation and capacity, and documents the behavior. Existing limits, fixed-window timing, audit behavior and idempotency semantics remain the same.
