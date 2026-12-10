# Endpoint Resource Limit

The controller currently lets native, `vnet run`, and Docker endpoint allocations grow without a durable per-network ceiling. Add a fixed limit of 1,024 endpoint records per network. Count active endpoint rows and pending endpoint cleanup tombstones in the same immediate allocation transaction; unbound Docker IPAM leases do not count until bound to an endpoint. Apply the same check to native and Docker endpoint allocation so concurrent requests cannot exceed the limit.

Return a typed controller error and a stable HTTP `409 endpoint_limit_exceeded` response. Docker receives the typed error message through its protocol `Err` field. Document the limit and verify boundary, tombstone, native/Docker, and concurrent allocation behavior. No configuration knob is added in this release.
