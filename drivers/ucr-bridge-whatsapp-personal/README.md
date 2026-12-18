# Experimental WhatsApp personal bridge

This opt-in Linked Devices provider uses the existing UCR Driver ABI v1, not a second message runtime. It supports text only; bridged messages are external and do not gain MLS/E2EE guarantees in UCR. The protocol is unofficial and live Meta authentication has not been validated. Use a disposable test number; account restrictions are possible. Do not enable on production until live lifecycle and restart/recovery acceptance pass.

## Build and tests

Go 1.27.3 is pinned by `go.mod` and CI. From this directory: `CGO_ENABLED=0 go vet -mod=readonly ./...`, `CGO_ENABLED=0 go test -mod=readonly ./...`, `CGO_ENABLED=0 go build -mod=readonly .`. CI also builds Windows amd64. No live credentials are needed.

## Local configuration (disabled by default)

Example driver JSON (enable only for an authorized test):

```json
{
  "enabled": false,
  "provider_id": "vendor.whatsapp.personal",
  "listen_endpoint": "unix:///run/ucr/whatsapp-personal.sock",
  "hmac_secret_file": "/etc/ucr/whatsapp-driver.secret",
  "state_dir": "/var/lib/ucr/whatsapp-personal"
}
```

The secret must be at least 32 bytes and shared only with UCR; restrict file permissions to 0600. Set `UCR_ENABLE_PERSONAL_BRIDGES=1` and append an entry to the existing `UCR_BRIDGE_DRIVERS_CONFIG_FILE` with `provider_id`, `account_mode: "personal"`, `endpoint` and `hmac_secret_file` matching the sidecar. Windows can use loopback HTTP. Never expose the driver over the public network. QR images are generated on the local driver; no QR credential is sent to a third-party image service.

## State and recovery limitations

The UCR encrypted session blob binds a version of the provider bootstrap; the sidecar must also preserve its own mutable WhatsApp cryptographic SQLite state in a private local directory (0700, DB files 0600). It is **not encrypted by the sidecar at rest**: use an encrypted volume and restrict the service account. Do not clone/copy active provider state between running drivers. An exact bootstrap digest binds a local reference to the provider database; restoring UCR's old blob alone is deliberately rejected rather than rolling back ratchet state. The snapshot is consistent and constrained by ABI v1's session envelope size. Recovery from the loss of the local state needs a new linked device and operator attention.

Inbound text buffering is currently in memory, bounded to 2000 events. The absolute cursor is bound to the live event epoch. A restart, overflow before acknowledgment, or a stale/out-of-range cursor returns an explicit history-gap error rather than silently advancing. Durable offline catch-up and a user-facing gap acknowledgment/recovery flow are not implemented. Revoke before re-pairing; use a new integration slot for controlled pilot recovery if the old cursor cannot be resumed. The canonical runtime deduplicates external event IDs. No attachment, call or video transport is included. Do not interpret the mocked RPC tests as proof of live network functionality.
