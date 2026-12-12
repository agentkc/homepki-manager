# Installation and configuration

This guide describes an opt-in test installation only. Do not replace an existing HomePKI deployment with this preview: it has a deliberately narrower feature set. Back up the installed plugin and configuration first, and use a separate lab instance of Zoraxy for initial testing. Follow the Zoraxy plugin installation instructions appropriate to the installed Zoraxy version. The built binary reports plugin ID `org.homepki.manager`, version 0.7.0, and no permitted Zoraxy API endpoints. This neutral plugin ID is fixed for the preview and differs from the legacy installation ID. Install only in a lab: the separate ID does not isolate the configuration path. The Go module path `homepki.invalid/manager` is a reserved placeholder until the public repository location is chosen.

## Local configuration

The plugin reads `/etc/homepki-manager/config.json` once at startup. Missing configuration means an empty inventory; invalid or unreadable configuration stops startup. The configuration must be a regular, single-link, root:root file with mode 0600; symlinks are rejected. Keep the configuration directory and its parent directories root-owned and not writable by other users. This preview requires the plugin process to have permission to read the configuration and CA files; do not loosen file permissions to make it work.

The example below uses reserved DNS example names. Replace them with endpoints you own and intend to inspect. Install only after reviewing the contents. Never commit your real configuration or trust files.

```sh
sudo install -d -o root -g root -m 0700 /etc/homepki-manager
# If a configuration already exists, edit it instead of overwriting it.
sudo test ! -e /etc/homepki-manager/config.json && \
  sudo install -o root -g root -m 0600 docs/examples/config.json /etc/homepki-manager/config.json
sudoedit /etc/homepki-manager/config.json
```

Each target requires a unique lowercase ID, display name, enabled flag, hostname or IP address, TCP port, provider `inventory`, and a renewal warning in hours. `trust_profile` is optional and defaults to `system`. `720` hours is a 30-day warning. This is an alert threshold, not an issuance policy.

Trust profiles use modes `system`, `private`, or `combined`. For private and combined modes, set `ca_bundle_file` to an absolute path to a PEM CA certificate bundle, not a private key. Protect the CA file as root:root mode 0600 and its parent directories. A system-mode named profile uses an empty `ca_bundle_file`. The name `system` is reserved. The configuration parser also accepts the earlier `ssh_profiles` metadata schema for compatibility, but this preview has no SSH execution support; omit that field.

For a private CA, use a profile such as:

```json
{"internal":{"mode":"private","ca_bundle_file":"/etc/homepki-manager/internal-ca.pem"}}
```

Place that object under the top-level `trust_profiles` field and use `"trust_profile":"internal"` on the desired target. `combined` adds system trust as well. Restart the plugin after changes. Verify the inventory through Zoraxy's authenticated UI. The preview has no write APIs or certificate issuance operations.

## API

`GET /api/certificates` returns `ok`, `certificates`, `total`, and `complete`. The last two fields distinguish incomplete scans from full scans. Other methods are rejected. `GET /api/session` remains for compatibility. Other `/api` routes return 404. The SDK's `/term` lifecycle route is not an inventory API.
