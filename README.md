# HomePKI Manager

**v0.7.0 developer preview — read-only certificate inventory for Zoraxy.**

Inspect TLS endpoints, expiry, hostname and certificate-chain validity, SHA-256 fingerprints and renewal warning thresholds. Configure system CA trust, private CA trust, or both. The plugin makes TLS connections only to enabled administrator-configured endpoints; it does not send credentials to those endpoints.

This is a curated release-review tree derived from the private development candidate. It does not include legacy provider implementations, CA bridge executables, SCP deployment helpers, private-key exports, DNS management or automatic renewal. Those remain in the separate development tree. No production migration is implied.

## Build and test

Linux, Go 1.22 or newer (a currently supported Go release is recommended), and standard Go tooling are required. No external Go modules are downloaded.

```sh
bash build.sh
```

The binary is `build/homepkimanager`; the command tests the source and checks plugin introspection without starting or installing the plugin. See [installation and configuration](docs/install.md).

## Security and limits

- Empty inventory by default; no embedded target addresses or credentials.
- The plugin binds to loopback and is intended for Zoraxy's authenticated administration UI. Do not expose its port directly, and do not enable it for untrusted local users.
- Only certificate inspection is available. The plugin's SDK lifecycle termination route remains available to Zoraxy.
- Certificate inspection intentionally retrieves the presented certificate before separately validating chain and hostname. An invalid result is never treated as trusted.
- A scan has a 20-second overall deadline; results may be incomplete for large or slow inventories. Only one scan is allowed at a time. No background scan or automatic renewal runs.
- The preview is not production-qualified. No live Zoraxy installation has been tested as part of this release review.

## License

HomePKI Manager is licensed under the GNU Affero General Public License, version 3 only (AGPL-3.0-only). See [LICENSE](LICENSE). The original project is attributed to Home, INC.; upstream code retains its existing copyright and license notices. See [third-party attribution](THIRD_PARTY_NOTICES.md).

## Disclaimer of warranty and limitation of liability

**Developer preview — use at your own risk.** The software is provided AS IS, without express or implied warranties, to the extent permitted by applicable law. In particular, no guarantee is made regarding security, accuracy, availability, fitness for a particular purpose, or uninterrupted operation.

To the extent permitted by applicable law, and subject to sections 15–17 of the AGPL-3.0, the copyright holders and contributors disclaim liability for damages arising from use of or inability to use this software, including data loss, service interruption, inaccurate certificate information and security incidents. Nothing in this summary excludes liability that cannot lawfully be excluded or limits rights granted by the license.

Operators should validate results independently, maintain backups and test in an isolated environment before relying on this software. This preview is not a substitute for professional security review or operational monitoring. No support or service-level commitment is implied.

The full license controls if this summary differs from it. See [release checklist](docs/release-checklist.md) for outstanding publication checks.
