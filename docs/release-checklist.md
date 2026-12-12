# Publication checklist

- [x] Separate inventory-only source export; private candidate preserved.
- [x] Remove privileged runtime implementations and historical site-specific docs from the export.
- [x] Replace deployment-oriented UI with inventory UI.
- [x] Version metadata and offline build script.
- [x] CI workflow prepared (not yet run on GitHub).
- [ ] Verify pinned upstream SDK and its applicable license, retain notices.
- [x] Owner approves AGPL-3.0 and Home, INC. attribution.
- [x] Include full license and developer-preview warranty/liability disclaimer.
- [ ] Review upstream source notices and confirm corresponding-source offer in the UI using the actual public repository URL.
- [ ] Run a dedicated secret scanner over the exact final publication tree and manually review findings.
- [ ] Test actual Zoraxy plugin registration and UI in an isolated lab.
- [ ] Review final tree, then initialize a new Git repository (do not import private history).
- [ ] Publish and tag only after the above checks are satisfied.

No production installation or GitHub publishing has been performed. The full development candidate and its existing test baseline are separate from this reduced release tree. This preview does not represent completed provider activation or renewal.
