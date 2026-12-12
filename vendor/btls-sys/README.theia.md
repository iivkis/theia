# Pinned BoringSSL build

The upstream btls-sys 0.5.6 wrapper is retained under its MIT license, from
https://github.com/0x676e67/btls/tree/4edbf5d716ba014384569ac5c631cea83827abfc/btls-sys.
The BoringSSL gitlink matches that release's 91a66a59b6c1435120ff83e245d7719411294386 submodule.
The build copies the pinned source into OUT_DIR and applies upstream patches
followed by the small Theia patch. External/prebuilt overrides are rejected
except for the trusted Windows CI Clippy lane: its current-attempt bundle is
validated against the exact tested source, gitlink, Cargo lock, compiler,
features and file digests before enabling the explicit CI-only input.
For offline builds initialize the submodule beforehand:
`git submodule update --init --depth 1 vendor/btls-sys/deps/boringssl`.
Do not edit the submodule working tree. Update the gitlink, revision file,
upstream patches and lockfile together when upgrading.

The callback is opt-in per SSL and limited to the first full TLS 1.3 handshake.
It does not replace certificate validation or the TLS transcript.
Native Linux/Windows compilation and interoperability are required before
the migration can be accepted.
