# Changelog

All notable changes to `model-signing` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

All versions prior to 1.0.0 are untracked.

## [Unreleased]

### Added
- Added the `digest` subcommand to compute and print a model's digest. This enables other tools to easily pair the attestations with a model directory.
- Added `--module-paths` option to PKCS #11 signing methods pkcs11-key and pkcs11-certificate.
- Added `model_signing.signing.Config.sign_to_bytes()` (and a module-level `model_signing.signing.sign_to_bytes()` helper) that return the Sigstore bundle in memory as bytes instead of writing it to disk. This supports serverless and pipeline callers that need to stream or store the signature without filesystem access. ([#582](https://github.com/sigstore/model-transparency/issues/582))
- Added RFC 3161 timestamp support for PKI signing and verification through
  `--tsa-url`, `--trust-config`, and `--require-timestamp`.

### Changed
- Standardized CLI flags to use hyphens (e.g., `--trust-config` instead of `--trust_config`). Underscore variants are still accepted for backwards compatibility via token normalization.

### Deprecated
- Deprecated `--allow-symlinks` on `sign` subcommands and signing with `allow_symlinks=True` through the Python API. A deprecation warning is produced and support for signing with symlinks will be removed in a future release. Verification of existing bundles that recorded `allow_symlinks: true` is unchanged. ([#666](https://github.com/sigstore/model-transparency/issues/666))

### Fixed
- Fixed `model_signing digest` no longer matching the signed subject once the signature was saved inside the model directory. `digest` now takes `--signature` and leaves that file out, as `sign` does.
- Fixed verification with `ignore_unsigned_files` for shard signatures. Shard identifiers (`path:start:end`) were joined onto the model directory as filenames, so verification failed looking for a missing file and listed a file once per shard. Those identifiers are now mapped back to their file paths and de-duplicated. A `model_path` passed as a `str` is coerced to `pathlib.Path`, which avoids `TypeError` on that same path join. ([#692](https://github.com/sigstore/model-transparency/issues/692))
- Fixed shard signatures over models with a `:` in a file name failing verification with `Invalid resource name`. The shard name `path:start:end` is now parsed from the right.
- Fixed verification without an explicit hashing configuration failing for models signed with BLAKE2. The signature records the hash type as `blake2b`, which the guessed configuration rejected as an unsupported hashing method.
- Fixed `ignore_paths` passed to `hashing.Config.use_file_serialization()` and `use_shard_serialization()` being recorded as ignored in the signature while the files were still signed. Verification skips the recorded paths, so such signatures always failed with missing files. These paths are now left out of the manifest. ([#710](https://github.com/sigstore/model-transparency/issues/710))
- Fixed the `MODEL_SIGNING_LOG_LEVEL` environment variable being ignored. The `--log-level` help and the README say the log level can be set through it, but the CLI never read it, so `MODEL_SIGNING_LOG_LEVEL=debug model_signing ...` still logged at `INFO`. `--log-level` still takes precedence when both are given. ([#724](https://github.com/sigstore/model-transparency/issues/724))
- Added `certifi` as a direct dependency. `model_signing` imports `certifi` for the default system certificate chain but relied on `sigstore` to install it transitively (via its `requests` dependency), and `sigstore` 4.6.0 no longer depends on `requests`, so a fresh install failed with `ModuleNotFoundError: No module named 'certifi'`.
- Added `pyOpenSSL` as a direct dependency. `model_signing` imports `OpenSSL` for certificate chain verification but relied on `sigstore` to install it, and `sigstore` 4.5.1 no longer does, so a fresh install failed with `ModuleNotFoundError: No module named 'OpenSSL'`. ([#685](https://github.com/sigstore/model-transparency/issues/685))
- Fixed serialization treating a broken symlink as a symlink cycle when `allow_symlinks` was enabled, silently leaving it out of the manifest. A dangling symlink added to a signed model passed verification unreported, while an added regular file was flagged as an extra file. Broken symlinks are now rejected with an error unless they are in the ignored paths.
- Fixed verification of v0.2 signatures (the deprecated `https://model_signing/Digests/v0.1` predicate) following symlinks in the model. The manifest rebuilt from such a signature recorded `allow_symlinks` as the string `"false"`, which is truthy, so a signed file replaced by a symlink still verified. These signatures are now verified with symlinks refused.
- Fixed serialization silently leaving out every file under a symlink to a directory when `allow_symlinks` was enabled, so those files were neither signed nor verified. Such symlinks are now rejected with an error unless they are in the ignored paths.
- Fixed certificate verification accepting a signing certificate whose extended key usage does not permit code signing (for example a TLS `serverAuth` certificate), as long as the digitalSignature key usage bit was set. ([#648](https://github.com/sigstore/model-transparency/pull/648))
- Fixed a bug where shard serialization left zero-length files out of the manifest entirely, so a signature did not cover them and adding, removing or filling in an empty file did not invalidate it. Empty files now get one empty shard, matching file serialization. Shard signatures over models that contain empty files need to be regenerated. ([#653](https://github.com/sigstore/model-transparency/pull/653))
- Fixed the verification error for a model that does not match its signature printing a Python list, with each digest shown as a `Digest(...)` object holding raw bytes. The differences are now joined with `; ` and digests are shown as `algorithm:hex`, for example `sha256:9a1290...`. ([#712](https://github.com/sigstore/model-transparency/issues/712))
- Fixed a bug where a directory that could not be listed was skipped during serialization instead of raising. Every file under it was left out of the manifest, so a model carrying such a directory verified successfully even though its contents were never hashed. ([#652](https://github.com/sigstore/model-transparency/pull/652))
- Fixed a bug where reusing a single `verifying.Config` across models let the ignore paths and guessed hashing configuration from one verification carry over into later ones. A file that a later model's signature never excluded could be silently skipped instead of reported as unsigned. ([#650](https://github.com/sigstore/model-transparency/pull/650))
- Fixed a path traversal during verification with `ignore_unsigned_files`, where a signed manifest whose resource paths contained `..` caused files outside the model directory to be read and hashed. Such paths are now rejected. ([#647](https://github.com/sigstore/model-transparency/pull/647))
- Fixed verification of a single-file model with `ignore_unsigned_files` always failing with "Signed manifest references a path outside the model directory: .", a regression from the path traversal check above. ([#732](https://github.com/sigstore/model-transparency/issues/732))
- Fixed a bug where installing from the sdist produced an empty wheel with zero Python modules. The hatch `packages` directive was scoped to all build targets instead of the wheel target only, causing the sdist's flattened layout to not match the expected `src/` path. ([#636](https://github.com/sigstore/model-transparency/issues/636))
- Fixed a bug where ignored symlinks could raise `ValueError`s if allow_symlinks was unset, even though they were skipped during serialization. ([#550](https://github.com/sigstore/model-transparency/pull/550))
- Fixed a bug where any PEM encoded key could be read during the key-based flows which resulted in a Python exception because the rest of the code only supported elliptic curve keys. ([#573](https://github.com/sigstore/model-transparency/pull/573))
- Fixed `hashing.Config.hash()` ignoring `allow_symlinks` passed to `use_file_serialization()` and `use_shard_serialization()`. ([#688](https://github.com/sigstore/model-transparency/issues/688))
- Fixed verification with the key or certificate verifier reporting an empty error message when the signature does not match the signed content. It now raises a `ValueError` saying that the signature verification failed. ([#718](https://github.com/sigstore/model-transparency/issues/718))
- Fixed signatures created on Windows recording `ignore_paths` with backslashes (for example `sub\ignored`), so a model with an ignored file in a subdirectory failed verification on Linux and macOS with an extra file. Ignore paths are now recorded with forward slashes, like resource names. Ignore paths outside the model directory are also no longer recorded on Windows. ([#708](https://github.com/sigstore/model-transparency/issues/708))
- Fixed verification with a verifier that does not match how the model was signed failing with an unclear error: the key and certificate verifiers raised an `AttributeError` (`'NoneType' object has no attribute 'hint'` or `'certificates'`), and the Sigstore verifier raised `InvalidBundle: expected certificate in bundle` for a key or certificate signature. All three verifiers (which also cover signatures made with PKCS #11 keys and certificates) now raise a `ValueError` explaining that the signature does not match the verification method. ([#706](https://github.com/sigstore/model-transparency/issues/706))

### Removed
- Removed Python 3.9 support due to it reaching EOL 2025-10-31 (https://devguide.python.org/versions/)
- Removed Python 3.10 support due to it reaching EOL in October 2026 (https://devguide.python.org/versions/) ([#602](https://github.com/sigstore/model-transparency/issues/602))

## [1.1.1] - 2025-10-10

### Fixed
- Fixed a bug where the API with default signing configuration results in an error due to a type confusion ([#545](https://github.com/sigstore/model-transparency/pull/545))

## [1.1.0] - 2025-10-10

### Added
- Added support for signing with PKCS #11 devices ([#411](https://github.com/sigstore/model-transparency/pull/411)), as an optional dependency ([#494](https://github.com/sigstore/model-transparency/pull/494)).
- Added support for signing and verifying using private Sigstore instances via the `--trust_config` option ([#460](https://github.com/sigstore/model-transparency/pull/460)).
- Added support for the `--oauth_force_oob` option for the signing CLI flow ([#471](https://github.com/sigstore/model-transparency/pull/471)).
- Added support for specifying `--client_id` and `--client_secret` for OIDC authentication with custom OAuth clients ([#475](https://github.com/sigstore/model-transparency/pull/475)).
- Surfaced the `--allow_symlinks` option to the CLI and library API ([#486](https://github.com/sigstore/model-transparency/pull/486)).
- Implemented public key identifier hash matching for bundle verification ([#493](https://github.com/sigstore/model-transparency/pull/493)).
- Added warning for older verification material formats (e.g., raw public key bytes) during verification, recommending re-signing ([#493](https://github.com/sigstore/model-transparency/pull/493)).
- Added more informative signature mismatch errors: The `ValueError` raised during model verification when a signature mismatch occurs now includes detailed information about what caused the signature verification to fail ([#495](https://github.com/sigstore/model-transparency/pull/495)).
- Created a new, minimal container image. This variant excludes optional dependencies (like OTel and PKCS#11) to reduce footprint, focusing solely on core signing and verification mechanisms ([#499](https://github.com/sigstore/model-transparency/pull/499)).
- Added support for `--ignore_unsigned_files` option in CLI to ignore files that are not part of the manifest but are still present in the model directory ([#501](https://github.com/sigstore/model-transparency/pull/501)).
- Added support to trace sign and verify operations using OpenTelemetry ([#503](https://github.com/sigstore/model-transparency/pull/503)).
- The library was migrated to require at least v4.0.0 of `sigstore` due to breaking changes in that library ([#532](https://github.com/sigstore/model-transparency/pull/532)). There are no breaking changes within the library itself, as these changes should be transparent to the users.
- The `sigstore_protobuf_specs` dependency was replaced with `sigstore_models` due to the same changes in `sigstore-4.0.0` ([#533](https://github.com/sigstore/model-transparency/pull/533)). These changes should also be transparent to the users.
- Added support for BLAKE3 hashing ([#538](https://github.com/sigstore/model-transparency/pull/538)).

### Changed
- Adjusted model name when signing and verifying when `model_path` is current directory ([#452](https://github.com/sigstore/model-transparency/pull/452)).
- Recorded files in signature that were ignored when signature was created and added ability to automatically ignore those files when verifying signature ([#462](https://github.com/sigstore/model-transparency/pull/462)).
- The Sigstore signer was changed to be lazily initialized to avoid network calls when not using it ([#467](https://github.com/sigstore/model-transparency/pull/467)).
- Logging was migrated to only be enabled when the user asks to log the certificate fingerprints ([#472](https://github.com/sigstore/model-transparency/pull/472)).

### Fixed
- Fixed bugs related to using `model_path='.'` in the signature, as well as other issues related to file paths ([#452](https://github.com/sigstore/model-transparency/pull/452)).
- Fixed handling of certificate that has no `KeyUsage` ([#457](https://github.com/sigstore/model-transparency/pull/457)).
- Fixed bug related to ignoring git files ([#462](https://github.com/sigstore/model-transparency/pull/462)).
- Fixed handling of ignored files in the sharded file hasher ([#465](https://github.com/sigstore/model-transparency/pull/465)).
- Fixed handling of path resulting from certificates returned from `certify` API ([#468](https://github.com/sigstore/model-transparency/pull/468)).
- Fixed deserialization bug related to optional values in protobuf API for keyid ([#490](https://github.com/sigstore/model-transparency/pull/490)).

## [1.0.1] - 2025-04-18

### Added
- Added support for pre v1.0 signatures used in production. This is only provided for verification and replicates the experimental behavior at v0.2, bug for bug.
- Added support for displaying fingerprints of certificates when using signing certificates

### Fixed
- Fix bug in CLI scripts where even if signature verification failed, the script would also output that verification passed and exit with success error code.
- Docker containers wrapping around the CLI have been changed to support the updated CLI

## [1.0.0] - 2025-04-04

### Added
- First stable release of `model_signing`.
- Stable, backwards-compatible API.
- Stable, clean, backwards-compatible CLI wrapping the API.
- Well-defined signature scheme based on Sigstore bundle and DSSE envelope.
- Well-defined, future proof, stable, in-toto format for the model signature.
- Signing and verification using Sigstore, public/private key pairs, and signing certificates.
- Support for signing/verification via scripts in the repo (`hatch run python -m model_signing`), installing the pip package (`python -m model_signing` or `model_signing`), or Docker containers that wrap around the CLI.
- Support for Python 3.9, 3.10, 3.11, 3.12, and 3.13.
- [Demo notebook](https://colab.sandbox.google.com/drive/18IB_uipduXYq0ohMxJv2xHfeihLIcGMT) to showcase API and CLI examples.


[Unreleased]: https://github.com/sigstore/model-transparency/compare/v1.1.1...HEAD
[1.1.1]: https://github.com/sigstore/model-transparency/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/sigstore/model-transparency/compare/v1.0.1...v1.1.0
[1.0.1]: https://github.com/sigstore/model-transparency/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/sigstore/model-transparency/compare/v0.1.0...v1.0.0
