# Copyright 2024 The Sigstore Authors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""High level API for the verification interface of `model_signing` library.

This module supports configuring the verification method used to verify a model,
before performing the verification.

```python
model_signing.verifying.Config().use_sigstore_verifier(
    identity=identity, oidc_issuer=oidc_provider
).verify("finbert", "finbert.sig")
```

The same verification configuration can be used to verify multiple models:

```python
verifying_config = model_signing.verifying.Config().use_elliptic_key_verifier(
    public_key="key.pub"
)

for model in all_models:
    verifying_config.verify(model, f"{model}_sharded.sig")
```

The API defined here is stable and backwards compatible.
"""

from collections.abc import Iterable
import copy
import pathlib
from typing import Any, Self

from model_signing import hashing
from model_signing import manifest
from model_signing._hashing import hashing as hashing_engine
from model_signing._signing import sign_certificate as certificate
from model_signing._signing import sign_ec_key as ec_key
from model_signing._signing import sign_sigstore as sigstore
from model_signing._signing import sign_sigstore_pb as sigstore_pb


def _relative_path_from_identifier(
    identifier: str, *, serialization_method: object
) -> str:
    """Map a manifest resource identifier to its model-relative file path.

    File serialization stores the path itself. Shard serialization stores
    ``path:start:end``. The offsets are the last two ``:``-separated fields,
    so a file path may itself contain colons. One file split into several
    shards therefore names that same path more than once.

    Args:
        identifier: Resource identifier from the signed manifest.
        serialization_method: Serialization method recorded in the manifest.
          Only ``"shards"`` uses the ``path:start:end`` form.

    Returns:
        The file path relative to the model root.

    Raises:
        ValueError: The serialization is sharded and ``identifier`` is not
          ``path:start:end``.
    """
    if serialization_method != "shards":
        return identifier

    parts = identifier.rsplit(":", 2)
    if len(parts) != 3:
        raise ValueError(
            "Invalid shard identifier: expected 'path:start:end', "
            f"got {identifier!r}"
        )
    path, start_text, end_text = parts
    try:
        int(start_text)
        int(end_text)
    except ValueError:
        raise ValueError(
            "Invalid shard identifier: expected 'path:start:end', "
            f"got {identifier!r}"
        ) from None
    return path


def _signed_files_to_hash(
    model_path: pathlib.Path, expected_manifest: manifest.Manifest
) -> list[pathlib.Path]:
    """Return each signed file once, joined onto ``model_path``.

    Shard identifiers are mapped back to the file they slice, and each file
    is listed once rather than once per shard.

    Only the parent of each file is resolved. A signed file symlink that
    points outside the model root (allowed by ``allow_symlinks``) still
    verifies, while a ``..`` component or an escaping directory is rejected.

    Args:
        model_path: Model root directory.
        expected_manifest: Manifest recovered from the signature.

    Returns:
        Unique file paths inside the model, in manifest order.

    Raises:
        ValueError: A signed path escapes the model directory, or a shard
          identifier cannot be parsed.
    """
    method: object = expected_manifest.serialization_type.get("method")
    resolved_root = model_path.resolve()
    files_to_hash: dict[pathlib.Path, None] = {}
    for rd in expected_manifest.resource_descriptors():
        relative = _relative_path_from_identifier(
            rd.identifier, serialization_method=method
        )
        file_to_hash = model_path / relative
        # Resolve only the parent so a signed file symlink pointing outside
        # the root (allowed by allow_symlinks) still verifies, while a ".."
        # name or an escaping directory is rejected. A single-file model is
        # signed under the name ".", which joins back to the model path itself.
        try:
            if file_to_hash.name in ("", ".", ".."):
                raise ValueError
            if file_to_hash != model_path:
                file_to_hash.parent.resolve().relative_to(resolved_root)
        except ValueError:
            raise ValueError(
                "Signed manifest references a path outside the model "
                f"directory: {rd.identifier}"
            ) from None
        files_to_hash.setdefault(file_to_hash, None)
    return list(files_to_hash)


def _format_digest(digest: hashing_engine.Digest) -> str:
    """Formats a digest for an error message, as `algorithm:hex`."""
    return f"{digest.algorithm}:{digest.digest_hex}"


class Config:
    """Configuration to use when verifying models against signatures.

    The verification configuration is needed to determine how to read and verify
    the signature. Given we support multiple signing format, the verification
    settings must match the signing ones.

    The configuration also supports configuring the hashing configuration from
    `model_signing.hashing`. This should also match the configuration used
    during signing. However, by default, we can attempt to guess it from the
    signature.
    """

    def __init__(self):
        """Initializes the default configuration for verification."""
        self._hashing_config = None
        self._verifier = None
        self._uses_sigstore = False
        self._ignore_unsigned_files = False

    def verify(
        self, model_path: hashing.PathLike, signature_path: hashing.PathLike
    ):
        """Verifies that a model conforms to a signature.

        Args:
            model_path: The path to the model to verify.
            signature_path: The path to the signature file.

        Raises:
            ValueError: No verifier has been configured.
        """
        if self._verifier is None:
            raise ValueError("Attempting to verify with no configured verifier")

        # hashing.PathLike includes str. Joining with `/` raises TypeError
        # when model_path is a bare str and ignore_unsigned_files is set.
        model_path = pathlib.Path(model_path)

        if self._uses_sigstore:
            signature = sigstore.Signature.read(pathlib.Path(signature_path))
        else:
            signature = sigstore_pb.Signature.read(pathlib.Path(signature_path))

        expected_manifest = self._verifier.verify(signature)

        if self._hashing_config is not None:
            # The signed manifest's ignore paths are applied below. Copy the
            # config so they do not mutate the caller's config or accumulate
            # into later verify() calls on a reused instance.
            hashing_config = copy.deepcopy(self._hashing_config)
            # Every verify subcommand passes a config with the default
            # serialization (files, SHA256), so a model signed with another
            # method, hash type or shard size could never verify from the CLI
            # (issue #714). A different serialization can never produce the
            # signed manifest, so use the recorded one and keep the caller's
            # ignored paths.
            if not self._matches_serialization(
                hashing_config, expected_manifest.serialization_type
            ):
                # The serializer skips its own ignore_paths too (issue #710),
                # so carry them over before replacing it.
                hashing_config.add_ignored_paths(
                    model_path=model_path,
                    paths=hashing_config._serializer._ignore_paths,
                )
                guessed_config = self._guess_hashing_config(expected_manifest)
                hashing_config._serializer = guessed_config._serializer
        else:
            hashing_config = self._guess_hashing_config(expected_manifest)
        # OMS v1.0 6.1.1: "The verifier MUST apply the same allow_symlinks
        # policy recorded in serialization.allow_symlinks". Every verify
        # subcommand passes a hashing config built from its own
        # --allow-symlinks flag, so without this the caller's flag silently
        # replaced the signed policy and _guess_hashing_config, which does read
        # it, never ran (issue #666).
        recorded_allow_symlinks = expected_manifest.serialization_type.get(
            "allow_symlinks"
        )
        if recorded_allow_symlinks is not None:
            hashing_config.set_allow_symlinks(recorded_allow_symlinks)

        if "ignore_paths" in expected_manifest.serialization_type:
            hashing_config.add_ignored_paths(
                model_path=model_path,
                paths=expected_manifest.serialization_type["ignore_paths"],
            )

        if self._ignore_unsigned_files:
            files_to_hash = _signed_files_to_hash(model_path, expected_manifest)
        else:
            files_to_hash = None

        actual_manifest = hashing_config.hash(
            model_path, files_to_hash=files_to_hash
        )

        if actual_manifest != expected_manifest:
            diff_message = self._get_manifest_diff(
                actual_manifest, expected_manifest
            )
            raise ValueError(f"Signature mismatch: {'; '.join(diff_message)}")

    def _get_manifest_diff(self, actual, expected) -> list[str]:
        diffs = []

        actual_hashes = {
            rd.identifier: rd.digest for rd in actual.resource_descriptors()
        }
        expected_hashes = {
            rd.identifier: rd.digest for rd in expected.resource_descriptors()
        }

        extra_actual_files = set(actual_hashes.keys()) - set(
            expected_hashes.keys()
        )
        if extra_actual_files:
            diffs.append(
                f"Extra files found in model '{actual.model_name}': "
                f"{', '.join(sorted(extra_actual_files))}"
            )

        missing_actual_files = set(expected_hashes.keys()) - set(
            actual_hashes.keys()
        )
        if missing_actual_files:
            diffs.append(
                f"Missing files in model '{actual.model_name}': "
                f"{', '.join(sorted(missing_actual_files))}"
            )

        common_files = set(actual_hashes.keys()) & set(expected_hashes.keys())
        for identifier in sorted(common_files):
            expected_digest = expected_hashes[identifier]
            actual_digest = actual_hashes[identifier]
            if actual_digest != expected_digest:
                diffs.append(
                    f"Hash mismatch for '{identifier}': "
                    f"Expected '{_format_digest(expected_digest)}', "
                    f"Actual '{_format_digest(actual_digest)}'"
                )
        return diffs

    def set_hashing_config(self, hashing_config: hashing.Config) -> Self:
        """Sets the new configuration for hashing models.

        After calling this method, the automatic guessing of the hashing
        configuration used during signing is no longer possible from within one
        instance of this class. If the serialization method, hash type or shard
        size differs from the one recorded in the signature, verification uses
        the recorded one instead, since a different one can never match. The
        ignored paths of this configuration are kept.

        Args:
            hashing_config: The new hashing configuration.

        Returns:
            The new signing configuration.
        """
        self._hashing_config = hashing_config
        return self

    def set_ignore_unsigned_files(self, ignore_unsigned_files: bool) -> Self:
        """Sets whether files that were not signed are to be ignored.

        This method allows to ignore those files that are not part of the
        manifest and therefor were not originally signed.

        Args:
            ignore_unsigned_files: whether to ignore unsigned files
        """
        self._ignore_unsigned_files = ignore_unsigned_files
        return self

    def _matches_serialization(
        self, hashing_config: hashing.Config, recorded: dict[str, Any]
    ) -> bool:
        """Checks if a hashing config serializes like a recorded manifest."""
        serializer = hashing_config._serializer
        current = serializer._serialization_description.serialization_parameters
        return all(
            current.get(key) == recorded.get(key)
            for key in ("method", "hash_type", "shard_size")
        )

    def _guess_hashing_config(
        self, source_manifest: manifest.Manifest
    ) -> hashing.Config:
        """Attempts to guess the hashing config from a manifest."""
        args = source_manifest.serialization_type
        method = args["method"]
        ignore_paths = [pathlib.Path(p) for p in args.get("ignore_paths", [])]
        match method:
            case "files":
                return hashing.Config().use_file_serialization(
                    hashing_algorithm=args["hash_type"],
                    allow_symlinks=args["allow_symlinks"],
                    ignore_paths=ignore_paths,
                )
            case "shards":
                return hashing.Config().use_shard_serialization(
                    hashing_algorithm=args["hash_type"],
                    shard_size=args["shard_size"],
                    allow_symlinks=args["allow_symlinks"],
                    ignore_paths=ignore_paths,
                )
            case _:
                raise ValueError("Cannot guess the hashing configuration")

    def use_sigstore_verifier(
        self,
        *,
        identity: str,
        oidc_issuer: str,
        use_staging: bool = False,
        trust_config: pathlib.Path | None = None,
    ) -> Self:
        """Configures the verification of signatures produced by Sigstore.

        The verifier in this configuration is changed to one that performs
        verification of Sigstore signatures (sigstore bundles signed by
        keyless signing via Sigstore).

        Args:
            identity: The expected identity that has signed the model.
            oidc_issuer: The expected OpenID Connect issuer that provided the
              certificate used for the signature.
            use_staging: Use staging configurations, instead of production. This
              is supposed to be set to True only when testing. Default is False.
            trust_config: A path to a custom trust configuration. When provided,
              the signature verification process will rely on the supplied
              PKI and trust configurations, instead of the default Sigstore
              setup. If not specified, the default Sigstore configuration
              is used.

        Return:
            The new verification configuration.
        """
        self._uses_sigstore = True
        self._verifier = sigstore.Verifier(
            identity=identity,
            oidc_issuer=oidc_issuer,
            use_staging=use_staging,
            trust_config=trust_config,
        )
        return self

    def use_elliptic_key_verifier(
        self,
        *,
        public_key: hashing.PathLike,
        trust_config: hashing.PathLike | None = None,
        require_timestamp: bool = False,
    ) -> Self:
        """Configures the verification of signatures generated by a private key.

        The verifier in this configuration is changed to one that performs
        verification of sigstore bundles signed by an elliptic curve private
        key. The public key used in the configuration must match the private key
        used during signing.

        Args:
            public_key: The path to the public key to verify with.
            trust_config: A Sigstore client trust configuration or trusted root
              used to verify timestamps. If omitted, Sigstore production trust
              is used.
            require_timestamp: Reject signatures without an RFC 3161 timestamp.

        Return:
            The new verification configuration.
        """
        self._uses_sigstore = False
        self._verifier = ec_key.Verifier(
            pathlib.Path(public_key),
            pathlib.Path(trust_config) if trust_config else None,
            require_timestamp=require_timestamp,
        )
        return self

    def use_certificate_verifier(
        self,
        *,
        certificate_chain: Iterable[hashing.PathLike] = frozenset(),
        log_fingerprints: bool = False,
        expected_san_uris: Iterable[str] = frozenset(),
        trust_config: hashing.PathLike | None = None,
        require_timestamp: bool = False,
    ) -> Self:
        """Configures the verification of signatures generated by a certificate.

        The verifier in this configuration is changed to one that performs
        verification of sigstore bundles signed by a signing certificate.

        Args:
            certificate_chain: Certificate chain to establish root of trust. If
              empty, the operating system's one is used.
            log_fingerprints: Log certificates' SHA256 fingerprints
            expected_san_uris: Optional URIs that must appear in the leaf
              certificate's SubjectAltName. Binds the signature to a specific
              signer identity (e.g. a SPIFFE ID) in addition to
              chain-of-trust.
            trust_config: A Sigstore client trust configuration or trusted root
              used to verify timestamps. If omitted, Sigstore production trust
              is used.
            require_timestamp: Reject signatures without an RFC 3161 timestamp.

        Return:
            The new verification configuration.
        """
        self._uses_sigstore = False
        self._verifier = certificate.Verifier(
            [pathlib.Path(c) for c in certificate_chain],
            log_fingerprints=log_fingerprints,
            expected_san_uris=expected_san_uris,
            trust_config=pathlib.Path(trust_config) if trust_config else None,
            require_timestamp=require_timestamp,
        )
        return self
