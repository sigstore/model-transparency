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

"""High level API for the signing interface of `model_signing` library.

The module allows signing a model with a default configuration:

```python
model_signing.signing.sign("finbert", "finbert.sig")
```

The module allows customizing the signing configuration before signing:

```python
model_signing.signing.Config().use_elliptic_key_signer(private_key="key").sign(
    "finbert", "finbert.sig"
)
```

The same signing configuration can be used to sign multiple models:

```python
signing_config = model_signing.signing.Config().use_elliptic_key_signer(
    private_key="key"
)

for model in all_models:
    signing_config.sign(model, f"{model}_sharded.sig")
```

The API defined here is stable and backwards compatible.
"""

from collections.abc import Iterable
import pathlib
from typing import Self
import warnings

from model_signing import hashing
from model_signing._signing import sign_certificate as certificate
from model_signing._signing import sign_ec_key as ec_key
from model_signing._signing import sign_sigstore as sigstore
from model_signing._signing import signing


def sign(model_path: hashing.PathLike, signature_path: hashing.PathLike):
    """Signs a model using the default configuration.

    In this default configuration we sign using Sigstore and the default hashing
    configuration from `model_signing.hashing`.

    The resulting signature is in the Sigstore bundle format.

    Args:
        model_path: the path to the model to sign.
        signature_path: the path of the resulting signature.
    """
    Config().sign(model_path, signature_path)


def sign_to_bytes(model_path: hashing.PathLike) -> bytes:
    """Signs a model using the default configuration and returns the signature.

    In this default configuration we sign using Sigstore and the default hashing
    configuration from `model_signing.hashing`.

    The resulting signature is the Sigstore bundle, returned in memory as UTF-8
    encoded JSON bytes instead of being written to disk.

    Args:
        model_path: the path to the model to sign.

    Returns:
        The signature, as a Sigstore bundle encoded in UTF-8 JSON bytes.
    """
    return Config().sign_to_bytes(model_path)


class Config:
    """Configuration to use when signing models.

    Currently, we support signing with Sigstore (both the public
    instance and staging instance), signing with private keys,
    signing with signing certificates, and signing with custom
    PKI configurations using the `--trust_config` option.
    This allows users to bring their own trust configuration
    to sign and verify models. Other signing modes may be
    added in the future.
    """

    def __init__(self):
        """Initializes the default configuration for signing."""
        self._hashing_config = hashing.Config()
        # lazy initialize default signer at signing to avoid network calls
        self._signer = None

    def sign(
        self, model_path: hashing.PathLike, signature_path: hashing.PathLike
    ):
        """Signs a model using the current configuration.

        Args:
            model_path: The path to the model to sign.
            signature_path: The path of the resulting signature.
        """
        signature = self._sign(model_path)
        signature.write(pathlib.Path(signature_path))

    def sign_to_bytes(self, model_path: hashing.PathLike) -> bytes:
        """Signs a model and returns the signature as bytes.

        This mirrors `sign`, but instead of writing the signature to disk it
        returns the Sigstore bundle in memory. This is useful in serverless or
        pipeline contexts where writing to the filesystem is undesirable or
        impossible, and the bundle needs to be streamed, persisted to an object
        store, or passed directly to another process.

        The returned bytes are the UTF-8 encoded Sigstore bundle, identical to
        what `sign` would have written to the signature path.

        Args:
            model_path: The path to the model to sign.

        Returns:
            The signature, as a Sigstore bundle encoded in UTF-8 JSON bytes.
        """
        return self._sign(model_path).to_bytes()

    def _sign(self, model_path: hashing.PathLike) -> signing.Signature:
        """Hashes and signs a model, returning the in-memory signature.

        Args:
            model_path: The path to the model to sign.

        Returns:
            The `Signature` produced by the configured signer.
        """
        if self._signer is None:
            self.use_sigstore_signer()
        manifest = self._hashing_config.hash(model_path)
        if manifest.serialization_type.get("allow_symlinks"):
            warnings.warn(
                "Signing with allow_symlinks=True is deprecated and will be"
                " removed in a future release.",
                DeprecationWarning,
                stacklevel=3,
            )
        payload = signing.Payload(manifest)
        return self._signer.sign(payload)

    def set_hashing_config(self, hashing_config: hashing.Config) -> Self:
        """Sets the new configuration for hashing models.

        Args:
            hashing_config: The new hashing configuration.

        Returns:
            The new signing configuration.
        """
        self._hashing_config = hashing_config
        return self

    def use_sigstore_signer(
        self,
        *,
        oidc_issuer: str | None = None,
        use_ambient_credentials: bool = False,
        use_staging: bool = False,
        force_oob: bool = False,
        identity_token: str | None = None,
        client_id: str | None = None,
        client_secret: str | None = None,
        trust_config: pathlib.Path | None = None,
    ) -> Self:
        """Configures the signing to be performed with Sigstore.

        The signer in this configuration is changed to one that performs signing
        with Sigstore.

        Args:
            oidc_issuer: An optional OpenID Connect issuer to use instead of the
              default production one. Only relevant if `use_staging = False`.
              Default is empty, relying on the Sigstore configuration.
            use_ambient_credentials: Use ambient credentials (also known as
              Workload Identity). Default is False. If ambient credentials
              cannot be used (not available, or option disabled), a flow to get
              signer identity via OIDC will start.
            use_staging: Use staging configurations, instead of production. This
              is supposed to be set to True only when testing. Default is False.
            force_oob: If True, forces an out-of-band (OOB) OAuth flow. If set,
              the OAuth authentication will not attempt to open the default web
              browser. Instead, it will display a URL and code for manual
              authentication. Default is False, which means the browser will be
              opened automatically if possible.
            identity_token: An explicit identity token to use when signing,
              taking precedence over any ambient credential or OAuth workflow.
            client_id: An optional client ID to use when performing OIDC-based
              authentication. This is typically used to identify the
              application making the request to the OIDC provider. If not
              provided, the default client ID configured by Sigstore will be
              used.
            client_secret: An optional client secret to use along with the
              client ID when authenticating with the OIDC provider. This is
              required for confidential clients that need to prove their
              identity to the OIDC provider. If not provided, it is assumed
              that the client is public or the provider does not require a
              secret.
            trust_config: A path to a custom trust configuration. When provided,
              the signature verification process will rely on the supplied
              PKI and trust configurations, instead of the default Sigstore
              setup. If not specified, the default Sigstore configuration
              is used.

        Return:
            The new signing configuration.
        """
        self._signer = sigstore.Signer(
            oidc_issuer=oidc_issuer,
            use_ambient_credentials=use_ambient_credentials,
            use_staging=use_staging,
            identity_token=identity_token,
            force_oob=force_oob,
            client_id=client_id,
            client_secret=client_secret,
            trust_config=trust_config,
        )
        return self

    def use_elliptic_key_signer(
        self,
        *,
        private_key: hashing.PathLike,
        password: str | None = None,
        tsa_url: str | None = None,
        deterministic_signing: bool = True,
    ) -> Self:
        """Configures the signing to be performed using elliptic curve keys.

        The signer in this configuration is changed to one that performs signing
        using a private key based on elliptic curve cryptography.

        Args:
            private_key: The path to the private key to use for signing.
            password: An optional password for the key, if encrypted.
            tsa_url: Optional URL of an RFC 3161 Timestamp Authority. When
              provided, the signature will include a trusted timestamp.
            deterministic_signing: Whether to sign with deterministic ECDSA
              as defined in RFC 6979 (the default). If False, the ECDSA nonce
              is random.

        Return:
            The new signing configuration.
        """
        self._signer = ec_key.Signer(
            pathlib.Path(private_key),
            password,
            tsa_url=tsa_url,
            deterministic_signing=deterministic_signing,
        )
        return self

    def use_certificate_signer(
        self,
        *,
        private_key: hashing.PathLike,
        signing_certificate: hashing.PathLike,
        certificate_chain: Iterable[hashing.PathLike],
        tsa_url: str | None = None,
        deterministic_signing: bool = True,
    ) -> Self:
        """Configures the signing to be performed using signing certificates.

        The signer in this configuration is changed to one that performs signing
        using cryptographic signing certificates.

        Args:
            private_key: The path to the private key to use for signing.
            signing_certificate: The path to the signing certificate.
            certificate_chain: Optional paths to other certificates to establish
              a chain of trust.
            tsa_url: Optional URL of an RFC 3161 Timestamp Authority. When
              provided, the signature will include a trusted timestamp.
            deterministic_signing: Whether to sign with deterministic ECDSA
              as defined in RFC 6979 (the default). If False, the ECDSA nonce
              is random.

        Return:
            The new signing configuration.
        """
        self._signer = certificate.Signer(
            pathlib.Path(private_key),
            pathlib.Path(signing_certificate),
            [pathlib.Path(c) for c in certificate_chain],
            tsa_url=tsa_url,
            deterministic_signing=deterministic_signing,
        )
        return self

    def use_pkcs11_signer(
        self,
        *,
        pkcs11_uri: str,
        module_paths: Iterable[str] = frozenset(),
        tsa_url: str | None = None,
    ) -> Self:
        """Configures the signing to be performed using PKCS #11.

        The signer in this configuration is changed to one that performs signing
        using a private key based on elliptic curve cryptography.

        Args:
            pkcs11_uri: The PKCS11 URI.
            module_paths: Optional list of paths of PKCS #11 modules.
            tsa_url: Optional URL of an RFC 3161 Timestamp Authority. When
              provided, the signature will include a trusted timestamp.

        Return:
            The new signing configuration.
        """
        try:
            from model_signing._signing import sign_pkcs11 as pkcs11
        except ImportError as e:
            raise RuntimeError(
                "PKCS #11 functionality requires the 'pkcs11' extra. "
                "Install with 'pip install model-signing[pkcs11]'."
            ) from e
        self._signer = pkcs11.Signer(pkcs11_uri, module_paths, tsa_url=tsa_url)
        return self

    def use_pkcs11_certificate_signer(
        self,
        *,
        pkcs11_uri: str,
        signing_certificate: pathlib.Path,
        certificate_chain: Iterable[pathlib.Path],
        module_paths: Iterable[str] = frozenset(),
        tsa_url: str | None = None,
    ) -> Self:
        """Configures the signing to be performed using signing certificates.

        The signer in this configuration is changed to one that performs signing
        using cryptographic certificates.

        Args:
            pkcs11_uri: The PKCS #11 URI.
            signing_certificate: The path to the signing certificate.
            certificate_chain: Optional paths to other certificates to establish
              a chain of trust.
            module_paths: Optional list of paths of PKCS #11 modules.
            tsa_url: Optional URL of an RFC 3161 Timestamp Authority. When
              provided, the signature will include a trusted timestamp.

        Return:
            The new signing configuration.
        """
        try:
            from model_signing._signing import sign_pkcs11 as pkcs11
        except ImportError as e:
            raise RuntimeError(
                "PKCS #11 functionality requires the 'pkcs11' extra. "
                "Install with 'pip install model-signing[pkcs11]'."
            ) from e

        self._signer = pkcs11.CertSigner(
            pkcs11_uri,
            signing_certificate,
            certificate_chain,
            module_paths=module_paths,
            tsa_url=tsa_url,
        )
        return self
