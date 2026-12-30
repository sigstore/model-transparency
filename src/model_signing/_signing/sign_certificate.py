# Copyright 2025 The Sigstore Authors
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

"""Signers and verifiers using certificates."""

import base64
from collections.abc import Iterable
import datetime
import logging
import pathlib

import certifi
from cryptography import exceptions
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509 import oid
from cryptography.x509 import verification
from sigstore_models.bundle import v1 as bundle_pb
from sigstore_models.common import v1 as common_pb
from typing_extensions import override

from model_signing._signing import sign_ec_key as ec_key
from model_signing._signing import sign_sigstore_pb as sigstore_pb


logger = logging.getLogger(__name__)


def _validate_ca_key_usage(
    policy: verification.Policy,
    cert: x509.Certificate,
    ext: x509.KeyUsage | None,
) -> None:
    """Ensure CA certificates declaring KeyUsage assert keyCertSign."""
    del policy, cert  # Unused.
    if ext is not None and not ext.key_cert_sign:
        raise ValueError("CA KeyUsage extension must assert keyCertSign")


# Preserve compatibility with existing model-signing PKIs and legacy test
# certificates (which may omit Web PKI extensions such as SAN or CA KeyUsage,
# or set BasicConstraints(ca=True) on legacy leaf certs). Leaf KeyUsage,
# ExtendedKeyUsage, and SAN identity constraints are enforced explicitly below.
_CA_EXTENSION_POLICY = (
    verification.ExtensionPolicy.permit_all()
    .require_present(
        x509.BasicConstraints, verification.Criticality.AGNOSTIC, None
    )
    .may_be_present(
        x509.KeyUsage, verification.Criticality.AGNOSTIC, _validate_ca_key_usage
    )
)
_EE_EXTENSION_POLICY = verification.ExtensionPolicy.permit_all()


class Signer(ec_key.Signer):
    """Signer using certificates."""

    def __init__(
        self,
        private_key_path: pathlib.Path,
        signing_certificate_path: pathlib.Path,
        certificate_chain_paths: Iterable[pathlib.Path],
        tsa_url: str | None = None,
    ):
        """Initializes the signer with the key, certificate and trust chain.

        Args:
            private_key_path: The path to the PEM encoded private key.
            signing_certificate_path: The path to the signing certificate.
            certificate_chain_paths: Paths to other certificates used to
              establish chain of trust.
            tsa_url: Optional URL of an RFC 3161 Timestamp Authority.

        Raises:
            ValueError: Signing certificate's public key does not match the
              private key's public pair.
        """
        super().__init__(private_key_path, tsa_url=tsa_url)
        self._signing_certificate = x509.load_pem_x509_certificate(
            signing_certificate_path.read_bytes()
        )

        now = datetime.datetime.now(datetime.UTC)
        if now > self._signing_certificate.not_valid_after_utc:
            raise ValueError(
                "Signing certificate has expired "
                f"(expired {self._signing_certificate.not_valid_after_utc})"
            )
        if now < self._signing_certificate.not_valid_before_utc:
            raise ValueError(
                "Signing certificate is not yet valid "
                f"(valid from {self._signing_certificate.not_valid_before_utc})"
            )

        public_key_from_key = self._private_key.public_key()
        public_key_from_certificate = self._signing_certificate.public_key()
        if public_key_from_key != public_key_from_certificate:
            raise ValueError(
                "The public key from the certificate does not match "
                "the public key paired with the private key"
            )

        chain_bytes = b"".join(
            [path.read_bytes() for path in certificate_chain_paths]
        )
        self._trust_chain = (
            x509.load_pem_x509_certificates(chain_bytes) if chain_bytes else []
        )

    @override
    def _get_verification_material(self) -> bundle_pb.VerificationMaterial:
        def _to_protobuf_certificate(certificate):
            return common_pb.X509Certificate(
                raw_bytes=base64.b64encode(
                    certificate.public_bytes(
                        encoding=serialization.Encoding.DER
                    )
                )
            )

        chain = [_to_protobuf_certificate(self._signing_certificate)]
        chain.extend(
            [
                _to_protobuf_certificate(certificate)
                for certificate in self._trust_chain
            ]
        )

        return bundle_pb.VerificationMaterial(
            x509_certificate_chain=common_pb.X509CertificateChain(
                certificates=chain
            ),
            tlog_entries=[],
        )


def _log_certificate_fingerprint(
    where: str, certificate: x509.Certificate, hash_algorithm: hashes.Hash
) -> None:
    """Log the fingerprint of a certificate, for debugging.

    Args:
        where: Location of where this gets called from, useful for debugging.
        certificate: Certificate to compute fingerprint of and log.
        hash_algorithm: The algorithm used to compute the fingerprint.
    """
    fp = certificate.fingerprint(hash_algorithm)
    logger.info(
        f"[{where:^8}] {hash_algorithm.name} "
        f"Fingerprint: {':'.join(f'{b:02X}' for b in fp)}"
    )


class Verifier(sigstore_pb.Verifier):
    """Verifier for signatures generated via signing with certificates."""

    def __init__(
        self,
        certificate_chain_paths: Iterable[pathlib.Path] = frozenset(),
        log_fingerprints: bool = False,
        expected_san_uris: Iterable[str] = frozenset(),
        trust_config: pathlib.Path | None = None,
        require_timestamp: bool = False,
    ):
        """Initializes the verifier with the list of certificates to use.

        Args:
            certificate_chain_paths: Paths to certificates used to verify
              signature and establish chain of trust. By default this is empty,
              in which case we would use the root certificates from the
              operating system, as per `certifi.where()`.
            log_fingerprints: Log the fingerprints of certificates
            expected_san_uris: If non-empty, verification additionally requires
              that every listed URI appear in the leaf certificate's
              SubjectAltName URI entries. This binds the signature to a signer
              identity (e.g. a SPIFFE ID, which per RFC-compliant SVIDs is
              always carried in the URI SAN) rather than trusting any
              certificate issued under the CA.
            trust_config: A Sigstore client trust configuration or trusted root.
            require_timestamp: Reject bundles without an RFC 3161 timestamp.
        """
        super().__init__(trust_config, require_timestamp=require_timestamp)
        self._log_fingerprints = log_fingerprints
        self._expected_san_uris = frozenset(expected_san_uris)

        if not certificate_chain_paths:
            certificate_chain_paths = [pathlib.Path(certifi.where())]

        certificates = x509.load_pem_x509_certificates(
            b"".join([path.read_bytes() for path in certificate_chain_paths])
        )

        self._trusted_certificates = certificates
        for certificate in self._trusted_certificates:
            if self._log_fingerprints:
                _log_certificate_fingerprint(
                    "init", certificate, hashes.SHA256()
                )

    @override
    def _verify_bundle(
        self,
        bundle: bundle_pb.Bundle,
        verification_time: datetime.datetime | None,
    ) -> tuple[str, bytes]:
        public_key = self._verify_certificates(
            bundle.verification_material, verification_time
        )
        envelope = bundle.dsse_envelope
        try:
            public_key.verify(
                envelope.signatures[0].sig,
                sigstore_pb.pae(envelope.payload),
                ec.ECDSA(ec_key.get_ec_key_hash(public_key)),
            )
        except exceptions.InvalidSignature:
            # Compatibility layer with pre 1.0 release
            # Here, we patch over a bug in `pae` which mixed unicode `str` and
            # `bytes`. As a result, additional escape characters were added to
            # the material that got signed over.
            try:
                public_key.verify(
                    envelope.signatures[0].sig,
                    sigstore_pb.pae_compat(envelope.payload),
                    # Note another bug here: the v0.2 signatures were generated
                    # with hardcoded SHA256 hash, instead of the one that
                    # matches the key type. To verify those signatures, we have
                    # to hardcode this here too (instead of
                    # `ec_key.get_ec_key_hash(public_key)`).
                    # For the hardcode path see:
                    # https://github.com/sigstore/model-transparency/blob/9737f0e28349bf43897857ada7beaa22ec18e9a6/src/model_signing/signature/key.py#L103
                    ec.ECDSA(hashes.SHA256()),
                )
            except exceptions.InvalidSignature:
                raise ValueError(
                    "Signature verification failed: the signature does not "
                    "match the signed content and the signing certificate."
                ) from None

        return envelope.payload_type, envelope.payload

    def _verify_certificates(
        self,
        verification_material: bundle_pb.VerificationMaterial,
        verification_time: datetime.datetime | None = None,
        log_fingerprints: bool = False,
    ) -> ec.EllipticCurvePublicKey:
        """Verifies the certificate chain and returns the public key.

        The public key is extracted from the signing certificate from the chain
        of trust, after the chain is validated. It must match the public key
        from the key used during signing.

        If a TSA timestamp is present in the verification material, it will be
        used as the verification time, allowing verification of signatures made
        with certificates that have since expired.
        """

        def _load_certificate(certificate_bytes: bytes) -> x509.Certificate:
            cert = x509.load_der_x509_certificate(certificate_bytes)
            if self._log_fingerprints:
                _log_certificate_fingerprint("verify", cert, hashes.SHA256())
            return cert

        signing_chain = verification_material.x509_certificate_chain
        untrusted_intermediates = [
            _load_certificate(certificate.raw_bytes)
            for certificate in signing_chain.certificates[1:]
        ]
        signing_certificate = _load_certificate(
            signing_chain.certificates[0].raw_bytes
        )

        builder = (
            verification.PolicyBuilder()
            .store(verification.Store(self._trusted_certificates))
            .extension_policies(
                ca_policy=_CA_EXTENSION_POLICY, ee_policy=_EE_EXTENSION_POLICY
            )
        )
        if verification_time is not None:
            builder = builder.time(verification_time)

        verifier = builder.build_client_verifier()
        verifier.verify(signing_certificate, untrusted_intermediates)

        extensions = signing_certificate.extensions
        can_use_for_signing = False
        try:
            usage = extensions.get_extension_for_class(x509.KeyUsage)
            if usage.value.digital_signature:
                can_use_for_signing = True
        except x509.ExtensionNotFound:
            logger.warning("Certificate does not specify 'KeyUsage'.")

        if not can_use_for_signing:
            try:
                usage = extensions.get_extension_for_class(
                    x509.ExtendedKeyUsage
                )
                if oid.ExtendedKeyUsageOID.CODE_SIGNING in usage.value:
                    can_use_for_signing = True
            except x509.ExtensionNotFound:
                logger.warning(
                    "Certificate does not specify 'ExtendedKeyUsage'."
                )

        # An extended key usage, when present, restricts the certificate to the
        # listed purposes (RFC 5280 4.2.1.12). A certificate not marked for code
        # signing must be rejected even when the digitalSignature key usage bit
        # is set, otherwise a TLS (serverAuth) certificate chaining to a trusted
        # root would be accepted for model signing.
        try:
            eku = extensions.get_extension_for_class(
                x509.ExtendedKeyUsage
            ).value
            if (
                oid.ExtendedKeyUsageOID.CODE_SIGNING not in eku
                and oid.ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE not in eku
            ):
                can_use_for_signing = False
        except x509.ExtensionNotFound:
            pass

        if not can_use_for_signing:
            raise ValueError("Signing certificate cannot be used for signing")

        self._verify_san_identity(signing_certificate)

        return signing_certificate.public_key()

    def _verify_san_identity(
        self, signing_certificate: x509.Certificate
    ) -> None:
        """Assert the leaf's SubjectAltName carries every expected URI.

        Chain-of-trust proves the CA vouched for *some* leaf; it does not tell
        us *which* leaf. If the caller declared expected SAN URIs (e.g. a
        SPIFFE ID), the signing certificate embedded in the bundle must carry
        them, otherwise a different (but still CA-issued) key could produce
        accepted signatures.
        """
        if not self._expected_san_uris:
            return

        try:
            san = signing_certificate.extensions.get_extension_for_class(
                x509.SubjectAlternativeName
            ).value
        except x509.ExtensionNotFound as err:
            raise ValueError(
                "Signing certificate has no SubjectAlternativeName; cannot "
                "verify expected signer identity."
            ) from err

        actual_uris = frozenset(
            san.get_values_for_type(x509.UniformResourceIdentifier)
        )
        missing_uris = self._expected_san_uris - actual_uris
        if missing_uris:
            raise ValueError(
                "Signing certificate SubjectAltName is missing expected "
                f"URI(s): {sorted(missing_uris)} "
                f"(present: {sorted(actual_uris)})"
            )
