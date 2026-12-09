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

"""Tests for the top level API."""

from base64 import b64decode
from base64 import b64encode
from collections.abc import Iterable
from datetime import datetime
from datetime import timedelta
import hashlib
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import time
import urllib.request
import warnings

import pytest
import rfc3161_client

from model_signing import hashing
from model_signing import manifest
from model_signing import signing
from model_signing import verifying
from model_signing._hashing import hashing as _hashing
from model_signing._hashing import memory
from model_signing._signing import sign_ec_key
from model_signing._signing import sign_sigstore_pb
from model_signing._signing import signing as _signing


# Directory with testdata for this test
TESTDATA = Path(__file__).parent / "../scripts/tests"

# The default set of git related files that are ignored
GIT_IGNORE_PATHS: Iterable[str] = [
    ".git",
    ".gitattributes",
    ".gitignore",
    ".github",
]


@pytest.fixture
def base_path() -> Path:
    return Path(__file__).parent


@pytest.fixture
def populate_tmpdir(tmp_path: Path) -> Path:
    Path(tmp_path / "signme-1").write_text("signme-1")
    Path(tmp_path / "signme-2").write_text("signme-2")
    Path(tmp_path / ".gitignore").write_text(".foo")
    return tmp_path


def get_signed_files(modelsig: Path) -> list[str]:
    with open(modelsig, "r") as file:
        signature = json.load(file)
    payload = json.loads(b64decode(signature["dsseEnvelope"]["payload"]))
    return [entry["name"] for entry in payload["predicate"]["resources"]]


def get_ignore_paths(modelsig: Path) -> list[str]:
    with open(modelsig, "r") as file:
        signature = json.load(file)
    payload = json.loads(b64decode(signature["dsseEnvelope"]["payload"]))
    ignore_paths = payload["predicate"]["serialization"]["ignore_paths"]
    ignore_paths.sort()
    return ignore_paths


def check_ignore_paths(
    modelsig: Path,
    ignore_git_paths: bool,
    ignore_paths: Iterable[str] = frozenset(),
) -> None:
    ignore_paths = list(ignore_paths)
    if ignore_git_paths:
        ignore_paths += GIT_IGNORE_PATHS
    ignore_paths.sort()
    assert ignore_paths == get_ignore_paths(modelsig)


def get_model_name(modelsig: Path) -> str:
    with open(modelsig, "r") as file:
        signature = json.load(file)
    payload = json.loads(b64decode(signature["dsseEnvelope"]["payload"]))
    return payload["subject"][0]["name"]


_MIN_VALIDITY = timedelta(minutes=1)
_MAX_RETRY_TIME = timedelta(minutes=5)
_RETRY_SLEEP_SECS = 30


class DangerousPublicOIDCBeacon:
    """Fetches and validates tokens from Sigstore's testing beacon repo."""

    def __init__(self):
        self._token = ""

    def _fetch(self) -> None:
        url = "https://storage.googleapis.com/sigstore-conformance-testing-token/untrusted-testing-token.txt"
        with urllib.request.urlopen(url) as response:
            self._token = response.read().decode("utf-8").rstrip()

    def _expiration(self) -> datetime:
        payload = self._token.split(".")[1]
        payload += "=" * (4 - len(payload) % 4)
        payload_json = json.loads(b64decode(payload))
        return datetime.fromtimestamp(payload_json["exp"])


@pytest.fixture
def sigstore_oidc_beacon_token():
    beacon = DangerousPublicOIDCBeacon()
    start = datetime.now()
    while True:
        now = datetime.now()
        deadline = now + _MIN_VALIDITY
        beacon._fetch()
        exp = beacon._expiration()
        if deadline < exp:
            return beacon._token
        if now > start + _MAX_RETRY_TIME:
            break
        time.sleep(_RETRY_SLEEP_SECS)
    pytest.fail("unable to fetch token within time limit")


class TestSigstoreSigning:
    @pytest.mark.integration
    def test_sign_and_verify(
        self, sigstore_oidc_beacon_token, sample_model_folder, tmp_path
    ):
        sc = signing.Config()
        sc.use_sigstore_signer(
            use_staging=True, identity_token=sigstore_oidc_beacon_token
        )
        signature_path = tmp_path / "model.sig"
        sc.sign(sample_model_folder, signature_path)

        expected_identity = "untrusted-sa@sigstore-conformance.iam.gserviceaccount.com"
        expected_oidc_issuer = "https://accounts.google.com"
        verifying.Config().use_sigstore_verifier(
            identity=expected_identity,
            oidc_issuer=expected_oidc_issuer,
            use_staging=True,
        ).verify(sample_model_folder, signature_path)

        assert get_signed_files(signature_path) == [
            "d0/f00",
            "d0/f01",
            "d0/f02",
            "d1/f10",
            "d1/f11",
            "d1/f12",
            "f0",
            "f1",
            "f2",
            "f3",
        ]
        check_ignore_paths(signature_path, True, [])
        assert get_model_name(signature_path) == os.path.basename(
            sample_model_folder
        )

    @pytest.mark.integration
    def test_sign_and_verify_with_custom_trust_config(
        self, sigstore_oidc_beacon_token, sample_model_folder, tmp_path
    ):
        trust_config_path = (
            Path(__file__).parent
            / "_signing"
            / "testdata"
            / "custom_trust_config.json"
        )

        sc = signing.Config()
        sc.use_sigstore_signer(
            use_staging=False,
            identity_token=sigstore_oidc_beacon_token,
            trust_config=trust_config_path,
        )
        signature_path = tmp_path / "model.sig"
        sc.sign(sample_model_folder, signature_path)

        expected_identity = "untrusted-sa@sigstore-conformance.iam.gserviceaccount.com"
        expected_oidc_issuer = "https://accounts.google.com"
        verifying.Config().use_sigstore_verifier(
            identity=expected_identity,
            oidc_issuer=expected_oidc_issuer,
            use_staging=False,
            trust_config=trust_config_path,
        ).verify(sample_model_folder, signature_path)

        assert get_signed_files(signature_path) == [
            "d0/f00",
            "d0/f01",
            "d0/f02",
            "d1/f10",
            "d1/f11",
            "d1/f12",
            "f0",
            "f1",
            "f2",
            "f3",
        ]
        check_ignore_paths(signature_path, True, [])
        assert get_model_name(signature_path) == os.path.basename(
            sample_model_folder
        )


class TestKeySigning:
    def test_sign_to_bytes(self, base_path, populate_tmpdir):
        os.chdir(base_path)

        model_path = populate_tmpdir
        signature = Path(model_path / "model.sig")
        private_key = Path(TESTDATA / "keys/certificate/signing-key.pem")
        public_key = Path(TESTDATA / "keys/certificate/signing-key-pub.pem")
        hashing_config = hashing.Config().set_ignored_paths(
            paths=[signature], ignore_git_paths=False
        )

        config = (
            signing.Config()
            .use_elliptic_key_signer(private_key=private_key)
            .set_hashing_config(hashing_config)
        )

        # In-memory signing returns the Sigstore bundle as bytes, without
        # writing anything to disk.
        signature_bytes = config.sign_to_bytes(model_path)
        assert isinstance(signature_bytes, bytes)
        assert not signature.exists()

        # The bytes are a valid Sigstore bundle carrying the expected payload.
        bundle = json.loads(signature_bytes)
        payload = json.loads(b64decode(bundle["dsseEnvelope"]["payload"]))
        signed_files = [
            entry["name"] for entry in payload["predicate"]["resources"]
        ]
        assert signed_files == [".gitignore", "signme-1", "signme-2"]

        # The in-memory bundle is not just well-formed, it verifies: persist
        # the bytes unmodified and run the normal verification path over them.
        # `verify` raises on any failure, so reaching the next line is the
        # assertion.
        signature.write_bytes(signature_bytes)
        verifying.Config().use_elliptic_key_verifier(
            public_key=public_key
        ).set_hashing_config(hashing_config).verify(model_path, signature)

        # The in-memory payload matches what writing to disk produces. The
        # bundle signature itself is non-deterministic (ECDSA), so we compare
        # the signed DSSE payload rather than the raw bytes.
        config.sign(model_path, signature)
        disk_bundle = json.loads(signature.read_text())
        disk_payload = json.loads(
            b64decode(disk_bundle["dsseEnvelope"]["payload"])
        )
        assert payload == disk_payload

    def test_sign_and_verify(self, base_path, populate_tmpdir):
        os.chdir(base_path)

        model_path = populate_tmpdir
        ignore_paths = []
        ignore_git_paths = False
        signature = Path(model_path / "model.sig")
        private_key = Path(TESTDATA / "keys/certificate/signing-key.pem")
        password = None

        signing.Config().use_elliptic_key_signer(
            private_key=private_key, password=password
        ).set_hashing_config(
            hashing.Config().set_ignored_paths(
                paths=list(ignore_paths) + [signature],
                ignore_git_paths=ignore_git_paths,
            )
        ).sign(model_path, signature)

        public_key = Path(TESTDATA / "keys/certificate/signing-key-pub.pem")

        verifying.Config().use_elliptic_key_verifier(
            public_key=public_key
        ).set_hashing_config(
            hashing.Config().set_ignored_paths(
                paths=list(ignore_paths) + [signature],
                ignore_git_paths=ignore_git_paths,
            )
        ).verify(model_path, signature)

        assert get_signed_files(signature) == [
            ".gitignore",
            "signme-1",
            "signme-2",
        ]
        check_ignore_paths(signature, ignore_git_paths, ["model.sig"])
        assert get_model_name(signature) == os.path.basename(model_path)

        # Ignore git paths and other files now
        ignore_paths = [Path(model_path / "ignored")]
        ignore_git_paths = True

        signing.Config().use_elliptic_key_signer(
            private_key=private_key, password=password
        ).set_hashing_config(
            hashing.Config().set_ignored_paths(
                paths=list(ignore_paths) + [signature],
                ignore_git_paths=ignore_git_paths,
            )
        ).sign(model_path, signature)

        assert get_signed_files(signature) == ["signme-1", "signme-2"]
        check_ignore_paths(
            signature, ignore_git_paths, ["model.sig", "ignored"]
        )
        assert get_model_name(signature) == os.path.basename(model_path)

    def test_mismatch_message_is_readable(self, base_path, tmp_path):
        os.chdir(base_path)

        private_key = Path(TESTDATA / "keys/certificate/signing-key.pem")
        public_key = Path(TESTDATA / "keys/certificate/signing-key-pub.pem")

        model = tmp_path / "model"
        model.mkdir()
        (model / "weights").write_text("weights")
        (model / "config").write_text("config")
        signature = tmp_path / "model.sig"

        signing.Config().use_elliptic_key_signer(
            private_key=private_key
        ).sign(model, signature)
        config = verifying.Config().use_elliptic_key_verifier(
            public_key=public_key
        )

        (model / "weights").write_text("tampered")
        expected = hashlib.sha256(b"weights").hexdigest()
        actual = hashlib.sha256(b"tampered").hexdigest()
        with pytest.raises(ValueError, match="Signature mismatch") as exc_info:
            config.verify(model, signature)
        assert str(exc_info.value) == (
            "Signature mismatch: Hash mismatch for 'weights': "
            f"Expected 'sha256:{expected}', Actual 'sha256:{actual}'"
        )

        (model / "weights").write_text("weights")
        (model / "config").unlink()
        (model / "extra").write_text("extra")
        with pytest.raises(ValueError, match="Signature mismatch") as exc_info:
            config.verify(model, signature)
        assert str(exc_info.value) == (
            "Signature mismatch: Extra files found in model 'model': extra; "
            "Missing files in model 'model': config"
        )

    def test_reused_config_does_not_leak_ignore_paths(
        self, base_path, tmp_path
    ):
        os.chdir(base_path)

        private_key = Path(TESTDATA / "keys/certificate/signing-key.pem")
        public_key = Path(TESTDATA / "keys/certificate/signing-key-pub.pem")

        # Model A is signed with its scratch file explicitly ignored.
        model_a = tmp_path / "model_a"
        model_a.mkdir()
        (model_a / "weights").write_text("weights-a")
        (model_a / "notes").write_text("scratch, excluded from signing")
        sig_a = tmp_path / "a.sig"
        signing.Config().use_elliptic_key_signer(
            private_key=private_key
        ).set_hashing_config(
            hashing.Config().set_ignored_paths(
                paths=[model_a / "notes"], ignore_git_paths=False
            )
        ).sign(model_a, sig_a)

        # Model B is signed without ignoring anything.
        model_b = tmp_path / "model_b"
        model_b.mkdir()
        (model_b / "weights").write_text("weights-b")
        sig_b = tmp_path / "b.sig"
        signing.Config().use_elliptic_key_signer(
            private_key=private_key
        ).set_hashing_config(
            hashing.Config().set_ignored_paths(paths=[], ignore_git_paths=False)
        ).sign(model_b, sig_b)

        # An unsigned file is planted in B at the path A happened to ignore.
        (model_b / "notes").write_text("not covered by B's signature")

        config = verifying.Config().use_elliptic_key_verifier(
            public_key=public_key
        )
        config.verify(model_a, sig_a)

        # B's signature never excluded "notes", so the planted file must be
        # reported rather than silently skipped using A's ignore paths.
        with pytest.raises(ValueError, match="Extra files"):
            config.verify(model_b, sig_b)

    def test_sharded_signature_covers_empty_files(self, base_path, tmp_path):
        os.chdir(base_path)

        private_key = Path(TESTDATA / "keys/certificate/signing-key.pem")
        public_key = Path(TESTDATA / "keys/certificate/signing-key-pub.pem")

        model = tmp_path / "model"
        model.mkdir()
        (model / "weights").write_text("weights")
        (model / "__init__.py").write_bytes(b"")
        signature = tmp_path / "model.sig"

        signing.Config().use_elliptic_key_signer(
            private_key=private_key
        ).set_hashing_config(
            hashing.Config()
            .set_ignored_paths(paths=[], ignore_git_paths=False)
            .use_shard_serialization()
        ).sign(model, signature)

        assert get_signed_files(signature) == ["__init__.py:0:0", "weights:0:7"]

        config = (
            verifying.Config()
            .use_elliptic_key_verifier(public_key=public_key)
            .set_hashing_config(
                hashing.Config()
                .set_ignored_paths(paths=[], ignore_git_paths=False)
                .use_shard_serialization()
            )
        )
        config.verify(model, signature)

        # Dropping the empty file changes the model, so it must be reported.
        (model / "__init__.py").unlink()
        with pytest.raises(ValueError, match="Missing files"):
            config.verify(model, signature)

    @pytest.mark.parametrize("use_shards", [False, True])
    def test_serialization_ignore_paths_are_not_signed(
        self, base_path, tmp_path, use_shards
    ):
        os.chdir(base_path)

        private_key = Path(TESTDATA / "keys/certificate/signing-key.pem")
        public_key = Path(TESTDATA / "keys/certificate/signing-key-pub.pem")

        model = tmp_path / "model"
        model.mkdir()
        (model / "weights").write_text("weights")
        (model / "notes").write_text("scratch, excluded from signing")
        signature = tmp_path / "model.sig"

        def make_hashing_config(**kwargs):
            config = hashing.Config().set_ignored_paths(
                paths=[], ignore_git_paths=False
            )
            if use_shards:
                return config.use_shard_serialization(**kwargs)
            return config.use_file_serialization(**kwargs)

        signing.Config().use_elliptic_key_signer(
            private_key=private_key
        ).set_hashing_config(
            make_hashing_config(ignore_paths=[Path("notes")])
        ).sign(model, signature)

        # The signature records "notes" as ignored, so it must not cover it.
        assert get_ignore_paths(signature) == ["notes"]
        assert get_signed_files(signature) == (
            ["weights:0:7"] if use_shards else ["weights"]
        )

        # Verification skips the ignore paths recorded in the signature.
        verifying.Config().use_elliptic_key_verifier(
            public_key=public_key
        ).set_hashing_config(make_hashing_config()).verify(model, signature)


class TestCertificateSigning:
    def test_sign_and_verify(self, base_path, populate_tmpdir):
        os.chdir(base_path)

        model_path = populate_tmpdir
        ignore_paths = []
        ignore_git_paths = False
        signature = Path(model_path / "model.sig")
        private_key = Path(TESTDATA / "keys/certificate/signing-key.pem")
        signing_certificate = Path(
            TESTDATA / "keys/certificate/signing-key-cert.pem"
        )
        certificate_chain = [
            Path(TESTDATA / "keys/certificate/int-ca-cert.pem")
        ]
        log_fingerprints = False

        signing.Config().use_certificate_signer(
            private_key=private_key,
            signing_certificate=signing_certificate,
            certificate_chain=certificate_chain,
        ).set_hashing_config(
            hashing.Config().set_ignored_paths(
                paths=list(ignore_paths) + [signature],
                ignore_git_paths=ignore_git_paths,
            )
        ).sign(model_path, signature)

        certificate_chain = [Path(TESTDATA / "keys/certificate/ca-cert.pem")]

        verifying.Config().use_certificate_verifier(
            certificate_chain=certificate_chain,
            log_fingerprints=log_fingerprints,
        ).set_hashing_config(
            hashing.Config().set_ignored_paths(
                paths=list(ignore_paths) + [signature],
                ignore_git_paths=ignore_git_paths,
            )
        ).verify(model_path, signature)

        assert get_signed_files(signature) == [
            ".gitignore",
            "signme-1",
            "signme-2",
        ]
        check_ignore_paths(signature, ignore_git_paths, ["model.sig"])
        assert get_model_name(signature) == os.path.basename(model_path)

        # Ignore git paths now
        ignore_paths = [Path(model_path / "ignored")]
        ignore_git_paths = True

        signing.Config().use_certificate_signer(
            private_key=private_key,
            signing_certificate=signing_certificate,
            certificate_chain=certificate_chain,
        ).set_hashing_config(
            hashing.Config().set_ignored_paths(
                paths=list(ignore_paths) + [signature],
                ignore_git_paths=ignore_git_paths,
            )
        ).sign(model_path, signature)

        assert get_signed_files(signature) == ["signme-1", "signme-2"]
        check_ignore_paths(
            signature, ignore_git_paths, ["model.sig", "ignored"]
        )
        assert get_model_name(signature) == os.path.basename(model_path)

    def test_sign_and_verify_sharded(self, base_path, populate_tmpdir):
        os.chdir(base_path)

        model_path = populate_tmpdir
        ignore_paths = []
        ignore_git_paths = False
        signature = Path(model_path / "model.sig")
        private_key = Path(TESTDATA / "keys/certificate/signing-key.pem")
        signing_certificate = Path(
            TESTDATA / "keys/certificate/signing-key-cert.pem"
        )
        certificate_chain = [
            Path(TESTDATA / "keys/certificate/int-ca-cert.pem")
        ]
        log_fingerprints = False

        signing.Config().use_certificate_signer(
            private_key=private_key,
            signing_certificate=signing_certificate,
            certificate_chain=certificate_chain,
        ).set_hashing_config(
            hashing.Config()
            .set_ignored_paths(
                paths=list(ignore_paths) + [signature],
                ignore_git_paths=ignore_git_paths,
            )
            .use_shard_serialization()
        ).sign(model_path, signature)

        certificate_chain = [Path(TESTDATA / "keys/certificate/ca-cert.pem")]

        verifying.Config().use_certificate_verifier(
            certificate_chain=certificate_chain,
            log_fingerprints=log_fingerprints,
        ).set_hashing_config(
            hashing.Config().set_ignored_paths(
                paths=list(ignore_paths) + [signature],
                ignore_git_paths=ignore_git_paths,
            )
        )
        # .verify(model_path, signature)

        assert get_signed_files(signature) == [
            ".gitignore:0:4",
            "signme-1:0:8",
            "signme-2:0:8",
        ]
        check_ignore_paths(signature, ignore_git_paths, ["model.sig"])
        assert get_model_name(signature) == os.path.basename(model_path)

        # Ignore git paths now
        ignore_paths = [Path(model_path / "ignored")]
        ignore_git_paths = True

        signing.Config().use_certificate_signer(
            private_key=private_key,
            signing_certificate=signing_certificate,
            certificate_chain=certificate_chain,
        ).set_hashing_config(
            hashing.Config()
            .set_ignored_paths(
                paths=list(ignore_paths) + [signature],
                ignore_git_paths=ignore_git_paths,
            )
            .use_shard_serialization()
        ).sign(model_path, signature)

        assert get_signed_files(signature) == ["signme-1:0:8", "signme-2:0:8"]
        check_ignore_paths(
            signature, ignore_git_paths, ["model.sig", "ignored"]
        )
        assert get_model_name(signature) == os.path.basename(model_path)


class TestVerifierHonoursRecordedSymlinkPolicy:
    """The verifier applies the symlink policy recorded in the manifest.

    OMS v1.0 6.1.1 says "The verifier MUST apply the same `allow_symlinks`
    policy recorded in `serialization.allow_symlinks`". Every
    `model_signing verify` subcommand builds a hashing config from its own
    `--allow-symlinks` flag and passes it to `set_hashing_config`, so
    `verify()` used the caller's value and `_guess_hashing_config`, the one
    place that does read the recorded policy, never ran (issue #666).
    """

    def _model_with_symlink(self, tmp_path: Path) -> Path:
        """Builds a model directory containing one symlink."""
        model = tmp_path / "model"
        model.mkdir()
        (model / "weights").write_text("weights")
        (model / "link").symlink_to(model / "weights")
        return model

    def test_recorded_policy_wins_over_the_callers_flag(self, tmp_path):
        """A recorded "on" survives a caller that did not ask for symlinks."""
        model_path = self._model_with_symlink(tmp_path)
        signature = tmp_path / "model.sig"
        private_key = Path(TESTDATA / "keys/certificate/signing-key.pem")
        public_key = Path(TESTDATA / "keys/certificate/signing-key-pub.pem")

        # Signed with symlinks included, which is what the manifest records.
        signing.Config().use_elliptic_key_signer(
            private_key=private_key, password=None
        ).set_hashing_config(
            hashing.Config()
            .set_ignored_paths(paths=[signature], ignore_git_paths=False)
            .set_allow_symlinks(True)
        ).sign(model_path, signature)

        assert "link" in get_signed_files(signature)

        # Verified by a caller that did not pass --allow-symlinks, which is the
        # default. The signed policy has to win, or the symlink is not hashed
        # and the model no longer matches its own signature.
        verifying.Config().use_elliptic_key_verifier(
            public_key=public_key
        ).set_hashing_config(
            hashing.Config()
            .set_ignored_paths(paths=[signature], ignore_git_paths=False)
            .set_allow_symlinks(False)
        ).verify(model_path, signature)

    def test_added_broken_symlink_fails_verification(self, tmp_path):
        """A dangling symlink added after signing must not verify."""
        # A broken symlink was skipped as if it were a symlink cycle, so one
        # added to a signed model went unreported while an added regular file
        # failed verification with "Extra files found".
        model_path = self._model_with_symlink(tmp_path)
        signature = tmp_path / "model.sig"
        private_key = Path(TESTDATA / "keys/certificate/signing-key.pem")
        public_key = Path(TESTDATA / "keys/certificate/signing-key-pub.pem")

        signing.Config().use_elliptic_key_signer(
            private_key=private_key, password=None
        ).set_hashing_config(
            hashing.Config()
            .set_ignored_paths(paths=[signature], ignore_git_paths=False)
            .set_allow_symlinks(True)
        ).sign(model_path, signature)

        (model_path / "added_link").symlink_to(model_path / "missing")

        with pytest.raises(ValueError, match="because it is a broken symlink"):
            verifying.Config().use_elliptic_key_verifier(
                public_key=public_key
            ).verify(model_path, signature)

    def test_policy_off_is_also_applied(self, tmp_path):
        """A recorded "off" survives a caller that did ask for symlinks."""
        # The other direction. Sign a model with no symlink and the policy
        # off, then add a symlink and verify with the caller asking for
        # symlinks. The recorded "off" has to win: under the caller's "on"
        # the symlink would be hashed as a file nobody signed.
        model_path = tmp_path / "model"
        model_path.mkdir()
        (model_path / "weights").write_text("weights")
        signature = tmp_path / "model.sig"
        private_key = Path(TESTDATA / "keys/certificate/signing-key.pem")
        public_key = Path(TESTDATA / "keys/certificate/signing-key-pub.pem")

        signing.Config().use_elliptic_key_signer(
            private_key=private_key, password=None
        ).set_hashing_config(
            hashing.Config()
            .set_ignored_paths(paths=[signature], ignore_git_paths=False)
            .set_allow_symlinks(False)
        ).sign(model_path, signature)

        (model_path / "link").symlink_to(model_path / "weights")

        # Serialization refuses a symlink outright when the policy is off,
        # so applying the recorded value turns a model that has gained a
        # symlink since signing into a refusal rather than a silent re-hash
        # under a policy the signer never agreed to.
        with pytest.raises(ValueError, match="because it is a symlink"):
            verifying.Config().use_elliptic_key_verifier(
                public_key=public_key
            ).set_hashing_config(
                hashing.Config()
                .set_ignored_paths(paths=[signature], ignore_git_paths=False)
                .set_allow_symlinks(True)
            ).verify(model_path, signature)

    def test_v0_2_signature_keeps_policy_off(self, tmp_path):
        """A v0.2 signature records no policy, so symlinks stay refused."""
        # The v0.2 predicate has no serialization section, so the manifest
        # rebuilt from it carries the default policy. That has to be a real
        # boolean: a truthy placeholder lets a signed file be swapped for a
        # symlink and still verify.
        fixture = TESTDATA / "v0.2.0-certificate"
        model_path = tmp_path / "model"
        model_path.mkdir()
        for name in ["signme-1", "signme-2"]:
            (model_path / name).write_bytes((fixture / name).read_bytes())
        signature = fixture / "model.sig"
        config = verifying.Config().use_certificate_verifier(
            certificate_chain=[TESTDATA / "keys/certificate/ca-cert.pem"]
        )

        config.verify(model_path, signature)

        target = tmp_path / "signme-1"
        (model_path / "signme-1").rename(target)
        (model_path / "signme-1").symlink_to(target)

        with pytest.raises(ValueError, match="because it is a symlink"):
            config.verify(model_path, signature)


class TestVerifierUsesRecordedSerialization:
    """The verifier hashes the model the way the signature records.

    Every `model_signing verify` subcommand passes a hashing config with the
    default serialization (files, SHA256) to `set_hashing_config`, so a model
    signed with another method or hash type always failed with a hash mismatch
    (issue #714).
    """

    def _sign(self, tmp_path: Path, hashing_config: hashing.Config) -> Path:
        """Signs a small model and returns the signature path."""
        model_path = tmp_path / "model"
        model_path.mkdir()
        (model_path / "weights").write_text("weights")
        (model_path / "notes").write_text("notes")
        signature = tmp_path / "model.sig"
        private_key = Path(TESTDATA / "keys/certificate/signing-key.pem")

        signing.Config().use_elliptic_key_signer(
            private_key=private_key, password=None
        ).set_hashing_config(hashing_config).sign(model_path, signature)
        return signature

    def _verifier(self) -> verifying.Config:
        public_key = Path(TESTDATA / "keys/certificate/signing-key-pub.pem")
        return verifying.Config().use_elliptic_key_verifier(
            public_key=public_key
        )

    def test_recorded_hash_type_wins_over_the_callers(self, tmp_path):
        """A BLAKE3 signature verifies with the CLI's default config."""
        signature = self._sign(
            tmp_path,
            hashing.Config().use_file_serialization(hashing_algorithm="blake3"),
        )

        self._verifier().set_hashing_config(hashing.Config()).verify(
            tmp_path / "model", signature
        )

    def test_recorded_method_wins_over_the_callers(self, tmp_path):
        """A file signature verifies with a shard serialization config."""
        signature = self._sign(tmp_path, hashing.Config())

        self._verifier().set_hashing_config(
            hashing.Config().use_shard_serialization(shard_size=4)
        ).verify(tmp_path / "model", signature)

    def test_callers_ignored_paths_are_kept(self, tmp_path):
        """Switching the serialization keeps the paths the caller ignores."""
        signature = self._sign(
            tmp_path,
            hashing.Config().use_file_serialization(hashing_algorithm="blake3"),
        )
        model_path = tmp_path / "model"
        (model_path / "unsigned").write_text("unsigned")

        with pytest.raises(ValueError, match="Extra files found"):
            self._verifier().set_hashing_config(hashing.Config()).verify(
                model_path, signature
            )

        self._verifier().set_hashing_config(
            hashing.Config().set_ignored_paths(paths=["unsigned"])
        ).verify(model_path, signature)

    def test_callers_serialization_ignored_paths_are_kept(self, tmp_path):
        """Switching the serialization keeps its own ignore_paths too."""
        signature = self._sign(
            tmp_path,
            hashing.Config().use_file_serialization(hashing_algorithm="blake3"),
        )
        model_path = tmp_path / "model"
        (model_path / "unsigned").write_text("unsigned")

        self._verifier().set_hashing_config(
            hashing.Config().use_file_serialization(
                ignore_paths=[Path("unsigned")]
            )
        ).verify(model_path, signature)

    def test_modified_model_still_fails(self, tmp_path):
        """Using the recorded serialization still detects a changed file."""
        signature = self._sign(
            tmp_path,
            hashing.Config().use_file_serialization(hashing_algorithm="blake3"),
        )
        model_path = tmp_path / "model"
        (model_path / "weights").write_text("tampered")

        with pytest.raises(ValueError, match="Hash mismatch for 'weights'"):
            self._verifier().set_hashing_config(hashing.Config()).verify(
                model_path, signature
            )


class TestTSASigning:
    @pytest.mark.integration
    def test_sign_with_tsa(self, base_path, populate_tmpdir):
        os.chdir(base_path)

        model_path = populate_tmpdir
        signature = Path(model_path / "model.sig")
        private_key = Path(TESTDATA / "keys/certificate/signing-key.pem")

        signing.Config().use_elliptic_key_signer(
            private_key=private_key,
            tsa_url="https://timestamp.sigstore.dev/api/v1/timestamp",
        ).set_hashing_config(
            hashing.Config().set_ignored_paths(
                paths=[signature], ignore_git_paths=False
            )
        ).sign(model_path, signature)

        bundle = sign_sigstore_pb.Signature.read(signature).bundle
        timestamps = (
            bundle.verification_material.timestamp_verification_data
            .rfc3161_timestamps
        )
        assert len(timestamps) == 1
        rfc3161_client.decode_timestamp_response(timestamps[0].signed_timestamp)


class TestRecordedIgnorePaths:
    """Recorded ignore paths are portable between operating systems."""

    @pytest.mark.parametrize("shard", [False, True])
    def test_ignore_paths_are_recorded_relative_and_posix(
        self, tmp_path, shard
    ):
        model_path = tmp_path / "model"
        (model_path / "sub").mkdir(parents=True)
        (model_path / "weights").write_bytes(b"weights")
        (model_path / "sub" / "ignored").write_bytes(b"ignored")
        signature = tmp_path / "model.sig"
        keys = TESTDATA / "keys/certificate"

        def new_hashing_config(paths: list[Path]) -> hashing.Config:
            config = hashing.Config().set_ignored_paths(
                paths=paths, ignore_git_paths=False
            )
            if shard:
                config.use_shard_serialization()
            return config

        signing.Config().use_elliptic_key_signer(
            private_key=keys / "signing-key.pem"
        ).set_hashing_config(
            # The signature is outside the model directory, so it must not be
            # recorded.
            new_hashing_config([Path("sub") / "ignored", Path("../model.sig")])
        ).sign(model_path, signature)

        assert get_ignore_paths(signature) == ["sub/ignored"]

        # The verifier is not told about the ignored file, so verification
        # only passes if the recorded ignore path matches it.
        verifying.Config().use_elliptic_key_verifier(
            public_key=keys / "signing-key-pub.pem"
        ).set_hashing_config(new_hashing_config([])).verify(
            model_path, signature
        )


class TestIgnoreUnsignedFilesTraversal:
    def _sha256(self, path: Path) -> _hashing.Digest:
        hasher = memory.SHA256()
        hasher.update(path.read_bytes())
        digest = hasher.compute()
        return _hashing.Digest("sha256", digest.digest_value)

    def _sign_manifest(
        self, mani: manifest.Manifest, private_key: Path, out: Path
    ) -> None:
        signer = sign_ec_key.Signer(private_key)
        signature = signer.sign(_signing.Payload(mani))
        signature.write(out)

    def test_verify_rejects_path_outside_model(self, tmp_path):
        model = tmp_path / "model"
        model.mkdir()
        (model / "weights.bin").write_bytes(b"legit weights")
        secret = tmp_path / "secret.txt"
        secret.write_bytes(b"outside the model root")

        items = [
            manifest.FileManifestItem(
                path=Path("weights.bin"),
                digest=self._sha256(model / "weights.bin"),
            ),
            manifest.FileManifestItem(
                path=Path("../secret.txt"),
                digest=self._sha256(secret),
            ),
        ]
        serialization = manifest._FileSerialization("sha256")
        mani = manifest.Manifest("model", items, serialization)

        private_key = Path(TESTDATA / "keys/certificate/signing-key.pem")
        public_key = Path(TESTDATA / "keys/certificate/signing-key-pub.pem")
        signature = tmp_path / "model.sig"
        self._sign_manifest(mani, private_key, signature)

        with pytest.raises(ValueError, match="outside the model directory"):
            verifying.Config().use_elliptic_key_verifier(
                public_key=public_key
            ).set_ignore_unsigned_files(True).verify(model, signature)

    def test_verify_accepts_in_model_paths(self, tmp_path):
        model = tmp_path / "model"
        model.mkdir()
        (model / "weights.bin").write_bytes(b"legit weights")

        private_key = Path(TESTDATA / "keys/certificate/signing-key.pem")
        public_key = Path(TESTDATA / "keys/certificate/signing-key-pub.pem")
        signature = tmp_path / "model.sig"

        signing.Config().use_elliptic_key_signer(
            private_key=private_key
        ).sign(model, signature)

        verifying.Config().use_elliptic_key_verifier(
            public_key=public_key
        ).set_ignore_unsigned_files(True).verify(model, signature)

    def test_verify_accepts_single_file_model(self, tmp_path):
        # A single-file model is signed under the name ".", which must resolve
        # to the model file itself rather than be rejected as outside it.
        model = tmp_path / "model.bin"
        model.write_bytes(b"legit weights")

        private_key = Path(TESTDATA / "keys/certificate/signing-key.pem")
        public_key = Path(TESTDATA / "keys/certificate/signing-key-pub.pem")
        signature = tmp_path / "model.sig"

        signing.Config().use_elliptic_key_signer(
            private_key=private_key
        ).sign(model, signature)

        verifying.Config().use_elliptic_key_verifier(
            public_key=public_key
        ).set_ignore_unsigned_files(True).verify(model, signature)

    def test_verify_single_file_model_detects_tampering(self, tmp_path):
        model = tmp_path / "model.bin"
        model.write_bytes(b"legit weights")

        private_key = Path(TESTDATA / "keys/certificate/signing-key.pem")
        public_key = Path(TESTDATA / "keys/certificate/signing-key-pub.pem")
        signature = tmp_path / "model.sig"

        signing.Config().use_elliptic_key_signer(
            private_key=private_key
        ).sign(model, signature)
        model.write_bytes(b"tampered weights")

        with pytest.raises(ValueError, match="Signature mismatch"):
            verifying.Config().use_elliptic_key_verifier(
                public_key=public_key
            ).set_ignore_unsigned_files(True).verify(model, signature)

    def test_verify_accepts_file_symlink_outside_model(self, tmp_path):
        # Hugging Face hub cache layout: snapshot files are symlinks into a
        # sibling blobs directory. Signed with allow_symlinks, they verify.
        blobs = tmp_path / "blobs"
        blobs.mkdir()
        (blobs / "abc123").write_bytes(b"legit weights")
        model = tmp_path / "model"
        model.mkdir()
        (model / "model.safetensors").symlink_to(blobs / "abc123")

        private_key = Path(TESTDATA / "keys/certificate/signing-key.pem")
        public_key = Path(TESTDATA / "keys/certificate/signing-key-pub.pem")
        signature = tmp_path / "model.sig"

        signing.Config().use_elliptic_key_signer(
            private_key=private_key
        ).set_hashing_config(
            hashing.Config().set_allow_symlinks(True)
        ).sign(model, signature)

        verifying.Config().use_elliptic_key_verifier(
            public_key=public_key
        ).set_ignore_unsigned_files(True).verify(model, signature)

    def test_verify_rejects_directory_symlink_outside_model(self, tmp_path):
        outside = tmp_path / "outside"
        outside.mkdir()
        secret = outside / "secret.txt"
        secret.write_bytes(b"outside the model root")
        model = tmp_path / "model"
        model.mkdir()
        (model / "sub").symlink_to(outside, target_is_directory=True)

        items = [
            manifest.FileManifestItem(
                path=Path("sub/secret.txt"), digest=self._sha256(secret)
            )
        ]
        serialization = manifest._FileSerialization("sha256")
        mani = manifest.Manifest("model", items, serialization)

        private_key = Path(TESTDATA / "keys/certificate/signing-key.pem")
        public_key = Path(TESTDATA / "keys/certificate/signing-key-pub.pem")
        signature = tmp_path / "model.sig"
        self._sign_manifest(mani, private_key, signature)

        with pytest.raises(ValueError, match="outside the model directory"):
            verifying.Config().use_elliptic_key_verifier(
                public_key=public_key
            ).set_ignore_unsigned_files(True).verify(model, signature)

    def test_verify_rejects_shard_path_outside_model(self, tmp_path):
        model = tmp_path / "model"
        model.mkdir()
        secret = tmp_path / "secret.txt"
        secret.write_bytes(b"outside the model root")

        items = [
            manifest.ShardedFileManifestItem(
                path=Path("../secret.txt"),
                start=0,
                end=secret.stat().st_size,
                digest=self._sha256(secret),
            )
        ]
        serialization = manifest._ShardSerialization("sha256", shard_size=1024)
        mani = manifest.Manifest("model", items, serialization)

        private_key = Path(TESTDATA / "keys/certificate/signing-key.pem")
        public_key = Path(TESTDATA / "keys/certificate/signing-key-pub.pem")
        signature = tmp_path / "model.sig"
        self._sign_manifest(mani, private_key, signature)

        with pytest.raises(ValueError, match="outside the model directory"):
            verifying.Config().use_elliptic_key_verifier(
                public_key=public_key
            ).set_hashing_config(
                hashing.Config().use_shard_serialization(shard_size=1024)
            ).set_ignore_unsigned_files(True).verify(model, signature)


class TestIgnoreUnsignedFiles:
    """ignore_unsigned_files must follow real files, including shards."""

    def _keys(self) -> tuple[Path, Path]:
        private_key = Path(TESTDATA / "keys/certificate/signing-key.pem")
        public_key = Path(TESTDATA / "keys/certificate/signing-key-pub.pem")
        return private_key, public_key

    def test_ignore_unsigned_files_with_shard_serialization(self, tmp_path):
        model = tmp_path / "model"
        model.mkdir()
        # 100 bytes and a 40-byte shard size: three shards of one file.
        (model / "weights").write_bytes(b"x" * 100)
        (model / "cfg.json").write_text("{}")

        private_key, public_key = self._keys()
        signature = tmp_path / "shard.sig"

        def shard_config():
            return hashing.Config().use_shard_serialization(shard_size=40)

        signing.Config().use_elliptic_key_signer(
            private_key=private_key
        ).set_hashing_config(shard_config()).sign(model, signature)

        (model / "unsigned.txt").write_text("not signed")

        verifying.Config().use_elliptic_key_verifier(
            public_key=public_key
        ).set_hashing_config(shard_config()).set_ignore_unsigned_files(
            True
        ).verify(model, signature)

        (model / "weights").write_bytes(b"y" * 100)
        with pytest.raises(ValueError, match="Signature mismatch"):
            verifying.Config().use_elliptic_key_verifier(
                public_key=public_key
            ).set_hashing_config(shard_config()).set_ignore_unsigned_files(
                True
            ).verify(model, signature)

    def test_ignore_unsigned_files_with_file_serialization(self, tmp_path):
        model = tmp_path / "model"
        model.mkdir()
        (model / "weights").write_bytes(b"x" * 100)
        (model / "cfg.json").write_text("{}")

        private_key, public_key = self._keys()
        signature = tmp_path / "file.sig"

        def file_config():
            return hashing.Config().use_file_serialization()

        signing.Config().use_elliptic_key_signer(
            private_key=private_key
        ).set_hashing_config(file_config()).sign(model, signature)

        (model / "unsigned.txt").write_text("not signed")

        verifying.Config().use_elliptic_key_verifier(
            public_key=public_key
        ).set_hashing_config(file_config()).set_ignore_unsigned_files(
            True
        ).verify(model, signature)

    def test_ignore_unsigned_files_str_model_path(self, tmp_path):
        model = tmp_path / "model"
        model.mkdir()
        (model / "weights").write_bytes(b"x" * 100)
        (model / "cfg.json").write_text("{}")

        private_key, public_key = self._keys()
        signature = tmp_path / "file.sig"

        signing.Config().use_elliptic_key_signer(private_key=private_key).sign(
            model, signature
        )

        (model / "unsigned.txt").write_text("not signed")

        verifying.Config().use_elliptic_key_verifier(
            public_key=public_key
        ).set_ignore_unsigned_files(True).verify(str(model), signature)


class TestSignedFilesToHash:
    def test_shard_identifiers_map_to_unique_file_paths(self, tmp_path):
        model = tmp_path / "model"
        model.mkdir()
        digest = _hashing.Digest("sha256", b"\x00" * 32)
        items = [
            manifest.ShardedFileManifestItem(
                path=Path("weights"), start=0, end=40, digest=digest
            ),
            manifest.ShardedFileManifestItem(
                path=Path("weights"), start=40, end=80, digest=digest
            ),
            manifest.ShardedFileManifestItem(
                path=Path("dir/cfg.json"), start=0, end=2, digest=digest
            ),
            manifest.ShardedFileManifestItem(
                path=Path("ckpt:step.bin"), start=0, end=4, digest=digest
            ),
        ]
        mani = manifest.Manifest(
            "model", items, manifest._ShardSerialization("sha256", 40)
        )

        assert verifying._signed_files_to_hash(model, mani) == [
            model / "ckpt:step.bin",
            model / "dir/cfg.json",
            model / "weights",
        ]

    def test_file_identifiers_stay_file_paths(self, tmp_path):
        model = tmp_path / "model"
        model.mkdir()
        digest = _hashing.Digest("sha256", b"\x00" * 32)
        items = [
            manifest.FileManifestItem(path=Path("weights"), digest=digest),
            manifest.FileManifestItem(path=Path("cfg.json"), digest=digest),
            # A colon-delimited name is still one file, not a shard.
            manifest.FileManifestItem(path=Path("weights:0:40"), digest=digest),
        ]
        mani = manifest.Manifest(
            "model", items, manifest._FileSerialization("sha256")
        )

        assert verifying._signed_files_to_hash(model, mani) == [
            model / "cfg.json",
            model / "weights",
            model / "weights:0:40",
        ]

    def test_invalid_shard_identifier_rejected(self):
        with pytest.raises(ValueError, match="Invalid shard identifier"):
            verifying._relative_path_from_identifier(
                "not-a-shard", serialization_method="shards"
            )
        with pytest.raises(ValueError, match="Invalid shard identifier"):
            verifying._relative_path_from_identifier(
                "file:start:end", serialization_method="shards"
            )

    def test_dotdot_filename_is_rejected(self, tmp_path):
        model = tmp_path / "model"
        model.mkdir()
        digest = _hashing.Digest("sha256", b"\x00" * 32)
        items = [manifest.FileManifestItem(path=Path(".."), digest=digest)]
        mani = manifest.Manifest(
            "model", items, manifest._FileSerialization("sha256")
        )

        with pytest.raises(ValueError, match="outside the model directory"):
            verifying._signed_files_to_hash(model, mani)


class TestSignAllowSymlinkDeprecation:
    """Tests deprecating allow_symlinks on signing (issue #666)."""

    def test_sign_with_allow_symlinks_emits_deprecation_warning(self, tmp_path):
        blobs = tmp_path / "blobs"
        blobs.mkdir()
        (blobs / "weights.bin").write_bytes(b"weights")
        model = tmp_path / "model"
        model.mkdir()
        (model / "weights.bin").symlink_to(blobs / "weights.bin")

        private_key = Path(TESTDATA / "keys/certificate/signing-key.pem")
        signature = tmp_path / "model.sig"

        with pytest.warns(DeprecationWarning, match="allow_symlinks"):
            signing.Config().use_elliptic_key_signer(
                private_key=private_key
            ).set_hashing_config(
                hashing.Config().set_allow_symlinks(True)
            ).sign(model, signature)

        assert signature.exists()

    def test_sign_without_allow_symlinks_rejects_symlink(self, tmp_path):
        blobs = tmp_path / "blobs"
        blobs.mkdir()
        (blobs / "weights.bin").write_bytes(b"weights")
        model = tmp_path / "model"
        model.mkdir()
        (model / "weights.bin").symlink_to(blobs / "weights.bin")

        private_key = Path(TESTDATA / "keys/certificate/signing-key.pem")
        signature = tmp_path / "model.sig"

        with pytest.raises(ValueError, match="symlink"):
            signing.Config().use_elliptic_key_signer(
                private_key=private_key
            ).sign(model, signature)

    def test_verify_allow_symlinks_bundle_does_not_warn(self, tmp_path):
        blobs = tmp_path / "blobs"
        blobs.mkdir()
        (blobs / "weights.bin").write_bytes(b"weights")
        model = tmp_path / "model"
        model.mkdir()
        (model / "weights.bin").symlink_to(blobs / "weights.bin")

        private_key = Path(TESTDATA / "keys/certificate/signing-key.pem")
        public_key = Path(TESTDATA / "keys/certificate/signing-key-pub.pem")
        signature = tmp_path / "model.sig"

        with pytest.warns(DeprecationWarning, match="allow_symlinks"):
            signing.Config().use_elliptic_key_signer(
                private_key=private_key
            ).set_hashing_config(
                hashing.Config().set_allow_symlinks(True)
            ).sign(model, signature)

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", DeprecationWarning)
            verifying.Config().use_elliptic_key_verifier(
                public_key=public_key
            ).verify(model, signature)

        assert not [
            w for w in caught if issubclass(w.category, DeprecationWarning)
        ]


class TestShardSerializationRoundTrip:
    """Shard signatures verify for the file names the platform allows."""

    @pytest.mark.skipif(
        os.name == "nt", reason="':' is not allowed in Windows file names"
    )
    def test_sign_and_verify_file_name_with_colon(self, tmp_path):
        """A ":" in a file name must not break parsing the shard name."""
        model = tmp_path / "model"
        model.mkdir()
        (model / "ckpt:step100.bin").write_bytes(b"legit weights")

        private_key = Path(TESTDATA / "keys/certificate/signing-key.pem")
        public_key = Path(TESTDATA / "keys/certificate/signing-key-pub.pem")
        signature = tmp_path / "model.sig"

        def hashing_config():
            return hashing.Config().use_shard_serialization(shard_size=4)

        signing.Config().use_elliptic_key_signer(
            private_key=private_key
        ).set_hashing_config(hashing_config()).sign(model, signature)

        verifier = verifying.Config().use_elliptic_key_verifier(
            public_key=public_key
        )
        verifier.set_hashing_config(hashing_config()).verify(model, signature)

        (model / "ckpt:step100.bin").write_bytes(b"tampered weights")
        with pytest.raises(ValueError, match="Hash mismatch"):
            verifier.set_hashing_config(hashing_config()).verify(
                model, signature
            )


class TestTamperedSignatureContent:
    """A signature that does not match its content fails with a clear error.

    The key and certificate verifiers let `InvalidSignature` escape, which has
    no message, so the CLI printed "Verification failed with error: " and
    nothing else.
    """

    _KEYS = TESTDATA / "keys/certificate"

    def _tamper(self, signature: Path) -> None:
        """Changes the signed payload without updating the signature."""
        bundle = json.loads(signature.read_text())
        envelope = bundle["dsseEnvelope"]
        payload = json.loads(b64decode(envelope["payload"]))
        payload["subject"][0]["name"] = "tampered"
        envelope["payload"] = b64encode(json.dumps(payload).encode()).decode()
        signature.write_text(json.dumps(bundle))

    def _model(self, tmp_path: Path) -> Path:
        model_path = tmp_path / "model"
        model_path.mkdir()
        (model_path / "weights").write_text("weights")
        return model_path

    def test_key_signature(self, tmp_path):
        model_path = self._model(tmp_path)
        signature = tmp_path / "model.sig"
        signing.Config().use_elliptic_key_signer(
            private_key=self._KEYS / "signing-key.pem"
        ).sign(model_path, signature)
        self._tamper(signature)

        verifier = verifying.Config().use_elliptic_key_verifier(
            public_key=self._KEYS / "signing-key-pub.pem"
        )
        with pytest.raises(ValueError, match="Signature verification failed"):
            verifier.verify(model_path, signature)

    def test_certificate_signature(self, tmp_path):
        model_path = self._model(tmp_path)
        signature = tmp_path / "model.sig"
        signing.Config().use_certificate_signer(
            private_key=self._KEYS / "signing-key.pem",
            signing_certificate=self._KEYS / "signing-key-cert.pem",
            certificate_chain=[self._KEYS / "int-ca-cert.pem"],
        ).sign(model_path, signature)
        self._tamper(signature)

        verifier = verifying.Config().use_certificate_verifier(
            certificate_chain=[self._KEYS / "ca-cert.pem"]
        )
        with pytest.raises(ValueError, match="Signature verification failed"):
            verifier.verify(model_path, signature)


class TestGuessedHashingConfig:
    """Verification without a hashing config guesses it from the signature."""

    def test_verify_blake2_without_hashing_config(self, tmp_path):
        """A BLAKE2 signature records "blake2b", which must be accepted."""
        model = tmp_path / "model"
        model.mkdir()
        (model / "weights.bin").write_bytes(b"legit weights")

        private_key = Path(TESTDATA / "keys/certificate/signing-key.pem")
        public_key = Path(TESTDATA / "keys/certificate/signing-key-pub.pem")
        signature = tmp_path / "model.sig"

        signing.Config().use_elliptic_key_signer(
            private_key=private_key
        ).set_hashing_config(
            hashing.Config().use_file_serialization(hashing_algorithm="blake2")
        ).sign(model, signature)

        verifier = verifying.Config().use_elliptic_key_verifier(
            public_key=public_key
        )
        verifier.verify(model, signature)

        (model / "weights.bin").write_bytes(b"tampered weights")
        with pytest.raises(ValueError, match="Hash mismatch"):
            verifier.verify(model, signature)
