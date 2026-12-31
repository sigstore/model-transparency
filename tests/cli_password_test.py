# Copyright 2026 The Sigstore Authors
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

"""Tests for passing the private key password to `sign key`."""

import pathlib

from click import testing
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
import pytest

from model_signing import _cli
from model_signing import verifying


_PASSWORD = "s3cret-pÃ¤ssword"
_ENV_VAR = "MODEL_SIGNING_KEY_PASSWORD"


@pytest.fixture
def key_pair(tmp_path: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
    """Writes an encrypted EC private key and its public key."""
    key = ec.generate_private_key(ec.SECP256R1())
    private_key = tmp_path / "key.pem"
    private_key.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(_PASSWORD.encode("utf-8")),
        )
    )
    public_key = tmp_path / "key.pub"
    public_key.write_bytes(
        key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    return private_key, public_key


@pytest.fixture
def model(tmp_path: pathlib.Path) -> pathlib.Path:
    model_path = tmp_path / "model"
    model_path.mkdir()
    (model_path / "weights.bin").write_bytes(b"\x01\x02\x03")
    (model_path / "config.json").write_text("{}")
    return model_path


@pytest.fixture(autouse=True)
def _clear_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(_ENV_VAR, raising=False)


def _sign(
    model_path: pathlib.Path,
    private_key: pathlib.Path,
    signature: pathlib.Path,
    *extra_args: str,
    env: dict[str, str] | None = None,
) -> testing.Result:
    args = [
        "sign",
        "key",
        str(model_path),
        "--private-key",
        str(private_key),
        "--signature",
        str(signature),
        *extra_args,
    ]
    return testing.CliRunner().invoke(_cli.main, args, env=env)


def _assert_verifies(
    model_path: pathlib.Path, public_key: pathlib.Path, signature: pathlib.Path
) -> None:
    verifying.Config().use_elliptic_key_verifier(public_key=public_key).verify(
        model_path, signature
    )


@pytest.mark.parametrize(
    "file_content",
    [
        _PASSWORD.encode("utf-8"),
        _PASSWORD.encode("utf-8") + b"\n",
        _PASSWORD.encode("utf-8") + b"\r\n",
    ],
    ids=["no-newline", "lf", "crlf"],
)
def test_sign_with_password_file(
    tmp_path, key_pair, model, file_content: bytes
):
    private_key, public_key = key_pair
    password_file = tmp_path / "password.txt"
    password_file.write_bytes(file_content)
    signature = tmp_path / "model.sig"

    result = _sign(
        model, private_key, signature, "--password-file", str(password_file)
    )

    assert result.exit_code == 0, result.output
    assert "Signing succeeded" in result.output
    _assert_verifies(model, public_key, signature)


def test_sign_with_password_env_var(tmp_path, key_pair, model):
    private_key, public_key = key_pair
    signature = tmp_path / "model.sig"

    result = _sign(model, private_key, signature, env={_ENV_VAR: _PASSWORD})

    assert result.exit_code == 0, result.output
    assert "can be read by other users" not in result.output
    _assert_verifies(model, public_key, signature)


def test_sign_with_password_argument_warns(tmp_path, key_pair, model):
    private_key, public_key = key_pair
    signature = tmp_path / "model.sig"

    result = _sign(model, private_key, signature, "--password", _PASSWORD)

    assert result.exit_code == 0, result.output
    assert "can be read by other users" in result.output
    _assert_verifies(model, public_key, signature)


def test_password_argument_takes_precedence_over_env_var(
    tmp_path, key_pair, model
):
    private_key, public_key = key_pair
    signature = tmp_path / "model.sig"

    result = _sign(
        model,
        private_key,
        signature,
        "--password",
        _PASSWORD,
        env={_ENV_VAR: "wrong"},
    )

    assert result.exit_code == 0, result.output
    _assert_verifies(model, public_key, signature)


def test_password_file_takes_precedence_over_env_var(tmp_path, key_pair, model):
    private_key, public_key = key_pair
    password_file = tmp_path / "password.txt"
    password_file.write_text(_PASSWORD, encoding="utf-8")
    signature = tmp_path / "model.sig"

    result = _sign(
        model,
        private_key,
        signature,
        "--password-file",
        str(password_file),
        env={_ENV_VAR: "wrong"},
    )

    assert result.exit_code == 0, result.output
    _assert_verifies(model, public_key, signature)


def test_password_and_password_file_are_exclusive(tmp_path, key_pair, model):
    private_key, _ = key_pair
    password_file = tmp_path / "password.txt"
    password_file.write_text(_PASSWORD, encoding="utf-8")
    signature = tmp_path / "model.sig"

    result = _sign(
        model,
        private_key,
        signature,
        "--password",
        _PASSWORD,
        "--password-file",
        str(password_file),
    )

    assert result.exit_code == 1
    assert "only one of --password and --password-file" in result.output
    assert not signature.exists()


def test_wrong_password_in_file_fails(tmp_path, key_pair, model):
    private_key, _ = key_pair
    password_file = tmp_path / "password.txt"
    password_file.write_text("not-the-password", encoding="utf-8")
    signature = tmp_path / "model.sig"

    result = _sign(
        model, private_key, signature, "--password-file", str(password_file)
    )

    assert result.exit_code == 1
    assert "Signing failed" in result.output
    assert not signature.exists()


def test_missing_password_file_is_a_usage_error(tmp_path, key_pair, model):
    private_key, _ = key_pair
    signature = tmp_path / "model.sig"

    result = _sign(
        model,
        private_key,
        signature,
        "--password-file",
        str(tmp_path / "does-not-exist"),
    )

    assert result.exit_code == 2
    assert "does not exist" in result.output


def test_encrypted_key_without_password_fails(tmp_path, key_pair, model):
    private_key, _ = key_pair
    signature = tmp_path / "model.sig"

    result = _sign(model, private_key, signature)

    assert result.exit_code == 1
    assert "Signing failed" in result.output


class TestResolveKeyPassword:
    def test_no_source(self):
        assert _cli._resolve_key_password(None, None) is None

    def test_only_one_trailing_newline_is_removed(self, tmp_path):
        password_file = tmp_path / "password.txt"
        password_file.write_bytes(b"pass\n\n")
        assert _cli._resolve_key_password(None, password_file) == b"pass\n"

    def test_inner_whitespace_is_kept(self, tmp_path):
        password_file = tmp_path / "password.txt"
        password_file.write_bytes(b" pa ss \n")
        assert _cli._resolve_key_password(None, password_file) == b" pa ss "

    def test_argument_is_encoded_as_utf8(self):
        assert _cli._resolve_key_password("pÃ¤ssword", None) == (
            "pÃ¤ssword".encode("utf-8")
        )

    def test_env_var(self, monkeypatch):
        monkeypatch.setenv(_ENV_VAR, "from-env")
        assert _cli._resolve_key_password(None, None) == b"from-env"

    def test_both_sources_raise(self, tmp_path):
        password_file = tmp_path / "password.txt"
        password_file.write_text("x")
        with pytest.raises(ValueError, match="only one of"):
            _cli._resolve_key_password("x", password_file)
