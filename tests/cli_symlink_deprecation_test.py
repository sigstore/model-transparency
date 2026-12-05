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

"""CLI tests for deprecating --allow-symlinks on the sign commands."""

from pathlib import Path

from click.testing import CliRunner
import pytest

from model_signing import _cli


TESTDATA = Path(__file__).parent.parent / "scripts" / "tests"
PRIVATE_KEY = TESTDATA / "keys" / "certificate" / "signing-key.pem"
PUBLIC_KEY = TESTDATA / "keys" / "certificate" / "signing-key-pub.pem"
WARNING = "--allow-symlinks is deprecated for signing"


@pytest.fixture
def model_with_symlink(tmp_path: Path) -> Path:
    """Creates a model folder whose only file is a symlink."""
    blobs = tmp_path / "blobs"
    blobs.mkdir()
    (blobs / "weights.bin").write_bytes(b"weights")
    model = tmp_path / "model"
    model.mkdir()
    (model / "weights.bin").symlink_to(blobs / "weights.bin")
    return model


@pytest.mark.parametrize(
    "command",
    ["sigstore", "key", "pkcs11-key", "certificate", "pkcs11-certificate"],
)
def test_sign_help_marks_allow_symlinks_deprecated(command: str) -> None:
    """Every sign command marks --allow-symlinks as deprecated in its help."""
    result = CliRunner().invoke(_cli.main, ["sign", command, "--help"])
    assert result.exit_code == 0
    assert "[DEPRECATED]" in result.output


def test_sign_key_with_allow_symlinks_warns(
    model_with_symlink: Path, tmp_path: Path
) -> None:
    """Signing with --allow-symlinks still works but prints the warning."""
    signature = tmp_path / "model.sig"
    with pytest.warns(DeprecationWarning, match="allow_symlinks"):
        result = CliRunner().invoke(
            _cli.main,
            [
                "sign",
                "key",
                str(model_with_symlink),
                "--private-key",
                str(PRIVATE_KEY),
                "--signature",
                str(signature),
                "--allow-symlinks",
            ],
        )
    assert result.exit_code == 0, result.output
    assert WARNING in result.output
    assert signature.exists()


def test_sign_key_without_allow_symlinks_does_not_warn(
    model_with_symlink: Path, tmp_path: Path
) -> None:
    """Without the flag, a symlink is still rejected and nothing warns."""
    signature = tmp_path / "model.sig"
    result = CliRunner().invoke(
        _cli.main,
        [
            "sign",
            "key",
            str(model_with_symlink),
            "--private-key",
            str(PRIVATE_KEY),
            "--signature",
            str(signature),
        ],
    )
    assert WARNING not in result.output
    assert not signature.exists()


def test_verify_key_help_is_not_deprecated() -> None:
    """Verification keeps --allow-symlinks without a deprecation notice."""
    result = CliRunner().invoke(_cli.main, ["verify", "key", "--help"])
    assert result.exit_code == 0
    assert "--allow-symlinks" in result.output
    assert "[DEPRECATED]" not in result.output
