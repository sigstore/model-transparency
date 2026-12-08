import pytest

from model_signing import hashing
from model_signing import manifest


def test_set_ignored_paths_relative_to_model(tmp_path, monkeypatch):
    model = tmp_path / "model"
    model.mkdir()
    (model / "ignored.txt").write_text("skip")
    (model / "keep.txt").write_text("keep")

    cfg = hashing.Config().set_ignored_paths(paths=["ignored.txt"])
    # Change working directory to ensure ignored paths aren't resolved against
    # the current directory used at hashing time.
    monkeypatch.chdir(tmp_path)

    manifest = cfg.hash(model)
    identifiers = {rd.identifier for rd in manifest.resource_descriptors()}
    assert "ignored.txt" not in identifiers
    assert "keep.txt" in identifiers


@pytest.mark.parametrize("add", [False, True])
def test_absolute_ignored_path_with_relative_model_path(
    tmp_path, monkeypatch, add
):
    """An absolute ignored path applies whether model_path is relative."""
    model = tmp_path / "model"
    model.mkdir()
    (model / "ignored.txt").write_text("skip")
    (model / "keep.txt").write_text("keep")
    monkeypatch.chdir(tmp_path)

    cfg = hashing.Config()
    if add:
        cfg.add_ignored_paths(model_path="model", paths=[model / "ignored.txt"])
    else:
        cfg.set_ignored_paths(paths=[model / "ignored.txt"])

    manifest = cfg.hash("model")
    identifiers = {rd.identifier for rd in manifest.resource_descriptors()}
    assert identifiers == {"keep.txt"}


def test_blake3_shard_serialization_equals_file_serialization(tmp_path):
    """Test that blake3 shard produces the same hash as file serialization.

    This is a key property of blake3: because it already operates in parallel,
    the shard serialization API should bypass sharding and produce identical
    results to file serialization.
    """
    model = tmp_path / "model"
    model.mkdir()
    (model / "file1.txt").write_text("some content here")
    (model / "file2.txt").write_text("more content")
    subdir = model / "subdir"
    subdir.mkdir()
    (subdir / "file3.txt").write_text("nested content")

    # Hash with file serialization
    cfg_file = hashing.Config().use_file_serialization(
        hashing_algorithm="blake3"
    )
    manifest_file = cfg_file.hash(model)

    # Hash with shard serialization
    cfg_shard = hashing.Config().use_shard_serialization(
        hashing_algorithm="blake3"
    )
    manifest_shard = cfg_shard.hash(model)

    # The manifests should be equal
    assert manifest_file == manifest_shard


def test_blake3_shard_serialization_with_different_shard_sizes(tmp_path):
    """Test that blake3 produces the same hash regardless of shard_size.

    Since blake3 bypasses sharding, different shard_size parameters should
    not affect the output.
    """
    model = tmp_path / "model"
    model.mkdir()
    # Create a larger file to ensure it would be sharded with other algorithms
    (model / "large.txt").write_text("x" * 10000)

    # Hash with default shard size
    cfg1 = hashing.Config().use_shard_serialization(hashing_algorithm="blake3")
    manifest1 = cfg1.hash(model)

    # Hash with small shard size
    cfg2 = hashing.Config().use_shard_serialization(
        hashing_algorithm="blake3", shard_size=100
    )
    manifest2 = cfg2.hash(model)

    # Hash with large shard size
    cfg3 = hashing.Config().use_shard_serialization(
        hashing_algorithm="blake3", shard_size=1000000
    )
    manifest3 = cfg3.hash(model)

    # All manifests should be equal
    assert manifest1 == manifest2
    assert manifest1 == manifest3


def test_blake3_file_serialization_with_max_workers(tmp_path):
    """Test that blake3 hashes the same with different max_workers settings."""
    model = tmp_path / "model"
    model.mkdir()
    (model / "file1.txt").write_text("content 1")
    (model / "file2.txt").write_text("content 2")

    # Hash with default max_workers
    cfg1 = hashing.Config().use_file_serialization(hashing_algorithm="blake3")
    manifest1 = cfg1.hash(model)

    # Hash with max_workers=1
    cfg2 = hashing.Config().use_file_serialization(
        hashing_algorithm="blake3", max_workers=1
    )
    manifest2 = cfg2.hash(model)

    # Hash with max_workers=4
    cfg3 = hashing.Config().use_file_serialization(
        hashing_algorithm="blake3", max_workers=4
    )
    manifest3 = cfg3.hash(model)

    # All manifests should be equal
    assert manifest1 == manifest2
    assert manifest1 == manifest3


def _model_with_file_symlink(tmp_path):
    """Builds a model directory that contains a symlink to a file."""
    model = tmp_path / "model"
    model.mkdir()
    (model / "weights.bin").write_bytes(b"weights")
    (model / "w.bin").symlink_to("weights.bin")
    return model


def _use_serialization(
    config: hashing.Config, method: str, *, allow_symlinks: bool
) -> hashing.Config:
    """Applies file or shard serialization to an existing configuration."""
    if method == "file":
        return config.use_file_serialization(allow_symlinks=allow_symlinks)
    return config.use_shard_serialization(
        allow_symlinks=allow_symlinks, shard_size=4
    )


def _covers_link(model_manifest: manifest.Manifest) -> bool:
    """Returns whether the manifest records the symlink path."""
    return any(
        item.identifier == "w.bin" or item.identifier.startswith("w.bin:")
        for item in model_manifest.resource_descriptors()
    )


@pytest.mark.parametrize("method", ["file", "shard"])
def test_hash_honors_allow_symlinks_from_serialization(tmp_path, method):
    """allow_symlinks passed to use_*_serialization is applied by hash."""
    model = _model_with_file_symlink(tmp_path)

    model_manifest = _use_serialization(
        hashing.Config(), method, allow_symlinks=True
    ).hash(model)

    assert model_manifest.serialization_type["allow_symlinks"] is True
    assert _covers_link(model_manifest)


@pytest.mark.parametrize("method", ["file", "shard"])
def test_hash_rejects_symlink_when_serialization_disallows_it(tmp_path, method):
    """The default allow_symlinks=False still refuses a symlink."""
    model = _model_with_file_symlink(tmp_path)

    with pytest.raises(ValueError, match="because it is a symlink"):
        _use_serialization(
            hashing.Config(), method, allow_symlinks=False
        ).hash(model)


def test_set_allow_symlinks_still_allows_hashing_symlinks(tmp_path):
    """set_allow_symlinks(True) remains a way to follow symlinks."""
    model = _model_with_file_symlink(tmp_path)

    model_manifest = hashing.Config().set_allow_symlinks(True).hash(model)

    assert model_manifest.serialization_type["allow_symlinks"] is True
    assert _covers_link(model_manifest)


@pytest.mark.parametrize("method", ["file", "shard"])
def test_serialization_replaces_an_earlier_set_allow_symlinks(tmp_path, method):
    """A later use_*_serialization call replaces set_allow_symlinks."""
    model = _model_with_file_symlink(tmp_path)
    config = _use_serialization(
        hashing.Config().set_allow_symlinks(True), method, allow_symlinks=False
    )

    with pytest.raises(ValueError, match="because it is a symlink"):
        config.hash(model)


def test_set_allow_symlinks_replaces_serialization_argument(tmp_path):
    """A later set_allow_symlinks call replaces the serialization argument."""
    model = _model_with_file_symlink(tmp_path)

    model_manifest = (
        hashing.Config()
        .use_shard_serialization(allow_symlinks=False, shard_size=4)
        .set_allow_symlinks(True)
        .hash(model)
    )

    assert model_manifest.serialization_type["allow_symlinks"] is True
    assert _covers_link(model_manifest)


def test_blake3_shard_serialization_honors_allow_symlinks(tmp_path):
    """BLAKE3 shard serialization delegates to file serialization."""
    model = _model_with_file_symlink(tmp_path)

    model_manifest = hashing.Config().use_shard_serialization(
        hashing_algorithm="blake3", allow_symlinks=True
    ).hash(model)

    assert model_manifest.serialization_type["allow_symlinks"] is True
    identifiers = {
        item.identifier for item in model_manifest.resource_descriptors()
    }
    assert "w.bin" in identifiers
