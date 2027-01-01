"""Measure operator-configured runtime artifacts outside the workload process."""

import hashlib
import os
import stat
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from .release_integrity import ReleaseArtifacts, ReleaseScope, RuntimeReleaseObservation


MAX_MOUNTED_ARTIFACT_BYTES = 16 * 1024 * 1024


@dataclass(frozen=True)
class MountedArtifactPaths:
    model_manifest: Path
    instructions_bundle: Path
    tool_inventory: Path


def _file_identity(metadata: os.stat_result) -> tuple[int, ...]:
    return metadata.st_dev, metadata.st_ino, metadata.st_mode, metadata.st_size, metadata.st_mtime_ns, metadata.st_ctime_ns


def _measure(path: Path) -> str | None:
    no_follow = getattr(os, "O_NOFOLLOW", None)
    if no_follow is None:
        return None
    try:
        descriptor = os.open(path, os.O_RDONLY | no_follow | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as artifact:
            before = os.fstat(artifact.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_MOUNTED_ARTIFACT_BYTES:
                return None
            data = artifact.read(before.st_size + 1)
            after = os.fstat(artifact.fileno())
        current = path.stat(follow_symlinks=False)
    except OSError:
        return None
    if len(data) != before.st_size or _file_identity(before) != _file_identity(after) or (
        _file_identity(after) != _file_identity(current)
    ):
        return None
    return hashlib.sha256(data).hexdigest()


class MountedReleaseObserver:
    """Combine measured files with an image observation from the same collection."""

    def __init__(
        self, scope: ReleaseScope, collector: str, paths: MountedArtifactPaths, *,
        read_image: Callable[[], RuntimeReleaseObservation], image_collector: str,
        clock: Callable[[], float] = time.time,
    ):
        self._scope = scope
        self._collector = collector
        self._paths = paths
        self._read_image = read_image
        self._image_collector = image_collector
        self._clock = clock

    def _image(self, started_at: int) -> RuntimeReleaseObservation | None:
        try:
            image = self._read_image()
        except (OSError, ValueError):
            return None
        if (image.scope, image.collector) != (self._scope, self._image_collector):
            return None
        if not started_at <= image.observed_at <= int(self._clock()):
            return None
        return image

    def collect(self) -> RuntimeReleaseObservation:
        started_at = int(self._clock())
        model = _measure(self._paths.model_manifest)
        instructions = _measure(self._paths.instructions_bundle)
        tools = _measure(self._paths.tool_inventory)
        image = self._image(started_at)
        return RuntimeReleaseObservation(
            scope=self._scope, collector=self._collector, observed_at=started_at,
            artifacts=ReleaseArtifacts(
                runtime_image_sha256=image.artifacts.runtime_image_sha256 if image is not None else None,
                model_manifest_sha256=model, instructions_sha256=instructions, tool_inventory_sha256=tools,
            ),
            source_evidence_sha256=image.source_evidence_sha256 if image is not None else None,
        )
