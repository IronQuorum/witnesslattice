"""Observe a specific running container through a read-only Kubernetes API account."""

import hashlib
import json
import re
import ssl
import time
from collections.abc import Callable
from typing import Annotated
from urllib.parse import urlsplit

import httpx
from pydantic import StringConstraints

from .json_fields import unique_fields
from .release_integrity import ReleaseArtifacts, ReleaseScope, RuntimeReleaseObservation
from .task_contract import ContractModel, Identifier


MAX_POD_RESPONSE_BYTES = 1024 * 1024
DNSLabel = Annotated[str, StringConstraints(pattern=r"^[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?$")]
DNSName = Annotated[str, StringConstraints(pattern=r"^[a-z0-9](?:[-.a-z0-9]{0,251}[a-z0-9])?$")]
PULLABLE_IMAGE = re.compile(r"[a-z0-9][a-z0-9._:-]*(?:/[a-z0-9][a-z0-9._-]*)*@sha256:([a-f0-9]{64})")


class PodObservationUnavailable(ValueError):
    """The trusted Kubernetes API did not establish the configured pod's status."""


class PodObservationBinding(ContractModel):
    scope: ReleaseScope
    collector: Identifier
    namespace: DNSLabel
    pod_name: DNSName
    pod_uid: Identifier
    service_account: DNSName
    container: DNSLabel


class KubernetesPodObserver:
    """Read one exact pod and emit the image digest the control plane reports."""

    def __init__(
        self, binding: PodObservationBinding, origin: str, token: str, *,
        tls_context: ssl.SSLContext | None = None, transport: httpx.BaseTransport | None = None,
        clock: Callable[[], float] = time.time,
    ):
        url = urlsplit(origin)
        if (
            url.scheme != "https" or not url.hostname or url.username is not None or url.password is not None
            or url.path not in ("", "/") or url.query or url.fragment
            or any(character.isspace() for character in origin)
        ):
            raise ValueError("Kubernetes observer requires a configured HTTPS API origin")
        if tls_context is not None and (tls_context.verify_mode != ssl.CERT_REQUIRED or not tls_context.check_hostname):
            raise ValueError("Kubernetes observer requires certificate and hostname verification")
        if not token or len(token) > 16 * 1024 or not token.isascii() or not token.isprintable() or " " in token:
            raise ValueError("Kubernetes observer requires a read-only bearer credential")
        self._binding = binding
        self._origin = f"https://{url.netloc}"
        self._token = token
        self._tls = tls_context if tls_context is not None else True
        self._transport = transport
        self._clock = clock

    def _read_pod(self) -> bytes:
        binding = self._binding
        path = f"/api/v1/namespaces/{binding.namespace}/pods/{binding.pod_name}"
        content = bytearray()
        try:
            with httpx.Client(
                base_url=self._origin, verify=self._tls, transport=self._transport, trust_env=False,
                follow_redirects=False, timeout=5.0, headers={
                    "Authorization": f"Bearer {self._token}", "Accept": "application/json", "Accept-Encoding": "identity",
                },
            ) as client, client.stream("GET", path) as response:
                if response.status_code != 200 or response.headers.get("content-encoding", "identity") != "identity":
                    raise PodObservationUnavailable("Kubernetes pod status could not be read")
                for chunk in response.iter_bytes():
                    if len(content) + len(chunk) > MAX_POD_RESPONSE_BYTES:
                        raise PodObservationUnavailable("Kubernetes pod status exceeds its response limit")
                    content.extend(chunk)
        except httpx.HTTPError:
            raise PodObservationUnavailable("Kubernetes pod status could not be read") from None
        return bytes(content)

    def collect(self) -> RuntimeReleaseObservation:
        binding = self._binding
        raw = self._read_pod()
        try:
            pod = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields)
            metadata, spec, status = pod["metadata"], pod["spec"], pod["status"]
            if (
                (pod["kind"], pod["apiVersion"]) != ("Pod", "v1")
                or (metadata["namespace"], metadata["name"], metadata["uid"]) != (
                    binding.namespace, binding.pod_name, binding.pod_uid,
                )
                or metadata.get("deletionTimestamp") is not None or spec["serviceAccountName"] != binding.service_account
                or status["phase"] != "Running"
            ):
                raise PodObservationUnavailable("Kubernetes reported a different or inactive pod")
            containers = status["containerStatuses"]
            if not isinstance(containers, list) or any(not isinstance(item, dict) for item in containers):
                raise PodObservationUnavailable("Kubernetes reported invalid container status")
            selected = [item for item in containers if item.get("name") == binding.container]
            if len(selected) != 1 or selected[0].get("ready") is not True or not isinstance(
                selected[0]["state"].get("running"), dict,
            ):
                raise PodObservationUnavailable("Kubernetes did not report one ready running container")
            image = selected[0]["imageID"]
            match = PULLABLE_IMAGE.fullmatch(image.removeprefix("docker-pullable://")) if isinstance(image, str) else None
        except PodObservationUnavailable:
            raise
        except (ValueError, TypeError, AttributeError, KeyError, RecursionError):
            raise PodObservationUnavailable("Kubernetes returned incomplete or invalid pod evidence") from None
        return RuntimeReleaseObservation(
            scope=binding.scope, collector=binding.collector, observed_at=int(self._clock()),
            artifacts=ReleaseArtifacts(runtime_image_sha256=match.group(1) if match else None),
            source_evidence_sha256=hashlib.sha256(raw).hexdigest(),
        )
