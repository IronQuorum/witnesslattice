"""Exercise the installed policy gateway with a disposable local SPIRE trust domain."""

import argparse
import base64
import hashlib
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from spiffe import WorkloadApiClient
from spiffe.errors import PySpiffeError
from spiffe.spiffe_id.spiffe_id import SpiffeId


EXAMPLES = Path(__file__).resolve().parents[1]
DOMAIN = "demo.ironquorum.test"
AGENT = f"spiffe://{DOMAIN}/fixture-node"
WORKLOAD = f"spiffe://{DOMAIN}/agents/ci-reviewer"
AUDIENCE = "witnesslattice-local-pilot"


def command(*arguments):
    return subprocess.run(arguments, capture_output=True, timeout=12, check=True).stdout


def loopback_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


@contextmanager
def service(arguments, log_path):
    with log_path.open("wb") as log:
        process = subprocess.Popen(arguments, stdout=log, stderr=subprocess.STDOUT)
        try:
            yield process
        finally:
            process.kill()
            process.wait(timeout=5)


def wait_for(label, process, probe):
    deadline = time.monotonic() + 35
    while process.poll() is None and time.monotonic() < deadline:
        try:
            return probe()
        except (OSError, subprocess.CalledProcessError, PySpiffeError):
            time.sleep(0.15)
    raise RuntimeError(f"{label} did not become ready")


def tcp_ready(port):
    with socket.create_connection(("127.0.0.1", port), timeout=0.5):
        pass


def start_spire(stack, folder, binaries):
    server_bin, agent_bin = binaries / "spire-server", binaries / "spire-agent"
    server_dir, agent_dir = folder / "server", folder / "agent"
    server_dir.mkdir()
    agent_dir.mkdir()
    server_socket, agent_socket = server_dir / "admin.sock", agent_dir / "workload.sock"
    server_port = loopback_port()
    server_config = folder / "server.conf"
    server_config.write_text(f"""
server {{
    bind_address = "127.0.0.1"
    bind_port = "{server_port}"
    socket_path = "{server_socket}"
    trust_domain = "{DOMAIN}"
    data_dir = "{server_dir}"
    log_level = "ERROR"
}}
plugins {{
    DataStore "sql" {{
        plugin_data {{
            database_type = "sqlite3"
            connection_string = "{server_dir / 'store.sqlite'}"
        }}
    }}
    NodeAttestor "join_token" {{ plugin_data {{}} }}
    KeyManager "disk" {{ plugin_data {{ keys_path = "{server_dir / 'keys.json'}" }} }}
}}
""", encoding="utf-8")
    server = stack.enter_context(service([server_bin, "run", "-config", server_config], folder / "spire-server.log"))
    wait_for("SPIRE server", server, lambda: command(server_bin, "healthcheck", "-socketPath", server_socket))
    bundle = folder / "bundle.pem"
    bundle.write_bytes(command(server_bin, "bundle", "show", "-socketPath", server_socket))
    token_line = command(server_bin, "token", "generate", "-socketPath", server_socket, "-spiffeID", AGENT).decode()
    token = next((line.removeprefix("Token:").strip() for line in token_line.splitlines() if line.startswith("Token:")), "")
    if not token or any(character.isspace() for character in token):
        raise RuntimeError("SPIRE did not return a join token")
    join_file = folder / "join-token"
    join_file.write_text(token, encoding="utf-8")
    agent_config = folder / "agent.conf"
    agent_config.write_text(f"""
agent {{
    trust_domain = "{DOMAIN}"
    trust_bundle_path = "{bundle}"
    server_address = "127.0.0.1"
    server_port = "{server_port}"
    socket_path = "{agent_socket}"
    admin_socket_path = "{agent_dir / 'admin.sock'}"
    data_dir = "{agent_dir}"
    log_level = "ERROR"
}}
plugins {{
    NodeAttestor "join_token" {{ plugin_data {{}} }}
    KeyManager "disk" {{ plugin_data {{ directory = "{agent_dir}" }} }}
    WorkloadAttestor "unix" {{ plugin_data {{}} }}
}}
""", encoding="utf-8")
    agent_log = folder / "spire-agent.log"
    agent = stack.enter_context(service(
        [agent_bin, "run", "-config", agent_config, "-joinTokenFile", join_file], agent_log,
    ))
    try:
        wait_for("SPIRE Workload API socket", agent, agent_socket.stat)
    except RuntimeError as error:
        diagnostics = agent_log.read_text(encoding="utf-8", errors="replace").replace(token, "[redacted]")
        raise RuntimeError(f"{error} (agent exit status: {agent.poll()}): {diagnostics[-2000:]}") from None
    command(
        server_bin, "entry", "create", "-socketPath", server_socket, "-parentID", AGENT,
        "-spiffeID", WORKLOAD, "-selector", f"unix:uid:{os.getuid()}", "-jwtSVIDTTL", "300",
    )
    return agent, agent_socket


def authorize(url, tls, action, token):
    request = Request(
        url, data=json.dumps({"action": action}).encode(), method="POST",
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
    )
    try:
        response = urlopen(request, context=tls, timeout=8)
    except HTTPError as error:
        response = error
    with response:
        return response.status, json.load(response)


def verify_gateway(folder, stack, args):
    agent, socket_path = start_spire(stack, folder, args.spire_bin)
    endpoint = f"unix://{socket_path}"
    credentials = stack.enter_context(WorkloadApiClient(socket_path=endpoint, default_timeout=1.0))
    subject = SpiffeId(WORKLOAD)
    jwt = wait_for("SPIRE workload registration", agent, lambda: credentials.fetch_jwt_svid({AUDIENCE}, subject=subject))
    outside_audience = credentials.fetch_jwt_svid({"outside-audience"}, subject=subject)

    policy = EXAMPLES / "opa" / "gateway.rego"
    revision = hashlib.sha256(policy.read_bytes()).hexdigest()
    data = folder / "opa.json"
    data.write_text(json.dumps({"witnesslattice": {"policy_metadata": {"sha256": revision}}}), encoding="utf-8")
    opa_port = loopback_port()
    opa = stack.enter_context(service(
        [args.opa, "run", "--server", "--addr", f"127.0.0.1:{opa_port}", policy, data], folder / "opa.log",
    ))
    wait_for("OPA", opa, lambda: tcp_ready(opa_port))

    sample = json.loads((EXAMPLES / "task-contract.json").read_bytes())
    sample["policy_sha256"] = revision
    reference = sample["allowed_actions"][0]
    rejected_resource = "IronQuorum/wardlattice/pull/2"
    sample["allowed_actions"].append(dict(reference, resource=rejected_resource))
    contract = folder / "contract.json"
    contract.write_text(json.dumps(sample), encoding="utf-8")
    tls_cert, tls_key = folder / "gateway-tls.pem", folder / "gateway-tls.key"
    signing_key, public_key = folder / "signing.pem", folder / "gateway-public.pem"
    command("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc",
            "-keyout", tls_key, "-out", tls_cert, "-days", "1", "-subj", "/CN=127.0.0.1",
            "-addext", "subjectAltName=IP:127.0.0.1")
    command("openssl", "genpkey", "-algorithm", "ED25519", "-out", signing_key)
    command("openssl", "pkey", "-in", signing_key, "-pubout", "-out", public_key)

    gateway_port = loopback_port()
    executable = [sys.executable, "-m", "witnesslattice.cli"]
    decision_db = folder / "policy.sqlite"
    gateway = stack.enter_context(service([
        *executable, "serve-policy-gateway", "--contract", contract, "--registry", EXAMPLES / "workload-registry.json",
        "--root-agent", "ci-reviewer", "--gateway-audience", AUDIENCE, "--workload-socket", endpoint,
        "--opa-origin", f"http://127.0.0.1:{opa_port}", "--private-key", signing_key,
        "--server-cert", tls_cert, "--server-key", tls_key, "--decision-db", decision_db,
        "--mode", "enforce", "--port", str(gateway_port),
    ], folder / "gateway.log"))
    wait_for("Witnesslattice gateway", gateway, lambda: tcp_ready(gateway_port))
    tls = ssl.create_default_context(cafile=tls_cert)
    url = f"https://127.0.0.1:{gateway_port}/v1/actions/authorize"
    action = {name: reference[name] for name in ("tool", "operation", "resource")}
    action.update(agent_id="ci-reviewer", destination="review-service")
    status, approved = authorize(url, tls, action, jwt.token)
    if status != 200 or approved["permitted"] is not True:
        raise RuntimeError(f"Valid workload decision was refused with {status}")
    for token, requested, expected in (
        (outside_audience.token, action, (401, "identity_denied")),
        (jwt.token, dict(action, resource=rejected_resource), (403, "policy_denied")),
    ):
        status, denied = authorize(url, tls, requested, token)
        if (status, denied["reason"]) != expected or denied["permitted"] is not False:
            raise RuntimeError("Gateway did not refuse the fixture request")
    export = folder / "decision.json"
    digest = approved["receipt_sha256"]
    scope = ["--contract", contract, "--public-key", public_key, "--receipt", export]
    command(*executable, "export-policy-receipt", *scope, "--decision-db", decision_db, "--receipt-sha256", digest)
    if export.read_bytes() != base64.b64decode(approved["receipt"], validate=True):
        raise RuntimeError("Journal evidence differs from the returned receipt")
    verified = json.loads(command(*executable, "verify-policy-receipt", *scope))
    if verified["status"] != "verified" or verified["permitted"] is not True:
        raise RuntimeError("Offline gateway receipt verification failed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--spire-bin", required=True, type=Path)
    parser.add_argument("--opa", default="opa")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="witnesslattice-spire-") as directory, ExitStack() as stack:
        verify_gateway(Path(directory), stack, args)
    print("Verified live local SPIRE identity, audience and OPA decisions, and offline policy evidence.")


if __name__ == "__main__":
    main()
