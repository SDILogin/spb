#!/usr/bin/env python3
"""Run the two-peer bootstrap test with Python 3, Docker, Cargo and grpcurl."""

import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest
import uuid


ROOT = Path(__file__).resolve().parents[1]


def docker(*args, timeout=30):
    return subprocess.check_output(
        ["docker", *args], cwd=ROOT, text=True, timeout=timeout
    ).strip()


class PeerBootstrapTest(unittest.TestCase):
    def setUp(self):
        if not shutil.which("docker"):
            self.fail("Install Docker to run the peers.")
        if not shutil.which("grpcurl"):
            self.fail("Install grpcurl to query the peer height.")
        subprocess.run(
            ["cargo", "build", "--locked", "-p", "cli"],
            cwd=ROOT, check=True,
        )
        metadata = subprocess.check_output(
            ["cargo", "metadata", "--no-deps", "--format-version", "1"], cwd=ROOT
        )
        self.bin_dir = Path(json.loads(metadata)["target_directory"]) / "debug"
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.work = Path(work.name).resolve()
        self.image = docker("build", "--quiet", ".", timeout=900)
        self.network = docker("network", "create", f"spb-test-{uuid.uuid4().hex}")
        self.addCleanup(docker, "network", "rm", self.network)

    def spb(self, *args):
        return subprocess.check_output(
            [self.bin_dir / "spb", *args], cwd=self.work, text=True, timeout=10
        ).strip()

    def height(self, address):
        response = subprocess.check_output(
            ["grpcurl", "-plaintext", "-max-time", "3",
             "-import-path", "transport/proto", "-proto", "spb/transport/v1/peer.proto",
             address, "spb.transport.v1.PeerService/GetHeight"],
            cwd=ROOT, timeout=5, stderr=subprocess.PIPE,
        )
        # Protobuf JSON can omit the height at genesis.
        return int(json.loads(response).get("height", 0))

    def start_peer(self, name, bootstrap=None):
        config = self.work / name
        config.mkdir()
        shutil.copy(self.work / "genesis.bin", config)
        shutil.copy(self.work / f"{name}.key", config / "peer.key")
        # Peers use Docker DNS. The host CLI uses a separate random loopback port.
        args = [
            "create", "--network", self.network, "--network-alias", name,
            "--publish", "127.0.0.1::50051",
            "--mount", f"type=bind,src={config},dst=/config,readonly",
            "--env", "SPB_GENESIS_FILE=/config/genesis.bin",
            "--env", "SPB_PEER_PRIVATE_KEY_FILE=/config/peer.key",
        ]
        if bootstrap:
            args.extend(["--env", f"SPB_BOOTSTRAP_PEER_ADDRESS=http://{bootstrap}:50051"])
        container = docker(*args, self.image)
        self.addCleanup(docker, "rm", "--force", container)
        docker("start", container)
        address = docker("port", container, "50051/tcp")

        # Docker can publish the port before the peer finishes replaying blocks.
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            try:
                self.height(address)
                return address
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                if docker("inspect", "--format", "{{.State.Running}}", container) != "true":
                    break
                time.sleep(0.2)
        self.fail(f"{name} did not become ready. Container logs:\n{docker('logs', container)}")

    def propose(self, url, kind, nonce, *args):
        self.spb("create-proposal", "--type", kind, "--key", "alice.key",
                 "--nonce", str(nonce), *args, "--out", f"{kind}.bin")
        self.spb("sign-proposal", "--proposal", f"{kind}.bin", "--key", "alice.key",
                 "--out", f"{kind}-signed.bin")
        self.spb("submit-proposal", "--proposal", f"{kind}-signed.bin", "--url", url)

    def test_peer_bootstrap(self):
        alice = self.spb("keygen", "--out", "alice.key")
        bob = self.spb("keygen", "--out", "bob.key")
        peer1 = self.spb("keygen", "--out", "peer1.key")
        self.spb("genesis", "--peer", peer1, "--admin", alice, "--out", "genesis.bin")
        first = self.start_peer("peer1")
        url = f"http://{first}"
        self.assertEqual(self.height(first), 0)

        # Genesis registers Alice as admin. Registering Bob uses Alice's first account nonce.
        self.spb("register-account", "--admin", "alice.key", "--account", bob,
                 "--nonce", "1", "--out", "registration.bin")
        self.spb("submit-transaction", "--transaction", "registration.bin", "--url", url)
        self.propose(url, "mint", 1, "--recipient", alice, "--amount", "10")
        self.spb("transfer", "--key", "alice.key", "--recipient", bob,
                 "--amount", "2", "--nonce", "2", "--out", "transfer.bin")
        self.spb("submit-transaction", "--transaction", "transfer.bin", "--url", url)
        self.assertEqual(self.height(first), 3)
        print("Peer 1 after transfer: height 3", flush=True)

        peer2 = self.spb("keygen", "--out", "peer2.key")
        self.propose(url, "add_peer", 2, "--peer-pub-key", peer2)
        second = self.start_peer("peer2", bootstrap="peer1")

        for number, address in enumerate([first, second], start=1):
            with self.subTest(peer=number):
                height = self.height(address)
                url = f"http://{address}"
                alice_balance = self.spb("balance", "--key", "alice.key", "--url", url)
                bob_balance = self.spb("balance", "--key", "bob.key", "--url", url)
                print(f"Peer {number}: height {height}, Alice {alice_balance}, Bob {bob_balance}", flush=True)
                self.assertEqual((height, alice_balance, bob_balance), (4, "8", "2"))


if __name__ == "__main__":
    unittest.main()
