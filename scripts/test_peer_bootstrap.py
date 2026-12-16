#!/usr/bin/env python3
"""Run the two-peer bootstrap test with Python 3, Cargo and grpcurl."""

import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parents[1]


def stop_peer(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


class PeerBootstrapTest(unittest.TestCase):
    def setUp(self):
        if not shutil.which("grpcurl"):
            self.fail("Install grpcurl to query the peer height.")
        subprocess.run(
            ["cargo", "build", "--locked", "-p", "cli", "-p", "transport"],
            cwd=ROOT, check=True,
        )
        metadata = subprocess.check_output(
            ["cargo", "metadata", "--no-deps", "--format-version", "1"], cwd=ROOT
        )
        self.bin_dir = Path(json.loads(metadata)["target_directory"]) / "debug"
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.work = work.name

    def spb(self, *args):
        return subprocess.check_output(
            [self.bin_dir / "spb", *args], cwd=self.work, text=True, timeout=10
        ).strip()

    def height(self, address):
        response = subprocess.check_output(
            ["grpcurl", "-plaintext", "-max-time", "3",
             "-import-path", "transport/proto", "-proto", "spb/transport/v1/peer.proto",
             address, "spb.transport.v1.PeerService/GetHeight"],
            cwd=ROOT, timeout=5,
        )
        # Protobuf JSON can omit the height at genesis.
        return int(json.loads(response).get("height", 0))

    def start_peer(self, key, bootstrap=None):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            host, port = sock.getsockname()
        address = f"{host}:{port}"

        env = os.environ.copy()
        env.update(SPB_LISTEN_ADDRESS=address, SPB_GENESIS_FILE="genesis.bin",
                   SPB_PEER_PRIVATE_KEY_FILE=key)
        env.pop("SPB_BOOTSTRAP_PEER_ADDRESS", None)
        if bootstrap:
            env["SPB_BOOTSTRAP_PEER_ADDRESS"] = f"http://{bootstrap}"
        process = subprocess.Popen([self.bin_dir / "transport"], cwd=self.work, env=env)
        self.addCleanup(stop_peer, process)

        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if process.poll() is not None:
                self.fail(f"Peer {address} exited during startup with code {process.returncode}")
            try:
                with socket.create_connection((host, port), timeout=1):
                    return address
            except OSError:
                time.sleep(0.05)
        self.fail(f"Peer {address} did not start within 10 seconds")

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
        first = self.start_peer("peer1.key")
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
        second = self.start_peer("peer2.key", bootstrap=first)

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
