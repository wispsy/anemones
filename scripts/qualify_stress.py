"""Standalone stress, fairness, and memory-budget qualification runner for anemones."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import time
import tracemalloc

from anemones import (
    MuxSession,
    MuxStream,
    PairedChannelCarrier,
    PeerIdentity,
    SGWMessage,
    TLSChannel,
    build_mtls_context,
)


class _LoopbackChannel:
    def __init__(self) -> None:
        self.inbox: asyncio.Queue[SGWMessage] = asyncio.Queue()
        self.peer: _LoopbackChannel | None = None

    async def subscribe(self, channel: str, *, timeout: float = 5.0) -> None:
        return None

    async def publish(self, channel: str, payload: bytes, *, timeout: float = 5.0) -> bool:
        assert self.peer is not None
        self.peer.inbox.put_nowait(SGWMessage(channel=channel, peer="p", message_id="m", payload=payload))
        return False

    async def recv_message(self, *, timeout: float | None = None) -> SGWMessage:
        return await self.inbox.get()

    async def close(self, code: int = 1000) -> None:
        return None


def _gen_cert(directory: Path, name: str) -> tuple[Path, Path]:
    crt, key = directory / f"{name}.crt", directory / f"{name}.key"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-days", "2", "-subj", f"/CN={name}", "-keyout", str(key), "-out", str(crt),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    key.chmod(0o600)
    return crt, key


async def run_profile() -> dict[str, object]:
    with tempfile.TemporaryDirectory(prefix="anemones-stress-") as tmp:
        root = Path(tmp)
        hcrt, hkey = _gen_cert(root, "host-a")
        ccrt, ckey = _gen_cert(root, "client-a")
        hpeer = PeerIdentity.from_pem_file("host-a", hcrt)
        cpeer = PeerIdentity.from_pem_file("client-a", ccrt)

        hctx = build_mtls_context(server_side=True, certfile=hcrt, keyfile=hkey, trusted_peers=(cpeer,))
        cctx = build_mtls_context(server_side=False, certfile=ccrt, keyfile=ckey, trusted_peers=(hpeer,))
        a, b = _LoopbackChannel(), _LoopbackChannel()
        a.peer, b.peer = b, a
        htls = TLSChannel(PairedChannelCarrier(a, send_channel="h2c", recv_channel="c2h"), hctx, server_side=True)
        ctls = TLSChannel(PairedChannelCarrier(b, send_channel="c2h", recv_channel="h2c"), cctx, server_side=False)
        await asyncio.gather(
            htls.handshake({"client-a": cpeer}),
            ctls.handshake({"host-a": hpeer}, expected_device_id="host-a"),
        )

        async def on_open(stream: MuxStream, export_name: str) -> None:
            await stream.accept()
            while chunk := await stream.recv_data():
                if export_name == "interactive":
                    await stream.send_data(chunk)
            await stream.close_write()

        hmux = MuxSession(htls, server_side=True, on_open=on_open, heartbeat_interval=None)
        cmux = MuxSession(ctls, server_side=False, heartbeat_interval=None)
        await asyncio.gather(hmux.start(), cmux.start())

        tracemalloc.start()
        try:
            snap0 = tracemalloc.take_snapshot()
            t0 = time.monotonic()
            for _ in range(1000):
                s = await cmux.open_stream("interactive")
                await s.send_data(b"ok")
                await s.close_write()
                assert await s.recv_data() == b"ok"
                assert await s.recv_data() == b""
            seq_elapsed = time.monotonic() - t0
            snap1 = tracemalloc.take_snapshot()
            mem_delta_bytes = sum(s.size_diff for s in snap1.compare_to(snap0, "lineno") if s.size_diff > 0)

            bulk = await cmux.open_stream("bulk")
            inter = await cmux.open_stream("interactive")
            chunk = b"X" * 16_384

            async def bulk_sender() -> None:
                for _ in range(256):  # 4 MiB
                    await bulk.send_data(chunk)
                await bulk.close_write()
                await bulk.recv_data()

            btask = asyncio.create_task(bulk_sender())
            latencies = []
            for i in range(30):
                st = time.monotonic()
                msg = f"i-{i}".encode()
                await inter.send_data(msg)
                assert await inter.recv_data() == msg
                latencies.append(time.monotonic() - st)
            await inter.close_write()
            await inter.recv_data()
            await btask
            latencies.sort()
            p99 = latencies[int(0.99 * (len(latencies) - 1))]
            return {
                "sequential_streams": 1000,
                "sequential_elapsed_s": round(seq_elapsed, 4),
                "mem_growth_bytes": mem_delta_bytes,
                "interactive_p99_ms": round(p99 * 1000.0, 2),
                "bulk_mib": 4.0,
            }
        finally:
            tracemalloc.stop()
            await asyncio.gather(cmux.close(), hmux.close())


def main() -> int:
    report = asyncio.run(run_profile())
    print(json.dumps(report, indent=2))
    assert int(report["mem_growth_bytes"]) < 2 * 1024 * 1024
    return 0


if __name__ == "__main__":
    sys.exit(main())
