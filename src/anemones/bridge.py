"""TCP-over-MuxStream bridge with activity-aware half-close and lifetime bounds."""

from __future__ import annotations

import asyncio

from .protocol import DEFAULT_CHUNK_SIZE
from .stream import MuxStream


async def _wait_with_idle_activity(
    task: asyncio.Task[None],
    *,
    idle_timeout: float,
    activity_event: asyncio.Event,
    get_last_activity: callable,
) -> None:
    loop = asyncio.get_running_loop()
    while not task.done():
        elapsed = loop.time() - get_last_activity()
        remaining = idle_timeout - elapsed
        if remaining <= 0:
            raise TimeoutError("half-close inactivity timeout")
        activity_event.clear()
        if task.done():
            break
        act_wait = asyncio.create_task(activity_event.wait())
        try:
            done, _ = await asyncio.wait(
                [task, act_wait],
                timeout=remaining,
                return_when=asyncio.FIRST_COMPLETED,
            )
            if not done:
                raise TimeoutError("half-close inactivity timeout")
        finally:
            if not act_wait.done():
                act_wait.cancel()
            await asyncio.gather(act_wait, return_exceptions=True)
    await task


async def bridge_stream_with_tcp(
    stream: MuxStream,
    tcp_reader: asyncio.StreamReader,
    tcp_writer: asyncio.StreamWriter,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    half_close_idle_timeout: float | None = None,
    half_close_timeout: float = 5.0,
    max_stream_lifetime: float | None = None,
) -> None:
    """Bridge one MuxStream with a TCP socket, keeping active half-closed transfers alive."""
    idle_limit = half_close_timeout if half_close_idle_timeout is None else half_close_idle_timeout
    if idle_limit <= 0:
        raise ValueError("half_close_idle_timeout must be positive")
    if max_stream_lifetime is not None and max_stream_lifetime <= 0:
        raise ValueError("max_stream_lifetime must be positive")

    loop = asyncio.get_running_loop()
    last_activity = loop.time()
    activity_event = asyncio.Event()

    def touch() -> None:
        nonlocal last_activity
        last_activity = loop.time()
        activity_event.set()

    async def uplink() -> None:
        while True:
            data = await tcp_reader.read(chunk_size)
            if not data:
                await stream.close_write()
                return
            touch()
            await stream.send_data(data)
            touch()

    async def downlink() -> None:
        while True:
            chunk = await stream.recv_data()
            if not chunk:
                if tcp_writer.can_write_eof():
                    try:
                        tcp_writer.write_eof()
                    except (OSError, RuntimeError):
                        pass
                return
            touch()
            tcp_writer.write(chunk)
            await tcp_writer.drain()
            touch()

    up_task = asyncio.create_task(uplink())
    down_task = asyncio.create_task(downlink())

    async def _run_bridge() -> None:
        done, pending = await asyncio.wait(
            [up_task, down_task],
            return_when=asyncio.FIRST_COMPLETED,
        )
        for task in done:
            exc = task.exception()
            if exc is not None:
                for p in pending:
                    p.cancel()
                await asyncio.gather(*pending, return_exceptions=True)
                await stream.reset("bridge_error")
                raise exc
        if pending:
            remaining_task = next(iter(pending))
            touch()
            try:
                await _wait_with_idle_activity(
                    remaining_task,
                    idle_timeout=idle_limit,
                    activity_event=activity_event,
                    get_last_activity=lambda: last_activity,
                )
            except TimeoutError:
                if not remaining_task.done():
                    remaining_task.cancel()
                await asyncio.gather(remaining_task, return_exceptions=True)
                await stream.reset("half_close_idle_timeout")

    try:
        if max_stream_lifetime is None:
            await _run_bridge()
        else:
            try:
                async with asyncio.timeout(max_stream_lifetime):
                    await _run_bridge()
            except TimeoutError:
                for t in (up_task, down_task):
                    if not t.done():
                        t.cancel()
                await asyncio.gather(up_task, down_task, return_exceptions=True)
                await stream.reset("max_stream_lifetime")
    except BaseException:
        for t in (up_task, down_task):
            if not t.done():
                t.cancel()
        await asyncio.gather(up_task, down_task, return_exceptions=True)
        raise
