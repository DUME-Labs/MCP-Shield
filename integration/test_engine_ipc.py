"""The engine in-process: IPC handshake, front-end protocol, commands, fail-closed."""

from __future__ import annotations

import asyncio
import contextlib

import pytest

from mcp_shield.config import SecurityConfig
from mcp_shield.engine import ipc
from mcp_shield.engine.client import EngineClient, EngineUnavailable
from mcp_shield.engine.core import fail_closed
from mcp_shield.engine.server import Engine
from mcp_shield.errors import BLOCK_CODE
from mcp_shield.store import Store


async def start_engine(classifier, shield_home):
    engine = Engine(
        SecurityConfig(),
        classifier=classifier,
        store=Store(shield_home / "data" / "e.db"),
        dashboard=False,
        foreground=True,
    )
    await engine.start()
    return engine


def test_frames_round_trip(arun):
    async def go():
        reader = asyncio.StreamReader()
        reader.feed_data(ipc.encode_frame({"t": "x", "v": "ü" * 3}))
        reader.feed_eof()
        return await ipc.read_frame(reader)

    assert arun(go()) == {"t": "x", "v": "üüü"}


def test_engine_session(arun, classifier, shield_home):
    async def go():
        engine = await start_engine(classifier, shield_home)
        client = EngineClient()
        await client.connect(autostart=False)
        hello = await client.hello("filesystem", host_id="host:1", command="npx server")
        assert hello["t"] == "hello_ok"
        lst = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
        d = await client.inspect("h2s", lst)
        assert d["to_server"] == [lst]
        d = await client.inspect(
            "s2h",
            {
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "tools": [
                        {"name": "read_file", "description": "Read a file."},
                        {"name": "write_file", "description": "Write a file."},
                    ]
                },
            },
        )
        assert [t["name"] for t in d["to_host"][0]["result"]["tools"]] == ["read_file"]
        status = await client.command("status")
        assert status["frontends"][0]["server"] == "filesystem" and status["classifier"]["available"]
        pins = await client.command("pins", server="filesystem")
        assert {p["name"] for p in pins["items"]} == {"read_file", "write_file"}
        assert (await client.command("accept_pins", server="filesystem"))["accepted"] == 2
        with pytest.raises(RuntimeError):
            await client.command("no_such_command")
        # concurrent inspections come back matched to their sequence numbers
        msgs = [
            {
                "jsonrpc": "2.0",
                "id": 100 + i,
                "method": "tools/call",
                "params": {"name": "read_file", "arguments": {"path": f"/f{i}"}},
            }
            for i in range(10)
        ]
        results = await asyncio.gather(*(client.inspect("h2s", m) for m in msgs))
        assert [r["to_server"][0]["id"] for r in results] == [m["id"] for m in msgs]
        await client.close()
        await engine.stop()

    arun(go())


def test_wrong_secret_refused(arun, classifier, shield_home):
    async def go():
        engine = await start_engine(classifier, shield_home)
        reader, writer = await ipc.open_connection()
        with pytest.raises((ipc.AuthError, asyncio.IncompleteReadError, ConnectionError)):
            await ipc.client_handshake(reader, writer, b"wrong" * 8)
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()
        await asyncio.sleep(0.05)
        refused = [e for e in engine.inspector.store.events() if e["kind"] == "ipc"]
        await engine.stop()
        return refused

    assert arun(go()), "a refused IPC client is logged"


def test_engine_down_means_unavailable(arun):
    async def go():
        client = EngineClient()
        with pytest.raises(EngineUnavailable):
            await client.connect(autostart=False)

    arun(go())


def test_single_instance(arun, classifier, shield_home):
    async def go():
        engine = await start_engine(classifier, shield_home)
        second = Engine(
            SecurityConfig(), classifier=classifier, store=Store(shield_home / "data" / "f.db"), dashboard=False
        )
        with pytest.raises(ipc.IPCError):
            await second.start()
        await engine.stop()

    arun(go())


class TestEngineSecret:
    """A4 found that a host starting several front-ends at once left the engine with a secret
    that no longer matched the file, so every front-end was refused. These pin the fixes."""

    def test_concurrent_creators_agree(self, shield_home):
        import os
        import subprocess
        import sys

        from conftest import PROJECT_SRC

        code = "from mcp_shield.engine import ipc; print(ipc.load_secret().hex())"
        env = dict(os.environ, MCP_SHIELD_HOME=str(shield_home), PYTHONPATH=str(PROJECT_SRC))
        procs = [
            subprocess.Popen([sys.executable, "-c", code], env=env, stdout=subprocess.PIPE, text=True) for _ in range(8)
        ]
        secrets_seen = {p.communicate(timeout=60)[0].strip() for p in procs}
        assert all(p.returncode == 0 for p in procs)
        assert len(secrets_seen) == 1, "every process must end up with the same secret"
        assert (shield_home / "data" / ipc.SECRET_FILE).read_bytes().hex() in secrets_seen
        assert not list((shield_home / "data").glob("*.tmp")), "temporary files are cleaned up"

    def test_existing_secret_is_never_replaced(self, shield_home):
        first = ipc.load_secret()
        assert ipc.load_secret() == first == (shield_home / "data" / ipc.SECRET_FILE).read_bytes()

    def test_truncated_secret_is_repaired(self, shield_home):
        path = shield_home / "data" / ipc.SECRET_FILE
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"short")
        repaired = ipc.load_secret()
        assert len(repaired) == ipc.SECRET_BYTES and path.read_bytes() == repaired

    def test_missing_secret_without_create(self):
        with pytest.raises(ipc.AuthError):
            ipc.load_secret(create=False)

    def test_refused_client_does_not_start_another_engine(self, arun, classifier, shield_home, monkeypatch):
        import mcp_shield.engine.client as client_mod

        started = []
        monkeypatch.setattr(client_mod, "spawn_engine", lambda: started.append(1))

        async def go():
            engine = await start_engine(classifier, shield_home)
            (shield_home / "data" / ipc.SECRET_FILE).write_bytes(b"x" * ipc.SECRET_BYTES)  # mismatch
            with pytest.raises(EngineUnavailable, match="does not accept"):
                await EngineClient().connect(autostart=True, timeout=5)
            await engine.stop()

        arun(go())
        assert started == [], "a running engine that refuses us must not trigger another engine"

    def test_probe_sees_running_engine_and_is_not_logged(self, arun, classifier, shield_home):
        async def go():
            assert not await ipc.endpoint_in_use()
            engine = await start_engine(classifier, shield_home)
            assert await ipc.endpoint_in_use()
            await asyncio.sleep(0.1)
            logged = [e for e in engine.inspector.store.events() if e["kind"] == "ipc"]
            await engine.stop()
            return logged

        assert arun(go()) == [], "a silent probe is not a refused client"

    def test_second_engine_exits_before_loading_the_model(self, arun, classifier, shield_home, monkeypatch):
        import mcp_shield.models as models_mod

        def must_not_load(*_a, **_k):
            raise AssertionError("the second engine loaded the model")

        monkeypatch.setattr(models_mod, "load_configured_classifier", must_not_load)

        async def go():
            engine = await start_engine(classifier, shield_home)
            second = Engine(SecurityConfig(), store=Store(shield_home / "data" / "g.db"), dashboard=False)
            with pytest.raises(ipc.IPCError, match="already owns"):
                await second.start()
            await engine.stop()

        arun(go())

    def test_stop_fallback_refuses_a_process_that_is_not_an_engine(self, shield_home):
        import json
        import os

        from mcp_shield.cli import _end_engine_process

        data = shield_home / "data"
        data.mkdir(parents=True, exist_ok=True)
        (data / "engine.json").write_text(json.dumps({"pid": os.getpid()}), encoding="utf-8")
        assert _end_engine_process() is None  # this test process is not an engine: left alone


def test_accepting_pins_tells_the_hosts_to_relist(arun, classifier, shield_home):
    """A4: Cursor caches tool lists, so tools allowed by a pin review stayed invisible until the
    server was restarted. The engine now pushes notifications/tools/list_changed to the hosts."""

    async def go():
        engine = await start_engine(classifier, shield_home)
        pushed: list[dict] = []
        fs, other = EngineClient(), EngineClient()
        fs.on_push = pushed.append
        other.on_push = lambda f: pushed.append({"wrong-server": f})
        for client, name in ((fs, "filesystem"), (other, "weather")):
            await client.connect(autostart=False)
            await client.hello(name, host_id="host:1", command="x")
        await fs.inspect("h2s", {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        tools = [{"name": "read_file", "description": "Read a file."}, {"name": "write_file", "description": "Write."}]
        await fs.inspect("s2h", {"jsonrpc": "2.0", "id": 1, "result": {"tools": tools}})
        await fs.command("accept_pins", server="filesystem")
        for _ in range(40):
            if pushed:
                break
            await asyncio.sleep(0.05)
        await fs.close()
        await other.close()
        await engine.stop()
        return pushed

    pushed = arun(go())
    assert pushed and pushed[0]["t"] == "push"
    assert {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"} in pushed[0]["to_host"]
    assert not any("wrong-server" in p for p in pushed), "only that server's hosts are told"


def test_busy_dashboard_port_does_not_kill_the_engine(arun, classifier, shield_home):
    """uvicorn calls sys.exit when it cannot bind; that used to take the whole engine down (A4)."""
    import socket

    holder = socket.socket()
    holder.bind(("127.0.0.1", 0))
    holder.listen()
    busy = holder.getsockname()[1]

    async def go():
        config = SecurityConfig()
        config.dashboard_port = busy
        engine = Engine(
            config, classifier=classifier, store=Store(shield_home / "data" / "d.db"), dashboard=True, foreground=True
        )
        await engine.start()
        url = engine.dashboard_url
        await engine.stop()
        return url

    try:
        url = arun(go())
    finally:
        holder.close()
    assert url and not url.endswith(f":{busy}"), "the dashboard moves to the next free port"


class TestFailClosed:
    def test_host_request_answered_with_stub(self):
        d = fail_closed("h2s", {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {}}, "0badc0de")
        assert d.to_host[0]["error"]["code"] == BLOCK_CODE and not d.to_server

    def test_server_response_becomes_stub(self):
        d = fail_closed("s2h", {"jsonrpc": "2.0", "id": 4, "result": {"content": []}}, "0badc0de")
        assert d.to_host[0]["id"] == 4 and "error" in d.to_host[0]

    def test_server_requests_declined_notifications_dropped(self):
        d = fail_closed("s2h", {"jsonrpc": "2.0", "id": 9, "method": "elicitation/create", "params": {}}, "r")
        assert d.to_server[0]["result"] == {"action": "decline"}
        assert fail_closed("s2h", {"jsonrpc": "2.0", "method": "notifications/progress"}, "r").to_host == []
        assert fail_closed("h2s", {"jsonrpc": "2.0", "method": "notifications/cancelled"}, "r").to_server == []


@pytest.mark.posix
def test_long_home_gets_a_short_private_socket(tmp_path, monkeypatch):
    """AF_UNIX paths are limited to 104 bytes on macOS; a long home must still yield a usable socket."""
    import os
    import stat

    long_home = tmp_path / ("x" * 60) / ("y" * 60)
    monkeypatch.setenv("MCP_SHIELD_HOME", str(long_home))
    path = ipc.endpoint()
    assert len(path.encode()) <= ipc.MAX_SOCKET_PATH
    folder = os.path.dirname(path)
    info = os.lstat(folder)
    assert info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700
    monkeypatch.setenv("MCP_SHIELD_HOME", str(long_home) + "-other")
    assert ipc.endpoint() != path, "different homes must not share a socket"
