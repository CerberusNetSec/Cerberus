"""Hostile, broken and unlucky input: it must cost nothing but itself, and a storage or
bus failure must lose nothing that can be kept."""
import asyncio
import json
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_flows as tf  # noqa: E402
from cerberus.bus import Spool  # noqa: E402
from cerberus.config import Config  # noqa: E402
from cerberus.connectors import ConnectorRegistry  # noqa: E402
from cerberus.db import Database  # noqa: E402
from cerberus.engine import Engine  # noqa: E402
from cerberus.flows import FlowDecoder, flow_message  # noqa: E402
from cerberus.models import Candidate, Event  # noqa: E402
from cerberus.notifiers import Notifier  # noqa: E402
from cerberus.receiver import SyslogReceiver  # noqa: E402
from cerberus.storage import DETAILS_MAX, details_json  # noqa: E402
from cerberus.syslog_parser import MAX_MESSAGE, parse_syslog  # noqa: E402

EXPORTER = "10.0.0.1"
GOOD = b"<14>Nov 18 05:00:00 sw1 an ordinary message"


def make_engine(folder) -> Engine:
    cfg = Config.from_env()
    cfg.data_dir = folder
    db = Database(folder / "cerberus.db")
    engine = Engine(cfg, db, ConnectorRegistry(), Notifier(db))
    engine.load()
    return engine


# --- flows ------------------------------------------------------------------------------
def test_a_template_of_empty_fields_does_not_hang_the_decoder():
    for field in (95, 8):
        decoder = FlowDecoder()
        packet = tf.ipfix(tf.flowset(2, tf.template(300, [(field, 0)])), tf.flowset(300, b"\0" * 1000))
        started = time.perf_counter()
        assert decoder.decode(packet, EXPORTER) == []
        assert time.perf_counter() - started < 1


def test_a_template_without_addresses_is_remembered_but_not_read():
    decoder = FlowDecoder()
    decoder.decode(tf.v9(tf.flowset(0, tf.template(256, [(1, 1)]))), EXPORTER)
    assert decoder.decode(tf.v9(tf.flowset(256, b"\1" * 1400)), EXPORTER) == [] and decoder.no_template == 0


def test_an_ipfix_withdrawal_forgets_the_template():
    decoder = FlowDecoder()
    decoder.decode(tf.ipfix(tf.flowset(2, tf.template(300, tf.V4_FIELDS))), EXPORTER)
    assert decoder.templates
    decoder.decode(tf.ipfix(tf.flowset(2, tf.template(300, []))), EXPORTER)
    assert not decoder.templates


def flow_event(engine, src, dst, sport, dport, ts, flags=0x1B, proto=6):
    data = bytearray(tf.v5((src, dst, sport, dport, proto, 10, 9000)))
    data[24 + 37] = flags
    record = FlowDecoder().decode(bytes(data), EXPORTER)[0]
    return engine.build_event(flow_message(record), EXPORTER, ts)


def test_a_servers_answers_are_not_a_port_scan(tmp_path):
    engine, found = make_engine(tmp_path), []
    for i in range(60):
        ev = flow_event(engine, "10.0.0.20", "10.0.0.5", 443, 50000 + i, 1000.0 + i / 10)
        assert ev.event_type == "flow_reply"
        engine.detect(ev, ev.ts, emit=found.append)
    assert found == []


def test_a_scan_is_still_a_port_scan_even_from_a_service_port(tmp_path):
    engine, found = make_engine(tmp_path), []
    for i in range(60):  # SYN only: nothing answered
        ev = flow_event(engine, "10.0.0.20", "10.0.0.5", 443, 2000 + i, 1000.0 + i / 10, flags=0x02)
        engine.detect(ev, ev.ts, emit=found.append)
    assert {c.detector for c in found} == {"port_scan"}


def test_beaconing_on_flows_counts_connections_not_exports(tmp_path):
    engine, found = make_engine(tmp_path), []
    for i in range(30):  # one connection, exported again at every active timeout
        ev = flow_event(engine, "10.0.0.5", "93.184.216.34", 50000, 443, 1000.0 + i * 60)
        engine.detect(ev, ev.ts, emit=found.append)
    assert found == []
    for i in range(30):  # a new connection every minute
        ev = flow_event(engine, "10.0.0.6", "93.184.216.34", 50000 + i, 443, 9000.0 + i * 60)
        engine.detect(ev, ev.ts, emit=found.append)
    assert {c.detector for c in found} == {"beaconing"}


def test_suricata_netflow_answers_are_told_apart():
    registry = ConnectorRegistry()

    def kind(sport, dport):
        body = json.dumps({"timestamp": "x", "event_type": "netflow", "src_ip": "10.0.0.1", "src_port": sport,
                           "dest_ip": "10.0.0.2", "dest_port": dport, "proto": "TCP", "netflow": {"bytes": 5}})
        return registry.build_event(parse_syslog("<14>1 - s suricata - - - " + body), 1.0, "s", "s").event_type
    assert (kind(443, 51000), kind(51000, 443), kind(51000, 8443)) == ("flow_reply", "traffic", "traffic")


# --- values storage cannot hold ---------------------------------------------------------------
@pytest.mark.parametrize("message", [
    b"<14>Nov 18 05:00:00 fw id=firewall sn=0017C5000000 m=537 msg=\"x\" src=10.0.0.5:1:X0 dst=1.1.1.1:443:X1 "
    b"proto=tcp/https bytes=99999999999999999999999",
    b'<14>1 - fw suricata - - - {"timestamp":"x","event_type":"alert","in_iface":"\\ud800","src_ip":"1.2.3.4",'
    b'"alert":{"signature":"a\\u0000b\\udfff"}}',
    b'<14>1 - fw suricata - - - {"timestamp":"x","event_type":"alert","a":' + b"[" * 8000,
    b"<14>1 - f\0w app - - - a\0b",
])
def test_one_strange_message_does_not_cost_the_others(tmp_path, message):
    engine = make_engine(tmp_path)
    for data in (GOOD, message, GOOD):
        engine._safe_process((data, EXPORTER, time.time()))
    row = engine._events[1]
    assert not any("\x00" in v for v in row if isinstance(v, str))
    asyncio.run(engine._flush())
    assert engine.db.events_stored() == 3 and engine.parse_errors == 0


def test_long_alert_details_stay_json_and_a_restart_reads_them(tmp_path):
    engine = make_engine(tmp_path)
    details = {"devices": [f"switch-{i:04d}.branch.example.com" for i in range(200)], "count": 200}
    engine.alerts.raise_(Candidate("device_silent", "group", "high", "t", "d", details=details), time.time())
    asyncio.run(engine._flush())
    stored = engine.db.alerts_find()[0]["details"]
    assert len(stored) <= DETAILS_MAX and json.loads(stored)["count"] == 200
    # Rows an earlier version cut in half must not stop a start either.
    engine.db.x("UPDATE alerts SET details = substr(details, 1, 100)")
    assert make_engine(tmp_path).alerts.active["device_silent|group"].details == {}
    assert details_json({"a": 1}) == '{"a": 1}' and details_json({"a": {"b": "x" * 9000}}) == "{}"


# --- storage that fails -------------------------------------------------------------------------
def test_a_write_that_fails_is_kept_and_written_once(tmp_path):
    engine = make_engine(tmp_path)
    real, calls = engine.db.write_batch, []

    def flaky(batch):
        calls.append(len(batch.events))
        if len(calls) <= 2:
            raise ConnectionError("storage is restarting")
        real(batch)
    engine.db.write_batch = flaky
    engine._safe_process((GOOD, EXPORTER, time.time()))
    engine.alerts.raise_(Candidate("threat", "x", "high", "t", "d"), time.time())
    for _ in range(2):
        with pytest.raises(ConnectionError):
            asyncio.run(engine._flush())
        engine._safe_process((GOOD, EXPORTER, time.time()))
    for _ in range(3):
        asyncio.run(engine._flush())
    assert engine.db.events_stored() == 3 and len(engine.db.alerts_find()) == 1
    assert calls == [1, 1, 1, 2] and engine.flush_failures == 0


def test_a_write_storage_refuses_gives_up_its_events_but_not_its_alerts(tmp_path):
    engine = make_engine(tmp_path)
    engine._safe_process((GOOD, EXPORTER, time.time()))
    engine._events[0] = (*engine._events[0][:13], 2**70, *engine._events[0][14:])  # past every guard
    engine.alerts.raise_(Candidate("threat", "x", "high", "t", "d"), time.time())
    with pytest.raises(OverflowError):
        asyncio.run(engine._flush())
    asyncio.run(engine._flush())
    assert engine.unwritten == 1 and len(engine.db.alerts_find()) == 1


def test_stopping_during_a_write_stores_it_once(tmp_path):
    engine = make_engine(tmp_path)
    real = engine.db.write_batch
    engine.db.write_batch = lambda batch: (time.sleep(0.3), real(batch))

    async def run():
        engine._safe_process((GOOD, EXPORTER, time.time()))
        flush = asyncio.create_task(engine._flush())
        await asyncio.sleep(0.1)
        flush.cancel()
        await asyncio.gather(flush, return_exceptions=True)
        await engine.stop()
    asyncio.run(run())
    assert engine.db.events_stored() == 1


def test_postgres_connections_that_died_are_replaced(monkeypatch):
    from cerberus import pg

    class Conn:
        def __init__(self):
            self.closed, self.dead = False, False

        def execute(self, *_a):
            if self.dead:
                raise ConnectionError("server closed the connection")

        def close(self):
            self.closed = True

    store = pg.PostgresStore.__new__(pg.PostgresStore)
    store._closed, made = False, []
    monkeypatch.setattr(pg.PostgresStore, "_connect", lambda self: made.append(Conn()) or made[-1])
    now = time.monotonic()
    known_dead, idle_dead, fine = Conn(), Conn(), Conn()
    known_dead.closed, idle_dead.dead = True, True
    assert store._usable(known_dead, now) is made[0]
    assert store._usable(idle_dead, now - 60) is made[1] and idle_dead.closed
    assert store._usable(fine, now - 60) is fine and len(made) == 2


# --- the bus ---------------------------------------------------------------------------------------
def test_half_a_line_in_the_spool_does_not_block_the_rest(tmp_path):
    spool = Spool(tmp_path, 10**6)
    spool.append([("t", b"k", b"1"), ("t", b"k", b"2")])
    spool.close()
    with open(spool.files()[0], "ab") as fh:
        fh.write(b'["t", "k", "{\\"half')
    path, records = Spool(tmp_path, 10**6).oldest()
    assert records == [("t", b"k", b"1"), ("t", b"k", b"2")]


def test_a_full_disk_drops_and_counts_but_does_not_raise(tmp_path):
    spool = Spool(tmp_path, 10**6)
    spool.append([("t", b"k", b"1")])

    class Full:
        name = spool._open.name

        def write(self, _data):
            raise OSError(28, "No space left on device")
        flush = close = lambda self: None
    spool._open.close()
    spool._open = Full()
    spool.append([("t", b"k", b"2"), ("t", b"k", b"3")])
    assert spool.dropped == 2
    spool.append([("t", b"k", b"4")])  # there is room again
    assert len(spool.files()) == 2 and spool.dropped == 2


def test_a_worker_that_keeps_a_partition_through_a_rebalance_rebuilds_its_state(tmp_path):
    from cerberus.worker import DetectionWorker

    engine = make_engine(tmp_path)
    engine.families = {"source"}

    class Source:
        until = 0

        def replaying(self, record):
            return record.offset < self.until

        async def rewind(self, _assigned, _seconds):
            self.until = len(records)
            return self.until
    source = Source()
    worker = DetectionWorker(engine.cfg, engine.db, engine, publisher=None, source=source)
    now = time.time()
    records = [SimpleNamespace(offset=i, value=json.dumps({
        **Event(ts=now + i / 10, device="fw", source_ip="fw", event_type="traffic", action="block",
                src_ip="10.0.0.9", dst_ip="10.0.0.5", dst_port=1000 + i, proto="tcp").as_dict(),
        "_uid": ["run", i + 1]}).encode()) for i in range(24)]
    asyncio.run(worker._assigned({"p0"}))
    source.until = 0
    assert worker.handle(records) == []  # one port short of a scan
    asyncio.run(worker._assigned({"p0", "p1"}))
    assert worker.handle(records) == []  # the replay raises nothing itself
    one_more = json.loads(records[-1].value) | {"dst_port": 5000, "_uid": ["run", 99]}
    assert len(worker.handle([SimpleNamespace(offset=24, value=json.dumps(one_more).encode())])) == 1


# --- listeners, patterns, settings -----------------------------------------------------------------
def test_an_overlong_tcp_message_keeps_its_start_and_the_connection():
    async def run():
        got = []
        receiver = SyslogReceiver(lambda data, ip: got.append(data), "127.0.0.1", 0, tf._free_udp_port())
        await receiver.start()
        _reader, writer = await asyncio.open_connection("127.0.0.1", receiver.tcp_port)
        writer.write(b"20000 " + b"x" * 20000 + b"5 <14>a")
        await writer.drain()
        for _ in range(100):
            if len(got) == 2:
                break
            await asyncio.sleep(0.02)
        writer.close()
        await receiver.stop()
        return got
    got = asyncio.run(run())
    assert [len(g) for g in got] == [MAX_MESSAGE, 5]


def test_no_connector_pattern_is_slow_on_hostile_text():
    """Quadratic patterns let a few packets a second stall the pipeline."""
    registry = ConnectorRegistry()
    bodies = ["a.", "a-", "[a", "a ", "fail ", "user a from 1 ", "x: in:a out:b, ", "interface a ", "IN=a OUT=b "]
    for connector in registry.connectors:
        for seed in ("", "system,info ", 'msg_id="3000-0148" ', "a: in:b out:c proto "):
            for body in bodies:
                parsed = parse_syslog(("<14>" + seed + body * 8000)[:MAX_MESSAGE])
                started = time.perf_counter()
                connector.claims(parsed)
                connector.parse(parsed)
                took = time.perf_counter() - started
                assert took < 1.0, f"{connector.id}: {took:.2f} s on {seed!r} + {body!r}..."


def test_a_mistyped_mode_is_an_error(monkeypatch):
    monkeypatch.setenv("CERBERUS_MODE", "colector")
    with pytest.raises(ValueError, match="CERBERUS_MODE"):
        Config.from_env()
    monkeypatch.setenv("CERBERUS_MODE", "")
    assert Config.from_env().mode == "all"
