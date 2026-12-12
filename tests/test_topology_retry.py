"""A failed startup read of the gateway device list is retried in the background."""

from __future__ import annotations

import ast
import asyncio
import types

import pytest

from test_second_lock import _PKG_DIR, _topology, const, text


@pytest.mark.parametrize(
    "row",
    [
        "outdoorstation_1+2",
        "outdoorstation_1+2++0",
        "outdoorstation_1+2+%20+0",
        "outdoorstation_1+bad+Back+0",
        "outdoorstation_1+1+Duplicate+1",
        "outdoorstation_1+2+Back+2",
        "relay_1+4",
        "relay_1+bad+Side",
        "relay_1+3+Duplicate",
    ],
)
def test_invalid_row_leaves_the_entire_saved_topology_for_retry(row, caplog):
    namespace = _topology()
    namespace["_fetch_gateway_device_list"] = lambda *_: (
        "outdoorstation_0+1+Front+1;relay_0+3+Gate++1;" + row
    )
    saved = {
        "gateway_ip": "192.0.2.1",
        "gateway_admin_password": "synthetic",
        "sip_domain": "example.invalid",
        "doors": [{"station_id": "100000002", "name": "Back"}],
        "relays": [{"address": "4", "name": "Side"}],
    }
    entry = types.SimpleNamespace(entry_id="one", data=saved)

    async def executor(function, *args):
        return function(*args)

    hass = types.SimpleNamespace(async_add_executor_job=executor)
    result = asyncio.run(
        namespace["_async_refresh_doors_for_entry"](hass, entry, reload_on_change=False)
    )
    assert result is None
    assert entry.data == saved
    assert "device list" in caplog.text
    assert "Front" not in caplog.text


def test_device_list_with_utf8_signature_keeps_the_first_station():
    namespace = _topology()
    namespace["_fetch_gateway_device_list"] = lambda *_: text.decode_gateway_text(
        "outdoorstation_0+1+Haustür;outdoorstation_1+2+Back+0".encode("utf-8-sig")
    )
    doors, relays = namespace["_fetch_topology_from_gateway"](
        "192.0.2.1", "synthetic", "example.invalid"
    )
    assert [door["name"] for door in doors] == ["Haustür", "Back"]
    assert "second_lock" not in doors[0]
    assert relays == []


def test_unexpected_html_is_not_logged_as_device_types(caplog):
    namespace = _topology()
    namespace["_fetch_gateway_device_list"] = lambda *_: "<p>Private gateway</p>"
    assert namespace["_fetch_topology_from_gateway"](
        "192.0.2.1", "synthetic", "example.invalid"
    ) is None
    assert "device list" in caplog.text
    assert "Private gateway" not in caplog.text


def test_manual_refresh_reports_failure_after_trying_other_gateways():
    source = _PKG_DIR / "__init__.py"
    handler = next(
        item for item in ast.walk(ast.parse(source.read_text()))
        if isinstance(item, ast.AsyncFunctionDef) and item.name == "_refresh_doors"
    )
    refreshed = []

    async def refresh(_hass, entry, *, reload_on_change):
        refreshed.append(entry.entry_id)
        return None if entry.entry_id == "one" else False

    hass = types.SimpleNamespace(
        data={const.DOMAIN: {"one": {}, "panel": {}, "two": {}}},
        config_entries=types.SimpleNamespace(
            async_get_entry=lambda key: types.SimpleNamespace(
                entry_id=key, data={"gateway_profile": "app_managed"} if key == "panel" else {}
            )
        ),
    )
    namespace = {
        **_topology(), "hass": hass, "DOMAIN": const.DOMAIN,
        "HomeAssistantError": RuntimeError, "_async_refresh_doors_for_entry": refresh,
        "topology_refresh_error": const.topology_refresh_error,
        "TOPOLOGY_REFRESH_ACTION_ERROR": const.TOPOLOGY_REFRESH_ACTION_ERROR,
        "TOPOLOGY_REFRESH_ACTION_SKIP": const.TOPOLOGY_REFRESH_ACTION_SKIP,
    }
    exec(compile(ast.Module(body=[handler], type_ignores=[]), str(source), "exec"), namespace)
    with pytest.raises(RuntimeError, match="device list"):
        asyncio.run(namespace["_refresh_doors"](types.SimpleNamespace(data={})))
    assert refreshed == ["one", "two"]


def _retry_harness(results):
    namespace = _topology()
    refreshes, scheduled, cancelled, unload = [], [], [], []

    async def refresh(_hass, _entry, *, reload_on_change):
        refreshes.append(reload_on_change)
        return results.pop(0)

    def call_later(_hass, delay, action):
        scheduled.append((delay, action))
        return lambda: cancelled.append(delay)

    namespace["_async_refresh_doors_for_entry"] = refresh
    namespace["async_call_later"] = call_later
    entry = types.SimpleNamespace(async_on_unload=unload.append)
    namespace["_schedule_topology_retry"](object(), entry)
    return refreshes, scheduled, cancelled, unload


def _fire(scheduled):
    asyncio.run(scheduled[-1][1](None))


@pytest.mark.parametrize("outcome", [True, False])
def test_retry_backs_off_until_the_gateway_answers(outcome):
    refreshes, scheduled, _cancelled, _unload = _retry_harness(
        [None, None, None, None, outcome]
    )
    for _ in range(5):
        _fire(scheduled)
    assert [delay for delay, _ in scheduled] == [60, 300, 900, 3600, 3600]
    assert refreshes == [True] * 5


def test_unloading_the_entry_cancels_a_pending_retry():
    _refreshes, scheduled, cancelled, unload = _retry_harness([None])
    _fire(scheduled)
    [stop] = unload
    stop()
    assert cancelled == [300]
