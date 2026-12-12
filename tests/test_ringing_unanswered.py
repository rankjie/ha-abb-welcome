"""Which rings the door button treats as ringing and unanswered.

A press during such a ring unlocks with a plain MESSAGE, so a ring must count
only while the gateway is sure to end it with a CANCEL that HA receives.
"""

from __future__ import annotations

import asyncio
import sys
import time
import types
import unittest
from unittest import mock

from test_call_preview import _CALL_ID, _SDP
from test_sip_listener_routing import _request, _Writer, sip_listener

_STATION = "100000002"
_OTHER_STATION = "100000001"
_TOO_OLD = sip_listener._RING_WINDOW_SECONDS + 1


def _ring(method: str = "INVITE", station: str = _STATION):
    frame = _request(method)
    frame.headers = [
        ("From", f"<sip:{station}@example.invalid>;tag=remote")
        if name == "From"
        else (name, value)
        for name, value in frame.headers
    ]
    return frame


def _ringing_listener(station: str = _STATION):
    listener = sip_listener.SipListener(
        "gateway.invalid", "ha", "secret", "example.invalid"
    )
    writer = _Writer()
    writer.is_closing = lambda: False
    listener._writer = writer
    invite = _ring(station=station)
    invite.body = _SDP.encode()
    invite._received_at = time.time()
    listener._open_invites[_CALL_ID] = invite
    return listener, writer


class TestStationRingingUnanswered(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.listener, self.writer = _ringing_listener()

    async def _preview(self):
        return await self.listener.accept_pending_call(
            station_id=_STATION,
            media_ip="192.0.2.2",
            audio_port=40000,
            video_port=40002,
            preview=True,
        )

    async def test_a_pending_ring_counts_only_for_its_station(self) -> None:
        self.assertTrue(self.listener.is_station_ringing_unanswered(_STATION))
        self.assertFalse(self.listener.is_station_ringing_unanswered(_OTHER_STATION))
        self.assertFalse(self.listener.is_station_ringing_unanswered(""))

    async def test_the_only_ring_is_not_taken_by_another_door(self) -> None:
        accepted = await self.listener.accept_pending_call(
            station_id=_OTHER_STATION, media_ip="192.0.2.2",
            audio_port=40000, video_port=40002, preview=True,
        )
        self.assertIsNone(accepted)
        self.assertEqual(self.writer.data, b"")
        self.assertTrue(self.listener.has_pending_call_for_station(_STATION))

    async def test_cancel_from_another_transaction_does_not_end_the_ring(self) -> None:
        cancel = _ring("CANCEL")
        cancel.headers[-1] = ("CSeq", "2 CANCEL")
        await self.listener._dispatch(cancel, self.writer, "192.0.2.2", 5061)
        self.assertTrue(self.listener.has_pending_call_for_station(_STATION))
        self.assertNotIn(b"487 Request Terminated", self.writer.data)

    async def test_cancel_without_its_invite_gets_481(self):
        cancel = _ring("CANCEL")
        cancel.headers[-2] = ("Call-ID", "other")
        await self.listener._dispatch(cancel, self.writer, "192.0.2.2", 5061)
        self.assertTrue(self.writer.data.startswith(b"SIP/2.0 481 "))
        self.assertTrue(self.listener.has_pending_call_for_station(_STATION))

    async def test_cancel_during_pickup_releases_the_accepted_dialog(self) -> None:
        task = asyncio.create_task(self.listener.accept_pending_call(
            station_id=_STATION, media_ip="192.0.2.2",
            audio_port=40000, video_port=40002,
        ))
        await asyncio.sleep(0)
        self.assertIn(b"200 OK", self.writer.data)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertFalse(self.listener.has_calls_in_progress)
        self.assertIn(b"BYE sip:", self.writer.data)

    async def test_cancelled_preview_setup_releases_its_early_dialog(self):
        async def hold_preview():
            if b"480 Temporarily Unavailable" not in self.writer.data:
                await asyncio.Event().wait()

        self.writer.drain = hold_preview
        task = asyncio.create_task(self._preview())
        await asyncio.sleep(0)
        self.assertIn(b"183 Session Progress", self.writer.data)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await asyncio.wait_for(task, 1)
        self.assertFalse(self.listener.has_calls_in_progress)
        self.assertIn(b"480 Temporarily Unavailable", self.writer.data)

    async def test_remote_cancel_during_183_does_not_get_a_late_answer(self):
        paused = asyncio.Event()
        resume = asyncio.Event()

        async def pause_once():
            if not paused.is_set():
                paused.set()
                await resume.wait()

        self.writer.drain = pause_once
        pickup = asyncio.create_task(self.listener.accept_pending_call(
            station_id=_STATION, media_ip="192.0.2.2",
            audio_port=40000, video_port=40002,
        ))
        await asyncio.wait_for(paused.wait(), 1)
        await self.listener._dispatch(_ring("CANCEL"), self.writer, "192.0.2.2", 5061)
        resume.set()
        self.assertIn(b"487 Request Terminated", self.writer.data)
        self.assertIsNone(await asyncio.wait_for(pickup, 1))
        self.assertEqual(self.writer.data.count(b"200 OK"), 1)  # CANCEL only.

    async def test_invalid_offer_does_not_consume_a_pending_call(self) -> None:
        with mock.patch.object(sip_listener, "parse_sdp", side_effect=ValueError("invalid")):
            with self.assertRaises(ValueError):
                await self._preview()
        self.assertTrue(self.listener.has_pending_call_for_station(_STATION))
        await self.listener._dispatch(_ring("CANCEL"), self.writer, "192.0.2.2", 5061)
        self.assertIn(b"487 Request Terminated", self.writer.data)

    async def test_a_ring_that_ha_previews_still_counts(self) -> None:
        await self._preview()
        self.assertFalse(self.listener.has_pending_call_for_station(_STATION))
        self.assertTrue(self.listener.is_station_ringing_unanswered(_STATION))
        self.assertFalse(self.listener.is_station_ringing_unanswered(_OTHER_STATION))

    async def test_a_ring_that_ha_answered_does_not_count(self) -> None:
        await self._preview()
        task = asyncio.ensure_future(self.listener.answer_previewed_call(_CALL_ID))
        await asyncio.sleep(0)
        self.listener._accepted_dialogs[_CALL_ID].ack_event.set()
        self.assertTrue(await task)
        self.assertFalse(self.listener.is_station_ringing_unanswered(_STATION))

    async def test_a_cancelled_preview_does_not_count(self) -> None:
        await self._preview()
        await self.listener._dispatch(_ring("CANCEL"), self.writer, "192.0.2.2", 5061)
        self.assertFalse(self.listener.is_station_ringing_unanswered(_STATION))

    async def test_a_cancelled_pending_ring_does_not_count(self) -> None:
        await self.listener._dispatch(_ring("CANCEL"), self.writer, "192.0.2.2", 5061)
        self.assertFalse(self.listener.is_station_ringing_unanswered(_STATION))

    async def test_a_ring_that_ha_released_does_not_count(self) -> None:
        # HA gets no CANCEL after its 480, so it cannot tell when this ring ends.
        await self._preview()
        await self.listener.hangup_accepted_call(_CALL_ID)
        self.assertFalse(self.listener.is_station_ringing_unanswered(_STATION))

    async def test_a_ring_older_than_the_ring_window_does_not_count(self) -> None:
        self.listener._open_invites[_CALL_ID]._received_at = time.time() - _TOO_OLD
        self.assertFalse(self.listener.is_station_ringing_unanswered(_STATION))

    async def test_a_preview_older_than_the_ring_window_does_not_count(self) -> None:
        await self._preview()
        self.listener._accepted_dialogs[_CALL_ID].invite._received_at = time.time() - _TOO_OLD
        self.assertFalse(self.listener.is_station_ringing_unanswered(_STATION))
        self.assertFalse(self.listener.has_call_with_station(_STATION))

    async def test_answered_call_tracks_only_its_station_until_bye(self) -> None:
        await self._preview()
        task = asyncio.ensure_future(self.listener.answer_previewed_call(_CALL_ID))
        await asyncio.sleep(0)
        self.listener._accepted_dialogs[_CALL_ID].ack_event.set()
        self.assertTrue(await task)
        self.listener._accepted_dialogs[_CALL_ID].invite._received_at = time.time() - _TOO_OLD
        self.assertTrue(self.listener.has_call_with_station(_STATION))
        self.assertFalse(self.listener.has_call_with_station(_OTHER_STATION))
        await self.listener._dispatch(_ring("BYE"), self.writer, "192.0.2.2", 5061)
        self.assertFalse(self.listener.has_call_with_station(_STATION))

    async def test_a_lost_connection_forgets_its_rings(self) -> None:
        writer = mock.Mock()
        writer.get_extra_info.return_value = ("192.0.2.2", 5061)
        writer.wait_closed = mock.AsyncMock()
        with mock.patch.object(
            sip_listener.asyncio,
            "open_connection",
            mock.AsyncMock(return_value=(mock.Mock(), writer)),
        ), mock.patch.object(
            self.listener,
            "_do_register",
            mock.AsyncMock(side_effect=ConnectionResetError),
        ), self.assertRaises(ConnectionResetError):
            await self.listener._connect_register_and_read()
        self.assertFalse(self.listener.is_station_ringing_unanswered(_STATION))


class TestRingStatus(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.started = []
        self.ended = []
        self.listener = sip_listener.SipListener(
            "gateway.invalid", "ha", "synthetic", "example.invalid",
            on_ring=self.started.append,
            on_ring_end=lambda call_id, status: self.ended.append((call_id, status)),
        )
        self.writer = _Writer()
        self.writer.is_closing = lambda: False
        self.listener._writer = self.writer

    async def _invite(self):
        invite = _ring()
        invite.body = _SDP.encode()
        invite._received_at = time.time()
        await self.listener._dispatch(invite, self.writer, "192.0.2.2", 5061)

    async def _preview(self):
        previous = self.ended.copy()
        await self._invite()
        await self.listener.accept_pending_call(
            station_id=_STATION, media_ip="192.0.2.2",
            audio_port=40000, video_port=40002, preview=True,
        )
        self.assertEqual(self.ended, previous)

    async def test_repeated_invite_is_one_ring_and_cancel_is_not_a_missed_call(self):
        await self._invite()
        await self._invite()
        self.assertEqual(len(self.started), 1)
        await self.listener._dispatch(_ring("CANCEL"), self.writer, "192.0.2.2", 5061)
        self.assertEqual(self.ended, [(_CALL_ID, "cancelled")])

    async def test_answer_ends_ringing_before_ack_and_bye_keeps_the_result(self):
        await self._preview()
        answer = asyncio.create_task(self.listener.answer_previewed_call(_CALL_ID))
        await asyncio.sleep(0)
        self.assertEqual(self.ended, [(_CALL_ID, "answered")])
        await self.listener._dispatch(_ring("ACK"), self.writer, "192.0.2.2", 5061)
        self.assertTrue(await answer)
        await self.listener._dispatch(_ring("BYE"), self.writer, "192.0.2.2", 5061)
        self.assertEqual(self.ended, [(_CALL_ID, "answered")])

    async def test_aborted_pickup_after_200_ends_the_answered_call(self):
        await self._preview()

        async def hold_answer():
            if b"BYE sip:" not in self.writer.data:
                await asyncio.Event().wait()

        self.writer.drain = hold_answer
        answer = asyncio.create_task(self.listener.answer_previewed_call(_CALL_ID))
        await asyncio.sleep(0)
        self.assertIn(b"200 OK", self.writer.data)
        answer.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await asyncio.wait_for(answer, 1)
        self.assertFalse(self.listener.has_calls_in_progress)
        self.assertEqual(self.writer.data.count(b"BYE sip:"), 1)
        self.assertEqual(self.ended, [(_CALL_ID, "answered")])

    async def test_remote_cancel_removes_the_preview_before_its_reply_drains(self):
        await self._preview()
        paused = asyncio.Event()
        resume = asyncio.Event()

        async def pause_cancel():
            if not paused.is_set():
                paused.set()
                await resume.wait()

        self.writer.drain = pause_cancel
        cancel = asyncio.create_task(self.listener._dispatch(
            _ring("CANCEL"), self.writer, "192.0.2.2", 5061
        ))
        await asyncio.wait_for(paused.wait(), 1)
        self.assertFalse(self.listener.has_calls_in_progress)
        self.assertFalse(await self.listener.answer_previewed_call(_CALL_ID))
        resume.set()
        await cancel
        self.assertEqual(self.ended, [(_CALL_ID, "cancelled")])
        self.assertEqual(self.writer.data.count(b"487 Request Terminated"), 1)

    async def test_failed_answer_send_does_not_leave_an_active_call(self):
        await self._preview()
        self.writer.drain = mock.AsyncMock(side_effect=ConnectionResetError())
        with self.assertRaises(ConnectionResetError):
            await self.listener.answer_previewed_call(_CALL_ID)
        self.assertFalse(self.listener.has_calls_in_progress)
        self.assertEqual(self.ended, [(_CALL_ID, "disconnected")])

    async def test_preview_cancel_and_local_release_are_distinct(self):
        await self._preview()
        await self.listener._dispatch(_ring("CANCEL"), self.writer, "192.0.2.2", 5061)
        await self._preview()
        await self.listener.hangup_accepted_call(_CALL_ID)
        self.assertEqual(self.ended, [(_CALL_ID, "cancelled"), (_CALL_ID, "released")])

    async def test_missing_cancel_expires_without_a_portal_poll(self):
        with mock.patch.object(sip_listener, "_RING_WINDOW_SECONDS", 0.01):
            await self._invite()
            await asyncio.sleep(0.03)
        self.assertEqual(self.ended, [(_CALL_ID, "expired")])
        self.assertFalse(self.listener.has_calls_in_progress)

    async def test_a_preview_expires_even_without_a_viewer_to_close_it(self):
        with mock.patch.object(sip_listener, "_RING_WINDOW_SECONDS", 0.01):
            await self._preview()
            await asyncio.sleep(0.03)
        self.assertEqual(self.ended, [(_CALL_ID, "expired")])
        self.assertFalse(self.listener.has_calls_in_progress)
        self.assertEqual(self.writer.data.count(b"480 Temporarily Unavailable"), 1)
        self.assertFalse(await self.listener.answer_previewed_call(_CALL_ID))

    async def test_lost_connection_does_not_report_a_remote_cancel(self):
        await self._preview()
        reader = asyncio.StreamReader()
        reader.feed_eof()
        self.writer.get_extra_info = lambda _key: ("192.0.2.2", 5061)
        self.writer.close = mock.Mock()
        self.writer.wait_closed = mock.AsyncMock()
        with mock.patch.object(
            sip_listener.asyncio, "open_connection",
            mock.AsyncMock(return_value=(reader, self.writer)),
        ), mock.patch.object(
            self.listener, "_do_register", mock.AsyncMock(return_value=1)
        ), self.assertRaises(asyncio.IncompleteReadError):
            await self.listener._connect_register_and_read()
        self.assertEqual(self.ended, [(_CALL_ID, "disconnected")])
        self.assertFalse(self.listener.has_calls_in_progress)


def test_sensor_preserves_the_pulse_and_tracks_only_the_current_ring(monkeypatch):
    from test_sip_listener_routing import _load

    timers = {}

    def schedule(_hass, delay, action):
        timers[delay] = action
        return lambda: timers.pop(delay, None)

    for name, attrs in {
        "homeassistant.components.binary_sensor": {
            "BinarySensorDeviceClass": types.SimpleNamespace(OCCUPANCY="occupancy"),
            "BinarySensorEntity": object,
        },
        "homeassistant.config_entries": {"ConfigEntry": object},
        "homeassistant.core": {"HomeAssistant": object, "callback": lambda fn: fn},
        "homeassistant.helpers.entity_platform": {"AddEntitiesCallback": object},
        "homeassistant.helpers.event": {"async_call_later": schedule},
        "abb_welcome.device": {"gateway_device_info": lambda _data: {}},
    }.items():
        module = types.ModuleType(name)
        vars(module).update(attrs)
        monkeypatch.setitem(sys.modules, name, module)
    monkeypatch.delitem(sys.modules, "abb_welcome.binary_sensor", raising=False)
    binary = _load("binary_sensor")
    sys.modules.pop("abb_welcome.binary_sensor")
    sensor = binary.ABBWelcomeRingingSensor("synthetic", {})
    sensor.async_write_ha_state = mock.Mock()
    sensor.hass = None
    sensor.trigger_ring({"station_id": _STATION, "call_id": "unattached"})
    sensor.end_ring("unattached", "cancelled")
    sensor.async_write_ha_state.assert_not_called()
    assert not sensor._attr_is_on
    sensor.hass = object()
    payload = {"station_id": _STATION, "call_id": "first"}
    sensor.trigger_ring(payload)
    assert sensor._attr_is_on
    assert sensor.extra_state_attributes["ring_status"] == "ringing"
    assert "ring_status" not in payload
    timers.pop(5.0)(None)
    assert not sensor._attr_is_on
    assert sensor.extra_state_attributes["ring_status"] == "ringing"
    sensor.end_ring("first", "cancelled")
    assert sensor.extra_state_attributes["ring_status"] == "cancelled"
    sensor.trigger_ring({"station_id": _OTHER_STATION, "call_id": "second"})
    sensor.end_ring("first", "expired")
    assert sensor.extra_state_attributes["ring_status"] == "ringing"
    sensor.end_ring("second", "answered")
    assert sensor.extra_state_attributes["ring_status"] == "answered"
    assert sensor._attr_is_on
