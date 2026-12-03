"""The Live still switch keeps its setting in the entry options."""

from __future__ import annotations

import sys
import types
import unittest

from test_talk_audio_file import _ensure_stub_dependencies, _load_submodule


def _load_switch():
    _ensure_stub_dependencies()
    for name, attrs in (
        ("homeassistant.components.switch", {"SwitchEntity": object}),
        ("homeassistant.config_entries", {"ConfigEntry": object}),
        ("homeassistant.helpers.entity_platform", {"AddEntitiesCallback": object}),
    ):
        module = sys.modules.setdefault(name, types.ModuleType(name))
        for attr, value in attrs.items():
            if not hasattr(module, attr):
                setattr(module, attr, value)
    return _load_submodule("switch")


class TestLiveStillSwitch(unittest.IsolatedAsyncioTestCase):
    async def test_turning_on_stores_the_setting_once(self) -> None:
        switch_mod = _load_switch()
        state_mod = _load_submodule("streaming_state")
        updates = []
        entry = types.SimpleNamespace(
            entry_id="entry-1", data={"gateway_uuid": "gw"}, options={"other": 1}
        )

        def update_entry(target, *, options):
            updates.append(options)
            target.options = options

        hass = types.SimpleNamespace(
            data={},
            config_entries=types.SimpleNamespace(async_update_entry=update_entry),
        )
        switch = switch_mod.ABBLiveStillSwitch.__new__(switch_mod.ABBLiveStillSwitch)
        switch.hass = hass
        switch._entry = entry
        switch.async_write_ha_state = lambda: None

        self.assertFalse(switch.is_on)
        await switch.async_turn_on()
        await switch.async_turn_on()

        self.assertTrue(state_mod.is_ring_live_still_enabled(hass, "entry-1"))
        self.assertEqual(updates, [{"other": 1, "ring_live_still": True}])


if __name__ == "__main__":
    unittest.main()
