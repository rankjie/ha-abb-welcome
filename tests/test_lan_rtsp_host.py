"""LAN RTSP host auto-detection should ignore HA's external_url."""

from __future__ import annotations

import ast
import pathlib
import types
import unittest
from urllib.parse import urlparse

from test_talk_audio_file import _load_submodule

_INIT_PATH = (
    pathlib.Path(__file__).resolve().parent.parent
    / "custom_components"
    / "abb_welcome"
    / "__init__.py"
)


def _load_configured_hass_lan_host():
    tree = ast.parse(_INIT_PATH.read_text(encoding="utf-8"), filename=str(_INIT_PATH))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "_configured_hass_lan_host":
            mod = ast.Module(body=[node], type_ignores=[])
            ast.fix_missing_locations(mod)
            ns: dict[str, object] = {"urlparse": urlparse, "HomeAssistant": object}
            exec(compile(mod, str(_INIT_PATH), "exec"), ns)
            return ns["_configured_hass_lan_host"]
    raise AssertionError("_configured_hass_lan_host not found in __init__.py")


class TestLanRtspHostDetection(unittest.TestCase):
    def test_configured_lan_host_ignores_external_url(self):
        fn = _load_configured_hass_lan_host()
        hass = types.SimpleNamespace(
            config=types.SimpleNamespace(
                internal_url=None,
                external_url="https://ha.example.com",
                api=types.SimpleNamespace(host="0.0.0.0"),
            )
        )
        self.assertEqual(fn(hass), "")

    def test_configured_lan_host_uses_internal_url(self):
        fn = _load_configured_hass_lan_host()
        hass = types.SimpleNamespace(
            config=types.SimpleNamespace(
                internal_url="http://192.168.1.29:8123",
                external_url="https://ha.example.com",
                api=types.SimpleNamespace(host="0.0.0.0"),
            )
        )
        self.assertEqual(fn(hass), "192.168.1.29")

    def test_configured_lan_host_falls_back_to_api_host(self):
        fn = _load_configured_hass_lan_host()
        hass = types.SimpleNamespace(
            config=types.SimpleNamespace(
                internal_url=None,
                external_url="https://ha.example.com",
                api=types.SimpleNamespace(host="192.168.1.29"),
            )
        )
        self.assertEqual(fn(hass), "192.168.1.29")

    def test_camera_ha_lan_host_ignores_external_url(self):
        camera_mod = _load_submodule("camera")
        cam = object.__new__(camera_mod.ABBWelcomeCamera)
        cam.hass = types.SimpleNamespace(
            config=types.SimpleNamespace(
                internal_url=None,
                external_url="https://ha.example.com",
                api=types.SimpleNamespace(host="0.0.0.0"),
            )
        )
        self.assertEqual(cam._ha_lan_host(), "<home-assistant-lan-ip>")
