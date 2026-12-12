/* Panel and Compact skin contract through the custom element and its real event handlers. */

import { test } from "node:test";
import assert from "node:assert/strict";

import { TestElement, TestHTMLElement } from "./_card_dom.mjs";

const config = {
  camera: "camera.front",
  unlock_button: "button.front",
  ring_sensor: "binary_sensor.front_ring",
};
const hidden = (element) => !element || element.hidden || element.classList.contains("hidden");
const click = (element) => {
  assert.ok(element && !element.disabled && !hidden(element), "control can be clicked");
  element.dispatchEvent(new Event("click"));
};
const tick = () => new Promise(setImmediate);

function installBrowser(t) {
  const timers = new Set();
  const attachedTracks = [];
  const peers = [];
  const fakeWindow = Object.assign(new EventTarget(), {
    isSecureContext: true,
    setTimeout: (callback) => { timers.add(callback); return callback; },
    clearTimeout: (callback) => timers.delete(callback),
  });
  const fakeDocument = Object.assign(new EventTarget(), {
    visibilityState: "visible",
    createElement: (tag) => new TestElement(tag),
  });
  const globals = {
    HTMLElement: TestHTMLElement,
    window: fakeWindow,
    document: fakeDocument,
    navigator: { mediaDevices: {
      async getUserMedia() {
        const track = { readyState: "live", stop() { this.readyState = "ended"; } };
        return { getAudioTracks: () => [track], getTracks: () => [track] };
      },
    } },
    customElements: { get: () => undefined, define() {} },
    MediaStream: class {
      tracks = [];
      addTrack(track) { this.tracks.push(track); }
      getTracks() { return this.tracks; }
    },
    RTCPeerConnection: class {
      signalingState = "have-local-offer";
      constructor() { peers.push(this); }
      addTransceiver(kind, { direction }) {
        if (kind === "audio") {
          return {
            currentDirection: direction,
            sender: { async replaceTrack(track) { attachedTracks.push(track); } },
          };
        }
      }
      async createOffer() { return { type: "offer", sdp: "test-offer" }; }
      async setLocalDescription() {}
      async setRemoteDescription() {}
      close() { this.signalingState = "closed"; }
    },
  };
  for (const [name, value] of Object.entries(globals)) {
    const previous = Object.getOwnPropertyDescriptor(globalThis, name);
    Object.defineProperty(globalThis, name, { value, configurable: true, writable: true });
    t.after(() => previous ? Object.defineProperty(globalThis, name, previous) : delete globalThis[name]);
  }
  return { attachedTracks, peers };
}

test("Fullscreen moves the matching ring status from the skin header into the media overlay", async (t) => {
  installBrowser(t);
  const { AbbWelcomeIntercomCard: Card } = await import(
    "../../custom_components/abb_welcome/frontend/abb-welcome-intercom-card.js?panel-dom"
  );
  for (const skin of ["standard", "panel", "compact"]) {
    await t.test(skin, () => {
      const card = new Card();
      card.setConfig({ ...config, skin });
      card.connectedCallback();
      try {
        const root = card.shadowRoot;
        const get = (selector) => root.querySelector(selector);
        const media = get(".media");
        const header = get(".header .panel-state");
        const badge = get(".ring-badge");
        const overlay = get(".overlay-top");
        const setFullscreen = (active) => {
          root.fullscreenElement = active ? media : null;
          media.dispatchEvent(new Event("fullscreenchange"));
        };
        const setRing = (state, stationId = "station") => {
          card.hass = {
            language: "en",
            states: {
              [config.camera]: { state: "idle", attributes: { station_id: "station" } },
              [config.ring_sensor]: {
                state,
                attributes: { station_id: stationId, station_name: "Portone" },
              },
            },
          };
        };
        const standard = skin === "standard";
        const assertRinging = (fullscreen) => {
          const overlayRinging = standard || fullscreen;
          assert.equal(hidden(badge), !overlayRinging, "ring badge visibility");
          assert.equal(hidden(header), overlayRinging, "one visible ring announcement");
          assert.equal(overlay.classList.contains("empty"), !overlayRinging);
          assert.match((overlayRinging ? badge : header).textContent, /ringing.*Portone/i);
        };

        setRing("on");
        assertRinging(false);
        setFullscreen(true);
        assertRinging(true);
        setFullscreen(false);
        assertRinging(false);

        setFullscreen(true);
        for (const [state, stationId] of [["off", "station"], ["on", "other"]]) {
          setRing(state, stationId);
          assert.ok(hidden(badge));
          assert.ok(hidden(header));
          assert.ok(overlay.classList.contains("empty"));
        }
      } finally {
        card.disconnectedCallback();
      }
    });
  }
});

test("Panel and Compact adapt PTT instructions and skin-only updates preserve live and unlock confirmation", async (t) => {
  const { attachedTracks, peers } = installBrowser(t);
  const { AbbWelcomeIntercomCard: Card } = await import(
    "../../custom_components/abb_welcome/frontend/abb-welcome-intercom-card.js?panel-dom"
  );

  const modes = [["toggle", /tocca per spegnere/i], ["hold", /rilascia per spegnere/i]];
  const cases = ["panel", "compact"].flatMap(skin => modes.map(mode => [skin, ...mode]));
  for (const [skin, mode, instruction] of cases) {
    await t.test(`${skin} / ${mode}`, async () => {
      const subscriptions = [];
      const released = [];
      const presses = [];
      const card = new Card();
      const standard = { ...config, talk_mode: mode };
      card.setConfig(standard);
      card.hass = {
        language: "it",
        connected: true,
        connection: {
          connected: true,
          subscribeMessage(callback, message) {
            subscriptions.push({ callback, message });
            return () => released.push(message.type);
          },
        },
        states: {
          "camera.front": {
            state: "idle",
            attributes: { config_entry_id: "entry", station_id: "station", talkback_ready: true },
          },
          "button.front": { state: "unknown", attributes: {} },
        },
        callWS: async ({ type }) => type === "camera/capabilities"
          ? { two_way_audio: true }
          : { configuration: {} },
        async callService(domain, service, data) { presses.push({ domain, service, data }); },
      };
      card.connectedCallback();
      try {
        const root = card.shadowRoot;
        const get = (selector) => root.querySelector(selector);
        const assertSkin = (selected) => {
          for (const variant of ["panel", "compact"]) {
            assert.equal(get("ha-card").classList.contains(`${variant}-card`), selected === variant);
          }
        };
        for (const value of [undefined, "standard", null, ""]) {
          card.setConfig(value === undefined ? standard : { ...standard, skin: value });
          assertSkin("standard");
          assert.ok(hidden(get(".panel-state")));
        }
        const skinned = { ...standard, skin };
        card.setConfig(skinned);
        assertSkin(skin);
        assert.ok(!hidden(get(".header .panel-state")));
        assert.ok(get(".header .panel-state ha-icon"));
        assert.equal(get(".panel-state-label").textContent, "A riposo");
        assert.equal(get(".panel-live-icon").icon, "mdi:video");
        assert.equal(get(".panel-door-icon").icon, "mdi:door-open");
        assert.equal(get(".panel-mic-icon").icon, "mdi:microphone-off");

        const hass = card.hass;
        const ringing = { state: "on", attributes: { station_id: "station", station_name: "Portone" } };
        card.hass = { ...hass, states: { ...hass.states, [config.ring_sensor]: ringing } };
        assert.match(get(".panel-state").textContent, /sta suonando/i);
        assert.ok(hidden(get(".ring-badge")));
        assert.equal(get("video"), null);
        assert.deepEqual(subscriptions, []);
        assert.deepEqual(presses, []);
        card.hass = { ...card.hass, language: "en" };
        assert.match(get(".panel-state").textContent, /ringing/i);
        card.setConfig(standard);
        assert.ok(!hidden(get(".ring-badge")));
        assert.match(get(".ring-badge").textContent, /ringing.*Portone/i);
        card.hass = hass;
        card.setConfig(skinned);

        click(get(".live-btn"));
        await tick();
        assert.deepEqual(subscriptions.map(({ message }) => message.type), [
          "abb_welcome/live", "camera/webrtc/offer",
        ]);
        subscriptions[1].callback({ type: "answer", answer: "test-answer" });
        await tick();
        const peer = peers.at(-1);
        const video = get("video");
        assert.ok(video);
        assert.equal(get(".panel-state-label").textContent, "Attesa video");
        assert.equal(get(".panel-live-icon").icon, "mdi:stop");

        const ptt = get(".ptt-btn");
        assert.equal(ptt.disabled, false);
        if (mode === "hold") ptt.dispatchEvent(new Event("pointerdown"));
        else click(ptt);
        await tick();
        const track = attachedTracks.at(-1);
        assert.equal(track?.readyState, "live");
        assert.match(ptt.textContent, /microfono acceso/i);
        assert.match(ptt.textContent, instruction);
        assert.equal(get(".panel-mic-icon").icon, "mdi:microphone");
        assert.equal(get(".panel-state-label").textContent, "Attesa video", "mic is not evidence of video");
        // A decoded frame through the existing monitor, followed by an interruption.
        Object.assign(video, { readyState: 2, videoWidth: 320, videoHeight: 180, currentTime: 0.1, paused: false });
        video.dispatchEvent(new Event("timeupdate"));
        assert.equal(get(".panel-state-label").textContent, "In diretta");
        video.dispatchEvent(new Event("waiting"));
        assert.equal(get(".panel-state-label").textContent, "Video interrotto");

        // A skin-only update cannot hang up, detach the microphone or replace the video.
        const otherSkin = skin === "panel" ? "compact" : "panel";
        for (const next of [{ ...standard, skin: otherSkin }, standard]) {
          card.setConfig(next);
          assertSkin(next.skin ?? "standard");
          assert.equal(hidden(get(".panel-state")), !next.skin);
          if (next.skin) {
            assert.equal(get(".panel-state-label").textContent, "Video interrotto");
            assert.equal(get(".panel-mic-icon").icon, "mdi:microphone");
          }
          assert.equal(get("video"), video);
          assert.equal(track.readyState, "live");
          assert.equal(attachedTracks.at(-1), track);
          assert.deepEqual(released, []);
          assert.equal(subscriptions.length, 2);
          assert.notEqual(peer.signalingState, "closed");
        }

        if (mode === "hold") ptt.dispatchEvent(new Event("pointerup"));
        else click(ptt);
        await tick();
        assert.equal(track.readyState, "ended");
        assert.equal(attachedTracks.at(-1), null);

        click(get(".unlock-btn"));
        const focused = root.activeElement;
        assert.equal(focused, get(".confirm-no"));
        assert.deepEqual(presses, []);
        card.setConfig(skinned);
        assertSkin(skin);
        assert.equal(root.activeElement, focused);
        assert.ok(!hidden(get(".confirm-wrap")));
        assert.equal(get("video"), video);
        assert.deepEqual(presses, []);
        click(get(".confirm-yes"));
        await tick();
        assert.deepEqual(presses, [{ domain: "button", service: "press", data: { entity_id: "button.front" } }]);

        click(get(".live-btn"));
        await tick();
        assert.equal(get("video"), null);
        assert.deepEqual(released.sort(), ["abb_welcome/live", "camera/webrtc/offer"]);
      } finally {
        card.disconnectedCallback();
      }
    });
  }
});
