/* Home Assistant custom-card public API contract. */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  AbbWelcomeIntercomCard,
  CARD_TAG,
  entitySuggestion,
} from "../../custom_components/abb_welcome/frontend/abb-welcome-intercom-card.js";

test("grid options omit rows when height is automatic", () => {
  const card = new AbbWelcomeIntercomCard();
  assert.deepEqual(card.getGridOptions(), { columns: 12, min_columns: 6 });
});

test("built-in editor exposes the supported configuration fields", () => {
  const form = AbbWelcomeIntercomCard.getConfigForm();
  assert.deepEqual(form.schema.map(({ name }) => name), [
    "camera",
    "name",
    "skin",
    "unlock_button",
    "ring_sensor",
    "station_id",
    "talk_mode",
    "start_with_sound",
  ]);
  assert.deepEqual(form.schema.at(-2).selector.select.options, ["toggle", "hold"]);
  assert.throws(() => form.assertConfig({ camera: "camera.door", start_with_sound: "yes" }));
  assert.throws(() => form.assertConfig({ camera: "camera.door", talk_mode: "push" }));
  assert.equal(form.schema[0].required, true);
  assert.deepEqual(form.schema[0].selector, {
    entity: { domain: "camera", integration: "abb_welcome" },
  });
  assert.doesNotThrow(() => form.assertConfig({
    type: `custom:${CARD_TAG}`,
    camera: "camera.abb_welcome_front_station",
    entity: null,
    name: null,
    unlock_button: "button.abb_welcome_front_station",
    ring_sensor: "binary_sensor.abb_welcome_intercom_ringing",
    station_id: null,
  }));
});

test("entity suggestion follows the required { config } shape", () => {
  const hass = {
    states: {
      "camera.door": { attributes: { station_id: "door" } },
      "button.unlock": { attributes: { station_id: "door" } },
    },
    entities: {
      "camera.door": { device_id: "dev", platform: "abb_welcome" },
      "button.unlock": { device_id: "dev", platform: "abb_welcome" },
      "binary_sensor.ring": { device_id: "dev", platform: "abb_welcome" },
    },
  };
  assert.deepEqual(entitySuggestion(hass, "camera.door"), {
    config: {
      type: `custom:${CARD_TAG}`,
      camera: "camera.door",
      unlock_button: "button.unlock",
      ring_sensor: "binary_sensor.ring",
    },
  });
  assert.equal(entitySuggestion(hass, "light.nope"), null);
});

test("skin is optional, validated and offered by the built-in editor in IT and EN", (t) => {
  const Card = AbbWelcomeIntercomCard;
  const config = { camera: "camera.door" };
  const forms = ["en", "it"].map((language) => Card.getConfigForm({ language }));
  const fields = forms.map((form) => form.schema.find(({ name }) => name === "skin"));
  for (const field of fields) {
    assert.ok(field && !field.required);
    assert.equal(field.default, "standard");
    assert.deepEqual(field.selector.select.options.map((option) => option.value), ["standard", "panel", "compact"]);
  }
  const labels = fields.map((field, index) => forms[index].computeLabel(field));
  assert.ok(labels.every((label) => typeof label === "string" && label.length));
  assert.notEqual(...labels);
  const compactHelp = [
    "Compact follows the dashboard theme with edge-to-edge video and a shorter control strip.",
    "Compatta segue il tema della dashboard, con video a tutta larghezza e una fascia comandi più bassa.",
  ];
  for (const [i, field] of fields.entries()) {
    assert.deepEqual(field.selector.select.options.find(option => option.value === "panel"),
      { value: "panel", label: ["Panel", "Pannello"][i] });
    assert.deepEqual(field.selector.select.options.find(option => option.value === "compact"),
      { value: "compact", label: ["Compact", "Compatta"][i] });
    const helper = forms[i].computeHelper(field);
    assert.match(helper, [/\bPanel\b/, /\bPannello\b/][i]);
    assert.ok(helper.includes(compactHelp[i]), helper);
  }
  assert.equal(Card.getStubConfig().skin, "standard");
  // HA calls getConfigForm without an argument, after setting the document language.
  const previous = Object.getOwnPropertyDescriptor(globalThis, "document");
  Object.defineProperty(globalThis, "document", { configurable: true, value: { documentElement: { lang: "it-IT" } } });
  t.after(() => previous ? Object.defineProperty(globalThis, "document", previous) : delete globalThis.document);
  const builtIn = Card.getConfigForm();
  const appearance = builtIn.schema.find(field => field.name === "skin");
  assert.equal(builtIn.computeLabel(appearance), "Aspetto");
  assert.equal(appearance.selector.select.options.find(option => option.value === "panel").label, "Pannello");
  assert.equal(appearance.selector.select.options.find(option => option.value === "compact").label, "Compatta");
  assert.ok(builtIn.computeHelper(appearance).includes(compactHelp[1]));

  const card = new Card();
  for (const skin of [undefined, null, "", "standard", "panel", "compact"]) {
    const candidate = skin === undefined ? config : { ...config, skin };
    assert.doesNotThrow(() => forms[0].assertConfig(candidate));
    assert.doesNotThrow(() => card.setConfig(candidate));
  }
  for (const skin of ["Panel", "Pannello", "Compact", "Compatta", "wrong", true]) {
    const candidate = { ...config, skin };
    assert.throws(() => forms[0].assertConfig(candidate), /skin/i);
    assert.throws(() => card.setConfig(candidate), /skin/i);
  }
});
