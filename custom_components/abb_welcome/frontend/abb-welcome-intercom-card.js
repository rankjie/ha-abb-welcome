/*
 * abb-welcome-intercom-card.js — ABB Welcome intercom Lovelace card.
 *
 * A dashboard card for ABB Welcome / Busch-Jaeger door stations: camera live
 * view (video + street audio), press-and-hold native WebRTC talkback, and door
 * unlock through the integration's existing button entity with an explicit
 * two-step confirmation.
 *
 * Safety invariants (mirrored by tests under tests/frontend/):
 * - The idle card performs zero service calls and never mounts a player;
 *   opening the stream is always a direct user gesture ("Live").
 * - Microphone capture only ever starts inside a press gesture. The UI shows
 *   local sender attachment, not remote receipt or audibility.
 * - Unlock always requires the inline confirmation step and is never retried
 *   automatically: an uncertain in-dialog outcome may already have operated
 *   the lock.
 * - Release/cancel/focus loss stop capture immediately. Native release
 *   detaches the microphone without stopping Live. Closing the card stops both.
 *
 * Module layout: the pure logic below is exported and imported directly by
 * `node --test` (no DOM at module scope); the custom element at the bottom is
 * defined only in a browser context.
 */

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

export const CARD_TAG = "abb-welcome-intercom-card";

export const CARD_VERSION = (() => {
  try {
    return new URL(import.meta.url).searchParams.get("v") || "dev";
  } catch (_err) {
    return "dev";
  }
})();

export const UNLOCK_CONFIRM_TIMEOUT_MS = 30000;
export const LIVE_START_TIMEOUT_MS = 15000;
export const LIVE_STALL_TIMEOUT_MS = 10000;
const HISTORY_CACHE_MS = 5 * 60 * 1000;
const MAX_HISTORY_PHOTOS_PER_CALL = 30;
const HISTORY_PHOTO_CONCURRENCY = 3;

// ---------------------------------------------------------------------------
// Strings (en built-in default, it selected via hass.language)
// ---------------------------------------------------------------------------

export const STRINGS = {
  en: {
    name_default: "Intercom",
    live: "Live",
    stop: "Stop",
    panel_start: "Start video", panel_stop: "Stop video", panel_placeholder: "Start video",
    panel_idle: "Idle", panel_playing: "Live", panel_waiting: "Waiting for video",
    panel_buffering: "Interrupted", panel_paused: "Paused", panel_blocked: "Playback blocked",
    panel_mic: "Microphone on", panel_tap_off: "Tap to turn off", panel_release_off: "Release to turn off",
    live_starting: "Connecting…",
    video_waiting: "Waiting for video…",
    video_playing: "Video live",
    video_buffering: "Video interrupted — waiting for frames…",
    video_paused: "Video paused",
    video_blocked: "Playback blocked — press Play video",
    video_timeout: "No video received — press Live to retry",
    video_ended: "Video ended — press Live to reconnect",
    video_stalled: "Video interrupted — press Live to reconnect",
    video_error: "Video unavailable — press Live to retry",
    live_ended: "Live view ended — press Live to reconnect",
    play_video: "Play video",
    audio_blocked: "Listening blocked — press Listen to retry",
    audio_waiting: "Waiting for an incoming audio track",
    audio_missing: "No incoming audio track",
    idle_placeholder: "Start live video",
    live_unavailable:
      "Cannot start live view — check the camera and connection, then retry.",
    ptt: "Hold to talk",
    toggle_talk: "Talk",
    tap_to_stop: "Tap to stop",
    release_to_stop: "Release to stop",
    requesting_mic: "Allow mic access…",
    connecting: "Connecting…",
    native_talk_unavailable: "No mic channel on this stream",
    mic_error: "Mic failed to start",
    mic_denied: "Mic blocked — allow it in browser settings",
    https_required: "Mic needs HTTPS",
    https_details: "To talk, open Home Assistant via HTTPS (for example Nabu Casa). Video and listening can still work on HTTP.",
    no_media_devices: "No mic access in this browser",
    unlock: "Unlock",
    unlock_confirm: "Open {target}?",
    confirm: "Open",
    cancel: "Cancel",
    unlocking: "Unlocking…",
    unlocked: "Unlock requested",
    ringing: "Ringing",
    history: "Call history",
    history_refresh: "Refresh history",
    history_loading: "Loading from ABB…",
    history_updating: "Updating from ABB…",
    history_cached: "Showing last loaded calls — ABB could not be reached",
    history_photos_incomplete: "Some photos could not be checked — refresh history to retry",
    history_empty: "ABB returned no calls",
    history_unavailable: "Could not load ABB history — try refreshing",
    history_forbidden: "You do not have permission to view this history",
    history_no_date: "Time unavailable",
    history_ring: "Ring — outcome unknown",
    history_answered: "Answered",
    history_missed: "Missed",
    history_ended: "Ended — answer not confirmed",
    history_photos: "Screenshots",
    history_photo_alt: "Call photo",
    history_photo_loading: "Loading photo…",
    history_photo_error: "Photo unavailable",
    audio_mute: "Mute",
    audio_listen: "Listen",
    fullscreen: "Full screen",
    exit_fullscreen: "Exit full screen",
    disconnected: "Home Assistant is disconnected",
    err_service: "Service call failed",
    err_pickup_disabled: "Pickup is disabled — check the Allow pickup switch",
    err_disarmed: "Streaming is disarmed — press Live to arm it",
    err_missing_scope:
      "Cannot start live view safely — the camera has no config-entry or station identifier",
    err_unlock_target: "The selected unlock button is no longer available",
    error: "Error",
  },
  it: {
    name_default: "Citofono",
    live: "Live",
    stop: "Stop",
    panel_start: "Avvia video", panel_stop: "Termina video", panel_placeholder: "Avvia il video",
    panel_idle: "A riposo", panel_playing: "In diretta", panel_waiting: "Attesa video",
    panel_buffering: "Video interrotto", panel_paused: "In pausa", panel_blocked: "Video bloccato",
    panel_mic: "Microfono acceso", panel_tap_off: "Tocca per spegnere", panel_release_off: "Rilascia per spegnere",
    live_starting: "Connessione…",
    video_waiting: "In attesa del video…",
    video_playing: "Video in diretta",
    video_buffering: "Video interrotto — in attesa di immagini…",
    video_paused: "Video in pausa",
    video_blocked: "Riproduzione bloccata — premi Riproduci video",
    video_timeout: "Video non ricevuto — premi Live per riprovare",
    video_ended: "Video terminato — premi Live per riconnettere",
    video_stalled: "Video interrotto — premi Live per riconnettere",
    video_error: "Video non disponibile — premi Live per riprovare",
    live_ended: "Diretta terminata — premi Live per riconnettere",
    play_video: "Riproduci video",
    audio_blocked: "Ascolto bloccato — premi Ascolta per riprovare",
    audio_waiting: "In attesa della traccia audio in ingresso",
    audio_missing: "Nessuna traccia audio in ingresso",
    idle_placeholder: "Avvia la diretta",
    live_unavailable:
      "Impossibile avviare il video — controlla camera e connessione, poi riprova.",
    ptt: "Tieni premuto per parlare",
    toggle_talk: "Parla",
    tap_to_stop: "Tocca per chiudere",
    release_to_stop: "Rilascia per chiudere",
    requesting_mic: "Consenti l'accesso al mic…",
    connecting: "Connessione…",
    native_talk_unavailable: "Nessun canale mic in questa diretta",
    mic_error: "Avvio del mic non riuscito",
    mic_denied: "Mic bloccato — consentilo nelle impostazioni del browser",
    https_required: "Il mic richiede HTTPS",
    https_details: "Per parlare apri Home Assistant via HTTPS, ad esempio con Nabu Casa. Video e ascolto possono funzionare anche su HTTP.",
    no_media_devices: "Nessun accesso al mic in questo browser",
    unlock: "Apri porta",
    unlock_confirm: "Aprire {target}?",
    confirm: "Apri",
    cancel: "Annulla",
    unlocking: "Apertura…",
    unlocked: "Apertura inviata",
    ringing: "Sta suonando",
    history: "Storico chiamate",
    history_refresh: "Aggiorna storico",
    history_loading: "Caricamento da ABB…",
    history_updating: "Aggiornamento da ABB…",
    history_cached: "Mostro le ultime chiamate caricate — aggiornamento ABB non riuscito",
    history_photos_incomplete: "Non ho potuto verificare tutte le foto — aggiorna lo storico per riprovare",
    history_empty: "ABB non ha restituito chiamate",
    history_unavailable: "Impossibile caricare lo storico ABB — prova ad aggiornare",
    history_forbidden: "Non hai il permesso per vedere questo storico",
    history_no_date: "Orario non disponibile",
    history_ring: "Squillo — esito non disponibile",
    history_answered: "Risposta",
    history_missed: "Persa",
    history_ended: "Terminata — risposta non confermata",
    history_photos: "Screenshot",
    history_photo_alt: "Foto della chiamata",
    history_photo_loading: "Caricamento foto…",
    history_photo_error: "Foto non disponibile",
    audio_mute: "Silenzia",
    audio_listen: "Ascolta",
    fullscreen: "Schermo intero",
    exit_fullscreen: "Esci da schermo intero",
    disconnected: "Home Assistant è disconnesso",
    err_service: "Chiamata al servizio fallita",
    err_pickup_disabled: "Risposta disabilitata — controlla lo switch Allow pickup",
    err_disarmed: "Streaming disarmato — premi Live per armarlo",
    err_missing_scope:
      "Impossibile avviare il live in sicurezza — la camera non espone config entry o stazione",
    err_unlock_target: "Il pulsante di apertura selezionato non è più disponibile",
    error: "Errore",
  },
};

export function pickLanguage(lang) {
  return typeof lang === "string" && lang.toLowerCase().startsWith("it")
    ? "it"
    : "en";
}

const FORM_STRINGS = {
  en: {
    panelOption: "Panel",
    compactOption: "Compact",
    labels: { camera: "ABB camera", name: "Display name", skin: "Appearance", unlock_button: "Unlock button (override)", ring_sensor: "Ring sensor (override)", station_id: "Station ID (advanced override)", talk_mode: "Talk button", start_with_sound: "Sound on when Live starts" },
    helpers: {
      camera: "Choose the ABB Welcome camera for this entrance.",
      name: "Optional short title, for example Entrance. Empty uses the camera name.",
      skin: "Standard (default) follows the dashboard theme. Panel has dark keys and amber icons. Compact follows the dashboard theme with edge-to-edge video and a shorter control strip.",
      unlock_button: "Leave empty for safe automatic discovery. An override may control another button: check the target shown before confirming.",
      ring_sensor: "Leave empty to discover the ABB ring sensor. Override only when automatic discovery cannot identify it.",
      station_id: "Normally leave empty: read from the camera. Only enter the exact ABB station ID if its metadata is missing; this is not an entity ID.",
      talk_mode: "Toggle: tap once to talk, tap again to stop. Hold: talk only while the button is held.",
      start_with_sound: "On by default. Off starts Live muted; Listen turns the sound on.",
    },
  },
  it: {
    panelOption: "Pannello",
    compactOption: "Compatta",
    labels: { camera: "Camera ABB", name: "Nome visualizzato", skin: "Aspetto", unlock_button: "Pulsante apertura (override)", ring_sensor: "Sensore squillo (override)", station_id: "ID stazione (override avanzato)", talk_mode: "Pulsante Parla", start_with_sound: "Audio attivo all'avvio del Live" },
    helpers: {
      camera: "Seleziona la camera ABB Welcome di questo ingresso.",
      name: "Titolo breve facoltativo, ad esempio Ingresso. Se vuoto usa il nome della camera.",
      skin: "Standard (predefinita) segue il tema della dashboard. Pannello ha tasti scuri e icone ambra. Compatta segue il tema della dashboard, con video a tutta larghezza e una fascia comandi più bassa.",
      unlock_button: "Lascia vuoto per il rilevamento automatico sicuro. Un override può comandare un altro pulsante: verifica il destinatario prima di confermare.",
      ring_sensor: "Lascia vuoto per rilevare il sensore squillo ABB. Impostalo solo se il rilevamento automatico non riesce a identificarlo.",
      station_id: "Normalmente lascia vuoto: viene letto dalla camera. Inserisci l'ID ABB esatto solo se manca nei metadati; non è un ID entità.",
      talk_mode: "Attiva/disattiva: tocca una volta per parlare, di nuovo per smettere. Tieni premuto: parla solo mentre tieni premuto.",
      start_with_sound: "Attivo per impostazione predefinita. Se disattivato il Live parte senza audio; Ascolta lo attiva.",
    },
  },
};

// Toggle suits a mouse; hold keeps the microphone on only while pressed.
const TALK_MODES = ["toggle", "hold"];
const SKINS = ["standard", "panel", "compact"];

function validateCardConfig(config) {
  if (!config || typeof config.camera !== "string" || !/^camera\.[^\s.]+$/.test(config.camera)) {
    throw new Error('abb-welcome-intercom-card: "camera" must be a camera entity id');
  }
  for (const [key, domain] of [["unlock_button", "button"], ["ring_sensor", "binary_sensor"]]) {
    // The Lovelace visual editor persists an empty optional selector as null.
    if (config[key] != null && config[key] !== "" &&
        (typeof config[key] !== "string" || !new RegExp(`^${domain}\\.[^\\s.]+$`).test(config[key]))) {
      throw new Error(`abb-welcome-intercom-card: "${key}" must be a ${domain} entity id`);
    }
  }
  for (const key of ["name", "station_id"]) {
    if (config[key] != null && typeof config[key] !== "string") {
      throw new Error(`abb-welcome-intercom-card: "${key}" must be a string`);
    }
  }
  if (config.native_talkback != null && typeof config.native_talkback !== "boolean") {
    throw new Error('abb-welcome-intercom-card: "native_talkback" must be a boolean');
  }
  if (config.start_with_sound != null && typeof config.start_with_sound !== "boolean") {
    throw new Error('abb-welcome-intercom-card: "start_with_sound" must be a boolean');
  }
  if (config.talk_mode != null && !TALK_MODES.includes(config.talk_mode)) {
    throw new Error('abb-welcome-intercom-card: "talk_mode" must be "toggle" or "hold"');
  }
  if (config.skin != null && config.skin !== "" && !SKINS.includes(config.skin)) {
    throw new Error('abb-welcome-intercom-card: "skin" must be "standard", "panel" or "compact"');
  }
}

// ---------------------------------------------------------------------------
// Environment / errors / registry helpers
// ---------------------------------------------------------------------------

export function capabilityCheck(env) {
  if (!env || !env.isSecureContext) {
    return { ok: false, reason: "insecure-context" };
  }
  if (
    !env.mediaDevices ||
    typeof env.mediaDevices.getUserMedia !== "function"
  ) {
    return { ok: false, reason: "no-media-devices" };
  }
  return { ok: true, reason: null };
}

export function supportMessage(reason, strings) {
  if (reason === "insecure-context") {
    return strings.https_required;
  }
  if (reason === "no-media-devices") return strings.no_media_devices;
  return "";
}

export function mapServiceError(err, strings) {
  const message = String(
    (err && (err.message || err.error || err.code)) || err || ""
  );
  if (message.includes("pickup is disabled")) return strings.err_pickup_disabled;
  if (
    message.includes("streaming is disarmed") ||
    message.includes("abb_streaming_disarmed")
  ) {
    return strings.err_disarmed;
  }
  return message ? `${strings.err_service}: ${message}` : strings.err_service;
}

export function discoverSiblings(hassLike, cameraEntityId) {
  const registry = hassLike && hassLike.entities;
  const camera = registry && registry[cameraEntityId];
  if (
    !camera ||
    !camera.device_id ||
    camera.platform !== "abb_welcome"
  ) {
    return {};
  }
  const unlockCandidates = [];
  const ringCandidates = [];
  for (const [entityId, entry] of Object.entries(registry)) {
    if (!entry || entry.device_id !== camera.device_id) continue;
    if (entry.platform !== "abb_welcome") continue;
    const domain = entityId.split(".")[0];
    const diagnostic =
      entry.entity_category === "diagnostic" ||
      entry.entity_category === "config";
    if (domain === "button" && !diagnostic) {
      unlockCandidates.push([entityId, entry]);
    }
    if (domain === "binary_sensor" && !diagnostic) {
      ringCandidates.push([entityId, entry]);
    }
  }

  // All door stations intentionally belong to the gateway device. Never use
  // candidate count as proof of correlation: on a multi-door gateway, the one
  // enabled button may still belong to another station. New entities expose
  // the raw station_id. Legacy entities fall back to the exact unique-id
  // relationship only when no candidate exposes station metadata.
  let unlockButton;
  const attributes =
    hassLike.states &&
    hassLike.states[cameraEntityId] &&
    hassLike.states[cameraEntityId].attributes;
  const rawStationId = attributes && attributes.station_id;
  const stationKey =
    typeof rawStationId === "string" || typeof rawStationId === "number"
      ? String(rawStationId).trim()
      : "";
  // A camera that names its door button, such as a Smart Access Point
  // station's, is taken at its word when that button is on its device.
  const namedUnlock = attributes && attributes.unlock_button_entity_id;
  if (
    typeof namedUnlock === "string" &&
    unlockCandidates.some(([entityId]) => entityId === namedUnlock)
  ) {
    unlockButton = namedUnlock;
  } else if (stationKey && unlockCandidates.length) {
    const attributed = unlockCandidates.flatMap(([entityId, entry]) => {
      const state = hassLike.states && hassLike.states[entityId];
      const raw = state && state.attributes && state.attributes.station_id;
      const candidateStation =
        typeof raw === "string" || typeof raw === "number"
          ? String(raw).trim()
          : "";
      return candidateStation ? [[entityId, entry, candidateStation]] : [];
    });
    if (attributed.length) {
      const exact = attributed.filter(([, , value]) => value === stationKey);
      if (exact.length === 1) unlockButton = exact[0][0];
    } else if (camera.unique_id) {
      // Camera entity unique ids use camera.py's normalized station key,
      // while door-button unique ids deliberately retain the raw station id.
      const cameraStationKey =
        stationKey
          .toLowerCase()
          .replace(/[^a-z0-9]+/g, "_")
          .replace(/^_+|_+$/g, "") || "station";
      const cameraIndex = Number(attributes && attributes.camera_index);
      const indexedSuffix =
        Number.isInteger(cameraIndex) && cameraIndex > 1
          ? `_cam${cameraIndex}`
          : "";
      const cameraUniqueId = String(camera.unique_id);
      const suffix = `_camera_${cameraStationKey}${indexedSuffix}`;
      if (cameraUniqueId.endsWith(suffix)) {
        const gatewayPrefix = cameraUniqueId.slice(0, -suffix.length);
        if (gatewayPrefix) {
          const expectedUniqueId = `${gatewayPrefix}_${stationKey}`;
          const exact = unlockCandidates.filter(
            ([, entry]) => entry.unique_id === expectedUniqueId
          );
          if (exact.length === 1) unlockButton = exact[0][0];
        }
      }
    }
  }

  // Ringing is gateway-wide today. Ambiguity must degrade to no automatic
  // choice, just like unlock, rather than wiring an unrelated sensor.
  // A camera that names its ring sensor, such as a Smart Access Point
  // station's next to its door lock sensor, is taken at its word when that
  // sensor is on its device. hass.entities carries no unique id to tell them.
  const namedRing = attributes && attributes.ring_sensor_entity_id;
  let ringSensor;
  if (
    typeof namedRing === "string" &&
    ringCandidates.some(([entityId]) => entityId === namedRing)
  ) {
    ringSensor = namedRing;
  } else if (ringCandidates.length === 1) {
    ringSensor = ringCandidates[0][0];
  }
  return { unlockButton, ringSensor };
}

export function resolveEntryId(hassLike, cameraEntityId) {
  const camera =
    hassLike && hassLike.entities && hassLike.entities[cameraEntityId];
  const state = hassLike && hassLike.states && hassLike.states[cameraEntityId];
  const candidates = [
    state && state.attributes && state.attributes.config_entry_id,
    camera && camera.config_entry_id,
  ];
  for (const value of candidates) {
    const entryId = typeof value === "string" ? value.trim() : "";
    if (entryId) return entryId;
  }
  if (!camera || !camera.device_id) return undefined;
  const device = hassLike.devices && hassLike.devices[camera.device_id];
  const entryId = device && device.primary_config_entry;
  return typeof entryId === "string" && entryId.trim()
    ? entryId.trim()
    : undefined;
}

export function resolveStationId(hassLike, cameraEntityId, config = {}) {
  const state = hassLike && hassLike.states && hassLike.states[cameraEntityId];
  const registry =
    hassLike && hassLike.entities && hassLike.entities[cameraEntityId];
  const candidates = [
    state && state.attributes && state.attributes.station_id,
    registry && registry.station_id,
    config && config.station_id,
  ];
  for (const value of candidates) {
    const stationId =
      typeof value === "string" || typeof value === "number"
        ? String(value).trim()
        : "";
    if (stationId) return stationId;
  }
  return undefined;
}

export function resolveArmScope(hassLike, cameraEntityId, config = {}) {
  const registry = hassLike && hassLike.entities;
  const cameraMetadata = registry && registry[cameraEntityId];
  if (cameraMetadata && cameraMetadata.platform !== "abb_welcome") {
    return null;
  }
  const explicitEntry =
    config && typeof config.entry_id === "string"
      ? config.entry_id.trim()
      : "";
  const inferredEntry = resolveEntryId(hassLike, cameraEntityId);
  if (explicitEntry && inferredEntry && explicitEntry !== inferredEntry) {
    return null;
  }
  const entryId = inferredEntry || explicitEntry;
  const explicitStation =
    config &&
    (typeof config.station_id === "string" ||
      typeof config.station_id === "number")
      ? String(config.station_id).trim()
      : "";
  const inferredStation = resolveStationId(hassLike, cameraEntityId);
  if (
    explicitStation &&
    inferredStation &&
    explicitStation !== inferredStation
  ) {
    return null;
  }
  const stationId = inferredStation || explicitStation;
  if (!entryId || !stationId) return null;
  return { entry_id: entryId, station_id: stationId };
}

export function ringMatchesStation(ringState, stationId) {
  const target =
    typeof stationId === "string" || typeof stationId === "number"
      ? String(stationId).trim()
      : "";
  const state = ringState?.state;
  if (!target || (state !== "on" && state !== "off")) return false;
  const attributes = ringState.attributes || {};
  // The five-second notification pulse can end before or after the ringing stops.
  const ringing = attributes.ring_status === undefined
    ? state === "on"
    : attributes.ring_status === "ringing";
  const source = String(
    attributes.station_id || attributes.caller_user || ""
  ).trim();
  return ringing && source === target;
}

export function entitySuggestion(hass, entityId) {
  if (typeof entityId !== "string" || !entityId.startsWith("camera.")) {
    return null;
  }
  const entry = hass && hass.entities && hass.entities[entityId];
  if (!entry || entry.platform !== "abb_welcome") return null;
  const config = { type: `custom:${CARD_TAG}`, camera: entityId };
  const siblings = discoverSiblings(hass, entityId);
  if (siblings.unlockButton) config.unlock_button = siblings.unlockButton;
  if (siblings.ringSensor) config.ring_sensor = siblings.ringSensor;
  return { config };
}

// ---------------------------------------------------------------------------
// Unlock confirmation state machine
// ---------------------------------------------------------------------------

export class UnlockConfirm {
  constructor(ports) {
    this._press = ports.pressButton;
    this._snapshotTarget = ports.snapshotTarget || null;
    this._validateTarget = ports.validateTarget || (() => true);
    this._invalidTargetMessage =
      ports.invalidTargetMessage || "unlock target is no longer available";
    this._setTimeout = ports.setTimeout;
    this._clearTimeout = ports.clearTimeout;
    this._onState = ports.onState || (() => {});
    this._timeoutMs = ports.timeoutMs ?? UNLOCK_CONFIRM_TIMEOUT_MS;
    this.state = "idle"; // idle | confirm | busy | error
    this.errorText = "";
    this._timer = null;
    this._generation = 0;
    this._disposed = false;
    this._target = null;
  }

  _set(state, errorText = "") {
    if (this._disposed) return;
    this.state = state;
    this.errorText = errorText;
    this._onState(state, errorText);
  }

  _clearTimer() {
    if (this._timer !== null) {
      this._clearTimeout(this._timer);
      this._timer = null;
    }
  }

  tap() {
    if (this._disposed) return;
    if (this.state === "busy" || this.state === "confirm") return;
    this._clearTimer();
    const target = this._snapshotTarget ? this._snapshotTarget() : undefined;
    if (this._snapshotTarget && !target) return false;
    this._target = target;
    const generation = ++this._generation;
    this._set("confirm");
    this._timer = this._setTimeout(() => {
      this._timer = null;
      if (
        !this._disposed &&
        this._generation === generation &&
        this.state === "confirm"
      ) {
        this._target = null;
        this._set("idle");
      }
    }, this._timeoutMs);
    return true;
  }

  cancel() {
    if (this._disposed) return;
    if (this.state !== "confirm") return;
    this._clearTimer();
    this._target = null;
    this._set("idle");
  }

  async confirm() {
    if (this._disposed || this.state !== "confirm") return false;
    this._clearTimer();
    const generation = this._generation;
    const target = this._target;
    if (!this._validateTarget(target)) {
      this._target = null;
      this._set("error", this._invalidTargetMessage);
      return false;
    }
    this._set("busy");
    try {
      await this._press(target);
      if (this._disposed || this._generation !== generation) return false;
      this._target = null;
      this._set("idle");
      return true;
    } catch (err) {
      if (this._disposed || this._generation !== generation) return false;
      this._target = null;
      // Never retry: an uncertain unlock may already have opened the door.
      this._set("error", String((err && err.message) || err));
      return false;
    }
  }

  dispose() {
    this._clearTimer();
    this._disposed = true;
    this._generation++;
    this._target = null;
  }
}

// ---------------------------------------------------------------------------
// Home Assistant WebRTC signaling (pure, dependency-injected controller)
// ---------------------------------------------------------------------------

// Playback evidence is independent of signaling success and microphone state.
// No wall-clock timer may revive a player from an earlier card generation.
export class VideoPlaybackMonitor {
  constructor(video, ports = {}) {
    this.video = video;
    this._onState = ports.onState || (() => {});
    this._onError = ports.onError || (() => {});
    this._setTimeout = ports.setTimeout || setTimeout;
    this._clearTimeout = ports.clearTimeout || clearTimeout;
    this._now = ports.now || (() => performance.now());
    this._generation = 0;
    this._timer = null;
    this._frameCallback = null;
    this._listeners = [];
    this.state = "idle";
  }

  _set(state) {
    if (state === this.state) return;
    this.state = state;
    this._onState(state);
  }

  start() {
    this.stop();
    const generation = this._generation;
    const current = () => generation === this._generation;
    this._active = true;
    this._receivedFrame = false;
    this._lastFrameAt = this._now();
    this._lastMediaTime = null;
    this._lastPresentedFrames = 0;
    this._set("waiting");
    const listen = (name, callback) => {
      const guarded = (...args) => { if (current()) callback(...args); };
      this.video.addEventListener(name, guarded);
      this._listeners.push([name, guarded]);
    };
    const frame = (mediaTime, presentedFrames) => {
      if (!current() || this.video.paused === true) return;
      // A media timestamp can repeat even when the browser presents new
      // frames. Once a frame counter is available, only its progress counts.
      if (Number.isInteger(presentedFrames) && presentedFrames > 0) {
        if (presentedFrames <= this._lastPresentedFrames) return;
        this._lastPresentedFrames = presentedFrames;
      } else {
        if (this._lastPresentedFrames > 0 || !Number.isFinite(mediaTime) ||
            mediaTime === this._lastMediaTime) return;
        this._lastMediaTime = mediaTime;
      }
      this._lastFrameAt = this._now();
      const first = !this._receivedFrame;
      this._receivedFrame = true;
      this._set("playing");
      if (first) {
        this._clearTimeout(this._timer);
        this._timer = this._setTimeout(check, LIVE_STALL_TIMEOUT_MS);
      }
    };
    const check = () => {
      if (!current()) return;
      this._timer = null;
      if (this._receivedFrame && this.video.paused === true) return;
      const limit = this._receivedFrame ? LIVE_STALL_TIMEOUT_MS : LIVE_START_TIMEOUT_MS;
      const remaining = limit - (this._now() - this._lastFrameAt);
      if (remaining <= 0) this._fail(this._receivedFrame ? "stalled" : "timeout");
      else this._timer = this._setTimeout(check, remaining);
    };
    const hasFrameCallback = typeof this.video.requestVideoFrameCallback === "function";
    if (hasFrameCallback) {
      const next = (_now, metadata) => {
        if (!current()) return;
        this._frameCallback = null;
        if (metadata.width > 0 && metadata.height > 0) {
          frame(metadata.mediaTime, metadata.presentedFrames);
        }
        if (current()) this._frameCallback = this.video.requestVideoFrameCallback(next);
      };
      this._frameCallback = this.video.requestVideoFrameCallback(next);
    }
    const fallbackFrame = () => {
      if (hasFrameCallback || this.video.readyState < 2 || this.video.videoWidth <= 0 ||
          this.video.videoHeight <= 0 || this.video.paused) return;
      // Audio may advance currentTime while video is frozen. Prefer the
      // presented-frame counter when the browser exposes playback quality.
      const quality = this.video.getVideoPlaybackQuality?.();
      if (quality) {
        const presented = quality.totalVideoFrames - quality.droppedVideoFrames;
        if (presented > 0) frame(undefined, presented);
      } else frame(this.video.currentTime);
    };
    for (const name of ["loadeddata", "playing", "timeupdate"]) listen(name, fallbackFrame);
    for (const name of ["waiting", "stalled"]) {
      listen(name, () => {
        if (this._receivedFrame && this.video.paused === true) return;
        this._set(this._receivedFrame ? "buffering" : "waiting");
      });
    }
    // Once video has played, a pause suspends the stall deadline and resuming
    // starts a new one. Startup stays bounded even while paused.
    const clearDeadline = () => {
      if (this._timer !== null) this._clearTimeout(this._timer);
      this._timer = null;
    };
    listen("pause", () => {
      if (this._receivedFrame) clearDeadline();
      this._set("paused");
    });
    listen("play", () => {
      if (!this._receivedFrame) return;
      clearDeadline();
      this._lastFrameAt = this._now();
      this._timer = this._setTimeout(check, LIVE_STALL_TIMEOUT_MS);
      if (this.state === "paused") this._set("buffering");
    });
    listen("ended", () => this._fail("ended"));
    listen("error", () => this._fail("video-error"));
    this._timer = this._setTimeout(check, LIVE_START_TIMEOUT_MS);
    fallbackFrame();
  }

  playRejected(error) {
    if (!this._active) return;
    if (error?.name === "NotAllowedError") this._set("blocked");
    else this._fail("playback-error");
  }

  _fail(reason) {
    if (!this._active) return;
    this.stop();
    this._onError(reason);
  }

  stop() {
    this._generation++;
    this._active = false;
    if (this._timer !== null) this._clearTimeout(this._timer);
    this._timer = null;
    if (this._frameCallback !== null) this.video.cancelVideoFrameCallback?.(this._frameCallback);
    this._frameCallback = null;
    for (const [name, fn] of this._listeners) this.video.removeEventListener(name, fn);
    this._listeners = [];
    this.state = "idle";
  }
}

// The capture belongs to a hold, not to the Live session. Releasing a hold
// stops the actual device synchronously, even if the sender is still busy.
export class NativeTalkbackMachine {
  constructor(ports) {
    this._session = ports.session;
    this._acquire = ports.acquire;
    this._onState = ports.onState || (() => {});
    this._ready = false;
    this._support = { ok: true };
    this._hold = null;
    this._disposed = false;
    this.state = "blocked";
    this.detail = "";
  }

  get supportReason() { return this._support.reason; }

  _set(state, detail = "") {
    if (this._disposed || (this.state === state && this.detail === detail)) return;
    this.state = state;
    this.detail = detail;
    this._onState();
  }

  _idle() {
    this._set(!this._support.ok ? "unsupported" : this._ready ? "idle" : "blocked");
  }

  setSupport(check) {
    this._support = check;
    if (!check.ok) this.notify();
    else if (!this._hold) this._idle();
  }

  setReady(ready) {
    if (this._ready === ready) return;
    this._ready = ready;
    if (!ready) this.notify();
    else if (!this._hold) this._idle();
  }

  async press() {
    if (this._disposed || this._hold || !this._ready || !this._support.ok) return;
    const session = this._session();
    if (!session?.nativeMicReady) return;
    const hold = { session, stream: null, track: null, detach: null };
    const current = () => this._hold === hold && !this._disposed && this._session() === session;
    this._hold = hold;
    this._set("requesting_mic");
    try {
      const stream = await this._acquire();
      if (!current()) {
        for (const track of stream.getTracks()) this._silence(track);
        return;
      }
      hold.stream = stream;
      const track = stream.getAudioTracks()[0];
      for (const extra of stream.getTracks()) if (extra !== track) this._silence(extra);
      if (!track || track.readyState !== "live") throw Error("Microphone track unavailable");
      hold.track = track;
      const ended = () => { if (current()) this.notify(); };
      track.addEventListener?.("ended", ended);
      hold.detach = () => track.removeEventListener?.("ended", ended);
      this._set("starting");
      if (!await session.setNativeMicTrack(track, current)) {
        if (current()) throw Error("Native microphone channel unavailable");
        return;
      }
      if (current()) this._set("talking");
    } catch (err) {
      // The permission prompt often ends the hold before the user denies it,
      // so a released hold still reports its failure. A newer hold or an
      // ended Live owns the state instead.
      if (
        this._disposed || !this._ready || this._session() !== session ||
        (this._hold !== hold && this._hold !== null)
      ) return;
      if (this._hold === hold) this._release();
      const micDenied = err?.name === "NotAllowedError" || err?.name === "SecurityError";
      this._set(micDenied ? "mic_denied" : "error", err?.message || String(err));
    }
  }

  _silence(track) {
    track.enabled = false;
    if (track.readyState !== "ended") track.stop();
  }

  _release() {
    const hold = this._hold;
    this._hold = null;
    if (!hold) return;
    hold.detach?.();
    for (const track of hold.stream?.getTracks() || []) this._silence(track);
    // Serialised by this Live's sender; a late detach from an older hold
    // cannot remove the microphone of a newer hold.
    if (hold.track) void hold.session.setNativeMicTrack(null).catch(() => {});
  }

  notify() {
    this._release();
    this._idle();
  }

  get holding() { return this._hold !== null; }

  // Ends the user's hold. A mic_denied or error state stays visible.
  release() {
    if (!this._hold) return;
    this._release();
    this._idle();
  }

  dispose() {
    this._disposed = true;
    this._release();
  }
}

export class WebRtcSession {
  constructor(ports) {
    this.entityId = ports.entityId;
    this._callWS = ports.callWS;
    this._subscribeMessage = ports.subscribeMessage;
    this._createPeerConnection = ports.createPeerConnection;
    this._createMediaStream = ports.createMediaStream;
    this._onStream = ports.onStream || (() => {});
    this._onError = ports.onError || (() => {});
    this._useNativeMic = ports.nativeTalkback === true;
    this._onNativeMicReady = ports.onNativeMicReady || (() => {});
    this._nativeMic = null;
    this._peer = null;
    this._remoteStream = null;
    this._unsubscribe = null;
    this._sessionId = "";
    this._localCandidates = [];
    this._remoteCandidates = [];
    this._remoteDescriptionSet = false;
    this._generation = 0;
    this._trackListeners = [];
  }

  async start() {
    this.stop();
    const generation = this._generation;
    try {
      const clientConfig = await this._callWS({
        type: "camera/webrtc/get_client_config",
        entity_id: this.entityId,
      });
      if (generation !== this._generation) return false;
      let nativeSupported = false;
      if (this._useNativeMic) {
        try {
          const camera = await this._callWS({ type: "camera/capabilities", entity_id: this.entityId });
          nativeSupported = camera?.two_way_audio === true;
        } catch (_err) {
          // Cores without this capability still support receive-only playback.
        }
        if (generation !== this._generation) return false;
      }

      const peer = this._createPeerConnection(clientConfig.configuration);
      this._peer = peer;
      this._remoteStream = this._createMediaStream();
      if (clientConfig.dataChannel) {
        peer.createDataChannel(clientConfig.dataChannel);
      }
      peer.onicecandidate = (event) =>
        this._handleLocalCandidate(event, generation);
      peer.oniceconnectionstatechange = () => {
        if (["failed", "closed"].includes(peer.iceConnectionState)) {
          this._fail(new Error("WebRTC ICE connection failed"), generation);
        }
      };
      peer.onconnectionstatechange = () => {
        if (["failed", "closed"].includes(peer.connectionState)) {
          this._fail(new Error("WebRTC connection ended"), generation);
        }
        // A transient disconnected state is not terminal. Playback deadlines
        // detect persistent loss without tearing down on a brief network dip.
      };
      peer.ontrack = (event) => {
        if (generation !== this._generation || !this._remoteStream) return;
        // Always retain both tracks. Home Assistant's current internal player
        // drops audio here when mounted muted, making a later unmute unable to
        // recover street audio.
        this._remoteStream.addTrack(event.track);
        const changed = () => {
          if (generation !== this._generation || !this._remoteStream) return;
          if (event.track.kind === "video" && event.track.readyState === "ended") {
            this._fail(new Error("Video track ended"), generation);
          } else this._onStream(this._remoteStream, event.track);
        };
        for (const name of ["ended", "mute", "unmute"]) {
          event.track.addEventListener?.(name, changed);
          this._trackListeners.push([event.track, name, changed]);
        }
        this._onStream(this._remoteStream, event.track);
      };

      const audio = peer.addTransceiver("audio", { direction: nativeSupported ? "sendrecv" : "recvonly" });
      if (nativeSupported && typeof audio?.sender?.replaceTrack === "function") {
        this._nativeMic = { audio, tail: Promise.resolve(), track: null };
      }
      peer.addTransceiver("video", { direction: "recvonly" });
      const offer = await peer.createOffer({
        offerToReceiveAudio: true,
        offerToReceiveVideo: true,
      });
      if (generation !== this._generation) return false;
      await peer.setLocalDescription(offer);
      if (generation !== this._generation) return false;

      const unsubscribe = this._subscribeMessage(
        (event) => {
          this._handleOfferEvent(event, generation).catch((err) =>
            this._fail(err, generation)
          );
        },
        {
          type: "camera/webrtc/offer",
          entity_id: this.entityId,
          offer: offer.sdp,
        }
      );
      this._unsubscribe = Promise.resolve(unsubscribe);
      await this._unsubscribe;
      if (generation !== this._generation) return false;
      return true;
    } catch (err) {
      this._fail(err, generation);
      return false;
    }
  }

  async _handleOfferEvent(event, generation) {
    if (generation !== this._generation || !event) return;
    if (event.type === "session") {
      this._sessionId = event.session_id;
      const candidates = this._localCandidates;
      this._localCandidates = [];
      await Promise.all(
        candidates.map((candidate) => this._sendLocalCandidate(candidate))
      );
      return;
    }
    if (event.type === "answer") {
      if (!this._peer || ["stable", "closed"].includes(this._peer.signalingState)) {
        return;
      }
      await this._peer.setRemoteDescription({
        type: "answer",
        sdp: event.answer,
      });
      if (generation !== this._generation || !this._peer) return;
      this._remoteDescriptionSet = true;
      if (this._useNativeMic) this._onNativeMicReady(this.nativeMicReady);
      const candidates = this._remoteCandidates;
      this._remoteCandidates = [];
      await Promise.all(
        candidates.map((candidate) => this._peer.addIceCandidate(candidate))
      );
      return;
    }
    if (event.type === "candidate" && this._peer) {
      const candidate = { ...event.candidate };
      if (candidate.sdpMid == null && candidate.sdpMLineIndex == null) {
        candidate.sdpMid = "0";
      }
      if (!this._remoteDescriptionSet) {
        this._remoteCandidates.push(candidate);
      } else {
        await this._peer.addIceCandidate(candidate);
      }
      return;
    }
    if (event.type === "error") {
      throw new Error(event.message || event.code || "WebRTC signaling failed");
    }
  }

  _handleLocalCandidate(event, generation) {
    if (
      generation !== this._generation ||
      !event ||
      !event.candidate ||
      !event.candidate.candidate
    ) {
      return;
    }
    const candidate =
      typeof event.candidate.toJSON === "function"
        ? event.candidate.toJSON()
        : event.candidate;
    if (!this._sessionId) {
      this._localCandidates.push(candidate);
      return;
    }
    this._sendLocalCandidate(candidate).catch((err) =>
      this._fail(err, generation)
    );
  }

  _sendLocalCandidate(candidate) {
    return this._callWS({
      type: "camera/webrtc/candidate",
      entity_id: this.entityId,
      session_id: this._sessionId,
      candidate,
    });
  }

  _fail(err, generation) {
    if (generation !== this._generation) return;
    const message = String((err && err.message) || err || "WebRTC failed");
    this.stop();
    this._onError(message);
  }

  get nativeMicReady() {
    return !!this._nativeMic && this._remoteDescriptionSet &&
      ["sendrecv", "sendonly"].includes(this._nativeMic.audio.currentDirection);
  }

  get nativeMicNegotiated() { return this._remoteDescriptionSet; }

  setNativeMicTrack(track, isCurrent = () => true) {
    const mic = this._nativeMic;
    if (!mic || (track && (!this.nativeMicReady || !isCurrent()))) return Promise.resolve(false);
    // Remember an attachment even if replaceTrack is pending, so closing
    // the whole peer also silences it immediately.
    if (track) mic.track = track;
    else mic.track = null;
    const op = mic.tail.then(async () => {
      if (this._nativeMic !== mic || (track && (!isCurrent() || track.readyState !== "live"))) return false;
      await mic.audio.sender.replaceTrack(track);
      return this._nativeMic === mic && (!track || isCurrent());
    });
    mic.tail = op.catch(() => {});
    return op;
  }

  stop() {
    this._generation++;
    const mic = this._nativeMic;
    this._nativeMic = null;
    if (mic?.track) {
      mic.track.enabled = false;
      if (mic.track.readyState !== "ended") mic.track.stop();
    }
    for (const [track, name, fn] of this._trackListeners) track.removeEventListener?.(name, fn);
    this._trackListeners = [];
    const unsubscribe = this._unsubscribe;
    this._unsubscribe = null;
    if (unsubscribe) {
      unsubscribe.then((fn) => {
        if (typeof fn === "function") fn();
      }).catch(() => {});
    }
    if (this._remoteStream) {
      for (const track of this._remoteStream.getTracks()) track.stop();
      this._remoteStream = null;
    }
    if (this._peer) {
      this._peer.onicecandidate = null;
      this._peer.oniceconnectionstatechange = null;
      this._peer.onconnectionstatechange = null;
      this._peer.ontrack = null;
      this._peer.close();
      this._peer = null;
    }
    this._sessionId = "";
    this._localCandidates = [];
    this._remoteCandidates = [];
    this._remoteDescriptionSet = false;
  }
}

// ---------------------------------------------------------------------------
// Custom element (browser only)
// ---------------------------------------------------------------------------

const BaseElement = typeof HTMLElement === "undefined" ? class {} : HTMLElement;

// Hand-drawn geometric glyphs (hexagon speaker cone + arcs/lines), not traced
// from any icon set — safe to inline without attribution.
const PLACEHOLDER_ICON_SVG = `
  <svg viewBox="0 0 24 24" width="40" height="40" aria-hidden="true" focusable="false">
    <rect x="2.5" y="7" width="13" height="10" rx="2" fill="none" stroke="currentColor" stroke-width="1.6"/>
    <circle cx="9" cy="12" r="2.4" fill="none" stroke="currentColor" stroke-width="1.6"/>
    <path d="M16.5 10.2l5-2.7v9l-5-2.7z" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/>
  </svg>
`;

const CARD_CSS = `
  :host {
    display: block;
    --icon-play: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cpath d='M8 5.14v14l11-7z'/%3E%3C/svg%3E");
    --icon-stop: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cpath d='M6 6h12v12H6z'/%3E%3C/svg%3E");
    --icon-speaker: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cpath d='M3 9h4l5-5v16l-5-5H3z'/%3E%3Cpath d='M15.5 8.5a5 5 0 0 1 0 7M18 6a9 9 0 0 1 0 12' fill='none' stroke='%23000' stroke-width='2' stroke-linecap='round'/%3E%3C/svg%3E");
    --icon-speaker-off: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cpath d='M3 9h4l5-5v16l-5-5H3z'/%3E%3Cpath d='M16 9l5 5M21 9l-5 5' stroke='%23000' stroke-width='2' stroke-linecap='round'/%3E%3C/svg%3E");
    --icon-mic: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cpath d='M12 2a3 3 0 0 1 3 3v6a3 3 0 0 1-6 0V5a3 3 0 0 1 3-3m7 9c0 3.53-2.61 6.44-6 6.93V21h-2v-3.07c-3.39-.49-6-3.4-6-6.93h2a5 5 0 0 0 10 0z'/%3E%3C/svg%3E");
    --icon-mic-off: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cpath d='M19 11c0 1.19-.34 2.3-.9 3.28l-1.23-1.23c.27-.62.43-1.31.43-2.05zm-4 .16L9 5.18V5a3 3 0 0 1 6 0v6zM4.27 3 21 19.73 19.73 21l-4.19-4.19c-.77.46-1.63.77-2.54.91V21h-2v-3.28C7.72 17.23 5 14.41 5 11h1.7c0 3 2.54 5.1 5.3 5.1.81 0 1.6-.19 2.31-.52l-1.66-1.66L12 14a3 3 0 0 1-3-3v-.72l-6-6z'/%3E%3C/svg%3E");
    --icon-lock-open: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cpath d='M18 1a5 5 0 0 0-5 5v2H4a2 2 0 0 0-2 2v10c0 1.11.9 2 2 2h12a2 2 0 0 0 2-2V10a2 2 0 0 0-2-2h-1V6a3 3 0 0 1 6 0v2h2V6a5 5 0 0 0-5-5m-8 12a2 2 0 1 1 0 4 2 2 0 0 1 0-4'/%3E%3C/svg%3E");
    --icon-fullscreen: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cpath d='M5 5h5v2H7v3H5zm9 0h5v5h-2V7h-3zm3 9h2v5h-5v-2h3zm-7 3v2H5v-5h2v3z'/%3E%3C/svg%3E");
    --icon-fullscreen-exit: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cpath d='M14 14h5v2h-3v3h-2zm-9 0h5v5H8v-3H5zm3-9h2v5H5V8h3zm11 3v2h-5V5h2v3z'/%3E%3C/svg%3E");
  }
  ha-card { overflow: hidden; }
  .header {
    display: flex; align-items: center; min-height: 44px; box-sizing: border-box;
    padding: 8px 16px;
  }
  .name {
    flex: 1 1 auto; min-width: 0; overflow: hidden; white-space: nowrap; text-overflow: ellipsis;
    font-size: 1.1em; font-weight: 500; color: var(--primary-text-color);
  }
  /* Everything that comes and goes sits on the fixed 16:9 video area, so the
     controls below never move. */
  .media { position: relative; overflow: hidden; background: #000; aspect-ratio: 16 / 9; }
  .media > video {
    position: absolute; inset: 0; width: 100%; height: 100%;
    display: block; object-fit: contain; background: #000;
  }
  .placeholder {
    position: absolute; inset: 0; width: 100%; height: 100%;
    display: flex; flex-direction: column; align-items: center; justify-content: center;
    gap: 8px; color: rgba(255, 255, 255, 0.65);
    appearance: none; margin: 0; padding: 12px; border: 0;
    background: transparent; font: inherit; cursor: pointer; touch-action: manipulation;
  }
  .placeholder:enabled:hover { color: #fff; background: rgba(255, 255, 255, 0.06); }
  .placeholder:focus-visible {
    outline: 2px solid var(--primary-color, #03a9f4); outline-offset: -4px;
  }
  .placeholder:disabled { cursor: default; }
  .placeholder svg { opacity: 0.8; }
  .placeholder-text { font-size: 0.9em; }
  .overlay-top {
    position: absolute; top: 0; left: 0; right: 0; z-index: 2;
    display: flex; align-items: flex-start; gap: 8px;
    padding: 10px 12px 28px; pointer-events: none;
    background: linear-gradient(rgba(0, 0, 0, 0.7), rgba(0, 0, 0, 0));
    transition: opacity 160ms ease;
  }
  .overlay-top.empty { opacity: 0; }
  .ring-badge {
    flex: none; display: inline-flex; align-items: center; gap: 6px;
    background: var(--warning-color, #ffa600); color: var(--text-primary-color, #fff);
    border-radius: 12px; padding: 2px 10px; font-size: 0.85em; line-height: 1.5;
    animation: abb-pulse 1s ease-in-out infinite alternate;
  }
  @keyframes abb-pulse { from { opacity: 1; } to { opacity: 0.55; } }
  .status {
    flex: 1 1 auto; min-width: 0; color: #fff; font-size: 0.9em; line-height: 1.5;
    text-shadow: 0 1px 2px rgba(0, 0, 0, 0.6); overflow-wrap: anywhere;
    display: -webkit-box; -webkit-box-orient: vertical; -webkit-line-clamp: 2; overflow: hidden;
  }
  .status.error { color: #ffb4ab; }
  button.btn.play-btn {
    position: absolute; left: 50%; top: 50%; z-index: 2; transform: translate(-50%, -50%);
    background: rgba(0, 0, 0, 0.6); color: #fff; border-color: rgba(255, 255, 255, 0.5);
  }
  .confirm-wrap {
    position: absolute; inset: 0; z-index: 3;
    display: flex; flex-direction: column; align-items: center; justify-content: center;
    gap: 12px; padding: 16px; box-sizing: border-box; text-align: center;
    background: rgba(0, 0, 0, 0.78); color: #fff;
  }
  .confirm-label { max-width: 100%; overflow-wrap: anywhere; font-size: 1em; }
  .confirm-buttons { display: flex; gap: 8px; }
  button.btn.confirm-no { background: rgba(255, 255, 255, 0.12); color: #fff; border-color: rgba(255, 255, 255, 0.4); }
  button.btn.confirm-yes { background: var(--error-color, #b3261e); border-color: var(--error-color, #b3261e); color: #fff; }
  @media (prefers-reduced-motion: reduce) {
    .ring-badge { animation: none; }
    .overlay-top { transition: none; }
  }
  /* Each label names what a tap does; colour shows the current state
     (blue: live, green: talking). */
  .controls {
    display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1.5fr) minmax(0, 1fr);
    gap: 8px; padding: 12px 16px 16px;
  }
  button.btn {
    min-height: 44px; min-width: 44px; padding: 0 16px;
    border: 1px solid var(--divider-color, #444); border-radius: 10px;
    background: var(--secondary-background-color, #333);
    color: var(--primary-text-color, #eee);
    font: inherit; white-space: nowrap; cursor: pointer;
    touch-action: manipulation; user-select: none; -webkit-user-select: none;
    transition: background-color 120ms ease, border-color 120ms ease, color 120ms ease;
  }
  .controls button.btn {
    display: flex; flex-direction: column; align-items: center; justify-content: center;
    gap: 4px; min-width: 0; min-height: 60px; padding: 6px 4px; overflow: hidden;
    font-size: 0.8em; line-height: 1.2;
  }
  .controls button.btn::before {
    content: ""; flex: none; width: 22px; height: 22px; background: currentColor;
    -webkit-mask: var(--icon) center / contain no-repeat; mask: var(--icon) center / contain no-repeat;
  }
  button.btn:focus-visible {
    outline: 2px solid var(--primary-color, #03a9f4); outline-offset: 2px;
  }
  button.btn[disabled] { opacity: 0.5; cursor: not-allowed; }
  button.live-btn { --icon: var(--icon-play); }
  button.live-btn.stop { --icon: var(--icon-stop); }
  button.live-btn.active { background: var(--primary-color, #03a9f4); border-color: var(--primary-color, #03a9f4); color: #fff; }
  /* Sound and fullscreen sit on the video like a regular player's controls;
     their icons show the current state. */
  .video-tools { position: absolute; right: 10px; bottom: 10px; z-index: 2; display: flex; gap: 8px; }
  .video-tools button {
    width: 40px; height: 40px; padding: 0; border: 0; border-radius: 50%;
    background: rgba(0, 0, 0, 0.55); color: #fff; cursor: pointer;
    display: inline-flex; align-items: center; justify-content: center;
    transition: background-color 120ms ease;
  }
  .video-tools button:hover { background: rgba(0, 0, 0, 0.75); }
  .video-tools button:focus-visible { outline: 2px solid var(--primary-color, #03a9f4); outline-offset: 2px; }
  .video-tools button[disabled] { opacity: 0.45; cursor: not-allowed; }
  .video-tools button::before {
    content: ""; width: 22px; height: 22px; background: currentColor;
    -webkit-mask: var(--icon) center / contain no-repeat; mask: var(--icon) center / contain no-repeat;
  }
  button.audio-btn { --icon: var(--icon-speaker-off); }
  button.audio-btn.active { --icon: var(--icon-speaker); }
  button.fullscreen-btn { --icon: var(--icon-fullscreen); }
  button.fullscreen-btn.active { --icon: var(--icon-fullscreen-exit); }
  .media:fullscreen { aspect-ratio: auto; width: 100%; height: 100%; }
  button.ptt-btn { --icon: var(--icon-mic); touch-action: none; }
  /* While the mic is on, its state takes the icon's place and the label says
     how to stop, so the button keeps the same two lines. */
  .controls button.ptt-btn.talking::before {
    content: "MIC ON"; width: auto; height: 22px; line-height: 22px;
    background: none; -webkit-mask: none; mask: none;
    font-weight: 700; letter-spacing: 0.04em;
  }
  button.ptt-btn.talking {
    --icon: var(--icon-mic-off);
    background: var(--success-color, #0f9d58); color: #fff;
    border-color: var(--success-color, #0f9d58);
  }
  button.ptt-btn.connecting {
    --icon: var(--icon-mic-off);
    background: var(--warning-color, #ffa600); border-color: var(--warning-color, #ffa600); color: #fff;
  }
  button.unlock-btn { --icon: var(--icon-lock-open); grid-column: 3; border-color: var(--error-color, #b3261e); }
  .call-history { padding: 0 16px 12px; border-top: 1px solid var(--divider-color, #444); }
  .history-summary { line-height: 44px; cursor: pointer; }
  .history-summary:focus-visible { outline: 2px solid var(--primary-color, #03a9f4); }
  .history-controls { display: flex; align-items: center; flex-wrap: wrap; gap: 8px 16px; }
  .history-photo-toggle { min-height: 44px; display: inline-flex; align-items: center; gap: 8px; }
  .history-status, .history-row-detail { color: var(--secondary-text-color); font-size: 0.9em; }
  .history-status.is-loading { display: flex; align-items: center; gap: 8px; padding: 8px 0; }
  .history-status.is-loading::before {
    content: ""; flex: none; width: 14px; height: 14px; box-sizing: border-box;
    border: 2px solid currentColor; border-inline-end-color: transparent; border-radius: 50%;
    animation: history-spinner 0.8s linear infinite;
  }
  @keyframes history-spinner { to { transform: rotate(360deg); } }
  @media (prefers-reduced-motion: reduce) {
    .history-status.is-loading::before { animation: none; }
  }
  .history-list { list-style: none; margin: 0; padding: 0; }
  .history-row { padding: 10px 0; border-bottom: 1px solid var(--divider-color, #444); overflow-wrap: anywhere; }
  .history-row:last-child { border-bottom: 0; }
  .history-picture:not(.hidden) { min-height: 24px; margin-top: 8px; }
  .history-picture img { display: block; max-width: min(100%, 480px); max-height: 360px; object-fit: contain; border-radius: 6px; }
  .hidden { display: none !important; }
  .ptt-copy { display: contents; }
  .panel-icon, .compact-history-icon { display: none; }
`;

// Both optional appearances use HA's native MDI icons and the same controls.
const INTERCOM_SKIN_CSS = `
  :is(.panel-card, .compact-card) .panel-icon {
    --mdc-icon-size: var(--panel-icon-size);
    display: inline-flex; flex: none; width: var(--mdc-icon-size); height: var(--mdc-icon-size);
    pointer-events: none;
  }
  :is(.panel-card, .compact-card) .panel-state:not(.ringing) .panel-icon,
  :is(.panel-card, .compact-card) .placeholder > svg,
  :is(.panel-card, .compact-card) .controls button.btn::before,
  :is(.panel-card, .compact-card) .video-tools button::before { display: none; }
  .panel-state { display: inline-flex; flex-shrink: 0; align-items: center; gap: 6px; min-width: 0; max-width: 62%; }
  .panel-state-label { overflow: hidden; white-space: nowrap; text-overflow: ellipsis; }
  .panel-bell-icon { --panel-icon-size: 16px; }
`;

// Panel adapts the buttons designed by @HAREDCASA (upstream PR #42).
const PANEL_CSS = `
  ha-card.panel-card {
    --tile: #23232b; --ink: #eeedf3; --subtle: #c2c0ca;
    --panel-icon-size: 42px;
    --amber: #e58e07; --gold: #ffd064; --edge: #34343e;
    --primary-text-color: var(--ink); --secondary-text-color: var(--subtle);
    --divider-color: var(--edge); --secondary-background-color: var(--tile);
    display: block; box-sizing: border-box; width: 100%; container-type: inline-size;
    color-scheme: dark; font-family: Roboto, -apple-system, "Segoe UI", Arial, sans-serif;
    color: var(--ink); background: #111216; border: 1px solid #25262d;
    border-radius: 20px; box-shadow: 0 5px 15px rgb(22 21 24 / 12%);
  }
  .panel-card .header { min-height: 58px; gap: 8px; padding: 8px 14px; }
  .panel-card .name { font-size: 19px; line-height: 1.22; font-weight: 640; letter-spacing: -.02em; }
  .panel-card .panel-state {
    min-height: 28px; box-sizing: content-box; padding: 0 10px;
    border: 1px solid #40404b; border-radius: 18px; background: var(--tile);
    color: var(--subtle); font-size: 12px; font-weight: 550; line-height: 1.25;
  }
  .panel-card .panel-state.playing { background: #22232a; color: #e7e5ed; }
  .panel-card .panel-state.ringing { border-color: #976322; background: #352a1c; color: #ffcd73; }
  .panel-card .media:not(:fullscreen) {
    box-sizing: border-box; margin: 0 10px; border: 1px solid #33333c; border-radius: 9px;
  }
  .panel-card .placeholder { gap: 5px; color: #bcbac3; }
  .panel-video-icon { --panel-icon-size: 28px; color: #85848e; }
  .panel-card .placeholder-text { font-size: 13px; font-weight: 400; }
  .panel-card .controls {
    grid-template-columns: minmax(0, 1fr) minmax(0, 1.35fr) minmax(0, 1fr);
    gap: 6px; padding: 8px 10px 11px;
  }
  .panel-card .controls button.btn {
    box-sizing: border-box; min-height: 104px; padding: 6px 3px; gap: 4px;
    border: 1px solid #2c2d35; border-radius: 14px; background: var(--tile); color: var(--ink);
    font-family: inherit; font-size: 13px; font-weight: 400;
    line-height: 1.18; white-space: normal; overflow-wrap: anywhere; text-align: center;
  }
  .panel-card .controls .panel-icon { color: var(--amber); }
  .panel-card .controls .panel-door-icon { color: var(--gold); }
  .panel-card .controls button.ptt-btn:disabled {
    opacity: 1; background: #1c1c23; color: #b7b5c2; border-color: #292a32;
  }
  .panel-card .ptt-btn:disabled .panel-icon { color: #9997a3; }
  .panel-card .controls .ptt-btn.connecting { border-color: #976322; }
  .panel-card .controls .ptt-btn.talking { background: #30271f; border-color: #d89032; gap: 2px; }
  .panel-card .ptt-btn.talking .panel-icon { --panel-icon-size: 40px; color: #ffab36; }
  .panel-card .ptt-btn.talking .ptt-label { font-weight: 660; line-height: 1.14; }
  .panel-card .ptt-hint { color: #e4d7c6; font-size: 12px; font-weight: 420; line-height: 1.15; }
  .panel-card .video-tools { right: 7px; bottom: 7px; gap: 5px; }
  .panel-card .video-tools button {
    box-sizing: border-box; width: 44px; height: 44px; background: rgb(17 18 22 / 93%);
    color: var(--ink); border: 1px solid #797781; --panel-icon-size: 22px;
  }
  .panel-card .video-tools .audio-btn.active { color: #ffbf5d; }
  .panel-card .call-history { color: var(--subtle); margin: 0 12px; padding: 0 1px 3px; }
  .panel-card .history-summary { min-height: 44px; font-size: 13px; font-weight: 450; }
  .panel-card button:focus-visible, .panel-card summary:focus-visible {
    outline: 2px solid var(--gold); outline-offset: -3px;
  }
  @container (min-width: 560px) {
    .panel-card .header { min-height: 68px; padding-inline: 21px; }
    .panel-card .name { font-size: 22px; }
    .panel-card .panel-state { font-size: 13px; padding-inline: 12px; }
    .panel-card .media:not(:fullscreen) { margin-inline: 16px; }
    .panel-card .controls { grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 10px; padding: 12px 16px 15px; }
    .panel-card .controls button.btn { --panel-icon-size: 64px; min-height: 128px; gap: 6px; font-size: 16px; border-radius: 18px; }
    .panel-card .controls .ptt-btn.talking { gap: 3px; }
    .panel-card .ptt-btn.talking .panel-icon { --panel-icon-size: 57px; }
    .panel-card .ptt-hint { font-size: 13px; }
    .panel-card .call-history { margin-inline: 18px; }
    .panel-card .history-summary { font-size: 14px; }
  }
`;

// Compact is an edge-to-edge monitor and one action strip. Break on the width
// of the card itself, so a narrow dashboard column stays usable on a tablet.
const COMPACT_CSS = `
  ha-card.compact-card {
    /* Read HA's active theme without redefining tokens inside the card. */
    --compact-surface: var(--ha-card-background, var(--card-background-color, #fff));
    --compact-ink: var(--primary-text-color, #213038);
    --compact-muted: var(--secondary-text-color, var(--compact-ink));
    --compact-line: var(--ha-card-border-color, var(--divider-color, #dedfd6));
    --compact-success: var(--success-color, #378371);
    --compact-warning: var(--warning-color, #c3771e);
    --compact-live: var(--compact-ink);
    --compact-ring: var(--compact-ink);
    --compact-mic-fill: var(--secondary-background-color, var(--compact-surface));
    --compact-ring-fill: var(--compact-mic-fill);
    --panel-icon-size: 22px;
    display: block; box-sizing: border-box; width: 100%; container-type: inline-size;
    color: var(--compact-ink); background-color: var(--compact-surface);
    border: 1px solid var(--compact-line); border-radius: 14px; box-shadow: none;
    font: 500 14px/1.2 system-ui, sans-serif;
  }
  @supports (color: color-mix(in srgb, black, white)) {
    ha-card.compact-card {
      /* Derive state foregrounds from readable theme text, not raw status colors. */
      --compact-live: color-mix(in srgb, var(--compact-ink) 70%, var(--compact-success));
      --compact-ring: color-mix(in srgb, var(--compact-ink) 70%, var(--compact-warning));
      --compact-mic-fill: color-mix(in srgb, var(--card-background-color, #fff) 82%, var(--compact-success));
      --compact-ring-fill: color-mix(in srgb, var(--card-background-color, #fff) 84%, var(--compact-warning));
    }
  }
  .compact-card .header { min-height: 48px; gap: 12px; padding: 6px 14px; }
  .compact-card .name { color: var(--compact-ink); font-size: 17px; font-weight: 680; letter-spacing: -.025em; }
  .compact-card .panel-state { color: var(--compact-muted); font-size: 12px; font-weight: 650; }
  .compact-card .panel-state:not(.ringing)::before {
    content: ""; flex: none; width: 7px; height: 7px; border-radius: 50%; background: currentColor;
  }
  .compact-card .panel-state.ringing { color: var(--compact-ring); }
  .compact-card .panel-state.playing { color: var(--compact-live); }
  .compact-card .ring-badge { color: var(--compact-ring); background: var(--compact-ring-fill); }
  .compact-card .placeholder { gap: 7px; color: #d7e3df; }
  .compact-card .placeholder-text { font-size: 1em; }
  .compact-card .panel-video-icon { --panel-icon-size: 24px; color: inherit; }
  .compact-card .controls {
    padding: 0; gap: 0;
    grid-template-columns: minmax(0, 1fr) minmax(0, 1.65fr) minmax(0, 1fr);
  }
  .compact-card .controls button.btn {
    position: relative; box-sizing: border-box; min-height: 74px; gap: 3px; padding: 3px;
    color: var(--compact-ink); background: transparent; border: 0; border-radius: 0;
    font: inherit; font-weight: 650; white-space: normal; overflow-wrap: anywhere;
  }
  .compact-card .controls button + button::after {
    content: ""; position: absolute; inset-block: 10px; inset-inline-start: 0; width: 1px; background: var(--compact-line);
  }
  .compact-card .live-btn .panel-icon { color: var(--compact-live); }
  .compact-card .controls .ptt-btn:disabled { opacity: 1; color: var(--compact-muted); }
  .compact-card .controls .ptt-btn.talking { color: var(--compact-live); background: var(--compact-mic-fill); }
  .compact-card .controls .ptt-btn.connecting { color: var(--compact-ring); background: var(--compact-ring-fill); }
  .compact-card .ptt-copy { display: flex; flex-direction: column; min-width: 0; }
  .compact-card .ptt-btn.talking .ptt-copy { font-size: 13px; line-height: 1.25; }
  .compact-card .ptt-btn.talking .ptt-label { font-weight: bolder; }
  .compact-card .ptt-hint { margin-top: 2px; font-size: 12px; font-weight: 450; }
  .compact-card .video-tools { bottom: 6px; right: 6px; gap: 4px; }
  .compact-card .video-tools button {
    box-sizing: border-box; width: 44px; height: 44px; --panel-icon-size: 18px;
    background: rgb(16 23 22 / 78%); border: 1px solid rgb(255 255 255 / 32%); border-radius: 12px;
  }
  .compact-card .call-history { padding: 0 14px; border-top-color: var(--compact-line); }
  .compact-card .history-summary {
    display: flex; justify-content: space-between; align-items: center; min-height: 44px;
    list-style: none; color: var(--compact-muted); font-size: 12px; line-height: 1.2; font-weight: 650;
  }
  .compact-card .history-summary::-webkit-details-marker { display: none; }
  .compact-card .compact-history-icon { display: inline-flex; --mdc-icon-size: 16px; width: 16px; height: 16px; }
  .compact-card .call-history[open] .compact-history-icon { transform: rotate(180deg); }
  .compact-card .history-list:not(:empty) { padding-bottom: 10px; }
  .compact-card :is(button.btn, summary):focus-visible { outline: 2px solid currentColor; outline-offset: -3px; }
  @container (min-width: 520px) {
    .compact-card .header { min-height: 50px; padding-inline: 18px; }
    .compact-card .name { font-size: 18px; }
    .compact-card .controls { grid-template-columns: minmax(0, 1fr) minmax(0, 1.25fr) minmax(0, 1fr); }
    .compact-card .controls button.btn { min-height: 58px; flex-direction: row; gap: 8px; }
    .compact-card .ptt-copy { text-align: start; }
    .compact-card .ptt-btn.talking .ptt-copy { font-size: 14px; }
  }
`;

export class AbbWelcomeIntercomCard extends BaseElement {
  constructor() {
    super();
    this._config = null;
    this._hass = null;
    this._strings = STRINGS.en;
    this._live = false; // false | "starting" | true (signaling, NOT playback)
    this._mediaState = "idle";
    this._mediaMonitor = null;
    this._liveStartTimer = null;
    this._hasIncomingAudio = false;
    this._audioBlocked = false;
    this._playAttempt = 0;
    this._pttKey = "";
    this._wasUnlockConfirm = false;
    this._restoreUnlockFocus = false;
    this._unlockTargetLabel = "";
    this._liveGeneration = 0;
    this._armLease = null;
    this._audioUnmuted = false;
    this._playerEl = null;
    this._webRtc = null;
    this._machine = null;
    this._unlock = null;
    this._statusOverride = "";
    this._statusOverrideError = false;
    this._statusTimer = null;
    this._built = false;
    this._windowListeners = null;
    this._historyRequest = null;
    this._historyPhotosEnabled = true;
    this._historyPhotoSlots = new Map();
    this._historyPhotoBatch = null;
    this._historyRowsVerified = false;
    this._historyCache = null;
  }

  // -- Lovelace card API ---------------------------------------------------

  setConfig(config) {
    validateCardConfig(config);
    if (this._config) {
      // Changing only the skin must not dispose a call, its microphone or a
      // pending unlock. HA can hand back fresh copies of generic YAML options.
      const prev = this._config;
      const sameExceptSkin = Object.keys({ ...prev, ...config }).every((key) =>
        key === "skin" || prev[key] === config[key] ||
        (config[key] !== null && typeof config[key] === "object" &&
          JSON.stringify(prev[key]) === JSON.stringify(config[key])));
      if (sameExceptSkin) {
        this._config = { ...config };
        this._render();
        return;
      }
      this._closeCallHistory(true);
      if (this._machine) this._machine.dispose("config-changed");
      this._machine = null;
      this._stopLive();
    }
    this._config = { ...config };
    this._buildMachines();
    this._render();
  }

  getCardSize() {
    if (this._config?.skin === "compact") return 7;
    return this._config?.skin === "panel" ? 8 : 5;
  }

  getGridOptions() {
    return { columns: 12, min_columns: 6 };
  }

  static getConfigForm(hass) {
    const stringsFor = (context) => {
      const current = context?.hass || hass;
      // HA calls getConfigForm() without arguments. Its document language is
      // the active HA language even before the form callbacks receive hass.
      return FORM_STRINGS[pickLanguage(current?.language || current?.locale?.language ||
        globalThis.document?.documentElement?.lang)];
    };
    return {
      schema: [
        {
          name: "camera",
          required: true,
          selector: { entity: { domain: "camera", integration: "abb_welcome" } },
        },
        { name: "name", selector: { text: {} } },
        {
          name: "skin", default: "standard",
          selector: { select: { mode: "dropdown", options: [
            { value: "standard", label: "Standard" },
            { value: "panel", label: stringsFor().panelOption },
            { value: "compact", label: stringsFor().compactOption },
          ] } },
        },
        {
          name: "unlock_button",
          selector: { entity: { domain: "button" } },
        },
        {
          name: "ring_sensor",
          selector: { entity: { domain: "binary_sensor" } },
        },
        { name: "station_id", selector: { text: {} } },
        {
          name: "talk_mode",
          selector: { select: { mode: "dropdown", options: TALK_MODES } },
        },
        { name: "start_with_sound", selector: { boolean: {} } },
      ],
      // HA calls these as methods of its form editor, supplying this.hass.
      computeLabel(schema) { return stringsFor(this).labels[schema.name]; },
      computeHelper(schema) { return stringsFor(this).helpers[schema.name]; },
      assertConfig: validateCardConfig,
    };
  }

  static getStubConfig(hass, entities = [], entitiesFallback = []) {
    const pool = [...entities, ...entitiesFallback];
    const isAbbCamera = (id) =>
      typeof id === "string" &&
      id.startsWith("camera.") &&
      hass &&
      hass.entities &&
      hass.entities[id] &&
      hass.entities[id].platform === "abb_welcome";
    let camera = pool.find(isAbbCamera);
    if (!camera && hass && hass.entities) {
      camera = Object.keys(hass.entities).find(isAbbCamera);
    }
    const config = { camera: camera || "", skin: "standard" };
    if (camera) {
      const siblings = discoverSiblings(hass, camera);
      if (siblings.unlockButton) config.unlock_button = siblings.unlockButton;
      if (siblings.ringSensor) config.ring_sensor = siblings.ringSensor;
    }
    return config;
  }

  set hass(hass) {
    const previous = this._hass;
    if (previous && previous.user?.id !== hass?.user?.id) this._closeCallHistory(true);
    this._hass = hass;
    if (!this._config) return;
    if (!hass) {
      this._closeCallHistory(true);
      if (this._machine) this._machine.dispose("hass-disconnected");
      this._machine = null;
      if (this._unlock) this._unlock.dispose();
      this._unlock = null;
      if (this._live) this._stopLive();
      this._render();
      return;
    }
    const language =
      hass.language || (hass.locale && hass.locale.language) || "en";
    this._strings = STRINGS[pickLanguage(language)];

    const connected =
      hass.connected !== false &&
      !(hass.connection && hass.connection.connected === false);
    const wasConnected =
      !!previous &&
      (previous.connected !== false &&
        !(previous.connection && previous.connection.connected === false));
    if (!connected) {
      this._closeCallHistory(true);
      if (this._machine) this._machine.dispose("hass-disconnected");
      this._machine = null;
      if (this._unlock) this._unlock.dispose();
      this._unlock = null;
      if (this._live) this._stopLive();
      if (wasConnected) {
        this._flashStatus(this._strings.disconnected, true);
      }
    } else {
      if (!wasConnected) this._clearDisconnectedStatus();
      if (!this._machine) this._buildMachines();
      else if (!this._unlock) this._buildUnlockMachine();
    }

    this._syncTalkReady();
    this._render();
  }

  get hass() {
    return this._hass;
  }

  // -- lifecycle -----------------------------------------------------------

  connectedCallback() {
    this._build();
    if (this._config && !this._machine) this._buildMachines();
    else if (this._config && !this._unlock) this._buildUnlockMachine();
    if (this._windowListeners) return;
    const onPointerUp = () => { if (this._holdMode()) this._machine?.release(); };
    const onBlur = () => {
      this._releaseKeyboardHold();
      if (this._holdMode()) this._machine?.release();
    };
    const onKeyUp = (event) => {
      if (this._pttKey && event.key === this._pttKey) this._releaseKeyboardHold();
    };
    const onVisibility = () => this._handleVisibilityChange();
    window.addEventListener("pointerup", onPointerUp);
    window.addEventListener("blur", onBlur);
    window.addEventListener("keyup", onKeyUp);
    document.addEventListener("visibilitychange", onVisibility);
    this._windowListeners = { onPointerUp, onBlur, onVisibility, onKeyUp };
    this._render();
  }

  disconnectedCallback() {
    this._closeCallHistory(true);
    if (this._machine) this._machine.dispose("disconnected");
    this._machine = null;
    if (this._unlock) this._unlock.dispose();
    this._unlock = null;
    this._stopLive();
    if (this._windowListeners) {
      window.removeEventListener("pointerup", this._windowListeners.onPointerUp);
      window.removeEventListener("blur", this._windowListeners.onBlur);
      window.removeEventListener("keyup", this._windowListeners.onKeyUp);
      document.removeEventListener(
        "visibilitychange",
        this._windowListeners.onVisibility
      );
      this._windowListeners = null;
    }
    if (this._statusTimer !== null) {
      window.clearTimeout(this._statusTimer);
      this._statusTimer = null;
    }
    this._statusOverride = "";
    this._statusOverrideError = false;
  }

  // -- machines ------------------------------------------------------------

  _syncTalkReady() {
    const state = this._hass?.states?.[this._config?.camera];
    const nativeReady = this._webRtc?.nativeMicReady === true;
    this._machine?.setReady(this._live === true && state?.attributes?.talkback_ready === true && nativeReady);
  }

  _buildMachines() {
    if (this._machine) this._machine.dispose();
    if (this._unlock) this._unlock.dispose();
    const connected =
      !this._hass ||
      (this._hass.connected !== false &&
        !(
          this._hass.connection &&
          this._hass.connection.connected === false
        ));
    if (!connected) {
      this._machine = null;
      this._unlock = null;
      return;
    }
    this._machine = new NativeTalkbackMachine({
      session: () => this._webRtc,
      acquire: () => navigator.mediaDevices.getUserMedia({
        audio: { channelCount: 1, echoCancellation: true, noiseSuppression: true },
        video: false,
      }),
      onState: () => this._render(),
    });
    this._machine.setSupport(capabilityCheck({
      isSecureContext: typeof window !== "undefined" && window.isSecureContext,
      mediaDevices: typeof navigator !== "undefined" ? navigator.mediaDevices : undefined,
    }));
    this._buildUnlockMachine();
  }

  _buildUnlockMachine() {
    if (!this._config) return;
    if (this._unlock) this._unlock.dispose();
    const connected =
      !this._hass ||
      (this._hass.connected !== false &&
        !(
          this._hass.connection &&
          this._hass.connection.connected === false
        ));
    if (!connected) {
      this._unlock = null;
      return;
    }
    const rerender = () => this._render();
    this._unlock = new UnlockConfirm({
      snapshotTarget: () => this._snapshotUnlockEntity(),
      validateTarget: (entityId) => this._isUnlockEntityValid(entityId),
      invalidTargetMessage: this._strings.err_unlock_target,
      pressButton: (entityId) => {
        const hass = this._hass;
        if (
          !hass ||
          typeof hass.callService !== "function" ||
          !this._isUnlockEntityValid(entityId)
        ) {
          return Promise.reject(new Error(this._strings.err_unlock_target));
        }
        return hass.callService("button", "press", { entity_id: entityId });
      },
      setTimeout: (fn, ms) => window.setTimeout(fn, ms),
      clearTimeout: (id) => window.clearTimeout(id),
      onState: rerender,
    });
  }

  _clearDisconnectedStatus() {
    if (
      ![STRINGS.en.disconnected, STRINGS.it.disconnected].includes(
        this._statusOverride
      )
    ) {
      return;
    }
    if (this._statusTimer !== null) {
      window.clearTimeout(this._statusTimer);
      this._statusTimer = null;
    }
    this._statusOverride = "";
    this._statusOverrideError = false;
  }

  _handleVisibilityChange() {
    if (typeof document === "undefined") return;
    if (document.visibilityState !== "hidden") {
      if (this._config && !this._unlock) this._buildUnlockMachine();
      return;
    }
    this._machine?.release();
    if (this._unlock) this._unlock.dispose();
    this._unlock = null;
    if (this._live) this._stopLive();
    else this._render();
  }

  _unlockEntity() {
    if (this._config.unlock_button) return this._config.unlock_button;
    const siblings = discoverSiblings(this._hass, this._config.camera);
    return siblings.unlockButton || "";
  }

  _isUnlockEntityValid(entityId) {
    if (
      typeof entityId !== "string" ||
      !entityId.startsWith("button.") ||
      !this._hass ||
      !this._hass.states
    ) {
      return false;
    }
    const state = this._hass.states[entityId];
    // A button that was never pressed is "unknown"; it can still unlock.
    return !!state && state.state !== "unavailable";
  }

  _snapshotUnlockEntity() {
    const entityId = this._unlockEntity();
    if (!this._isUnlockEntityValid(entityId)) return "";
    const name = this._hass.states[entityId].attributes?.friendly_name;
    this._unlockTargetLabel = name ? `${name} (${entityId})` : entityId;
    return entityId;
  }

  _ringEntity() {
    if (this._config.ring_sensor) return this._config.ring_sensor;
    const siblings = discoverSiblings(this._hass, this._config.camera);
    return siblings.ringSensor || "";
  }

  // -- live view -----------------------------------------------------------

  // The live subscription is the integration's hold on the station: it
  // lasts until this card unsubscribes, the browser disconnects, or the
  // window ends (the station hung up, or a ring or switch window it used
  // closed).
  _releaseLiveWindow(lease = this._armLease) {
    if (!lease) return;
    lease.releaseRequested = true;
    if (this._armLease === lease) this._armLease = null;
    const unsubscribe = lease.unsubscribe;
    lease.unsubscribe = null;
    if (!unsubscribe) return;
    try {
      Promise.resolve(unsubscribe()).catch(() => {});
    } catch (_err) {
      /* a dropped connection already released the window */
    }
  }

  async _startLive() {
    if (this._live || !this._hass || !this._config) return;
    const generation = ++this._liveGeneration;
    const hass = this._hass;
    const config = { ...this._config };
    const strings = this._strings;
    const ownsLive = () => generation === this._liveGeneration;
    const isCurrent = () => ownsLive() && this._live === "starting";
    this._live = "starting";
    this._mediaState = "connecting";
    this._clearStatus();
    // Covers a hung live window request or signaling subscription as well as video.
    this._liveStartTimer = window.setTimeout(() => {
      if (ownsLive()) this._endVideo("timeout");
    }, LIVE_START_TIMEOUT_MS);
    this._render();
    let scope;
    try {
      scope = resolveArmScope(hass, config.camera, config);
      if (!scope) throw new Error(strings.err_missing_scope);
    } catch (err) {
      if (!isCurrent()) return;
      this._stopLive();
      this._flashStatus(mapServiceError(err, strings), true);
      return;
    }
    if (
      typeof RTCPeerConnection === "undefined" ||
      typeof MediaStream === "undefined" ||
      !hass.connection ||
      typeof hass.connection.subscribeMessage !== "function"
    ) {
      this._stopLive();
      this._flashStatus(strings.live_unavailable, true, 10000);
      return;
    }
    const lease = { unsubscribe: null, releaseRequested: false };
    this._armLease = lease;
    let unsubscribe;
    try {
      unsubscribe = await hass.connection.subscribeMessage(
        (event) => {
          if (!event?.ended || this._armLease !== lease) return;
          this._stopLive();
          this._flashStatus(strings.live_ended, true, 10000);
        },
        { type: "abb_welcome/live", ...scope },
        { resubscribe: false }
      );
    } catch (err) {
      if (this._armLease === lease) this._armLease = null;
      if (!isCurrent()) return;
      this._stopLive();
      this._flashStatus(mapServiceError(err, strings), true);
      return;
    }
    lease.unsubscribe = unsubscribe;
    if (lease.releaseRequested || !isCurrent()) {
      this._releaseLiveWindow(lease);
      return;
    }

    this._mountPlayer();
    const session = new WebRtcSession({
      entityId: config.camera,
      nativeTalkback: config.native_talkback !== false && !this._machine?.supportReason,
      onNativeMicReady: () => {
        if (!ownsLive() || this._webRtc !== session) return;
        this._syncTalkReady();
        this._render();
      },
      callWS: (message) => hass.callWS(message),
      subscribeMessage: (callback, message) =>
        hass.connection.subscribeMessage(callback, message),
      createPeerConnection: (configuration) =>
        new RTCPeerConnection(configuration),
      createMediaStream: () => new MediaStream(),
      onStream: (stream) => {
        if (!ownsLive() || this._webRtc !== session || !this._playerEl) return;
        this._hasIncomingAudio = stream.getTracks().some(
          (track) => track.kind === "audio" && track.readyState !== "ended" && !track.muted
        );
        // A second ontrack adds audio to the same stream. Reassigning srcObject
        // would reset playback and could discard the first-frame observation.
        if (this._playerEl.srcObject !== stream) {
          this._playerEl.srcObject = stream;
          this._playVideo(this._audioUnmuted);
        }
        this._render();
      },
      onError: (message) => {
        if (!ownsLive() || this._webRtc !== session) return;
        this._stopLive();
        this._flashStatus(
          `${strings.live_unavailable} ${message}`,
          true,
          10000
        );
      },
    });
    this._webRtc = session;
    const started = await session.start();
    if (!isCurrent() || this._webRtc !== session) return;
    if (!started) {
      this._stopLive();
      return;
    }
    this._live = true;
    this._syncTalkReady();
    this._render();
  }

  _mountPlayer() {
    this._unmountPlayer();
    const el = document.createElement("video");
    // The card draws its own sound and fullscreen buttons over the video.
    el.controls = false;
    el.autoplay = true;
    el.playsInline = true;
    // Live is started by a tap, which most browsers accept for sound. One that
    // still refuses gets muted video and the Listen button (see _playVideo).
    this._audioUnmuted = this._config.start_with_sound !== false;
    el.muted = !this._audioUnmuted;
    el.addEventListener("volumechange", () => {
      const unmuted = !el.muted && el.volume > 0;
      if (unmuted === this._audioUnmuted) return;
      this._audioUnmuted = unmuted;
      this._render();
    });
    this._refs.media.appendChild(el);
    this._playerEl = el;
    const generation = this._liveGeneration;
    const ownsPlayer = () => generation === this._liveGeneration && this._playerEl === el;
    this._mediaMonitor = new VideoPlaybackMonitor(el, {
      setTimeout: (fn, ms) => window.setTimeout(fn, ms),
      clearTimeout: (id) => window.clearTimeout(id),
      onState: (state) => {
        if (!ownsPlayer()) return;
        this._mediaState = state;
        if (state === "playing") {
          this._clearLiveStartTimer();
        }
        this._render();
      },
      onError: (reason) => { if (ownsPlayer()) this._endVideo(reason); },
    });
    this._mediaMonitor.start();
    this._render();
  }

  _clearLiveStartTimer() {
    if (this._liveStartTimer !== null) window.clearTimeout(this._liveStartTimer);
    this._liveStartTimer = null;
  }

  _endVideo(reason) {
    const keys = { timeout: "video_timeout", stalled: "video_stalled", ended: "video_ended" };
    this._stopLive();
    this._flashStatus(this._strings[keys[reason] || "video_error"], true, 10000);
  }

  _playVideo(audioGesture = false) {
    const el = this._playerEl;
    const generation = this._liveGeneration;
    if (!el) return;
    const attempt = ++this._playAttempt;
    const current = () => this._playerEl === el &&
      this._liveGeneration === generation && this._playAttempt === attempt;
    // Call synchronously to preserve the browser's user-activation context.
    let playback;
    try { playback = el.play(); }
    catch (err) { playback = Promise.reject(err); }
    Promise.resolve(playback).then(() => {
      if (!current()) return;
      if (audioGesture) this._audioBlocked = false;
      this._render();
    }).catch((err) => {
      if (!current()) return;
      if (audioGesture && err?.name === "NotAllowedError") {
        el.muted = true;
        this._audioUnmuted = false;
        this._audioBlocked = true;
        // Preserve muted video when only the attempt to listen was blocked.
        this._playVideo();
        this._render();
      } else {
        this._mediaMonitor?.playRejected(err);
      }
    });
  }

  _isFullscreen() {
    return Boolean(this.shadowRoot?.fullscreenElement) &&
      this.shadowRoot.fullscreenElement === this._refs?.media;
  }

  _toggleFullscreen() {
    if (this._isFullscreen()) {
      void document.exitFullscreen?.().catch(() => {});
      return;
    }
    const media = this._refs.media;
    if (typeof media.requestFullscreen === "function") {
      void media.requestFullscreen().catch(() => {});
    } else {
      // iPhone Safari only takes the video element itself fullscreen.
      this._playerEl?.webkitEnterFullscreen?.();
    }
  }

  _toggleAudio() {
    this._audioUnmuted = !this._audioUnmuted;
    this._applyAudio();
    this._render();
  }

  _applyAudio() {
    const el = this._playerEl;
    if (!el) return;
    el.muted = !this._audioUnmuted;
    if (this._audioUnmuted) {
      el.volume = 1;
      this._playVideo(true);
    } else {
      // An older unmute attempt must not overwrite a later mute action.
      this._playAttempt++;
    }
  }

  _unmountPlayer() {
    if (this._mediaMonitor) this._mediaMonitor.stop();
    this._mediaMonitor = null;
    const session = this._webRtc;
    this._webRtc = null;
    if (session) session.stop();
    if (this._playerEl) {
      this._playerEl.srcObject = null;
      this._playerEl.remove();
      this._playerEl = null;
    }
  }

  _stopLive() {
    if (this._isFullscreen()) void document.exitFullscreen?.().catch(() => {});
    this._liveGeneration++;
    this._clearLiveStartTimer();
    this._pttKey = "";
    this._machine?.setReady(false);
    this._releaseLiveWindow();
    this._unmountPlayer();
    this._live = false;
    this._mediaState = "idle";
    this._hasIncomingAudio = false;
    this._audioBlocked = false;
    this._render();
  }

  // -- rendering -----------------------------------------------------------

  _historyUrl(callId, photoIndex) {
    const query = new URLSearchParams({ camera: this._config.camera });
    if (callId) query.set("call_id", callId);
    if (photoIndex > 0) query.set("photo_index", String(photoIndex));
    return `/api/abb_welcome/call_history?${query}`;
  }

  _clearHistoryPhotos() {
    const batch = this._historyPhotoBatch;
    this._historyPhotoBatch = null;
    batch?.observer?.disconnect();
    batch?.controller.abort();
    for (const slot of this._historyPhotoSlots.values()) {
      if (slot.url) URL.revokeObjectURL(slot.url);
      slot.url = null;
      slot.container.replaceChildren();
      slot.container.classList.toggle("hidden", true);
    }
  }

  _closeCallHistory(discardCache = false) {
    this._historyRequest?.abort();
    this._historyRequest = null;
    if (discardCache) this._historyCache = null;
    this._clearHistoryPhotos();
    this._historyPhotoSlots.clear();
    this._historyRowsVerified = false;
    if (!this._refs?.history) return;
    this._refs.history.open = false;
    this._refs.historyStatus.textContent = "";
    this._refs.historyStatus.classList.toggle("is-loading", false);
    this._refs.historyList.replaceChildren();
    this._refs.historyRefresh.disabled = false;
  }

  _renderCallHistoryRows(calls) {
    this._clearHistoryPhotos();
    this._historyPhotoSlots.clear();
    this._refs.historyList.replaceChildren(...calls.map((call) => this._historyRow(call)));
  }

  async _refreshCallHistory(force = false) {
    const { history, historyStatus, historyList, historyRefresh } = this._refs;
    if (!history.open || typeof this._hass?.fetchWithAuth !== "function") return;
    this._historyRequest?.abort();
    if (this._historyCache?.expiresAt <= Date.now()) this._historyCache = null;
    let visibleRows = this._historyCache?.calls ?? null;
    let visibleFingerprint = this._historyCache?.fingerprint;
    const controller = new AbortController();
    this._historyRequest = controller;
    if (visibleRows) {
      if (!historyList.childElementCount) this._renderCallHistoryRows(visibleRows);
    } else this._renderCallHistoryRows([]);
    historyStatus.textContent = visibleRows ? this._strings.history_updating : this._strings.history_loading;
    historyStatus.classList.toggle("is-loading", true);
    historyRefresh.disabled = true;
    const current = () => this._historyRequest === controller && history.open;

    const load = async (fresh = false) => {
      const url = this._historyUrl() + (fresh ? "&fresh=1" : "");
      const response = await this._hass.fetchWithAuth(url, {
        cache: "no-store", signal: controller.signal,
      });
      if (!current()) return null;
      if (response.status === 401 || response.status === 403) {
        this._historyCache = null;
        this._renderCallHistoryRows([]);
        this._historyRowsVerified = false;
        historyStatus.textContent = this._strings.history_forbidden;
        return null;
      }
      if (!response.ok) throw new Error("Call history request failed");
      const result = await response.json();
      if (!current()) return null;
      if (!Array.isArray(result?.calls)) throw new Error("Invalid call history");
      return result;
    };
    const show = (result) => {
      const rows = result.calls.slice(0, 20);
      const fingerprint = JSON.stringify(rows);
      if (visibleFingerprint !== fingerprint) this._renderCallHistoryRows(rows);
      visibleRows = rows;
      visibleFingerprint = fingerprint;
      if (result.stale !== true && result.photos_incomplete !== true) {
        this._historyCache = { calls: rows, fingerprint, expiresAt: Date.now() + HISTORY_CACHE_MS };
      } else if (result.photos_incomplete === true) this._historyCache = null;
    };
    try {
      let result = await load(force);
      if (!result || !current()) return;
      show(result);
      if (!force && result.stale === true) {
        historyStatus.textContent = this._strings.history_updating;
        const refreshed = await load(true);
        if (!refreshed || !current()) return;
        result = refreshed;
        show(result);
      }
      this._historyRowsVerified = true;
      if (force) this._clearHistoryPhotos();
      this._showHistoryPhotos();
      historyStatus.textContent = result.photos_incomplete === true
        ? this._strings.history_photos_incomplete
        : result.stale === true
          ? this._strings.history_cached
          : visibleRows.length ? "" : this._strings.history_empty;
    } catch (_error) {
      if (current()) {
        historyStatus.textContent = visibleRows?.length
          ? this._strings.history_cached : this._strings.history_unavailable;
      }
    } finally {
      if (current()) {
        historyStatus.classList.toggle("is-loading", false);
        historyRefresh.disabled = false;
        this._historyRequest = null;
      }
    }
  }

  _historyRow(call) {
    const s = this._strings;
    const row = document.createElement("li");
    row.className = "history-row";
    const date = call.timestamp ? new Date(call.timestamp) : null;
    const validDate = date && Number.isFinite(date.getTime());
    const time = document.createElement(validDate ? "time" : "span");
    if (validDate) time.dateTime = date.toISOString();
    time.textContent = validDate
      ? date.toLocaleString(pickLanguage(this._hass?.language || this._hass?.locale?.language), {
          dateStyle: "medium", timeStyle: "short",
        })
      : s.history_no_date;
    row.appendChild(time);
    const detail = document.createElement("div");
    detail.className = "history-row-detail";
    const outcomes = { ring: s.history_ring, answered: s.history_answered,
      missed: s.history_missed, ended: s.history_ended };
    detail.textContent = [call.station, outcomes[call.outcome] || s.history_ring]
      .filter(Boolean).join(" · ");
    row.appendChild(detail);
    if (call.has_photo === true && typeof call.id === "string" && call.id) {
      const count = Number.isInteger(call.photo_count)
        ? Math.max(1, Math.min(call.photo_count, MAX_HISTORY_PHOTOS_PER_CALL)) : 1;
      for (let index = 0; index < count; index++) {
        const container = document.createElement("div");
        container.className = "history-picture hidden";
        this._historyPhotoSlots.set(container, { container, callId: call.id, index, capturedAt: time.textContent, url: null });
        row.appendChild(container);
      }
    }
    return row;
  }

  _showHistoryPhotos() {
    if (!this._historyPhotosEnabled || !this._historyRowsVerified || this._historyPhotoBatch ||
        !this._refs.history.open || !this._historyPhotoSlots.size) return;
    const batch = { controller: new AbortController(), observer: null, pending: [], active: 0 };
    this._historyPhotoBatch = batch;
    const drain = () => {
      while (this._historyPhotoBatch === batch && this._refs.history.open &&
             batch.active < HISTORY_PHOTO_CONCURRENCY && batch.pending.length) {
        const slot = batch.pending.shift();
        batch.active++;
        void this._loadHistoryPhoto(batch, slot).finally(() => {
          batch.active--;
          drain();
        });
      }
    };
    if (typeof IntersectionObserver === "function") {
      batch.observer = new IntersectionObserver((entries) => {
        if (this._historyPhotoBatch !== batch) return;
        for (const entry of entries) {
          if (!entry.isIntersecting) continue;
          batch.observer.unobserve(entry.target);
          const slot = this._historyPhotoSlots.get(entry.target);
          if (!slot || slot.queued) continue;
          slot.queued = true;
          batch.pending.push(slot);
        }
        drain();
      }, { rootMargin: "160px 0px" });
    }
    for (const slot of this._historyPhotoSlots.values()) {
      slot.queued = false;
      slot.container.classList.toggle("hidden", false);
      if (batch.observer) batch.observer.observe(slot.container);
      else batch.pending.push(slot);
    }
    drain();
  }

  async _loadHistoryPhoto(batch, slot) {
    const { container, callId, index, capturedAt } = slot;
    const current = () => this._historyPhotoBatch === batch && this._refs.history.open;
    container.textContent = this._strings.history_photo_loading;
    try {
      const response = await this._hass.fetchWithAuth(this._historyUrl(callId, index), {
        cache: "no-store", signal: batch.controller.signal,
      });
      if (!current()) return;
      if (!response.ok || response.headers.get("content-type")?.split(";")[0] !== "image/jpeg") {
        throw new Error("Call photo request failed");
      }
      const blob = await response.blob();
      if (!current()) return;
      if (!blob.size || blob.size > 2 * 1024 * 1024) throw new Error("Invalid photo size");
      const image = document.createElement("img");
      image.alt = `${this._strings.history_photo_alt} · ${capturedAt}`;
      image.decoding = "async";
      image.addEventListener("error", () => {
        if (!current()) return;
        if (slot.url) URL.revokeObjectURL(slot.url);
        slot.url = null;
        container.textContent = this._strings.history_photo_error;
      });
      slot.url = URL.createObjectURL(blob);
      image.src = slot.url;
      container.replaceChildren(image);
    } catch (_error) {
      if (current()) container.textContent = this._strings.history_photo_error;
    }
  }

  _build() {
    if (this._built) return;
    this._built = true;
    const root = this.attachShadow({ mode: "open" });
    root.innerHTML = `
      <style>${CARD_CSS}${INTERCOM_SKIN_CSS}${PANEL_CSS}${COMPACT_CSS}</style>
      <ha-card>
        <div class="header">
          <span class="name"></span>
          <span class="panel-state hidden" role="status">
            <ha-icon class="panel-icon panel-bell-icon" aria-hidden="true"></ha-icon>
            <span class="panel-state-label"></span>
          </span>
        </div>
        <div class="media">
          <button class="placeholder" type="button" disabled>
            ${PLACEHOLDER_ICON_SVG}
            <ha-icon class="panel-icon panel-video-icon" aria-hidden="true"></ha-icon>
            <span class="placeholder-text"></span>
          </button>
          <div class="overlay-top empty">
            <span class="ring-badge hidden" role="status"></span>
            <div class="status" role="status" aria-live="polite"></div>
          </div>
          <button class="btn play-btn hidden" type="button"></button>
          <div class="video-tools hidden">
            <button class="fullscreen-btn" type="button"><ha-icon class="panel-icon panel-fullscreen-icon" aria-hidden="true"></ha-icon></button>
            <button class="audio-btn" type="button" disabled><ha-icon class="panel-icon panel-audio-icon" aria-hidden="true"></ha-icon></button>
          </div>
          <div class="confirm-wrap hidden" role="group" aria-labelledby="confirm-label">
            <span class="confirm-label" id="confirm-label"></span>
            <div class="confirm-buttons">
              <button class="btn confirm-no" type="button"></button>
              <button class="btn confirm-yes" type="button"></button>
            </div>
          </div>
        </div>
        <div class="controls">
          <button class="btn live-btn" type="button">
            <ha-icon class="panel-icon panel-live-icon" aria-hidden="true"></ha-icon><span class="live-label"></span>
          </button>
          <button class="btn ptt-btn" type="button">
            <ha-icon class="panel-icon panel-mic-icon" aria-hidden="true"></ha-icon>
            <span class="ptt-copy"><span class="ptt-label"></span><span class="ptt-hint hidden"></span></span>
          </button>
          <button class="btn unlock-btn" type="button">
            <ha-icon class="panel-icon panel-door-icon" aria-hidden="true"></ha-icon><span class="unlock-label"></span>
          </button>
        </div>
        <details class="call-history hidden">
          <summary class="history-summary"><span class="history-label"></span><ha-icon class="compact-history-icon" icon="mdi:chevron-down" aria-hidden="true"></ha-icon></summary>
          <div class="history-controls">
            <button class="btn history-refresh" type="button"></button>
            <div class="history-photo-toggle">
              <ha-switch class="history-photo-switch" checked></ha-switch>
              <span class="history-photo-label" aria-hidden="true"></span>
            </div>
          </div>
          <div class="history-status" role="status"></div>
          <ul class="history-list" role="list"></ul>
        </details>
      </ha-card>
    `;
    this._refs = {
      card: root.querySelector("ha-card"),
      panelState: root.querySelector(".panel-state"),
      panelStateLabel: root.querySelector(".panel-state-label"),
      bellIcon: root.querySelector(".panel-bell-icon"),
      videoIcon: root.querySelector(".panel-video-icon"),
      liveIcon: root.querySelector(".panel-live-icon"),
      micIcon: root.querySelector(".panel-mic-icon"),
      doorIcon: root.querySelector(".panel-door-icon"),
      audioIcon: root.querySelector(".panel-audio-icon"),
      fullscreenIcon: root.querySelector(".panel-fullscreen-icon"),
      name: root.querySelector(".name"),
      ringBadge: root.querySelector(".ring-badge"),
      media: root.querySelector(".media"),
      placeholder: root.querySelector(".placeholder"),
      placeholderText: root.querySelector(".placeholder-text"),
      status: root.querySelector(".status"),
      overlayTop: root.querySelector(".overlay-top"),
      liveBtn: root.querySelector(".live-btn"),
      liveLabel: root.querySelector(".live-label"),
      playBtn: root.querySelector(".play-btn"),
      audioBtn: root.querySelector(".audio-btn"),
      videoTools: root.querySelector(".video-tools"),
      fullscreenBtn: root.querySelector(".fullscreen-btn"),
      pttBtn: root.querySelector(".ptt-btn"),
      pttLabel: root.querySelector(".ptt-label"),
      pttHint: root.querySelector(".ptt-hint"),
      unlockBtn: root.querySelector(".unlock-btn"),
      unlockLabel: root.querySelector(".unlock-label"),
      confirmWrap: root.querySelector(".confirm-wrap"),
      confirmLabel: root.querySelector(".confirm-label"),
      confirmYes: root.querySelector(".confirm-yes"),
      confirmNo: root.querySelector(".confirm-no"),
      history: root.querySelector(".call-history"),
      historyLabel: root.querySelector(".history-label"),
      historyRefresh: root.querySelector(".history-refresh"),
      historyPhotoSwitch: root.querySelector(".history-photo-switch"),
      historyPhotoLabel: root.querySelector(".history-photo-label"),
      historyStatus: root.querySelector(".history-status"),
      historyList: root.querySelector(".history-list"),
    };

    this._refs.history.addEventListener("toggle", () => {
      if (this._refs.history.open) return this._refreshCallHistory();
      else this._closeCallHistory();
    });
    this._refs.historyRefresh.addEventListener("click", () => this._refreshCallHistory(true));
    this._refs.historyPhotoSwitch.addEventListener("change", (event) => {
      this._historyPhotosEnabled = event.currentTarget.checked === true;
      if (this._historyPhotosEnabled) this._showHistoryPhotos();
      else this._clearHistoryPhotos();
    });
    this._refs.liveBtn.addEventListener("click", () => {
      if (this._live) this._stopLive();
      else this._startLive();
    });
    this._refs.placeholder.addEventListener("click", () => {
      if (this._refs.placeholder.disabled) return;
      if (root.activeElement === this._refs.placeholder) this._refs.liveBtn.focus();
      void this._startLive();
    });
    this._refs.audioBtn.addEventListener("click", () => this._toggleAudio());
    this._refs.fullscreenBtn.addEventListener("click", () => this._toggleFullscreen());
    this._refs.media.addEventListener("fullscreenchange", () => this._render());
    this._refs.playBtn.addEventListener("click", () => this._playVideo());

    const ptt = this._refs.pttBtn;
    // Toggle mode: a click (also Space or Enter) starts or ends talking.
    ptt.addEventListener("click", () => {
      if (this._holdMode() || ptt.disabled || !this._machine) return;
      if (this._machine.holding) this._machine.release();
      else void this._machine.press();
    });
    ptt.addEventListener("pointerdown", (event) => {
      if (!this._holdMode()) return;
      event.preventDefault();
      if (ptt.disabled) return;
      try {
        ptt.setPointerCapture(event.pointerId);
      } catch (_err) {
        /* ignore */
      }
      this._machine.press();
    });
    for (const name of ["pointerup", "pointercancel", "pointerleave", "lostpointercapture"]) {
      ptt.addEventListener(name, () => { if (this._holdMode()) this._machine?.release(); });
    }
    ptt.addEventListener("contextmenu", (event) => event.preventDefault());
    ptt.addEventListener("keydown", (event) => {
      if (this._holdMode() && (event.key === " " || event.key === "Enter")) {
        event.preventDefault();
        if (ptt.disabled || event.repeat || this._pttKey) return;
        this._pttKey = event.key;
        this._machine.press();
      }
    });
    ptt.addEventListener("keyup", (event) => {
      if (this._pttKey && event.key === this._pttKey) {
        event.preventDefault();
        this._releaseKeyboardHold();
      }
    });
    ptt.addEventListener("focusout", () => {
      this._releaseKeyboardHold();
      // Pointer holds are also released if focus moves away from the control.
      if (this._holdMode()) this._machine?.release();
    });

    this._refs.unlockBtn.addEventListener("click", () => {
      if (this._unlock) this._unlock.tap();
    });
    this._refs.confirmYes.addEventListener("click", async () => {
      const unlock = this._unlock;
      if (!unlock) return;
      const confirmed = await unlock.confirm();
      if (confirmed && this._unlock === unlock) {
        this._flashStatus(this._strings.unlocked, false);
      }
    });
    this._refs.confirmNo.addEventListener("click", () => {
      if (this._unlock) this._unlock.cancel();
    });
    this._refs.confirmWrap.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && this._unlock?.state === "confirm") {
        event.preventDefault();
        this._unlock.cancel();
      }
    });
  }

  _holdMode() {
    return this._config?.talk_mode === "hold";
  }

  _releaseKeyboardHold() {
    if (!this._pttKey) return;
    this._pttKey = "";
    this._machine?.release();
  }

  _clearStatus() {
    if (this._statusTimer !== null) window.clearTimeout(this._statusTimer);
    this._statusTimer = null;
    this._statusOverride = "";
    this._statusOverrideError = false;
  }

  _flashStatus(text, isError, ms = 6000) {
    this._statusOverride = text;
    this._statusOverrideError = !!isError;
    if (this._statusTimer !== null) window.clearTimeout(this._statusTimer);
    this._statusTimer = window.setTimeout(() => {
      this._statusTimer = null;
      this._statusOverride = "";
      this._statusOverrideError = false;
      this._render();
    }, ms);
    this._render();
  }

  // One message for the video overlay, most important first.
  _statusText() {
    const s = this._strings;
    if (this._statusOverride) {
      return { text: this._statusOverride, error: this._statusOverrideError };
    }
    if (this._unlock) {
      if (this._unlock.state === "busy") return { text: s.unlocking, error: false };
      if (this._unlock.state === "error") {
        return { text: `${s.error}: ${this._unlock.errorText}`, error: true };
      }
    }
    const talk = this._config.native_talkback !== false && this._machine;
    if (talk && this._machine.state === "mic_denied") return { text: s.mic_denied, error: true };
    if (talk && this._machine.state === "error") return { text: s.mic_error, error: true };
    if (talk && this._machine.state === "requesting_mic") return { text: s.requesting_mic, error: false };
    if (talk && this._machine.state === "starting") return { text: s.connecting, error: false };
    if (talk && this._live === true) {
      const unsupported = this._machine.state === "unsupported" &&
        supportMessage(this._machine.supportReason, s);
      if (unsupported) return { text: unsupported, error: false };
      if (this._webRtc?.nativeMicNegotiated && !this._webRtc.nativeMicReady) {
        return { text: s.native_talk_unavailable, error: false };
      }
    }
    const mediaText = {
      waiting: s.video_waiting, buffering: s.video_buffering,
      paused: s.video_paused, blocked: s.video_blocked,
    }[this._mediaState];
    if (mediaText) return { text: mediaText, error: false };
    if (this._audioBlocked) return { text: s.audio_blocked, error: false };
    if (this._live === true && !this._hasIncomingAudio) {
      return {
        text: this._mediaState === "playing" ? s.audio_missing : s.audio_waiting,
        error: false,
      };
    }
    return { text: "", error: false };
  }

  _render() {
    if (!this._built || !this._config) return;
    const s = this._strings;
    const refs = this._refs;
    const panel = this._config.skin === "panel";
    const compact = this._config.skin === "compact";
    const intercomLayout = panel || compact;
    const fullscreen = this._isFullscreen();
    refs.card.classList.toggle("panel-card", panel);
    refs.card.classList.toggle("compact-card", compact);
    refs.panelState.classList.toggle("hidden", !intercomLayout || fullscreen);
    const stateObj =
      this._hass && this._hass.states && this._hass.states[this._config.camera];

    refs.name.textContent =
      this._config.name ||
      (stateObj &&
        (stateObj.attributes.friendly_name || this._config.camera)) ||
      s.name_default;
    refs.history.classList.toggle("hidden", typeof this._hass?.fetchWithAuth !== "function");
    refs.historyLabel.textContent = s.history;
    refs.historyRefresh.textContent = s.history_refresh;
    refs.historyPhotoLabel.textContent = s.history_photos;
    refs.historyPhotoSwitch.setAttribute("aria-label", s.history_photos);

    // Hide the last known ring while Home Assistant is disconnected.
    const connected = this._hass && this._hass.connected !== false &&
      this._hass.connection?.connected !== false;
    const ringId = connected ? this._ringEntity() : "";
    const ringState = ringId && this._hass.states?.[ringId];
    const stationId = resolveStationId(
      this._hass,
      this._config.camera,
      this._config
    );
    const ringing = ringMatchesStation(ringState, stationId);
    // The header is outside the media element that enters fullscreen.
    const showRingBadge = ringing && (!intercomLayout || fullscreen);
    refs.ringBadge.classList.toggle("hidden", !showRingBadge);
    const station = ringing && (ringState.attributes?.station_name || ringState.attributes?.station);
    const ringLabel = station ? `${s.ringing} · ${station}` : s.ringing;
    if (showRingBadge) refs.ringBadge.textContent = ringLabel;
    if (intercomLayout) {
      // The monitor, not subscription success or microphone activity, owns "Live".
      const stateLabel = ringing ? ringLabel : !this._live ? s.panel_idle :
        this._mediaState === "connecting" ? s.live_starting :
        s[`panel_${this._mediaState}`] || s.panel_waiting;
      if (refs.panelStateLabel.textContent !== stateLabel) refs.panelStateLabel.textContent = stateLabel;
      refs.panelState.title = stateLabel;
      refs.panelState.classList.toggle("ringing", ringing);
      refs.panelState.classList.toggle("playing", !ringing && this._mediaState === "playing");
    }

    // The idle control starts live video and never shows a stale screenshot.
    const showPlaceholder = !this._playerEl;
    refs.placeholder.classList.toggle("hidden", !showPlaceholder);
    refs.placeholder.disabled = !showPlaceholder || !this._hass || Boolean(this._live);
    if (showPlaceholder) {
      refs.placeholderText.textContent =
        this._live === "starting" ? s.live_starting : intercomLayout ? s.panel_placeholder : s.idle_placeholder;
    }

    // live button
    const liveLabel = this._live ? (intercomLayout ? s.panel_stop : s.stop) : (intercomLayout ? s.panel_start : s.live);
    refs.liveLabel.textContent = liveLabel;
    refs.liveBtn.classList.toggle("stop", Boolean(this._live));
    refs.liveBtn.classList.toggle("active", this._mediaState === "playing");
    // A slow arm/signaling request must remain cancellable by the user.
    refs.liveBtn.disabled = !this._hass;
    refs.playBtn.classList.toggle("hidden", !["paused", "blocked"].includes(this._mediaState));
    refs.playBtn.textContent = s.play_video;

    // audio toggle (only meaningful while the player is mounted)
    refs.videoTools.classList.toggle("hidden", this._live !== true);
    refs.audioBtn.disabled = this._live !== true || !this._hasIncomingAudio;
    const audioAction = this._audioUnmuted ? s.audio_mute : s.audio_listen;
    refs.audioBtn.setAttribute("aria-label", audioAction);
    refs.audioBtn.title = audioAction;
    refs.audioBtn.classList.toggle("active", this._audioUnmuted && !refs.audioBtn.disabled);
    const fullscreenAction = fullscreen ? s.exit_fullscreen : s.fullscreen;
    refs.fullscreenBtn.setAttribute("aria-label", fullscreenAction);
    refs.fullscreenBtn.title = fullscreenAction;
    refs.fullscreenBtn.classList.toggle("active", fullscreen);

    // ptt button
    const machineState = this._machine ? this._machine.state : "blocked";
    const pttEnabled =
      this._live === true &&
      ["idle", "mic_denied", "requesting_mic", "starting", "talking", "error"].includes(
        machineState
      );
    refs.pttBtn.disabled = !pttEnabled;
    refs.pttBtn.classList.toggle("hidden", this._config.native_talkback === false);
    const hold = this._holdMode();
    // Short labels fit the fixed button; progress text goes to the video overlay.
    const talkActive = ["talking", "starting", "requesting_mic"].includes(machineState);
    const showMicHint = intercomLayout && machineState === "talking";
    const stopTalk = intercomLayout ? (hold ? s.panel_release_off : s.panel_tap_off)
      : (hold ? s.release_to_stop : s.tap_to_stop);
    refs.pttLabel.textContent = showMicHint ? s.panel_mic : talkActive ? stopTalk : hold ? s.ptt : s.toggle_talk;
    refs.pttHint.textContent = showMicHint ? stopTalk : "";
    refs.pttHint.classList.toggle("hidden", !showMicHint);
    refs.pttBtn.classList.toggle("talking", machineState === "talking");
    refs.pttBtn.classList.toggle(
      "connecting",
      machineState === "starting" || machineState === "requesting_mic"
    );
    // The buttons name the action a tap takes, so they carry no aria-pressed.
    refs.pttBtn.title = this._machine?.supportReason === "insecure-context"
      ? `${s.https_required}. ${s.https_details}`
      : "";
    if (intercomLayout) {
      refs.bellIcon.icon = "mdi:bell-ring";
      refs.videoIcon.icon = "mdi:video";
      refs.doorIcon.icon = "mdi:door-open";
      refs.liveIcon.icon = this._live ? "mdi:stop" : "mdi:video";
      refs.micIcon.icon = pttEnabled ? "mdi:microphone" : "mdi:microphone-off";
      refs.audioIcon.icon = this._audioUnmuted && !refs.audioBtn.disabled ? "mdi:volume-high" : "mdi:volume-off";
      refs.fullscreenIcon.icon = fullscreen ? "mdi:fullscreen-exit" : "mdi:fullscreen";
    }

    // unlock
    const unlockEntity = this._hass ? this._unlockEntity() : "";
    const unlockAvailable = this._isUnlockEntityValid(unlockEntity);
    const unlockState = this._unlock ? this._unlock.state : "idle";
    const confirming = unlockState === "confirm";
    const active = this.shadowRoot?.activeElement;
    if (this._wasUnlockConfirm && !confirming &&
        [refs.confirmNo, refs.confirmYes].includes(active)) this._restoreUnlockFocus = true;
    if (this._restoreUnlockFocus) {
      const outerActive = document.activeElement;
      const focusStillHere = [refs.confirmNo, refs.confirmYes].includes(active) ||
        (!active && (!outerActive || outerActive === document.body || outerActive === this));
      // Do not steal focus if the user moved elsewhere while unlock was busy.
      if (!focusStillHere) this._restoreUnlockFocus = false;
    }
    refs.unlockLabel.textContent = s.unlock;
    refs.unlockBtn.disabled =
      !unlockAvailable || !this._unlock || unlockState === "busy" || confirming;
    // Hidden only without any unlock target; an unavailable one stays in place.
    refs.unlockBtn.classList.toggle("hidden", !unlockEntity);
    refs.confirmWrap.classList.toggle("hidden", unlockState !== "confirm");
    refs.confirmLabel.textContent = s.unlock_confirm.replace("{target}", this._unlockTargetLabel);
    refs.confirmYes.textContent = s.confirm;
    refs.confirmNo.textContent = s.cancel;
    if (confirming && !this._wasUnlockConfirm) refs.confirmNo.focus();
    else if (this._restoreUnlockFocus && !refs.unlockBtn.disabled && unlockAvailable) {
      refs.unlockBtn.focus();
      this._restoreUnlockFocus = false;
    }
    this._wasUnlockConfirm = confirming;

    // video overlay: ring badge and one message, drawn over the fixed video area
    const status = this._statusText();
    refs.status.textContent = status.text;
    refs.status.classList.toggle("error", status.error);
    refs.overlayTop.classList.toggle("empty", !status.text && !showRingBadge);
  }
}

// ---------------------------------------------------------------------------
// Registration (browser only)
// ---------------------------------------------------------------------------

if (typeof window !== "undefined" && typeof customElements !== "undefined") {
  if (!customElements.get(CARD_TAG)) {
    customElements.define("abb-welcome-intercom-card", AbbWelcomeIntercomCard);
  }
  window.customCards = window.customCards || [];
  if (!window.customCards.some((card) => card.type === CARD_TAG)) {
    window.customCards.push({
      type: CARD_TAG,
      name: "ABB Welcome Intercom",
      description:
        "Doorbell camera with live audio/video, hold-to-talk and confirmed unlock.",
      preview: false,
      documentationURL: "https://github.com/rankjie/ha-abb-welcome",
      getEntitySuggestion: (hass, entityId) => {
        try {
          return entitySuggestion(hass, entityId);
        } catch (_err) {
          return null;
        }
      },
    });
  }
  // eslint-disable-next-line no-console
  console.info(
    `%c ABB-WELCOME-INTERCOM-CARD %c v${CARD_VERSION}`,
    "background:#1c4587;color:#fff;padding:2px 6px;border-radius:3px",
    ""
  );
}
