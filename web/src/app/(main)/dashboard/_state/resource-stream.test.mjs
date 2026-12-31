import { openMockResourceSocket } from "@/lib/mock/resource-socket";
import { openResourceSocket } from "@/lib/resource-socket";

import {
  RESOURCE_RECONNECT_MAX_MS,
  RESOURCE_SILENCE_MS,
  ResourceStream,
  resourceReconnectDelay,
} from "./resource-stream.ts";
import assert from "node:assert/strict";
import test from "node:test";

const frame = (n) => JSON.stringify({ sampled_at: String(n) });

/** A stream whose connections the test drives by hand; `sockets` lists them in order. */
function setup(t) {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const sockets = [];
  const stream = new ResourceStream((handlers) => {
    const socket = {
      ...handlers,
      refreshes: 0,
      closed: false,
      refresh: () => socket.refreshes++,
      close: () => {
        socket.closed = true;
      },
      deliver: (n) => {
        socket.onOpen();
        socket.onMessage(frame(n));
      },
    };
    sockets.push(socket);
    return socket;
  });
  return { stream, sockets, unsubscribe: stream.subscribe(() => undefined) };
}

test("the card and the header share one connection, closed with the last of them", (t) => {
  const { stream, sockets } = setup(t);
  const first = stream.acquire();
  const second = stream.acquire();
  assert.equal(sockets.length, 1);
  assert.deepEqual(stream.getState(), { data: undefined, disconnected: false, fetching: true });
  sockets[0].deliver(1);
  assert.deepEqual(stream.getState(), { data: { sampled_at: "1" }, disconnected: false, fetching: false });
  first();
  first(); // releasing twice counts once
  assert.equal(sockets[0].closed, false);
  second();
  assert.equal(sockets[0].closed, true);
  t.mock.timers.tick(120_000);
  assert.equal(sockets.length, 1);
});

test("reconnect delays double up to the limit and start over after a frame", (t) => {
  assert.deepEqual([0, 1, 2, 3, 4, 5, 6, 60].map(resourceReconnectDelay), [
    1000,
    2000,
    4000,
    8000,
    16_000,
    30_000,
    30_000,
    RESOURCE_RECONNECT_MAX_MS,
  ]);
  const { stream, sockets } = setup(t);
  stream.acquire();
  sockets[0].deliver(1);
  sockets[0].onClose();
  // The last values stay, marked as not current; a reconnect in progress does not clear the mark.
  assert.deepEqual(stream.getState(), { data: { sampled_at: "1" }, disconnected: true, fetching: false });
  t.mock.timers.tick(999);
  assert.equal(sockets.length, 1);
  t.mock.timers.tick(1);
  assert.equal(sockets.length, 2);
  assert.equal(stream.getState().disconnected, true);
  // Opening without a frame is no success: the next delay is longer.
  sockets[1].onOpen();
  sockets[1].onClose();
  t.mock.timers.tick(1999);
  assert.equal(sockets.length, 2);
  t.mock.timers.tick(1);
  assert.equal(sockets.length, 3);
  sockets[2].deliver(2);
  assert.equal(stream.getState().disconnected, false);
  sockets[2].onClose();
  t.mock.timers.tick(1000);
  assert.equal(sockets.length, 4);
});

test("a silent, broken or refused connection is replaced", (t) => {
  const { stream, sockets } = setup(t);
  stream.acquire();
  t.mock.timers.tick(RESOURCE_SILENCE_MS); // never opened
  assert.equal(sockets[0].closed, true);
  assert.equal(stream.getState().disconnected, true);
  t.mock.timers.tick(1000);
  sockets[1].deliver(1);
  t.mock.timers.tick(RESOURCE_SILENCE_MS - 1);
  sockets[1].onMessage(frame(2));
  t.mock.timers.tick(RESOURCE_SILENCE_MS - 1);
  assert.equal(stream.getState().disconnected, false);
  t.mock.timers.tick(1);
  assert.equal(stream.getState().disconnected, true);
  t.mock.timers.tick(1000);
  sockets[2].onMessage("not json");
  assert.equal(sockets[2].closed, true);
  assert.equal(stream.getState().disconnected, true);

  const throwing = new ResourceStream(() => {
    throw new SyntaxError("bad subprotocol");
  });
  const release = throwing.acquire();
  assert.deepEqual(throwing.getState(), { data: undefined, disconnected: true, fetching: false });
  release();
});

test("pausing closes the connection and cancels a pending reconnect; resuming connects at once", (t) => {
  const { stream, sockets } = setup(t);
  const pause = stream.acquire();
  sockets[0].deliver(1);
  pause();
  assert.equal(sockets[0].closed, true);
  assert.deepEqual(stream.getState(), { data: { sampled_at: "1" }, disconnected: false, fetching: false });
  const pauseAgain = stream.acquire();
  assert.equal(sockets.length, 2);
  sockets[1].onClose();
  pauseAgain();
  t.mock.timers.tick(120_000);
  assert.equal(sockets.length, 2);
  stream.acquire();
  assert.equal(sockets.length, 3);
});

test("refresh asks over the open connection, once until it is answered", (t) => {
  const { stream, sockets } = setup(t);
  stream.acquire();
  stream.refresh(); // still connecting: the first frame is on its way
  assert.equal(sockets[0].refreshes, 0);
  sockets[0].deliver(1);
  stream.refresh();
  stream.refresh();
  assert.equal(sockets[0].refreshes, 1);
  assert.equal(stream.getState().fetching, true);
  sockets[0].onMessage(frame(2));
  assert.equal(stream.getState().fetching, false);
  stream.refresh();
  assert.equal(sockets[0].refreshes, 2);
  // Disconnected: it does not wait for the reconnect timer, which is cancelled.
  sockets[0].onClose();
  stream.refresh();
  assert.equal(sockets.length, 2);
  sockets[1].deliver(3);
  t.mock.timers.tick(5000);
  assert.equal(sockets.length, 2);
});

test("refresh while paused reads one frame and disconnects; a failure is not retried", (t) => {
  const { stream, sockets, unsubscribe } = setup(t);
  stream.refresh();
  sockets[0].deliver(1);
  assert.equal(sockets[0].closed, true);
  assert.deepEqual(stream.getState(), { data: { sampled_at: "1" }, disconnected: false, fetching: false });
  stream.refresh();
  sockets[1].onClose();
  assert.equal(stream.getState().disconnected, true);
  t.mock.timers.tick(120_000);
  assert.equal(sockets.length, 2);
  // Resumed before the frame arrives: the connection stays.
  stream.refresh();
  const pause = stream.acquire();
  assert.equal(sockets.length, 3);
  sockets[2].deliver(2);
  assert.equal(sockets[2].closed, false);
  pause();
  // Unmounted during the single read.
  stream.refresh();
  unsubscribe();
  assert.equal(sockets[3].closed, true);
});

test("the socket uses the page's host and scheme and keeps the token out of the URL", (t) => {
  const original = {
    window: globalThis.window,
    localStorage: globalThis.localStorage,
    WebSocket: globalThis.WebSocket,
  };
  const define = (name, value) =>
    Object.defineProperty(globalThis, name, { value, configurable: true, writable: true });
  t.after(() => {
    for (const [name, value] of Object.entries(original)) define(name, value);
  });
  const made = [];
  define(
    "WebSocket",
    class {
      constructor(url, protocols) {
        Object.assign(this, { url, protocols, sent: [], closed: false });
        made.push(this);
      }
      send(data) {
        this.sent.push(data);
      }
      close() {
        this.closed = true;
      }
    },
  );
  let token = "a.b-c.d_e";
  define("localStorage", { getItem: () => token });
  define("window", { location: { protocol: "https:", host: "console.example" } });
  const messages = [];
  let closes = 0;
  const handlers = { onOpen: () => undefined, onMessage: (data) => messages.push(data), onClose: () => closes++ };
  const socket = openResourceSocket(handlers);
  const [ws] = made;
  assert.equal(ws.url, "wss://console.example/api/system/resources/ws");
  assert.deepEqual(ws.protocols, ["artex.resources.v1", "artex.bearer.a.b-c.d_e"]);
  ws.onmessage({ data: "x" });
  assert.deepEqual(messages, ["x"]);
  socket.refresh();
  assert.deepEqual(ws.sent, ['{"type":"refresh"}']);
  socket.close();
  assert.equal(ws.closed, true);
  assert.equal(ws.onclose, null);
  assert.equal(closes, 0);

  token = null;
  globalThis.window.location = { protocol: "http:", host: "127.0.0.1:8787" };
  openResourceSocket(handlers);
  assert.equal(made[1].url, "ws://127.0.0.1:8787/api/system/resources/ws");
  assert.deepEqual(made[1].protocols, ["artex.resources.v1"]);
});

test("the demo socket sends a snapshot on connect, every 5 s and on refresh until closed", (t) => {
  t.mock.timers.enable({ apis: ["setTimeout", "setInterval"] });
  const stream = new ResourceStream(openMockResourceSocket);
  let updates = 0;
  stream.subscribe(() => updates++);
  const release = stream.acquire();
  t.mock.timers.tick(0);
  assert.equal(stream.getState().data.platform.supported, true);
  const first = stream.getState().data;
  t.mock.timers.tick(5000);
  assert.notEqual(stream.getState().data, first);
  const second = stream.getState().data;
  stream.refresh();
  assert.notEqual(stream.getState().data, second);
  assert.equal(stream.getState().fetching, false);
  release();
  const seen = updates;
  t.mock.timers.tick(60_000);
  assert.equal(updates, seen);
});
