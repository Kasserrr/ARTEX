import { getToken } from "@/lib/api-fetch";

/** What a connection reports. onClose comes exactly once, unless close() was called first. */
export interface ResourceSocketHandlers {
  onOpen: () => void;
  onMessage: (data: string) => void;
  onClose: () => void;
}

export interface ResourceSocket {
  /** Asks for a fresh sample. Only valid after onOpen. */
  refresh: () => void;
  /** Closes the connection. No handler is called afterwards. */
  close: () => void;
}

// server/system_resources_ws.go and wsBearerPrefix in server/auth.go.
const PROTOCOL = "artex.resources.v1";
const BEARER_PREFIX = "artex.bearer.";

/**
 * Opens GET /api/system/resources/ws on the page's own host, over wss: on an
 * https: page. A browser cannot set Authorization on a WebSocket and the session
 * must never be part of a URL, so the token goes in the offered subprotocols.
 */
export function openResourceSocket({ onOpen, onMessage, onClose }: ResourceSocketHandlers): ResourceSocket {
  const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
  const token = getToken();
  const ws = new WebSocket(
    `${protocol}//${window.location.host}/api/system/resources/ws`,
    token ? [PROTOCOL, `${BEARER_PREFIX}${token}`] : [PROTOCOL],
  );
  ws.onopen = onOpen;
  ws.onmessage = (event) => onMessage(String(event.data));
  // An error event is always followed by close, which is enough.
  ws.onclose = onClose;
  return {
    refresh: () => ws.send(JSON.stringify({ type: "refresh" })),
    close: () => {
      ws.onopen = null;
      ws.onmessage = null;
      ws.onclose = null;
      ws.close();
    },
  };
}
