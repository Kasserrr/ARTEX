import type { ResourceSocket, ResourceSocketHandlers } from "@/lib/resource-socket";

import { systemResources } from "./data";

const PUSH_MS = 5000;

/** The demo's stand-in for the WebSocket: a frame on connect, every 5 s and on refresh. */
export function openMockResourceSocket({ onOpen, onMessage }: ResourceSocketHandlers): ResourceSocket {
  const push = () => onMessage(JSON.stringify(systemResources()));
  const opened = setTimeout(() => {
    onOpen();
    push();
  }, 0);
  const interval = setInterval(push, PUSH_MS);
  return {
    refresh: push,
    close: () => {
      clearTimeout(opened);
      clearInterval(interval);
    },
  };
}
