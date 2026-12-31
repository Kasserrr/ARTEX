import type { ResourceSocket, ResourceSocketHandlers } from "@/lib/resource-socket";
import type { SystemResources } from "@/lib/types";

/** Reconnect delays double from the first to the last value. */
export const RESOURCE_RECONNECT_MIN_MS = 1000;
export const RESOURCE_RECONNECT_MAX_MS = 30_000;
/**
 * The server sends a frame every 5 s. Without one for this long the connection is
 * dead, even if the browser has not noticed (a laptop that slept, a lost network).
 */
export const RESOURCE_SILENCE_MS = 15_000;

export interface ResourceStreamState {
  /** The latest snapshot. It stays while disconnected; `disconnected` says that it is not current. */
  data: SystemResources | undefined;
  /** The connection was lost or refused, and no frame has arrived since. */
  disconnected: boolean;
  /** Connecting, or waiting for the answer to a refresh. */
  fetching: boolean;
}

export const INITIAL_RESOURCE_STREAM_STATE: ResourceStreamState = {
  data: undefined,
  disconnected: false,
  fetching: false,
};

/** Delay before reconnect number `attempt` (from 0). */
export function resourceReconnectDelay(attempt: number): number {
  return Math.min(RESOURCE_RECONNECT_MAX_MS, RESOURCE_RECONNECT_MIN_MS * 2 ** attempt);
}

/**
 * One WebSocket shared by every component that shows system resources. It is open
 * while at least one of them holds it (acquire), and reconnects on its own while held.
 */
export class ResourceStream {
  private state = INITIAL_RESOURCE_STREAM_STATE;
  private listeners = new Set<() => void>();
  private holders = 0;
  private socket: ResourceSocket | undefined;
  private opened = false;
  /** Reconnects since the last frame. */
  private attempt = 0;
  private reconnectTimer: ReturnType<typeof setTimeout> | undefined;
  private silenceTimer: ReturnType<typeof setTimeout> | undefined;

  constructor(private open: (handlers: ResourceSocketHandlers) => ResourceSocket) {}

  getState = (): ResourceStreamState => this.state;

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
      // Also ends the single read of a refresh while paused.
      if (this.listeners.size === 0) this.stop();
    };
  };

  /** Keeps the stream connected until the returned function is called. */
  acquire = (): (() => void) => {
    this.holders++;
    if (!this.socket && this.reconnectTimer === undefined) this.connect();
    let held = true;
    return () => {
      if (!held) return;
      held = false;
      this.holders--;
      if (this.holders === 0) this.stop();
    };
  };

  /**
   * Asks for a fresh sample, or connects at once when there is no connection. While
   * nothing holds the stream (paused) it reads one frame and disconnects again.
   */
  refresh = (): void => {
    if (!this.socket) {
      this.attempt = 0;
      this.connect();
    } else if (this.opened && !this.state.fetching) {
      this.setState({ fetching: true });
      this.socket.refresh();
    }
  };

  private setState(patch: Partial<ResourceStreamState>): void {
    this.state = { ...this.state, ...patch };
    for (const listener of this.listeners) listener();
  }

  private connect(): void {
    this.clearTimers();
    this.setState({ fetching: true });
    this.watchSilence();
    try {
      this.socket = this.open({
        onOpen: () => {
          this.opened = true;
        },
        onMessage: (data) => this.receive(data),
        onClose: () => this.lost(),
      });
    } catch {
      this.lost();
    }
  }

  private receive(raw: string): void {
    let data: SystemResources;
    try {
      data = JSON.parse(raw) as SystemResources;
    } catch {
      this.lost();
      return;
    }
    this.attempt = 0;
    if (this.holders === 0) this.disconnect();
    else this.watchSilence();
    this.setState({ data, disconnected: false, fetching: false });
  }

  /** The connection ended without being asked to. */
  private lost(): void {
    this.disconnect();
    if (this.holders > 0) {
      this.reconnectTimer = setTimeout(() => this.connect(), resourceReconnectDelay(this.attempt));
      this.attempt++;
    }
    this.setState({ disconnected: true, fetching: false });
  }

  /** Ends the connection on purpose: paused, or nothing shows it any more. */
  private stop(): void {
    this.disconnect();
    this.attempt = 0;
    if (this.state.fetching) this.setState({ fetching: false });
  }

  private disconnect(): void {
    this.clearTimers();
    this.socket?.close();
    this.socket = undefined;
    this.opened = false;
  }

  private watchSilence(): void {
    clearTimeout(this.silenceTimer);
    this.silenceTimer = setTimeout(() => this.lost(), RESOURCE_SILENCE_MS);
  }

  private clearTimers(): void {
    clearTimeout(this.reconnectTimer);
    clearTimeout(this.silenceTimer);
    this.reconnectTimer = undefined;
    this.silenceTimer = undefined;
  }
}
