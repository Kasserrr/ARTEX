import * as React from "react";

import { api } from "@/lib/api";

import { INITIAL_RESOURCE_STREAM_STATE, ResourceStream, type ResourceStreamState } from "../_state/resource-stream";

const stream = new ResourceStream(api.openSystemResources);

const getServerState = () => INITIAL_RESOURCE_STREAM_STATE;

/**
 * Live snapshots from the WebSocket /api/system/resources/ws. Every caller shares
 * one connection, so the header indicator and the card never open two. It closes
 * while `paused` and when the last caller unmounts.
 */
export function useSystemResources({ paused }: { paused: boolean }): ResourceStreamState & { refresh: () => void } {
  const state = React.useSyncExternalStore(stream.subscribe, stream.getState, getServerState);
  React.useEffect(() => (paused ? undefined : stream.acquire()), [paused]);
  return { ...state, refresh: stream.refresh };
}
