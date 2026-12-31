import { useQuery } from "@tanstack/react-query";

import { api } from "@/lib/api";
import { queryKeys } from "@/lib/query/keys";

import { resourcePollDelay } from "../_state/system-resources";

/**
 * Polls GET /api/system/resources. Every caller shares one request and one cache
 * entry, so the header indicator and the card never fetch twice. React Query
 * stops the interval while the tab is hidden; `paused` stops it altogether.
 */
export function useSystemResources({ paused }: { paused: boolean }) {
  return useQuery({
    queryKey: queryKeys.systemResources(),
    queryFn: ({ signal }) => api.systemResources(signal),
    refetchInterval: (query) => resourcePollDelay(query.state.data, { paused, failed: query.state.status === "error" }),
    refetchOnWindowFocus: !paused,
  });
}
