export const ALLOWED_ISLAND_TOKENS = [
  "--island-bg",
  "--island-fg",
  "--island-accent",
  "--island-radius",
  "--island-font",
] as const;

const TOKEN_SET = new Set<string>(ALLOWED_ISLAND_TOKENS);

export interface IslandToolSpec {
  name: string;
  description: string;
  params: string[];
}

export interface IslandDefinition {
  id: "seats" | "budget" | "calendar";
  title: string;
  publisherLabel: string;
  mountPath: string;
  manifestPath: string;
  tools: IslandToolSpec[];
}

export const ISLAND_CATALOG: Record<string, IslandDefinition> = {
  seats: {
    id: "seats",
    title: "Venue Seat Inventory",
    publisherLabel: "tickets.publisher-a.example",
    mountPath: "/islands/seats",
    manifestPath: "/.well-known/web-island/seats.json",
    tools: [
      { name: "list_seats", description: "Return seat inventory and pricing.", params: [] },
      { name: "select_seat", description: "Select seat ID (A1, A2, B1, B2).", params: ["seatId"] },
    ],
  },
  budget: {
    id: "budget",
    title: "Expense Cap & Split Calculator",
    publisherLabel: "finance.publisher-b.example",
    mountPath: "/islands/budget",
    manifestPath: "/.well-known/web-island/budget.json",
    tools: [
      { name: "get_budget", description: "Return remaining team budget.", params: [] },
      { name: "set_line_item", description: "Stage a pending ticket expense against cap.", params: ["label", "amountUsd"] },
    ],
  },
  calendar: {
    id: "calendar",
    title: "Availability Hold Calendar",
    publisherLabel: "schedule.publisher-c.example",
    mountPath: "/islands/calendar",
    manifestPath: "/.well-known/web-island/calendar.json",
    tools: [
      { name: "list_slots", description: "Return available session holds.", params: [] },
      { name: "reserve_slot", description: "Select a tentative session slot.", params: ["slotIso"] },
    ],
  },
};

export function sanitizeTokens(input: Record<string, unknown> | null | undefined): Record<string, string> {
  const clean: Record<string, string> = {};
  if (!input || typeof input !== "object") return clean;
  for (const [key, raw] of Object.entries(input)) {
    if (!TOKEN_SET.has(key)) continue;
    const val = String(raw).trim().slice(0, 64);
    if (!/^[a-zA-Z0-9#(),.%'"\s-]+$/.test(val)) continue;
    if (/url\(|expression\(|javascript:/i.test(val)) continue;
    clean[key] = val;
  }
  return clean;
}

export interface BrokerRouteVerdict {
  allowed: boolean;
  via: "host-broker" | "rejected";
  reason: string;
}

export function validateBrokerRoute(
  fromContext: string,
  targetIslandId: string,
  toolName: string,
): BrokerRouteVerdict {
  // Opaque islands may never address another island directly; only the host broker routes tools.
  if (fromContext !== "host") {
    return {
      allowed: false,
      via: "rejected",
      reason: `Direct peer invocation from '${fromContext}' denied; route tools through host broker.`,
    };
  }
  const island = ISLAND_CATALOG[targetIslandId];
  if (!island) {
    return { allowed: false, via: "rejected", reason: `Unknown island '${targetIslandId}'.` };
  }
  const tool = island.tools.find((t) => t.name === toolName);
  if (!tool) {
    return {
      allowed: false,
      via: "rejected",
      reason: `Tool '${toolName}' not declared in ${island.manifestPath}.`,
    };
  }
  return {
    allowed: true,
    via: "host-broker",
    reason: `Host broker authorized ${targetIslandId}.${toolName}()`,
  };
}
