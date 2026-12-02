export const ALLOWED_ISLAND_TOKENS = [
  "--island-bg",
  "--island-fg",
  "--island-accent",
  "--island-radius",
  "--island-font",
] as const;

export const TOKEN_VALUE_RE = /^[a-zA-Z0-9#(),.%'"\s-]+$/;
export const TOKEN_FORBIDDEN_RE = /url\(|expression\(|javascript:/i;

export const SEATS_COMPANION_ORIGIN = "https://web-island-seats-origin.kinlan-test.workers.dev";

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
  originModel: "separate-worker-origin" | "opaque-sandbox-host-worker";
  sandbox: "allow-scripts allow-same-origin" | "allow-scripts";
  mountPath: string;
  externalOrigin?: string;
  manifestPath: string;
  tools: IslandToolSpec[];
}

/**
 * Island catalog for the host shell:
 * - `seats`: mounted from a separate companion Worker origin (`web-island-seats-origin`)
 *   using `sandbox="allow-scripts allow-same-origin"` for real issuer origin separation.
 * - `budget` and `calendar`: opaque-origin (`sandbox="allow-scripts"`) frames served by
 *   the host Worker simulating distinct publishers.
 */
export const ISLAND_CATALOG: Record<string, IslandDefinition> = {
  seats: {
    id: "seats",
    title: "Venue Seat Inventory",
    publisherLabel: "web-island-seats-origin.kinlan-test.workers.dev",
    originModel: "separate-worker-origin",
    sandbox: "allow-scripts allow-same-origin",
    mountPath: "/islands/seats",
    externalOrigin: SEATS_COMPANION_ORIGIN,
    manifestPath: "/.well-known/web-island/seats.json",
    tools: [
      { name: "list_seats", description: "Return seat inventory and pricing.", params: [] },
      { name: "select_seat", description: "Select seat ID (A1, A2, B1, B2).", params: ["seatId"] },
      { name: "sign_seat_hold", description: "Issue a publisher-origin ECDSA P-256 signed seat hold.", params: [] },
    ],
  },
  budget: {
    id: "budget",
    title: "Expense Cap & Split Calculator",
    publisherLabel: "finance.publisher-b.example (simulated opaque frame)",
    originModel: "opaque-sandbox-host-worker",
    sandbox: "allow-scripts",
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
    publisherLabel: "schedule.publisher-c.example (simulated opaque frame)",
    originModel: "opaque-sandbox-host-worker",
    sandbox: "allow-scripts",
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
    if (!TOKEN_VALUE_RE.test(val)) continue;
    if (TOKEN_FORBIDDEN_RE.test(val)) continue;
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
  // Embedded islands may never address another island directly; only the host broker routes tools.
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
