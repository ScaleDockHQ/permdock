import "server-only";
import { forbidden, unauthorized } from "next/navigation";
import {
  approvalPolicies,
  limits,
  memoryDecisionSink,
  memoryLimitStore,
  wrapPermDock,
} from "permdock";
import { subjectFromBetterSupabase } from "permdock/better-supabase";
import { createPermDock } from "permdock/next";
import { withOtel } from "permdock/otel";

import { needsStepUp } from "../features/auth/step-up.ts";
import { bsb, freshMemberships } from "../lib/supabase/server.ts";
import { appPolicy } from "../policy.ts";
import {
  approvalPolicySource,
  approvalStore,
  compiledRoles,
  stripeEntitlements,
  tenantOfRequest,
} from "./request.ts";

// `appPolicy` holds the plan and limit grants. RLS cannot compile either, so
// the authorizer and `permdock generate` keep `policy`.
export const {
  getPermDock,
  getPermission,
  getPermissions,
  getSnapshot,
  requirePermission,
  PermDockProvider,
  permdockHandler,
  protectAction,
} = createPermDock(appPolicy, {
  subject: async () => subjectFromBetterSupabase((await bsb.cached()).session),
  tenant: tenantOfRequest,
  // A grant the caller holds but whose assurance the session lacks (an
  // `aal1` token for `supabaseMfa()`) is a step-up, not a missing role: 401,
  // as RFC 9470 answers `insufficient_user_authentication`. `unauthorized.tsx`
  // links to the step-up page.
  onDenied: (decision) => {
    if (needsStepUp(decision)) {
      unauthorized();
    }
    forbidden();
  },
  store: approvalStore,
  approvalPolicies: approvalPolicies(approvalPolicySource),
  memberships: freshMemberships,
  customRoles: compiledRoles,
  entitlements: stripeEntitlements,
  limits: limits(memoryLimitStore()),
  sink: memoryDecisionSink(),
  otel: (instance) => withOtel(instance),
  wrap: (instance) => wrapPermDock(instance, () => ({})),
  version: async () => (await bsb.currentUser({ rpc: "app" })).authzVersion,
  endpoint: "/api/permdock",
});
