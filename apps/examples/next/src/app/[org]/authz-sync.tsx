"use client";

import { useAuthzSync } from "permdock/next/client";
import { broadcastChannelRefresh } from "permdock/react";

// Another tab of this browser posts to the channel after a role change; the
// hook also catches up when the tab becomes visible or the route is shown again.
const on = [broadcastChannelRefresh("permdock-authz")];

export function AuthzSync() {
  useAuthzSync({ on });
  return null;
}
