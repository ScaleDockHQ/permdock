import { usePermDock, useRoles } from "./permdock.react.ts";

export function useCanUpdate(): boolean {
  const permdock = usePermDock();
  useRoles({ scope: "organization", id: "o1" });
  // @ts-expect-error the policy declares no 'workspace' scope
  useRoles({ scope: "workspace", id: "w1" });
  // @ts-expect-error the policy declares no 'archive' action
  permdock.permissions.project.archive satisfies unknown;
  return permdock.can(permdock.permissions.project.update, {
    organizationId: "o1",
  });
}
