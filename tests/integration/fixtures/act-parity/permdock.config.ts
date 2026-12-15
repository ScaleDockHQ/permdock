import readOnlyActors from "../read-only-actors/permdock.config.ts";

/** The read-only actors fixture, with support sessions checked against a table. */
export default {
  ...readOnlyActors,
  rls: {
    ...readOnlyActors.rls,
    supportSessions: { table: "support_sessions" },
  },
};
