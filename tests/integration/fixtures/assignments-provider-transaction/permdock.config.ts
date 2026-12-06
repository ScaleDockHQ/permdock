import provider from "../assignments-provider/permdock.config.ts";

export default {
  ...provider,
  rls: { ...provider.rls, memoLifetime: "transaction" },
};
