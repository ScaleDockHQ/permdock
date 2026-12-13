import type { RunSource } from "../workflow/create.ts";

/** better-supabase's `AsyncResult`: awaiting it gives `{ ok, data, error }`. */
type BlockResult<T> = PromiseLike<
  | { readonly ok: true; readonly data: T }
  | { readonly ok: false; readonly error: unknown }
>;

/** A row of `workflows.workflow_runs`, as far as `blockRunSource` reads it. */
export type BlockWorkflowRun = {
  readonly id: string;
  readonly status: string;
  readonly tenant: string | undefined;
  readonly cancelRequestedAt?: unknown;
};

/**
 * The call `blockRunSource` makes on the workflows block's `runs`:
 * `db.workflows.runs` or `createWorkflows(...).runs` from
 * `better-supabase/blocks/workflows`.
 */
export type BlockWorkflowRunsClient = {
  readonly get: (run: string) => BlockResult<BlockWorkflowRun | undefined>;
};

/** The statuses a run still acts in; every other one has ended. */
const LIVE: ReadonlySet<string> = new Set(["queued", "running", "waiting"]);

/**
 * A `RunSource` for `permdock/workflow` over better-supabase's workflows block,
 * so a run ticket acts only while its run in `workflows.workflow_runs` does.
 * Start the PermDock run with the block run's id or its engine's id as `id`;
 * `runs.get` reads either. A run is live when its status is `queued`, `running`
 * or `waiting`, no cancel was requested and its tenant is the ticket's. A
 * missing run, another tenant, a failed read and any other status are not
 * live.
 */
export function blockRunSource(runs: BlockWorkflowRunsClient): RunSource {
  return Object.freeze({
    name: "better-supabase-workflow-runs",
    async live(
      id: string,
      options: { readonly tenant?: string } = {},
    ): Promise<boolean> {
      const read = await runs.get(id);
      if (!read.ok || read.data === undefined) {
        return false;
      }
      const run = read.data;
      return (
        LIVE.has(run.status) &&
        (run.cancelRequestedAt === undefined ||
          run.cancelRequestedAt === null) &&
        run.tenant === options.tenant
      );
    },
  });
}
