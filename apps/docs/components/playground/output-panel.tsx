"use client";

import { CircleAlertIcon, DatabaseIcon, ShieldOffIcon } from "lucide-react";

import type { Evaluation } from "@/lib/playground/evaluate";

import {
  Alert,
  AlertAction,
  AlertDescription,
  AlertTitle,
} from "@permdock/ui/components/alert";
import { Button } from "@permdock/ui/components/button";
import {
  Empty,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@permdock/ui/components/empty";
import { Skeleton } from "@permdock/ui/components/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@permdock/ui/components/table";
import {
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
} from "@permdock/ui/components/tabs";
import { Badge } from "@permdock/ui/reui/badge";
import { Frame, FramePanel } from "@permdock/ui/reui/frame";

import type { SqlState } from "./playground";

import { SqlBlock } from "./sql-block";

function NotBuilt({ onReset }: { readonly onReset: () => void }) {
  return (
    <Empty>
      <EmptyHeader>
        <EmptyMedia variant="icon">
          <ShieldOffIcon aria-hidden="true" />
        </EmptyMedia>
        <EmptyTitle>Nothing to show yet</EmptyTitle>
        <EmptyDescription>
          Fix the problems listed under the definition, or start again from a
          preset.
        </EmptyDescription>
      </EmptyHeader>
      <Button type="button" variant="outline" size="sm" onClick={onReset}>
        Reset to the default preset
      </Button>
    </Empty>
  );
}

function SqlStatus({
  sql,
  onRetry,
  onReset,
  children,
}: {
  readonly sql: SqlState;
  readonly onRetry: () => void;
  readonly onReset: () => void;
  readonly children: (
    result: Extract<
      Extract<SqlState, { status: "done" }>["result"],
      { ok: true }
    >,
  ) => React.ReactNode;
}) {
  if (sql.status === "loading") {
    return (
      <div className="flex flex-col gap-2" aria-busy="true">
        <Skeleton className="h-5 w-48" />
        <Skeleton className="h-80 w-full" />
      </div>
    );
  }
  if (sql.status === "error") {
    return (
      <Alert variant="destructive">
        <CircleAlertIcon aria-hidden="true" />
        <AlertTitle>The SQL could not be generated</AlertTitle>
        <AlertDescription>{sql.message}</AlertDescription>
        <AlertAction>
          <Button type="button" variant="outline" size="sm" onClick={onRetry}>
            Retry
          </Button>
        </AlertAction>
      </Alert>
    );
  }
  if (!sql.result.ok) {
    return <NotBuilt onReset={onReset} />;
  }
  return children(sql.result);
}

const OUTCOME = {
  granted: { label: "granted", variant: "success-light" },
  denied: { label: "denied", variant: "destructive-light" },
} as const;

function AccessTab({
  evaluation,
  onReset,
}: {
  readonly evaluation: Evaluation | null;
  readonly onReset: () => void;
}) {
  if (evaluation === null) {
    return <Skeleton className="h-64 w-full" />;
  }
  if (!evaluation.ok) {
    return <NotBuilt onReset={onReset} />;
  }
  const { access } = evaluation;
  return (
    <div className="flex flex-col gap-3">
      <p className="text-sm text-muted-foreground">
        Each cell is the in-process answer of{" "}
        <code className="font-mono text-xs">can()</code> for that persona on the
        resource&apos;s sample row, the same call{" "}
        <code className="font-mono text-xs">permdock rls verify</code> makes for
        its personas. Nothing here runs SQL.{" "}
        <code className="font-mono text-xs">permdock rls verify</code> checks
        the same personas against a real database and reports a cell where
        Postgres answers differently.
      </p>
      {access.personas.length === 0 || access.rows.length === 0 ? (
        <Empty>
          <EmptyHeader>
            <EmptyMedia variant="icon">
              <ShieldOffIcon aria-hidden="true" />
            </EmptyMedia>
            <EmptyTitle>No personas or permissions</EmptyTitle>
            <EmptyDescription>
              Add a persona under personas and an action to a resource to see
              who may do what.
            </EmptyDescription>
          </EmptyHeader>
          <Button type="button" variant="outline" size="sm" onClick={onReset}>
            Reset to the default preset
          </Button>
        </Empty>
      ) : (
        <Table>
          <caption className="sr-only">
            Persona access: one row per permission on its sample row, one column
            per persona
          </caption>
          <TableHeader>
            <TableRow>
              <TableHead scope="col">Permission</TableHead>
              <TableHead scope="col">Row</TableHead>
              {access.personas.map((persona) => (
                <TableHead key={persona} scope="col" className="font-mono">
                  {persona}
                </TableHead>
              ))}
            </TableRow>
          </TableHeader>
          <TableBody>
            {access.rows.map((row) => (
              <TableRow key={row.permission}>
                <TableHead scope="row" className="font-mono text-xs">
                  {row.permission}
                </TableHead>
                <TableCell className="font-mono text-xs text-muted-foreground">
                  {row.row}
                </TableCell>
                {access.personas.map((persona) => {
                  const outcome = OUTCOME[row.cells[persona] ?? "denied"];
                  return (
                    <TableCell key={persona}>
                      <Badge variant={outcome.variant}>{outcome.label}</Badge>
                    </TableCell>
                  );
                })}
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
    </div>
  );
}

export function OutputPanel({
  evaluation,
  sql,
  onRetry,
  onReset,
}: {
  readonly evaluation: Evaluation | null;
  readonly sql: SqlState;
  readonly onRetry: () => void;
  readonly onReset: () => void;
}) {
  const handWritten =
    evaluation?.ok === true ? evaluation.handWritten : undefined;
  return (
    <Tabs defaultValue="access" className="min-w-0 flex-col gap-3">
      <TabsList className="grid h-auto w-full grid-cols-2 sm:flex sm:h-9 sm:w-fit">
        <TabsTrigger value="access">Persona access</TabsTrigger>
        <TabsTrigger value="policies">Policies</TabsTrigger>
        <TabsTrigger value="helpers">Helpers</TabsTrigger>
        <TabsTrigger value="keys">Grant keys</TabsTrigger>
      </TabsList>

      <TabsContent value="access">
        <Frame>
          <FramePanel>
            <AccessTab evaluation={evaluation} onReset={onReset} />
          </FramePanel>
        </Frame>
      </TabsContent>

      <TabsContent value="policies">
        <Frame>
          <FramePanel className="flex flex-col gap-3">
            {handWritten === undefined ? (
              <>
                <p className="text-sm text-muted-foreground">
                  The table policies{" "}
                  <code className="font-mono text-xs">
                    permdock generate --only rls
                  </code>{" "}
                  writes from the grants, generated on the server by the same
                  generator the CLI runs.
                </p>
                <SqlStatus sql={sql} onRetry={onRetry} onReset={onReset}>
                  {(result) =>
                    result.policies.trim() === "" ? (
                      <Empty>
                        <EmptyHeader>
                          <EmptyMedia variant="icon">
                            <DatabaseIcon aria-hidden="true" />
                          </EmptyMedia>
                          <EmptyTitle>No table policies</EmptyTitle>
                          <EmptyDescription>
                            Give a resource a table to generate its policies.
                          </EmptyDescription>
                        </EmptyHeader>
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          onClick={onReset}
                        >
                          Reset to the default preset
                        </Button>
                      </Empty>
                    ) : (
                      <SqlBlock code={result.policies} label="policies.sql" />
                    )
                  }
                </SqlStatus>
              </>
            ) : (
              <>
                <p className="text-sm text-muted-foreground">
                  The hand-written policies, built in the browser by the{" "}
                  <code className="font-mono text-xs">permdock/rls</code>{" "}
                  builder and presets. PermDock writes only the helpers they
                  call, as{" "}
                  <code className="font-mono text-xs">--helpers-only</code>{" "}
                  does.
                </p>
                {handWritten.diagnostics.length > 0 ? (
                  <NotBuilt onReset={onReset} />
                ) : (
                  <SqlBlock code={handWritten.sql} label="policies.sql" />
                )}
              </>
            )}
          </FramePanel>
        </Frame>
      </TabsContent>

      <TabsContent value="helpers">
        <Frame>
          <FramePanel className="flex flex-col gap-3">
            <p className="text-sm text-muted-foreground">
              The helper schema, functions and grants the policies call.
            </p>
            <SqlStatus sql={sql} onRetry={onRetry} onReset={onReset}>
              {(result) => (
                <SqlBlock code={result.helpers} label="helpers.sql" />
              )}
            </SqlStatus>
          </FramePanel>
        </Frame>
      </TabsContent>

      <TabsContent value="keys">
        <Frame>
          <FramePanel className="flex flex-col gap-3">
            <p className="text-sm text-muted-foreground">
              The <code className="font-mono text-xs">role_permissions</code>{" "}
              rows: the grant key each role holds on each scope. A policy passes
              a grant key to a helper, and the helper looks up the caller&apos;s
              roles that hold it.
            </p>
            <SqlStatus sql={sql} onRetry={onRetry} onReset={onReset}>
              {(result) =>
                result.grantKeys.length === 0 ? (
                  <Empty>
                    <EmptyHeader>
                      <EmptyMedia variant="icon">
                        <DatabaseIcon aria-hidden="true" />
                      </EmptyMedia>
                      <EmptyTitle>No role grants</EmptyTitle>
                      <EmptyDescription>
                        Grants to authenticated or anyone, or with a condition
                        on the principal, need no seeded role rows.
                      </EmptyDescription>
                    </EmptyHeader>
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      onClick={onReset}
                    >
                      Reset to the default preset
                    </Button>
                  </Empty>
                ) : (
                  <>
                    <Table>
                      <caption className="sr-only">
                        Seeded role_permissions rows
                      </caption>
                      <TableHeader>
                        <TableRow>
                          <TableHead scope="col">Role</TableHead>
                          <TableHead scope="col">Scope</TableHead>
                          <TableHead scope="col">Grant key</TableHead>
                          <TableHead scope="col">Effect</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {result.grantKeys.map((row) => (
                          <TableRow
                            key={`${row.role}:${row.scope}:${row.grantKey}`}
                          >
                            <TableCell className="font-mono text-xs">
                              {row.role}
                            </TableCell>
                            <TableCell className="font-mono text-xs">
                              {row.scope}
                            </TableCell>
                            <TableCell className="font-mono text-xs">
                              {row.grantKey}
                            </TableCell>
                            <TableCell>
                              <Badge
                                variant={
                                  row.effect === "allow"
                                    ? "success-light"
                                    : "destructive-light"
                                }
                              >
                                {row.effect}
                              </Badge>
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                    <SqlBlock code={result.seeds} label="seeds.sql" />
                  </>
                )
              }
            </SqlStatus>
          </FramePanel>
        </Frame>
      </TabsContent>
    </Tabs>
  );
}
