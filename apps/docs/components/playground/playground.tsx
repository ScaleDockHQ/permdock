"use client";

import {
  CircleAlertIcon,
  FileJsonIcon,
  LinkIcon,
  RotateCcwIcon,
} from "lucide-react";
import {
  useCallback,
  useDeferredValue,
  useEffect,
  useId,
  useRef,
  useState,
} from "react";

import type { Diagnostic } from "@/lib/playground/definition";
import type { PlaygroundSql } from "@/lib/playground/sql";

import { evaluateDefinition } from "@/lib/playground/evaluate";
import {
  DEFAULT_PRESET,
  PRESETS,
  findPreset,
  presetText,
} from "@/lib/playground/presets";
import { PLAYGROUND_ROUTE } from "@/lib/playground/route";
import { decodeDefinition, encodeDefinition } from "@/lib/playground/share";
import {
  Alert,
  AlertAction,
  AlertDescription,
  AlertTitle,
} from "@permdock/ui/components/alert";
import { Button } from "@permdock/ui/components/button";
import { Skeleton } from "@permdock/ui/components/skeleton";
import { Textarea } from "@permdock/ui/components/textarea";
import {
  ToggleGroup,
  ToggleGroupItem,
} from "@permdock/ui/components/toggle-group";
import {
  Frame,
  FrameDescription,
  FrameHeader,
  FramePanel,
  FrameTitle,
} from "@permdock/ui/reui/frame";

import { CopyButton } from "./copy-button";
import { OutputPanel } from "./output-panel";

export type SqlState =
  | { readonly status: "loading" }
  | { readonly status: "done"; readonly result: PlaygroundSql }
  | { readonly status: "error"; readonly message: string };

type Source = {
  readonly text: string;
  /** The preset the text started from; unset for a shared link. */
  readonly preset: string | undefined;
};

type ShareState = "ok" | "too-large";

/**
 * How long typing pauses before the server generates the SQL and the link
 * updates.
 */
const SETTLE_MS = 400;

async function initialSource(): Promise<{
  readonly source: Source;
  readonly invalidLink: boolean;
}> {
  const params = new URL(window.location.href).searchParams;
  const shared = params.get("d");
  const preset = findPreset(params.get("preset") ?? "") ?? DEFAULT_PRESET;
  const fallback = { text: presetText(preset), preset: preset.id };
  if (shared === null) {
    return { source: fallback, invalidLink: false };
  }
  const text = await decodeDefinition(shared);
  return text === undefined
    ? { source: fallback, invalidLink: true }
    : { source: { text, preset: undefined }, invalidLink: false };
}

function isPlaygroundSql(value: unknown): value is PlaygroundSql {
  return (
    value !== null &&
    typeof value === "object" &&
    "ok" in value &&
    typeof value.ok === "boolean"
  );
}

function problemDetail(value: unknown, status: number): string {
  if (
    value !== null &&
    typeof value === "object" &&
    "detail" in value &&
    typeof value.detail === "string"
  ) {
    return value.detail;
  }
  return `The server answered ${String(status)}.`;
}

async function requestSql(
  text: string,
  signal: AbortSignal,
): Promise<SqlState> {
  const response = await fetch(PLAYGROUND_ROUTE, {
    method: "POST",
    headers: { "Content-Type": "text/plain;charset=utf-8" },
    body: text,
    signal,
  });
  const body: unknown = await response.json().catch(() => null);
  if (!response.ok) {
    return { status: "error", message: problemDetail(body, response.status) };
  }
  return isPlaygroundSql(body)
    ? { status: "done", result: body }
    : {
        status: "error",
        message: "The server sent an answer the page cannot read.",
      };
}

/**
 * Writes the definition into the address bar: a preset by name, anything else
 * compressed.
 */
async function linkFor(
  source: Source,
): Promise<{ readonly url: URL; readonly share: ShareState }> {
  const url = new URL(window.location.href);
  const preset =
    source.preset === undefined ? undefined : findPreset(source.preset);
  if (preset !== undefined && presetText(preset) === source.text) {
    url.searchParams.delete("d");
    url.searchParams.set("preset", preset.id);
    return { url, share: "ok" };
  }
  url.searchParams.delete("preset");
  const encoded = await encodeDefinition(source.text);
  if (encoded.ok) {
    url.searchParams.set("d", encoded.value);
    return { url, share: "ok" };
  }
  url.searchParams.delete("d");
  return { url, share: "too-large" };
}

function sameDiagnostic(a: Diagnostic, b: Diagnostic): boolean {
  return a.message === b.message && a.start === b.start;
}

function DiagnosticList({
  id,
  diagnostics,
  onPick,
}: {
  readonly id: string;
  readonly diagnostics: readonly Diagnostic[];
  readonly onPick: (diagnostic: Diagnostic) => void;
}) {
  if (diagnostics.length === 0) {
    return (
      <p id={id} className="text-xs text-muted-foreground" aria-live="polite">
        No problems found. PermDock built the policy from this definition.
      </p>
    );
  }
  return (
    <div id={id} className="flex flex-col gap-2" aria-live="polite">
      <h3 className="text-sm font-medium">
        {diagnostics.length === 1
          ? "1 problem"
          : `${String(diagnostics.length)} problems`}
      </h3>
      <ul className="flex flex-col gap-1">
        {diagnostics.map((diagnostic) => (
          <li key={`${String(diagnostic.start)}:${diagnostic.message}`}>
            <button
              type="button"
              className="flex w-full flex-col gap-0.5 rounded-md px-2 py-1.5 text-left text-sm transition-colors hover:bg-muted focus-visible:ring-3 focus-visible:ring-ring/50 focus-visible:outline-none"
              onClick={() => onPick(diagnostic)}
            >
              <span className="text-xs text-muted-foreground tabular-nums">
                Line {diagnostic.line}, column {diagnostic.column}
                {diagnostic.path === "" ? "" : ` at ${diagnostic.path}`}
                {` (${diagnostic.source})`}
              </span>
              <span className="text-destructive">{diagnostic.message}</span>
            </button>
          </li>
        ))}
      </ul>
    </div>
  );
}

function PlaygroundSkeleton() {
  return (
    <div aria-hidden="true" className="flex flex-col gap-6">
      <Skeleton className="h-32 w-full" />
      <div className="grid gap-6 xl:grid-cols-[minmax(0,1fr)_minmax(0,1.15fr)]">
        <Skeleton className="h-[34rem] w-full" />
        <Skeleton className="h-[34rem] w-full" />
      </div>
    </div>
  );
}

export function Playground() {
  const [source, setSource] = useState<Source | null>(null);
  const [invalidLink, setInvalidLink] = useState(false);
  const [sql, setSql] = useState<SqlState>({ status: "loading" });
  const [share, setShare] = useState<ShareState>("ok");
  const editor = useRef<HTMLTextAreaElement>(null);
  const pending = useRef<{
    timer: ReturnType<typeof setTimeout> | undefined;
    controller: AbortController | undefined;
  }>({ timer: undefined, controller: undefined });
  const editorId = useId();
  const diagnosticsId = useId();
  const deferredText = useDeferredValue(source?.text);
  const evaluation =
    deferredText === undefined ? null : evaluateDefinition(deferredText);

  const settle = useCallback((next: Source) => {
    const state = pending.current;
    clearTimeout(state.timer);
    state.controller?.abort();
    const controller = new AbortController();
    state.controller = controller;
    setSql({ status: "loading" });
    state.timer = setTimeout(() => {
      requestSql(next.text, controller.signal).then(
        setSql,
        (error: unknown) => {
          if (!controller.signal.aborted) {
            setSql({
              status: "error",
              message:
                error instanceof Error ? error.message : "The request failed.",
            });
          }
        },
      );
      void linkFor(next).then(({ url, share: linkState }) => {
        if (!controller.signal.aborted) {
          window.history.replaceState(null, "", url);
          setShare(linkState);
        }
      });
    }, SETTLE_MS);
  }, []);

  const update = (next: Source) => {
    setSource(next);
    settle(next);
  };

  useEffect(() => {
    let live = true;
    const state = pending.current;
    void initialSource().then((loaded) => {
      if (live) {
        setSource(loaded.source);
        setInvalidLink(loaded.invalidLink);
        settle(loaded.source);
      }
    });
    return () => {
      live = false;
      clearTimeout(state.timer);
      state.controller?.abort();
    };
  }, [settle]);

  if (source === null) {
    return <PlaygroundSkeleton />;
  }

  const serverDiagnostics =
    sql.status === "done" && !sql.result.ok ? sql.result.diagnostics : [];
  const clientDiagnostics = evaluation?.diagnostics ?? [];
  const diagnostics = [
    ...clientDiagnostics,
    ...serverDiagnostics.filter(
      (diagnostic) =>
        !clientDiagnostics.some((known) => sameDiagnostic(known, diagnostic)),
    ),
  ];
  const preset =
    source.preset === undefined ? undefined : findPreset(source.preset);

  const pick = (diagnostic: Diagnostic) => {
    const area = editor.current;
    if (area === null) {
      return;
    }
    area.focus();
    area.setSelectionRange(diagnostic.start, diagnostic.end);
  };

  return (
    <div className="flex flex-col gap-6">
      {invalidLink ? (
        <Alert variant="destructive">
          <CircleAlertIcon aria-hidden="true" />
          <AlertTitle>That playground link is not valid</AlertTitle>
          <AlertDescription>
            The link was cut short or changed, so the playground opened the
            default preset instead.
          </AlertDescription>
          <AlertAction>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setInvalidLink(false)}
            >
              Dismiss
            </Button>
          </AlertAction>
        </Alert>
      ) : null}

      <Frame>
        <FrameHeader className="flex-row flex-wrap items-start justify-between gap-3">
          <div className="flex flex-col gap-0.5">
            <FrameTitle>
              <h2>Start from a preset</h2>
            </FrameTitle>
            <FrameDescription>
              {preset?.description ??
                "A shared or edited definition. Pick a preset to start over from one."}
            </FrameDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={
                preset === undefined || presetText(preset) === source.text
              }
              onClick={() => {
                if (preset !== undefined) {
                  update({ text: presetText(preset), preset: preset.id });
                }
              }}
            >
              <RotateCcwIcon aria-hidden="true" />
              Reset
            </Button>
            <CopyButton
              value={() => source.text}
              label="Copy definition"
              icon={<FileJsonIcon aria-hidden="true" />}
            />
            <CopyButton
              value={() => window.location.href}
              label="Copy link"
              icon={<LinkIcon aria-hidden="true" />}
            />
          </div>
        </FrameHeader>
        <FramePanel className="flex flex-col gap-2">
          <ToggleGroup
            value={preset === undefined ? [] : [preset.id]}
            multiple={false}
            variant="outline"
            size="sm"
            className="flex-wrap"
            aria-label="Presets"
            onValueChange={(values) => {
              const next = findPreset(values[0] ?? "");
              if (next !== undefined) {
                update({ text: presetText(next), preset: next.id });
              }
            }}
          >
            {PRESETS.map((item) => (
              <ToggleGroupItem
                key={item.id}
                value={item.id}
                className="font-mono"
              >
                {item.label}
              </ToggleGroupItem>
            ))}
          </ToggleGroup>
          {share === "too-large" ? (
            <output className="text-xs text-muted-foreground">
              This definition is too large for a link. Copy the definition
              instead.
            </output>
          ) : null}
        </FramePanel>
      </Frame>

      <div className="grid gap-6 xl:grid-cols-[minmax(0,1fr)_minmax(0,1.15fr)]">
        <Frame className="min-w-0">
          <FrameHeader>
            <FrameTitle>
              <h2>
                <label htmlFor={editorId}>Definition</label>
              </h2>
            </FrameTitle>
            <FrameDescription>
              Resources, roles, grants, hand-written policies, personas and a
              sample row per resource, as JSON. The text is read as data and
              never run.
            </FrameDescription>
          </FrameHeader>
          <FramePanel className="flex flex-col gap-3">
            <Textarea
              ref={editor}
              id={editorId}
              value={source.text}
              spellCheck={false}
              autoCapitalize="off"
              autoCorrect="off"
              aria-invalid={diagnostics.length > 0}
              aria-describedby={diagnosticsId}
              className="max-h-[48rem] min-h-96 font-mono text-xs leading-5"
              onChange={(event) => {
                update({ text: event.target.value, preset: source.preset });
              }}
            />
            <DiagnosticList
              id={diagnosticsId}
              diagnostics={diagnostics}
              onPick={pick}
            />
          </FramePanel>
        </Frame>

        <OutputPanel
          evaluation={evaluation}
          sql={sql}
          onRetry={() => settle(source)}
          onReset={() =>
            update({
              text: presetText(DEFAULT_PRESET),
              preset: DEFAULT_PRESET.id,
            })
          }
        />
      </div>
    </div>
  );
}
