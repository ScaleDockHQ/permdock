import type { CommandResult } from "../core/result.ts";
import type { Style } from "../core/style.ts";
import type { SqlConnect } from "../pg.ts";
import type { Project } from "../project/project.ts";
import type {
  DoctorFinding,
  DoctorSeverity,
  ReportedFinding,
} from "../shared/doctor-types.ts";
import type {
  CliIo,
  DoctorSeverityOverride,
  PermDockConfig,
} from "../types.ts";
import type { IgnoredFinding } from "./baseline.ts";

import { isRecord } from "../../core/compact.ts";
import { supabaseTenantClaim } from "../../supabase/budget.ts";
import { runCollect } from "../collect.ts";
import { didYouMean } from "../core/args.ts";
import { DOCS_BASE } from "../core/docs-base.ts";
import { configError } from "../core/errors.ts";
import { findingOf } from "../core/output.ts";
import { createStyle } from "../core/style.ts";
import { DOCTOR_REPORT_SCHEMA } from "../core/version.ts";
import { listSourceFiles, rel } from "../files.ts";
import { pgConnector } from "../pg.ts";
import { loadProject } from "../project/project.ts";
import { runSkillsInstall } from "../skills.ts";
import { withSqlMemo } from "../sql/memo.ts";
import { pd045, pd074, pd127, pd136 } from "../supabase-config.ts";
import { attrsPlan } from "../supabase-hook/claims.ts";
import { pd123 } from "./action-keys.ts";
import { pd168 } from "./ai-records.ts";
import { pd171 } from "./approval-exempt.ts";
import { reported, settleBaseline } from "./baseline.ts";
import { pd078, pd079, pd082, pd087, pd094, pd100 } from "./better-supabase.ts";
import { pd132, pd133 } from "./budgets.ts";
import { pd141, pd142, pd143, pd144 } from "./cache-scopes.ts";
import { pd002, pd003, pd004, pd067, pd070 } from "./catalog.ts";
import { pd077 } from "./config-names.ts";
import { pd165 } from "./contact-roles.ts";
import { pd163 } from "./decider-chain.ts";
import { pd042, pd043, pd068, pd069 } from "./declarative.ts";
import { pd140 } from "./dynamic-sql.ts";
import { pd169, pd170 } from "./field-classes.ts";
import { pd018, pd023, pd025, pd029, pd055 } from "./fixtures.ts";
import { pd158 } from "./graphql.ts";
import { eventsOf, pd085, pd167 } from "./hook-role.ts";
import { pd092 } from "./lockfile.ts";
import { pd155, pd156, pd162 } from "./managed-tenants.ts";
import { pd121InProject } from "./membership-facts.ts";
import { pd157 } from "./membership-writes.ts";
import { pd044, pd065 } from "./next.ts";
import { pd091, pd091Applies } from "./openapi.ts";
import { pd126 } from "./parser-pins.ts";
import { pd080, pd081 } from "./per-request.ts";
import { pd115 } from "./perf-drift.ts";
import { pd111 } from "./perf-limit.ts";
import { pd112 } from "./perf-snapshot.ts";
import { pd103, pd104, pd105, pd106, pd107, pd108, pd139 } from "./perf-sql.ts";
import { pd109, pd110, pd114 } from "./perf-token.ts";
import { pd125, prestartPd125 } from "./pg-topo.ts";
import { pd164 } from "./plans.ts";
import { pd131 } from "./policy-count.ts";
import { policyRule } from "./policy-rules.ts";
import { pd017, pd019, pd021, pd024, pd026, pd033, pd035 } from "./policy.ts";
import { pd159 } from "./postgrest-schema.ts";
import { pd083 } from "./postgrest.ts";
import { pd058, pd084, pd102 } from "./powersync.ts";
import { pd005, pd006, pd009, pd012, pd022, pd028, pd040 } from "./project.ts";
import { pd124 } from "./publications.ts";
import { pd130 } from "./repeated-version-reads.ts";
import { pd120InProject } from "./restated-defaults.ts";
import {
  pd016,
  pd020,
  pd027,
  pd030,
  pd031,
  pd032,
  pd034,
  pd037,
  pd071,
  pd122,
  pd072,
  pd073,
  pd075,
  pd076,
  pd086,
} from "./rls.ts";
import { pd095, pd096, pd101 } from "./schema-checks.ts";
import { pd134, pd135 } from "./schema-tables.ts";
import { pd097 } from "./seed-data.ts";
import { pd054 } from "./seeds.ts";
import { pd116 } from "./server-actions.ts";
import {
  pd007,
  pd008,
  pd010,
  pd011,
  pd013,
  pd036,
  pd038,
  pd041,
  pd057,
} from "./source-readers.ts";
import { pd001, pd014, pd015 } from "./source.ts";
import {
  pd046,
  pd047,
  pd048,
  pd049,
  pd050,
  pd051,
  pd052,
  pd053,
  pd056,
  pd066,
  pd062,
  pd063,
  pd088,
  pd089,
  pd090,
  pd093,
} from "./sql.ts";
import { pd098, pd099 } from "./supabase-checklist.ts";
import { pd113 } from "./supabase-jwt.ts";
import { supabaseSetup } from "./supabase-setup-check.ts";
import { pd145 } from "./suspended-in.ts";
import { pd061 } from "./suspension.ts";
import { pd128, pd137 } from "./table-reads.ts";
import { pd138 } from "./truncated-users.ts";
import { WRITE_CHECKS } from "./write-checks.ts";

export type { DoctorFinding } from "../shared/doctor-types.ts";

/** Static checks over the Supabase migrations; `--only sql` runs them alone. */
const SQL_CHECKS = [
  ["PD046", pd046],
  ["PD047", pd047],
  ["PD048", pd048],
  ["PD049", pd049],
  ["PD050", pd050],
  ["PD051", pd051],
  ["PD052", pd052],
  ["PD053", pd053],
  ["PD062", pd062],
  ["PD063", pd063],
  ["PD088", pd088],
  ["PD089", pd089],
  ["PD090", pd090],
  ["PD093", pd093],
  ["PD140", pd140],
  ["PD145", pd145],
] as const;

export type DoctorReport = {
  readonly $schema: typeof DOCTOR_REPORT_SCHEMA;
  /** What `--fix` changed before the checks ran; empty without `--fix`. */
  readonly fixed: readonly string[];
  readonly findings: readonly ReportedFinding[];
  /** Findings `doctor.baseline` or `--ignore` accepted, with their reasons. */
  readonly ignored: readonly IgnoredFinding[];
  readonly errors: number;
  readonly warnings: number;
};

/**
 * One doctor check: its code, the `--only` groups that select it, and an
 * optional precondition on the config. `runDoctor` runs the table in order.
 */
export type DoctorCheck = {
  readonly code: `PD${string}`;
  readonly groups: readonly string[];
  readonly when?: (config: PermDockConfig) => boolean;
  /** Reports only with a database URL, so without one it judges nothing. */
  readonly database?: true;
  readonly run: (
    project: Project,
  ) => readonly DoctorFinding[] | Promise<readonly DoctorFinding[]>;
  /**
   * Starts work off the main thread before the checks run; `run` must not need
   * it.
   */
  readonly prestart?: (project: Project) => void;
};

export const DOCTOR_CHECKS: readonly DoctorCheck[] = [
  {
    code: "PD001",
    groups: ["imports"],
    run: (project) =>
      pd001(
        project.sources(),
        new Set(
          listSourceFiles(
            project.cwd,
            project.config.doctor?.clientEntries ?? [],
          ).map((file) => rel(project.cwd, file)),
        ),
        project.config.policy === undefined
          ? undefined
          : { cwd: project.cwd, path: project.config.policy },
      ),
  },
  { code: "PD059", groups: ["project"], run: pd059 },
  { code: "PD060", groups: ["project"], run: pd060 },
  { code: "PD002", groups: ["references"], run: pd002 },
  { code: "PD003", groups: ["ungranted"], run: pd003 },
  { code: "PD004", groups: ["catalog"], run: pd004 },
  {
    code: "PD067",
    groups: ["catalog", "operations"],
    when: (config) => config.operations !== undefined,
    run: pd067,
  },
  {
    code: "PD070",
    groups: ["catalog", "better-supabase"],
    when: (config) => config.policy !== undefined,
    run: pd070,
  },
  {
    code: "PD078",
    groups: ["supabase", "better-supabase"],
    when: (config) => config.supabase?.hook !== undefined,
    run: pd078,
  },
  { code: "PD079", groups: ["catalog", "better-supabase"], run: pd079 },
  {
    code: "PD080",
    groups: ["caching"],
    run: (project) =>
      pd080(project.sources(), project.config.doctor?.cacheHelpers),
  },
  {
    code: "PD081",
    groups: ["caching"],
    run: (project) =>
      pd081(project.sources(), project.config.doctor?.cacheHelpers),
  },
  {
    code: "PD082",
    groups: ["supabase", "better-supabase"],
    when: (config) => config.supabase?.hook !== undefined,
    run: pd082,
  },
  {
    code: "PD087",
    groups: ["supabase", "better-supabase"],
    when: (config) => config.supabase?.hook !== undefined,
    run: pd087,
  },
  {
    code: "PD083",
    groups: ["supabase"],
    run: (project) => pd083(project.cwd, project.config, project.sources()),
  },
  {
    code: "PD159",
    groups: ["supabase"],
    run: (project) => pd159(project.cwd, project.config, project.sources()),
  },
  { code: "PD163", groups: ["rls", "supabase"], run: pd163 },
  {
    code: "PD005",
    groups: ["skills"],
    run: (project) => pd005(project.cwd, project.files),
  },
  {
    code: "PD006",
    groups: ["typescript"],
    run: (project) => pd006(project.cwd),
  },
  {
    code: "PD007",
    groups: ["validation"],
    run: (project) => pd007(project.sources()),
  },
  {
    code: "PD008",
    groups: ["naming"],
    run: (project) => pd008(project.sources()),
  },
  {
    code: "PD009",
    groups: ["duplicates"],
    run: (project) => pd009(project.cwd, project.files),
  },
  {
    code: "PD010",
    groups: ["claims"],
    run: (project) => pd010(project.sources()),
  },
  {
    code: "PD011",
    groups: ["tenant"],
    run: (project) => pd011(project.sources()),
  },
  {
    code: "PD012",
    groups: ["drafts"],
    run: (project) => pd012(project.cwd, project.config, project.files),
  },
  {
    code: "PD013",
    groups: ["algorithms"],
    run: (project) => pd013(project.sources()),
  },
  {
    code: "PD014",
    groups: ["discovery"],
    run: (project) => pd014(project.sources()),
  },
  {
    code: "PD015",
    groups: ["typ"],
    run: (project) => pd015(project.sources()),
  },
  { code: "PD016", groups: ["rls"], run: pd016 },
  { code: "PD017", groups: ["sensitive"], run: pd017 },
  { code: "PD018", groups: ["separation"], run: pd018 },
  { code: "PD019", groups: ["jwt-roles"], run: pd019 },
  { code: "PD020", groups: ["hosted"], run: pd020 },
  {
    code: "PD021",
    groups: ["hosted"],
    run: (project) => pd021({ ...project, env: project.io.env ?? process.env }),
  },
  {
    code: "PD022",
    groups: ["views"],
    run: (project) => pd022(project.cwd, project.config, project.files),
  },
  { code: "PD023", groups: ["custom-roles"], run: pd023 },
  { code: "PD024", groups: ["self-approval"], run: pd024 },
  { code: "PD025", groups: ["scopes"], run: pd025 },
  { code: "PD026", groups: ["ownership"], run: pd026 },
  { code: "PD027", groups: ["rls", "context-refs"], run: pd027 },
  { code: "PD071", groups: ["rls"], run: pd071 },
  { code: "PD122", groups: ["rls"], run: pd122 },
  { code: "PD134", groups: ["rls"], run: pd134 },
  { code: "PD135", groups: ["rls"], run: pd135 },
  { code: "PD165", groups: ["rls", "ownership"], run: pd165 },
  { code: "PD072", groups: ["rls"], run: pd072 },
  { code: "PD073", groups: ["rls", "ownership"], run: pd073 },
  { code: "PD075", groups: ["rls"], run: pd075 },
  { code: "PD076", groups: ["rls"], run: pd076 },
  { code: "PD077", groups: ["rls", "scopes"], run: pd077 },
  {
    code: "PD028",
    groups: ["attrs", "supabase"],
    run: (project) =>
      pd028(project.cwd, project.config, attrsPlan, project.files),
  },
  { code: "PD029", groups: ["credentials"], run: pd029 },
  { code: "PD030", groups: ["fields"], run: pd030 },
  { code: "PD031", groups: ["graph"], run: pd031 },
  { code: "PD032", groups: ["graph", "rls"], run: pd032 },
  { code: "PD033", groups: ["activation"], run: pd033 },
  { code: "PD034", groups: ["break-glass"], run: pd034 },
  { code: "PD035", groups: ["support"], run: pd035 },
  {
    code: "PD036",
    groups: ["bola"],
    run: (project) => pd036(project.sources()),
  },
  { code: "PD037", groups: ["supabase", "row-conditions"], run: pd037 },
  {
    code: "PD039",
    groups: ["supabase", "helpers"],
    when: (config) => config.supabase?.hook !== undefined,
    run: supabaseSetup,
  },
  {
    code: "PD038",
    groups: ["supabase", "tenant"],
    when: (config) =>
      config.rls !== undefined || config.supabase?.hook !== undefined,
    run: (project) =>
      pd038(
        project.sources(),
        project.config.rls?.tenantClaim ?? supabaseTenantClaim,
        supabaseTenantClaim,
      ),
  },
  {
    code: "PD057",
    groups: ["supabase", "anonymous"],
    when: (config) => config.rls?.anonymousSignIns === "deny",
    run: (project) => pd057(project.sources()),
  },
  {
    code: "PD040",
    groups: ["supabase", "auth-role"],
    run: (project) => pd040(project.cwd, project.config, project.files),
  },
  {
    code: "PD041",
    groups: ["supabase", "capabilities"],
    run: (project) => pd041(project.sources()),
  },
  {
    code: "PD042",
    groups: ["supabase", "declarative"],
    run: (project) => pd042(project.cwd, project.config, project.files),
  },
  {
    code: "PD043",
    groups: ["supabase", "declarative"],
    run: (project) => pd043(project.cwd, project.config, project.files),
  },
  {
    code: "PD068",
    groups: ["supabase", "declarative"],
    run: (project) => pd068(project.cwd, project.config, project.files),
  },
  {
    code: "PD069",
    groups: ["supabase", "declarative"],
    run: (project) => pd069(project.cwd, project.config, project.files),
  },
  { code: "PD045", groups: ["supabase"], run: (project) => pd045(project.cwd) },
  { code: "PD136", groups: ["supabase"], run: (project) => pd136(project.cwd) },
  {
    code: "PD127",
    groups: ["supabase", "rls"],
    run: (project) => pd127(project.cwd, project.config),
  },
  {
    code: "PD074",
    groups: ["supabase", "helpers"],
    when: (config) => config.supabase?.hook !== undefined,
    run: (project) => pd074(project.cwd, project.config),
  },
  ...SQL_CHECKS.map(([code, check]): DoctorCheck => ({
    code,
    groups: ["supabase", "sql"],
    run: (project) => check(project.cwd, project.config, project.files),
  })),
  { code: "PD054", groups: ["supabase", "seeds"], run: pd054 },
  { code: "PD055", groups: ["custom-roles", "renamed"], run: pd055 },
  {
    code: "PD056",
    groups: ["sql", "shims"],
    run: (project) => pd056(project.cwd, project.config, project.files),
  },
  {
    code: "PD066",
    groups: ["sql", "shims"],
    when: (config) => config.rls?.migrate?.tables !== undefined,
    run: (project) => pd066(project.cwd, project.config, project.files),
  },
  {
    code: "PD085",
    database: true,
    groups: ["supabase", "hook"],
    when: (config) => config.supabase?.hook !== undefined,
    run: pd085,
  },
  {
    code: "PD167",
    database: true,
    groups: ["supabase", "hook"],
    when: (config) => config.supabase?.hook !== undefined,
    run: pd167,
  },
  { code: "PD058", groups: ["powersync"], run: pd058 },
  {
    code: "PD084",
    groups: ["powersync", "react-native"],
    run: (project) => pd084(project, project.sources()),
  },
  { code: "PD102", groups: ["powersync"], run: pd102 },
  { code: "PD086", groups: ["rls"], run: pd086 },
  {
    code: "PD061",
    groups: ["rls", "suspension"],
    when: (config) => config.rls?.suspension?.scopes !== undefined,
    run: pd061,
  },
  ...WRITE_CHECKS,
  { code: "PD157", groups: ["rls", "assignments"], run: pd157 },
  {
    code: "PD158",
    groups: ["supabase", "performance"],
    run: (project) => pd158(project.cwd, project.config, project.files),
  },
  { code: "PD091", groups: ["openapi"], when: pd091Applies, run: pd091 },
  { code: "PD092", groups: ["project"], run: pd092 },
  {
    code: "PD126",
    groups: ["project"],
    run: (project) => pd126(project.cwd, project.files),
  },
  { code: "PD094", groups: ["better-supabase"], run: pd094 },
  { code: "PD123", groups: ["better-supabase"], run: pd123 },
  {
    code: "PD095",
    groups: ["rls", "supabase"],
    run: (project) => pd095(project.cwd, project.files),
  },
  {
    code: "PD101",
    groups: ["rls", "supabase"],
    when: (config) =>
      Object.values(config.rls?.tables ?? {}).some(
        (entry) => typeof entry === "object" && "follows" in entry,
      ),
    run: (project) => pd101(project.cwd, project.config, project.files),
  },
  {
    code: "PD096",
    groups: ["supabase", "powersync"],
    run: (project) => pd096(project.config),
  },
  { code: "PD097", groups: ["rls", "seeds"], run: pd097 },
  {
    code: "PD098",
    groups: ["supabase", "pooling"],
    run: (project) => pd098(project.io.env ?? process.env),
  },
  {
    code: "PD099",
    groups: ["rls", "supabase"],
    run: (project) => pd099(project.cwd, project.files),
  },
  {
    code: "PD100",
    groups: ["better-supabase", "supabase"],
    run: (project) => pd100(project, project.sources()),
  },
  ...(
    [
      ["PD103", pd103],
      ["PD104", pd104],
      ["PD106", pd106],
      ["PD107", pd107],
      ["PD108", pd108],
      ["PD139", pd139],
    ] as const
  ).map(([code, check]): DoctorCheck => ({
    code,
    groups: ["rls", "sql", "performance"],
    run: (project) => check(project.cwd, project.config, project.files),
  })),
  ...(
    [
      ["PD146", ["rls", "sql", "performance"]],
      ["PD147", ["rls", "sql", "performance"]],
      ["PD148", ["rls", "sql", "policies"]],
      ["PD149", ["rls", "sql", "policies"]],
      ["PD150", ["rls", "sql", "policies"]],
      ["PD151", ["rls", "sql", "policies"]],
      ["PD152", ["rls", "sql", "policies"]],
      ["PD153", ["rls", "sql", "policies", "supabase"]],
      ["PD154", ["rls", "sql", "performance", "supabase"]],
      ["PD160", ["rls", "sql", "performance"]],
    ] as const
  ).map(([code, groups]): DoctorCheck => ({
    code,
    groups,
    run: (project) =>
      policyRule(code, project.cwd, project.config, project.files),
  })),
  {
    code: "PD115",
    groups: ["rls", "sql", "drift"],
    run: (project) => pd115(project.cwd, project.config, project.files),
  },
  {
    code: "PD105",
    groups: ["rls", "sql", "performance"],
    run: (project) => pd105(project.cwd, project.config, project.files),
  },
  {
    code: "PD109",
    groups: ["rls", "custom-roles", "performance"],
    run: (project) => pd109(project.config),
  },
  {
    code: "PD110",
    database: true,
    groups: ["supabase", "hook", "performance"],
    when: (config) => config.supabase?.hook !== undefined,
    run: (project) => pd110(project, eventsOf(project)),
  },
  {
    code: "PD114",
    groups: ["rls", "supabase", "hook", "performance"],
    when: (config) => config.supabase?.hook !== undefined,
    run: (project) => pd114(project.config),
  },
  { code: "PD111", groups: ["openapi", "mcp", "performance"], run: pd111 },
  {
    code: "PD112",
    groups: ["next", "snapshot", "performance"],
    when: (config) => config.policy !== undefined,
    run: pd112,
  },
  {
    code: "PD132",
    groups: ["snapshot", "performance"],
    when: (config) => config.budgets !== undefined,
    run: pd132,
  },
  {
    code: "PD133",
    groups: ["next", "snapshot", "performance"],
    run: (project) => pd133(project.sources()),
  },
  {
    code: "PD113",
    groups: ["supabase", "jwt"],
    run: (project) => pd113(project.sources()),
  },
  { code: "PD044", groups: ["next", "endpoint"], run: pd044 },
  {
    code: "PD116",
    groups: ["next", "actions"],
    run: (project) =>
      pd116(project.sources(), project.config.doctor?.actionGuards),
  },
  {
    code: "PD168",
    groups: ["audit"],
    when: (config) => config.doctor?.aiRecords === true,
    run: (project) => pd168(project.sources()),
  },
  {
    code: "PD141",
    groups: ["next"],
    run: (project) => pd141(project.sources()),
  },
  {
    code: "PD142",
    groups: ["next", "caching"],
    run: (project) => pd142(project.sources()),
  },
  {
    code: "PD143",
    groups: ["next"],
    run: (project) => pd143(project.sources()),
  },
  {
    code: "PD144",
    groups: ["next", "snapshot", "caching"],
    run: (project) => pd144(project.sources()),
  },
  { code: "PD065", groups: ["react-native", "endpoint"], run: pd065 },
  {
    code: "PD130",
    groups: ["next", "supabase", "performance"],
    run: (project) => pd130(project.sources()),
  },
  { code: "PD131", groups: ["rls", "supabase", "performance"], run: pd131 },
  { code: "PD128", groups: ["rls", "supabase"], run: pd128 },
  { code: "PD137", groups: ["rls", "supabase"], run: pd137 },
  { code: "PD155", groups: ["rls", "supabase", "sql"], run: pd155 },
  { code: "PD156", groups: ["rls", "supabase", "better-supabase"], run: pd156 },
  { code: "PD162", groups: ["rls", "supabase", "sql"], run: pd162 },
  { code: "PD164", groups: ["rls", "supabase"], run: pd164 },
  { code: "PD169", groups: ["policy", "rls", "supabase"], run: pd169 },
  { code: "PD170", groups: ["policy", "rls", "supabase"], run: pd170 },
  { code: "PD171", groups: ["policy"], run: pd171 },
  {
    code: "PD125",
    groups: ["supabase", "sql"],
    run: pd125,
    prestart: prestartPd125,
  },
  { code: "PD124", database: true, groups: ["supabase", "rls"], run: pd124 },
  {
    code: "PD138",
    database: true,
    groups: ["supabase", "performance"],
    when: (config) => config.supabase?.hook !== undefined,
    run: pd138,
  },
  {
    code: "PD120",
    groups: ["project"],
    run: (project) => pd120InProject(project.cwd),
  },
  {
    code: "PD121",
    groups: ["rls", "supabase"],
    when: (config) => config.rls !== undefined,
    run: (project) => pd121InProject(project.cwd),
  },
];

/**
 * One finding per code, target and message, so two files do not report the same
 * gap twice.
 */
function dedupe(findings: readonly DoctorFinding[]): readonly DoctorFinding[] {
  const seen = new Set<string>();
  const out: DoctorFinding[] = [];
  for (const finding of findings) {
    const key = `${finding.code}\u0000${finding.target ?? ""}\u0000${finding.message}`;
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);
    out.push(finding);
  }
  return out;
}

export type DoctorRunInput = {
  readonly cwd: string;
  readonly config: PermDockConfig;
  readonly only: readonly string[];
  readonly ignore?: readonly string[];
  /** Rewrite `doctor.baseline` to accept this run's errors and warnings. */
  readonly updateBaseline?: boolean;
  readonly json: boolean;
  readonly fix: boolean;
  readonly strict: boolean;
  readonly color: boolean;
  readonly now: Date;
  readonly io: CliIo;
  /** From `--db-url-stdin`: the checks that run SQL connect to it. */
  readonly db?: string;
  readonly connect?: SqlConnect;
  /**
   * Where SQL facts persist between runs, keyed on content hash; without it
   * they last for this run.
   */
  readonly cacheDir?: string;
  /** Print each check's time and the heap after it to stderr. */
  readonly profile?: boolean;
};

/**
 * Runs the selected checks. Every check reads SQL through one memo, so a file
 * several checks read is parsed once.
 */
export function runDoctor(input: DoctorRunInput): Promise<CommandResult> {
  return withSqlMemo({ cacheDir: input.cacheDir }, () => doctorRun(input));
}

async function doctorRun(input: DoctorRunInput): Promise<CommandResult> {
  const wanted = new Set(input.only.map((item) => item.toLowerCase()));
  const unknown = unknownOnly(wanted);
  if (unknown !== undefined) {
    return { code: 2, output: unknown };
  }
  const fixed: string[] = [];
  if (input.fix) {
    const skills = runSkillsInstall({ cwd: input.cwd, agents: [] });
    fixed.push(`skills: ${skills.output}`);
    const collected = await runCollect({
      cwd: input.cwd,
      config: input.config,
      collect: input.config.collect ?? {},
      check: false,
      now: input.now,
      io: input.io,
    });
    fixed.push(`catalog: ${collected.message.trim()}`);
  }
  const project = loadProject({
    ...input,
    ...(input.db === undefined
      ? {}
      : {
          database: {
            url: input.db,
            connect: input.connect ?? pgConnector("permdock doctor", input.cwd),
          },
        }),
  });
  const overrides = severityOverrides(input.config.doctor?.severity);
  const [skipped, accepted] = splitSkips(input.ignore ?? []);
  const unknownSkip = unknownCheck(skipped, "--ignore");
  if (unknownSkip !== undefined) {
    return { code: 2, output: unknownSkip };
  }
  const selected = (check: DoctorCheck): boolean =>
    overrides.get(check.code) !== "off" &&
    !skipped.has(check.code.toLowerCase()) &&
    !check.groups.some((group) => skipped.has(group)) &&
    (wanted.size === 0 ||
      wanted.has(check.code.toLowerCase()) ||
      check.groups.some((group) => wanted.has(group)));

  const collected: DoctorFinding[] = [];
  const judged = new Set<string>();
  const timings: CheckTiming[] = [];
  for (const check of DOCTOR_CHECKS.filter(selected)) {
    if (check.when?.(input.config) !== false) check.prestart?.(project);
  }
  for (const check of DOCTOR_CHECKS) {
    if (check.when !== undefined && !check.when(input.config)) {
      continue;
    }
    if (selected(check)) {
      if (check.database === undefined || input.db !== undefined) {
        judged.add(check.code);
      }
      const level = overrides.get(check.code);
      const started = performance.now();
      const found = dedupe(await check.run(project));
      if (input.profile === true) {
        timings.push({
          code: check.code,
          ms: performance.now() - started,
          heap: process.memoryUsage().heapUsed,
        });
      }
      collected.push(
        ...(level === undefined || level === "off"
          ? found
          : found.map((finding) => ({ ...finding, severity: level }))),
      );
    }
  }
  if (input.profile === true) {
    input.io.stderr(formatProfile(timings));
  }
  const { findings, ignored, wrote } = settleBaseline({
    cwd: input.cwd,
    config: input.config,
    findings: collected.map(reported),
    judged: (code) => judged.has(code),
    ignore: accepted,
    update: input.updateBaseline === true,
  });
  if (wrote !== undefined) {
    fixed.push(`baseline: ${wrote}`);
  }

  const errors = findings.filter((item) => item.severity === "error").length;
  const warnings = findings.filter(
    (item) => item.severity === "warning",
  ).length;
  const report: DoctorReport = {
    $schema: DOCTOR_REPORT_SCHEMA,
    fixed,
    findings,
    ignored,
    errors,
    warnings,
  };
  const code: 0 | 1 = errors > 0 || (input.strict && warnings > 0) ? 1 : 0;
  return {
    code,
    output: input.json
      ? `${JSON.stringify(report, null, 2)}\n`
      : formatDoctor(report, input.color),
    findings: findings.map((item) =>
      findingOf({ ...item, docs: `${DOCS_BASE}/doctor#checks` }),
    ),
  };
}

type CheckTiming = {
  readonly code: string;
  readonly ms: number;
  /** `heapUsed` in bytes once the check returned. */
  readonly heap: number;
};

const MB = 1024 * 1024;

/**
 * `--profile`: the checks slowest first. A check that is first to read the
 * sources, the policy or the SQL files pays for the read; the checks after it
 * reuse what it read.
 */
function formatProfile(timings: readonly CheckTiming[]): string {
  const total = timings.reduce((sum, timing) => sum + timing.ms, 0);
  const lines = [
    "doctor profile: check, time, heap after the check",
    ...timings
      .toSorted((left, right) => right.ms - left.ms)
      .map(
        (timing) =>
          `  ${timing.code.padEnd(6)} ${String(Math.round(timing.ms)).padStart(7)} ms ${String(Math.round(timing.heap / MB)).padStart(6)} MB`,
      ),
    `  total  ${String(Math.round(total)).padStart(7)} ms, peak RSS ${String(Math.round((process.resourceUsage().maxRSS * 1024) / MB))} MB`,
  ];
  return lines.join("\n");
}

/**
 * PD059: the configured policy module throws or exports no policy, so every
 * policy check is skipped.
 */
async function pd059(project: Project): Promise<readonly DoctorFinding[]> {
  const load = await project.policyLoad();
  if (load.status !== "failed") {
    return [];
  }
  return [
    {
      code: "PD059",
      severity: "error",
      target: load.path,
      message: `policy module ${load.path} did not load (${load.message}), so doctor skipped every check that reads the policy`,
      fix: "fix the module so it exports policy from definePolicy, or point policy in permdock.config.ts at the module that does",
    },
  ];
}

/**
 * PD060: a source file under srcPath has a syntax error, so collect and usage
 * miss what it references.
 */
async function pd060(project: Project): Promise<readonly DoctorFinding[]> {
  const collected = await project.collected();
  return (collected.scan?.unparsed ?? []).map((item) => ({
    code: "PD060",
    severity: "warning" as const,
    target: `${item.file}:${String(item.line)}`,
    message: `${item.file}:${String(item.line)} does not parse (${item.message}), so the catalog and usage report miss the permissions it references`,
    fix: "fix the syntax error, or exclude the file from collect.srcPath",
  }));
}

/**
 * A usage message for the first `--only` value that names no check code or
 * group.
 */
function unknownOnly(wanted: ReadonlySet<string>): string | undefined {
  return unknownCheck(wanted, "--only");
}

function knownChecks(): ReadonlySet<string> {
  const known = new Set<string>();
  for (const check of DOCTOR_CHECKS) {
    known.add(check.code.toLowerCase());
    for (const group of check.groups) {
      known.add(group);
    }
  }
  return known;
}

function unknownCheck(
  wanted: ReadonlySet<string>,
  flag: string,
): string | undefined {
  const known = knownChecks();
  for (const item of wanted) {
    if (!known.has(item)) {
      const suggestion = didYouMean(item, [...known]);
      return `doctor: ${flag} ${item} names no check code or group${suggestion === undefined ? "" : `. Did you mean ${suggestion}?`}`;
    }
  }
  return undefined;
}

/**
 * `--ignore` values split into the checks to skip (a code or group, with no
 * `:`) and the finding ids to accept (`code:target`).
 */
function splitSkips(
  ignore: readonly string[],
): readonly [ReadonlySet<string>, readonly string[]] {
  const skipped = new Set<string>();
  const accepted: string[] = [];
  for (const item of ignore) {
    if (item.includes(":")) {
      accepted.push(item);
    } else {
      skipped.add(item.toLowerCase());
    }
  }
  return [skipped, accepted];
}

function isOverride(value: unknown): value is DoctorSeverityOverride {
  return (
    typeof value === "string" &&
    ["off", "info", "warning", "error"].includes(value)
  );
}

/** `doctor.severity` checked against the check codes, keyed by code. */
function severityOverrides(
  raw: unknown,
): ReadonlyMap<string, DoctorSeverityOverride> {
  if (raw === undefined) {
    return new Map();
  }
  if (!isRecord(raw)) {
    throw configError(
      "PermDock CLI: doctor.severity must map check codes to 'off', 'info', 'warning' or 'error'",
    );
  }
  const codes = new Set<string>(DOCTOR_CHECKS.map(({ code }) => code));
  const out = new Map<string, DoctorSeverityOverride>();
  for (const [code, level] of Object.entries(raw)) {
    const upper = code.toUpperCase();
    if (!codes.has(upper)) {
      const suggestion = didYouMean(upper, [...codes]);
      throw configError(
        `PermDock CLI: doctor.severity.${code} names no check code${suggestion === undefined ? "" : `. Did you mean ${suggestion}?`}`,
      );
    }
    if (!isOverride(level)) {
      throw configError(
        `PermDock CLI: doctor.severity.${code} must be 'off', 'info', 'warning' or 'error', not ${JSON.stringify(level)}`,
      );
    }
    out.set(upper, level);
  }
  return out;
}

function formatDoctor(report: DoctorReport, color: boolean): string {
  const style = createStyle(color);
  const lines = [style.paint("bold", "permdock doctor"), ""];
  for (const change of report.fixed) {
    lines.push(`  ${style.okMark} fixed ${change}`);
  }
  if (report.fixed.length > 0) {
    lines.push("");
  }
  for (const finding of report.findings) {
    const mark = markOf(finding.severity, style);
    lines.push(
      `  ${mark} ${style.paint("bold", finding.code)}  ${finding.message}`,
    );
    lines.push(
      `           ${style.paint("dim", `fix: ${finding.fix} [${finding.id}]`)}`,
    );
  }
  for (const item of report.ignored) {
    lines.push(`  ${style.paint("dim", `ignored ${item.id}: ${item.reason}`)}`);
  }
  if (report.findings.length === 0) {
    lines.push("  no findings");
  }
  lines.push("");
  const notes = report.findings.filter(
    (finding) => finding.severity === "info",
  ).length;
  lines.push(
    `  ${String(report.errors)} error${report.errors === 1 ? "" : "s"}, ${String(report.warnings)} warning${report.warnings === 1 ? "" : "s"}${notes === 0 ? "" : `, ${String(notes)} note${notes === 1 ? "" : "s"}`}`,
  );
  return `${lines.join("\n")}\n`;
}

function markOf(severity: DoctorSeverity, style: Style): string {
  switch (severity) {
    case "error":
      return style.errorMark;
    case "warning":
      return style.warnMark;
    case "info":
      return style.infoMark;
    default: {
      const unknown: never = severity;
      return unknown;
    }
  }
}
