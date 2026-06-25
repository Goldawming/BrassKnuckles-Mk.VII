import z from "zod"
import { Effect } from "effect"
import * as Tool from "./tool"
import DESCRIPTION from "./active-web-scan.txt"
import { runProcess } from "./process"
import { Cyber } from "@/core/cyber"
import { Evidence } from "@/core/evidence"
import { autoEnrichKnowledge } from "@/core/knowledge"
import { Instance } from "@/project/instance"

const parameters = z.object({
  target: z
    .string()
    .min(1)
    .describe(
      "fully-qualified URL or host being probed (e.g., https://app.example.com, http://localhost:3000)",
    ),
  mode: z
    .enum(["quick", "full"])
    .default("quick")
    .describe(
      "scan depth: quick restricts templates to CRITICAL and HIGH severity; full runs the default template set across all severities",
    ),
})

type Params = z.infer<typeof parameters>
type Metadata = {
  available: boolean
  adapter: "nuclei"
  target_kind: "url"
  target: string
  mode: "quick" | "full"
  command?: string[]
  exit_code?: number
}

type NucleiLine = {
  "template-id"?: string
  "matched-at"?: string
  host?: string
  type?: string
  info?: {
    name?: string
    severity?: string
    tags?: string[]
    classification?: {
      "cve-id"?: string[]
      "cwe-id"?: string[]
    }
  }
}

function summarize(output: string) {
  const lines = output
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean)

  if (lines.length === 0) {
    return { result_count: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0, findings: [] }
  }

  const findings: Array<Record<string, unknown>> = []
  let parsedAny = false
  let critical = 0
  let high = 0
  let medium = 0
  let low = 0
  let infoCount = 0

  for (const line of lines) {
    let parsed: NucleiLine
    try {
      parsed = JSON.parse(line)
    } catch {
      continue
    }
    parsedAny = true

    const severity = (parsed.info?.severity ?? "unknown").toLowerCase()
    if (severity === "critical") critical += 1
    else if (severity === "high") high += 1
    else if (severity === "medium") medium += 1
    else if (severity === "low") low += 1
    else if (severity === "info") infoCount += 1

    if (findings.length < 100) {
      findings.push({
        kind: "active_web_finding",
        template_id: parsed["template-id"],
        name: parsed.info?.name,
        severity,
        type: parsed.type,
        host: parsed.host,
        matched_at: parsed["matched-at"],
        tags: parsed.info?.tags,
        cve: parsed.info?.classification?.["cve-id"],
      })
    }
  }

  // every line failed to parse: this is a real adapter/parser problem, not "no findings"
  if (!parsedAny) return undefined

  return {
    result_count: lines.length,
    critical,
    high,
    medium,
    low,
    info: infoCount,
    findings,
  }
}

export const _deps = {
  which: (name: string) => Bun.which(name),
  run: (argv: string[]) => Effect.promise(() => runProcess(argv)),
}

function buildCommand(params: Params) {
  const base = ["nuclei", "-target", params.target, "-jsonl", "-silent"]
  if (params.mode === "quick") {
    return [...base, "-severity", "critical,high"]
  }
  return base
}

export const ActiveWebScanTool = Tool.define<typeof parameters, Metadata, never>(
  "active_web_scan",
  Effect.gen(function* () {
    return {
      description: DESCRIPTION,
      parameters,
      execute: (params: Params, ctx: Tool.Context<Metadata>) =>
        Effect.gen(function* () {
          if (!_deps.which("nuclei")) {
            return {
              title: "active web scan · adapter unavailable",
              output: 'Required adapter "nuclei" is not installed. Install it to run active-web-scan.',
              metadata: {
                available: false,
                adapter: "nuclei",
                target_kind: "url",
                target: params.target,
                mode: params.mode,
              } satisfies Metadata,
            }
          }

          const command = buildCommand(params)
          yield* ctx.ask({
            permission: "active_web_scan",
            patterns: [`${params.mode}:${params.target}`],
            always: [],
            metadata: {
              available: true,
              adapter: "nuclei",
              target_kind: "url",
              target: params.target,
              mode: params.mode,
              command,
            },
          })

          const result = yield* _deps.run(command)
          if (result.exitCode !== 0) {
            throw new Error(
              `nuclei exited with code ${result.exitCode}${result.stderr ? `: ${result.stderr.trim()}` : ""}`,
            )
          }

          const toolResult = {
            title: "active web scan · nuclei",
            output: result.stdout || "nuclei completed with no matches",
            metadata: {
              available: true,
              adapter: "nuclei",
              target_kind: "url",
              target: params.target,
              mode: params.mode,
              command,
              exit_code: result.exitCode,
            } satisfies Metadata,
          }

          const workspace = Instance.directory
          const slug = yield* Tool.resolveOperationSlug(ctx, workspace)
          const evidence =
            !slug
              ? undefined
              : yield* Effect.promise(() =>
                  Evidence.put(workspace, slug, toolResult.output, {
                    mime: "application/x-ndjson",
                    ext: "jsonl",
                    label: `active web scan ${params.target}`,
                    source: "active_web_scan",
                  }),
                )
          const evidenceRefs = evidence ? [evidence.sha256] : undefined
          const summary = summarize(toolResult.output)

          const eventID = yield* Cyber.appendLedger({
            operation_slug: slug,
            kind: "fact.observed",
            source: "active_web_scan",
            summary: `active web scan ${params.target}`,
            session_id: ctx.sessionID,
            message_id: ctx.messageID,
            evidence_refs: evidenceRefs,
            data: {
              target: params.target,
              mode: params.mode,
              adapter: "nuclei",
              result_count: summary?.result_count ?? null,
              critical: summary?.critical ?? null,
              high: summary?.high ?? null,
            },
          }).pipe(Effect.catch(() => Effect.succeed("")))

          yield* Cyber.upsertFact({
            operation_slug: slug,
            entity_kind: "url",
            entity_key: params.target,
            fact_name: "nuclei_summary",
            value_json: summary ?? { parse_error: true },
            writer_kind: "tool",
            status: "observed",
            confidence: 1000,
            source_event_id: eventID || undefined,
            evidence_refs: evidenceRefs,
          }).pipe(Effect.catch(() => Effect.succeed("")))

          for (const item of summary?.findings ?? []) {
            const templateID = typeof item.template_id === "string" ? item.template_id : undefined
            if (!templateID) continue
            const entityKey = `${params.target}:${templateID}`
            yield* Cyber.upsertFact({
              operation_slug: slug,
              entity_kind: "finding_candidate",
              entity_key: entityKey,
              fact_name: "active_web_finding",
              value_json: item,
              writer_kind: "parser",
              status: "candidate",
              confidence: 750,
              source_event_id: eventID || undefined,
              evidence_refs: evidenceRefs,
            }).pipe(Effect.catch(() => Effect.succeed("")))
            yield* Cyber.upsertRelation({
              operation_slug: slug,
              src_kind: "url",
              src_key: params.target,
              relation: "has_candidate",
              dst_kind: "finding_candidate",
              dst_key: entityKey,
              writer_kind: "parser",
              status: "candidate",
              confidence: 750,
              source_event_id: eventID || undefined,
              evidence_refs: evidenceRefs,
            }).pipe(Effect.catch(() => Effect.succeed("")))
          }

          yield* autoEnrichKnowledge({
            workspace,
            operation_slug: slug,
            session_id: ctx.sessionID,
            message_id: ctx.messageID,
            source: "active_web_scan",
            items: (summary?.findings ?? [])
              .filter((item) => Array.isArray(item.cve) && (item.cve as string[]).length > 0)
              .slice(0, 6)
              .flatMap((item) =>
                (item.cve as string[]).map((cve) => ({
                  intent: "vuln_intel" as const,
                  action: "prioritize" as const,
                  query: cve,
                  observed_refs: [`url:${params.target}`],
                  limit: 5,
                })),
              ),
          }).pipe(Effect.catch(() => Effect.succeed(undefined)))

          return toolResult
        }).pipe(Effect.orDie),
    }
  }),
)
