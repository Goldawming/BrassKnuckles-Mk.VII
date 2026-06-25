import { describe, expect, test } from "bun:test"
import { Effect, Layer, ManagedRuntime } from "effect"
import { AppFileSystem } from "@numasec/shared/filesystem"
import { Agent } from "../../src/agent/agent"
import { Bus } from "../../src/bus"
import { Operation } from "../../src/core/operation"
import { Cyber } from "../../src/core/cyber"
import { AppRuntime } from "../../src/effect/app-runtime"
import { Format } from "../../src/format"
import { Instance } from "../../src/project/instance"
import { SessionID, MessageID } from "../../src/session/schema"
import { Truncate } from "../../src/tool"
import { ActiveWebScanTool, _deps } from "../../src/tool/active-web-scan"
import { tmpdir } from "../fixture/fixture"

const runtime = ManagedRuntime.make(
  Layer.mergeAll(
    AppFileSystem.defaultLayer,
    Format.defaultLayer,
    Bus.layer,
    Truncate.defaultLayer,
    Agent.defaultLayer,
  ),
)

const baseCtx = {
  sessionID: SessionID.make("ses_test"),
  messageID: MessageID.make(""),
  callID: "",
  agent: "security",
  abort: AbortSignal.any([]),
  messages: [],
  metadata: () => Effect.void,
  extra: {},
  ask: () => Effect.succeed(undefined as any),
} as any

async function exec(params: Record<string, unknown>) {
  return await runtime.runPromise(
    Effect.gen(function* () {
      const info = yield* ActiveWebScanTool
      const tool = yield* info.init()
      return yield* tool.execute(params as any, baseCtx)
    }) as any,
  )
}

const SAMPLE_LINE = JSON.stringify({
  "template-id": "CVE-2026-0002-rce",
  "matched-at": "https://target.test/api/ping",
  host: "https://target.test",
  type: "http",
  info: {
    name: "Example RCE",
    severity: "critical",
    tags: ["cve", "rce"],
    classification: { "cve-id": ["CVE-2026-0002"] },
  },
})

describe("tool/active-web-scan", () => {
  test("reports clean adapter absence when nuclei is missing", async () => {
    await using fixture = await tmpdir()
    const saved = _deps.which
    _deps.which = () => null
    try {
      await Instance.provide({
        directory: fixture.path,
        fn: async () => {
          const result: any = await exec({ target: "https://target.test", mode: "quick" })
          expect(result.title).toContain("active web scan")
          expect(result.metadata.available).toBe(false)
          expect(result.metadata.adapter).toBe("nuclei")
          expect(result.metadata.target_kind).toBe("url")
          expect(result.metadata.target).toBe("https://target.test")
          expect(result.output).toContain('Required adapter "nuclei" is not installed')
        },
      })
    } finally {
      _deps.which = saved
    }
  })

  test("runs nuclei in quick mode with a severity filter when adapter is present", async () => {
    await using fixture = await tmpdir()
    const whichSaved = _deps.which
    const runSaved = _deps.run
    _deps.which = () => "/usr/bin/nuclei"
    _deps.run = (argv) =>
      Effect.succeed({
        argv,
        stdout: "",
        stderr: "",
        exitCode: 0,
      } as any)
    try {
      await Instance.provide({
        directory: fixture.path,
        fn: async () => {
          const result: any = await exec({ target: "https://target.test", mode: "quick" })
          expect(result.metadata.available).toBe(true)
          expect(result.metadata.adapter).toBe("nuclei")
          expect(result.metadata.mode).toBe("quick")
          expect(result.metadata.command).toEqual([
            "nuclei",
            "-target",
            "https://target.test",
            "-jsonl",
            "-silent",
            "-severity",
            "critical,high",
          ])
          expect(result.output).toContain("no matches")
        },
      })
    } finally {
      _deps.which = whichSaved
      _deps.run = runSaved
    }
  })

  test("runs nuclei in full mode without a severity filter", async () => {
    await using fixture = await tmpdir()
    const whichSaved = _deps.which
    const runSaved = _deps.run
    _deps.which = () => "/usr/bin/nuclei"
    _deps.run = (argv) =>
      Effect.succeed({
        argv,
        stdout: SAMPLE_LINE,
        stderr: "",
        exitCode: 0,
      } as any)
    try {
      await Instance.provide({
        directory: fixture.path,
        fn: async () => {
          const result: any = await exec({ target: "https://target.test", mode: "full" })
          expect(result.metadata.mode).toBe("full")
          expect(result.metadata.command).toEqual([
            "nuclei",
            "-target",
            "https://target.test",
            "-jsonl",
            "-silent",
          ])
          expect(result.output).toContain("CVE-2026-0002-rce")
        },
      })
    } finally {
      _deps.which = whichSaved
      _deps.run = runSaved
    }
  })

  test("writes a url fact, a finding candidate and a relation into the cyber kernel", async () => {
    await using fixture = await tmpdir({ git: true })
    const whichSaved = _deps.which
    const runSaved = _deps.run
    _deps.which = () => "/usr/bin/nuclei"
    _deps.run = () =>
      Effect.succeed({
        argv: ["nuclei"],
        stdout: SAMPLE_LINE,
        stderr: "",
        exitCode: 0,
      } as any)
    try {
      await Instance.provide({
        directory: fixture.path,
        fn: async () => {
          const op = await Operation.create({ workspace: fixture.path, label: "ActiveWeb", kind: "appsec" })
          await exec({ target: "https://target.test", mode: "full" })
          const facts = await AppRuntime.runPromise(Cyber.listFacts({ operation_slug: op.slug, limit: 100 }))
          const relations = await AppRuntime.runPromise(Cyber.listRelations({ operation_slug: op.slug, limit: 100 }))
          const ledger = await AppRuntime.runPromise(Cyber.listLedger({ operation_slug: op.slug, limit: 100 }))

          expect(facts.some((item) => item.entity_kind === "url" && item.entity_key === "https://target.test")).toBe(
            true,
          )
          expect(
            facts.some(
              (item) =>
                item.entity_kind === "finding_candidate" &&
                item.entity_key === "https://target.test:CVE-2026-0002-rce" &&
                item.fact_name === "active_web_finding",
            ),
          ).toBe(true)
          expect(
            relations.some(
              (item) =>
                item.relation === "has_candidate" &&
                item.src_key === "https://target.test" &&
                item.dst_key === "https://target.test:CVE-2026-0002-rce",
            ),
          ).toBe(true)
          expect(ledger.some((item) => item.source === "active_web_scan" && item.summary?.includes("target.test"))).toBe(
            true,
          )
        },
      })
    } finally {
      _deps.which = whichSaved
      _deps.run = runSaved
    }
  })

  test("treats lines that fail to parse as a parser problem, not zero findings", async () => {
    await using fixture = await tmpdir({ git: true })
    const whichSaved = _deps.which
    const runSaved = _deps.run
    _deps.which = () => "/usr/bin/nuclei"
    _deps.run = () =>
      Effect.succeed({
        argv: ["nuclei"],
        stdout: "not-json-at-all",
        stderr: "",
        exitCode: 0,
      } as any)
    try {
      await Instance.provide({
        directory: fixture.path,
        fn: async () => {
          const op = await Operation.create({ workspace: fixture.path, label: "ActiveWeb", kind: "appsec" })
          await exec({ target: "https://target.test", mode: "full" })
          const facts = await AppRuntime.runPromise(Cyber.listFacts({ operation_slug: op.slug, limit: 100 }))
          const summaryFact = facts.find(
            (item) => item.entity_kind === "url" && item.fact_name === "nuclei_summary",
          )
          expect((summaryFact?.value_json as any)?.parse_error).toBe(true)
        },
      })
    } finally {
      _deps.which = whichSaved
      _deps.run = runSaved
    }
  })

  test("throws when nuclei exits non-zero", async () => {
    await using fixture = await tmpdir()
    const whichSaved = _deps.which
    const runSaved = _deps.run
    _deps.which = () => "/usr/bin/nuclei"
    _deps.run = () =>
      Effect.succeed({
        argv: ["nuclei"],
        stdout: "",
        stderr: "boom",
        exitCode: 1,
      } as any)
    try {
      await Instance.provide({
        directory: fixture.path,
        fn: async () => {
          await expect(exec({ target: "https://target.test", mode: "full" })).rejects.toThrow(
            "nuclei exited with code 1: boom",
          )
        },
      })
    } finally {
      _deps.which = whichSaved
      _deps.run = runSaved
    }
  })

  test("parameter descriptions match expected clarity", async () => {
    const info = await runtime.runPromise(ActiveWebScanTool)
    const tool = await runtime.runPromise(info.init())
    const schema = tool.parameters.shape

    expect(schema.target.description).toContain("URL")
    expect(schema.mode.description).toContain("quick")
    expect(schema.mode.description).toContain("full")
    expect(schema.mode.description).toMatch(/CRITICAL.*HIGH|HIGH.*CRITICAL/)
  })
})
