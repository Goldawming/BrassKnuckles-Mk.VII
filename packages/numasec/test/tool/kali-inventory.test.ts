import { describe, expect, test } from "bun:test"
import { Effect, Layer, ManagedRuntime } from "effect"
import { AppFileSystem } from "@numasec/shared/filesystem"
import { Agent } from "../../src/agent/agent"
import { Bus } from "../../src/bus"
import { Format } from "../../src/format"
import { Instance } from "../../src/project/instance"
import { Truncate } from "../../src/tool"
import { KaliInventoryTool } from "../../src/tool/kali-inventory"
import { SessionID, MessageID } from "../../src/session/schema"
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
  await using fixture = await tmpdir()
  return await Instance.provide({
    directory: fixture.path,
    fn: () =>
      runtime.runPromise(
        Effect.gen(function* () {
          const info = yield* KaliInventoryTool
          const tool = yield* info.init()
          return yield* tool.execute(params as any, baseCtx)
        }) as any,
      ),
  })
}

describe("tool/kali-inventory", () => {
  test("returns read-only summary metadata", async () => {
    const result: any = await exec({ action: "summary" })
    expect(result.title).toContain("kali inventory")
    expect(result.output).toContain("# Kali tool inventory")
    expect(result.metadata.side_effects).toEqual(["read_only"])
    expect(typeof result.metadata.present).toBe("number")
  })

  test("returns requested cards", async () => {
    const result: any = await exec({ action: "card", names: ["nmap", "nuclei"] })
    expect(result.output).toContain("## nmap")
    expect(result.output).toContain("## nuclei")
    expect(result.output).toContain("Evidence to capture")
    expect(result.metadata.matched).toEqual(["nmap", "nuclei"])
  })
})
