import z from "zod"
import { Effect } from "effect"
import * as Tool from "./tool"
import DESCRIPTION from "./kali-inventory.txt"
import {
  buildKaliInventory,
  findKaliToolCard,
  KALI_TOOL_CATEGORIES,
  renderKaliCards,
  renderKaliInventory,
  type KaliToolCategory,
} from "@/core/kali/catalog"

const parameters = z.object({
  action: z.enum(["summary", "list", "card"]).default("summary"),
  category: z.enum(KALI_TOOL_CATEGORIES).optional().describe("Optional category filter for summary/list output"),
  names: z.array(z.string()).optional().describe("Tool names for action=card, for example ['nmap', 'nuclei']"),
  include_missing: z.boolean().default(true).describe("When false, list only tools currently present on PATH"),
})

type Params = z.infer<typeof parameters>
type Metadata = {
  action: Params["action"]
  present: number
  total: number
  missing: number
  category?: KaliToolCategory
  requested?: string[]
  matched?: string[]
  side_effects: Tool.SideEffectCategory[]
}

const which = (name: string) => Bun.which(name)

export const KaliInventoryTool = Tool.define<typeof parameters, Metadata, never>(
  "kali_inventory",
  Effect.gen(function* () {
    return {
      description: DESCRIPTION,
      parameters,
      execute: (params: Params) =>
        Effect.gen(function* () {
          const inventory = buildKaliInventory({ which })

          if (params.action === "card") {
            const requested = params.names?.length ? params.names : ["nmap", "httpx", "nuclei", "ffuf", "sqlmap", "msfconsole"]
            const cards = requested
              .map((name) => {
                const card = findKaliToolCard(name)
                if (!card) return undefined
                return inventory.tools.find((tool) => tool.name === card.name)
              })
              .filter((card): card is NonNullable<typeof card> => Boolean(card))

            return {
              title: `kali inventory · cards · ${cards.length}/${requested.length}`,
              output: renderKaliCards(cards),
              metadata: {
                action: params.action,
                present: inventory.present,
                total: inventory.total,
                missing: inventory.missing,
                requested,
                matched: cards.map((card) => card.name),
                side_effects: Tool.sideEffects("read_only"),
              },
            }
          }

          return {
            title: `kali inventory · ${inventory.present}/${inventory.total}`,
            output: renderKaliInventory({
              inventory,
              category: params.category,
              includeMissing: params.include_missing,
            }),
            metadata: {
              action: params.action,
              present: inventory.present,
              total: inventory.total,
              missing: inventory.missing,
              category: params.category,
              side_effects: Tool.sideEffects("read_only"),
            },
          }
        }),
    }
  }),
)
