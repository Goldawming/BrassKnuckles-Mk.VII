import { describe, expect, test } from "bun:test"
import { buildKaliInventory, findKaliToolCard, renderKaliCards, renderKaliInventory } from "../../../src/core/kali/catalog"

describe("core/kali/catalog", () => {
  test("builds deterministic inventory from injected which function", () => {
    const inventory = buildKaliInventory({
      which: (name) => (["nmap", "nuclei", "msfconsole"].includes(name) ? `/usr/bin/${name}` : null),
    })

    expect(inventory.total).toBeGreaterThan(20)
    expect(inventory.present).toBe(3)
    expect(inventory.categories.recon.present).toBeGreaterThanOrEqual(1)
    expect(inventory.categories.vuln_scanning.present).toBeGreaterThanOrEqual(1)
    expect(inventory.categories.exploitation_framework.present).toBeGreaterThanOrEqual(1)
  })

  test("finds aliases and renders cards with evidence guidance", () => {
    const card = findKaliToolCard("zaproxy")
    expect(card?.name).toBe("zap-baseline.py")

    const output = renderKaliCards([card!])
    expect(output).toContain("Evidence to capture")
    expect(output).toContain("active scan mode without explicit approval")
  })

  test("renders filtered inventory without missing tools", () => {
    const inventory = buildKaliInventory({
      which: (name) => (name === "nmap" ? "/usr/bin/nmap" : null),
    })

    const output = renderKaliInventory({ inventory, category: "recon", includeMissing: false })
    expect(output).toContain("ok nmap")
    expect(output).not.toContain("missing masscan")
  })
})
