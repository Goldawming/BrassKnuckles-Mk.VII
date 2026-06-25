export const KALI_TOOL_CATEGORIES = [
  "recon",
  "dns",
  "web",
  "vuln_scanning",
  "exploitation_framework",
  "password_audit",
  "forensics",
  "wireless",
  "cloud",
  "container_iac",
  "utility",
] as const

export type KaliToolCategory = (typeof KALI_TOOL_CATEGORIES)[number]
export type KaliToolRisk = "low" | "medium" | "high" | "critical"

export type KaliToolCard = {
  name: string
  aliases?: string[]
  category: KaliToolCategory
  risk: KaliToolRisk
  useFor: string
  safeDefaults: string[]
  evidence: string[]
  avoid: string[]
  notes?: string[]
}

export type KaliToolInventoryItem = KaliToolCard & {
  present: boolean
  path?: string
}

export type KaliInventory = {
  total: number
  present: number
  missing: number
  categories: Record<KaliToolCategory, { total: number; present: number }>
  tools: KaliToolInventoryItem[]
}

export type KaliCatalogDeps = {
  which(name: string): string | null | undefined
}

const scopeNote = "Keep targets inside the active engagement scope and record command, target, output, and timestamp as evidence."

export const KALI_TOOL_CARDS: KaliToolCard[] = [
  {
    name: "nmap",
    category: "recon",
    risk: "medium",
    useFor: "Port, service, script, and network path discovery.",
    safeDefaults: ["-sV", "-Pn when ping is blocked", "--reason", "-oA <evidence-prefix>"],
    evidence: ["normal output", "XML/grepable output", "service/version table"],
    avoid: ["very broad ranges without explicit scope", "aggressive scripts before basic service discovery"],
    notes: [scopeNote],
  },
  {
    name: "masscan",
    category: "recon",
    risk: "high",
    useFor: "Fast port discovery on explicitly scoped ranges.",
    safeDefaults: ["--rate bounded to ROE", "--ports explicit list", "--exclude-file when provided"],
    evidence: ["raw results", "rate/port configuration", "target range"],
    avoid: ["internet-scale scans", "default high rate against fragile networks"],
    notes: [scopeNote],
  },
  {
    name: "rustscan",
    category: "recon",
    risk: "medium",
    useFor: "Fast initial port discovery with handoff to nmap.",
    safeDefaults: ["--ulimit documented", "-- -sV for nmap handoff"],
    evidence: ["open port list", "handoff command", "service output"],
    avoid: ["wide ranges without explicit approval"],
  },
  {
    name: "httpx",
    category: "web",
    risk: "medium",
    useFor: "HTTP probing, title/tech/status collection, and live host filtering.",
    safeDefaults: ["-status-code", "-title", "-tech-detect", "-follow-host-redirects"],
    evidence: ["URL list", "status/title/tech rows"],
    avoid: ["large unscoped host lists", "high concurrency against fragile targets"],
  },
  {
    name: "whatweb",
    category: "web",
    risk: "low",
    useFor: "Web technology fingerprinting.",
    safeDefaults: ["--log-json or --log-verbose to evidence path", "--aggression 1"],
    evidence: ["detected plugins", "headers", "versions"],
    avoid: ["aggressive modes before authorization is clear"],
  },
  {
    name: "ffuf",
    category: "web",
    risk: "medium",
    useFor: "Content, parameter, and virtual-host fuzzing.",
    safeDefaults: ["-mc explicit match codes", "-rate bounded", "-of json", "-o <evidence-file>"],
    evidence: ["JSON result file", "wordlist", "match/filter configuration"],
    avoid: ["unbounded recursion", "huge wordlists without rate limits"],
  },
  {
    name: "gobuster",
    category: "web",
    risk: "medium",
    useFor: "Directory, DNS, and vhost brute-force discovery.",
    safeDefaults: ["dir/vhost/dns mode explicit", "-t bounded", "-o <evidence-file>"],
    evidence: ["found paths/hosts", "wordlist", "status codes"],
    avoid: ["high thread count by default", "recursive content blasting without ROE"],
  },
  {
    name: "feroxbuster",
    category: "web",
    risk: "medium",
    useFor: "Recursive content discovery for web apps.",
    safeDefaults: ["--rate-limit bounded", "--json", "--output <evidence-file>"],
    evidence: ["JSON lines output", "recursion settings", "status filters"],
    avoid: ["deep recursion without explicit proof limits"],
  },
  {
    name: "nikto",
    category: "vuln_scanning",
    risk: "medium",
    useFor: "Web server misconfiguration and known issue checks.",
    safeDefaults: ["-Format json or txt", "-output <evidence-file>", "-Tuning scoped to objective"],
    evidence: ["finding list", "request categories", "server headers"],
    avoid: ["treating unverified signatures as confirmed findings"],
  },
  {
    name: "nuclei",
    category: "vuln_scanning",
    risk: "high",
    useFor: "Template-driven vulnerability and exposure scanning.",
    safeDefaults: ["-severity low,medium,high,critical as appropriate", "-jsonl", "-o <evidence-file>", "-rate-limit bounded"],
    evidence: ["template id", "matched URL", "matcher/extractor output", "raw request/response when available"],
    avoid: ["unsafe templates unless explicitly approved", "critical/destructive templates without ROE"],
  },
  {
    name: "sqlmap",
    category: "vuln_scanning",
    risk: "high",
    useFor: "Controlled SQL injection validation on authorized endpoints.",
    safeDefaults: ["--batch only with carefully reviewed options", "--risk 1 --level 1 initially", "--output-dir <evidence-dir>"],
    evidence: ["target request", "detected parameter", "technique", "output directory"],
    avoid: ["dumping real data", "--os-shell", "destructive tampering options"],
  },
  {
    name: "zap-baseline.py",
    aliases: ["zaproxy"],
    category: "vuln_scanning",
    risk: "medium",
    useFor: "Passive and baseline web application scanning.",
    safeDefaults: ["baseline/passive mode first", "-J <json-report>", "-r <html-report>"],
    evidence: ["JSON report", "alert risk/confidence", "request URI"],
    avoid: ["active scan mode without explicit approval"],
  },
  {
    name: "msfconsole",
    category: "exploitation_framework",
    risk: "critical",
    useFor: "Metasploit module research, check-mode validation, and controlled proof-of-impact in scoped environments.",
    safeDefaults: ["prefer check when module supports it", "set RHOSTS/RPORT explicitly", "spool output to evidence"],
    evidence: ["module name", "options", "check result", "console transcript"],
    avoid: ["persistence", "stealth/evasion", "payloads or post modules outside ROE", "real data exfiltration"],
  },
  {
    name: "searchsploit",
    category: "exploitation_framework",
    risk: "low",
    useFor: "Local exploit-db lookup and exploit signal enrichment.",
    safeDefaults: ["search by exact product/version", "--json when parsing"],
    evidence: ["exploit title", "EDB id/path", "version applicability notes"],
    avoid: ["assuming exploit applicability without independent verification"],
  },
  {
    name: "john",
    category: "password_audit",
    risk: "high",
    useFor: "Authorized password hash strength auditing.",
    safeDefaults: ["document hash source", "--format explicit", "--pot isolated for engagement"],
    evidence: ["hash format", "wordlist/rules", "crack status summary"],
    avoid: ["using hashes from out-of-scope systems", "printing recovered secrets into general summaries"],
  },
  {
    name: "hashcat",
    category: "password_audit",
    risk: "high",
    useFor: "GPU-assisted authorized password hash auditing.",
    safeDefaults: ["-m explicit mode", "--session named", "--outfile isolated"],
    evidence: ["hash mode", "attack mode", "runtime/status", "redacted result counts"],
    avoid: ["leaking recovered credentials", "running against unapproved hash material"],
  },
  {
    name: "hydra",
    category: "password_audit",
    risk: "critical",
    useFor: "Credential-spray/brute-force validation only when explicitly authorized by ROE.",
    safeDefaults: ["low rate", "small approved credential set", "-o <evidence-file>", "service and host explicit"],
    evidence: ["target service", "approved credential source", "rate", "result summary"],
    avoid: ["credential attacks without written authorization", "account lockout risk", "broad user/password lists"],
  },
  {
    name: "tshark",
    category: "forensics",
    risk: "medium",
    useFor: "Packet capture analysis and protocol evidence extraction.",
    safeDefaults: ["read existing pcap first", "-r <pcap>", "-Y display filter", "-T json when parsing"],
    evidence: ["pcap hash", "display filter", "selected packet fields"],
    avoid: ["capturing third-party traffic without approval"],
  },
  {
    name: "tcpdump",
    category: "forensics",
    risk: "medium",
    useFor: "Bounded packet capture on authorized interfaces.",
    safeDefaults: ["host/net filter", "-c packet limit", "-w <evidence.pcap>"],
    evidence: ["capture filter", "interface", "pcap path/hash"],
    avoid: ["open-ended capture", "interfaces carrying unrelated traffic"],
  },
  {
    name: "binwalk",
    category: "forensics",
    risk: "low",
    useFor: "Firmware and binary artifact inspection.",
    safeDefaults: ["read-only listing first", "extract only into isolated workspace"],
    evidence: ["signature offsets", "extracted artifact hashes"],
    avoid: ["executing extracted files directly"],
  },
  {
    name: "aircrack-ng",
    category: "wireless",
    risk: "high",
    useFor: "Authorized wireless capture analysis and key audit.",
    safeDefaults: ["analyze provided captures first", "document SSID/BSSID authorization"],
    evidence: ["capture hash", "BSSID/SSID", "attack mode summary"],
    avoid: ["deauth or active wireless disruption without explicit ROE"],
  },
  {
    name: "aws",
    category: "cloud",
    risk: "medium",
    useFor: "AWS identity, inventory, and configuration review.",
    safeDefaults: ["sts get-caller-identity first", "--profile explicit", "--region explicit"],
    evidence: ["account id", "profile/region", "API output JSON"],
    avoid: ["mutating resources unless a change window is approved", "printing secrets"],
  },
  {
    name: "prowler",
    category: "cloud",
    risk: "medium",
    useFor: "AWS posture checks and compliance-oriented findings.",
    safeDefaults: ["read-only credentials", "--output-formats json", "--output-directory <evidence-dir>"],
    evidence: ["JSON output", "check id", "resource ARN"],
    avoid: ["running with overly privileged credentials when read-only is enough"],
  },
  {
    name: "trivy",
    category: "container_iac",
    risk: "low",
    useFor: "Container image, filesystem, dependency, secret, and IaC scanning.",
    safeDefaults: ["--format json", "--output <evidence-file>", "image/fs/config mode explicit"],
    evidence: ["JSON report", "target digest/path", "vulnerability IDs"],
    avoid: ["treating scanner-only results as confirmed exploitability"],
  },
  {
    name: "checkov",
    category: "container_iac",
    risk: "low",
    useFor: "IaC misconfiguration scanning.",
    safeDefaults: ["--output json", "--directory scoped workspace path"],
    evidence: ["check id", "file path", "resource id"],
    avoid: ["scanning external directories without approval"],
  },
  {
    name: "jq",
    category: "utility",
    risk: "low",
    useFor: "JSON parsing and report shaping.",
    safeDefaults: ["read from evidence file", "preserve raw evidence separately"],
    evidence: ["filter expression", "source file"],
    avoid: ["overwriting canonical raw evidence"],
  },
  {
    name: "curl",
    category: "utility",
    risk: "medium",
    useFor: "HTTP request reproduction and quick endpoint checks.",
    safeDefaults: ["-i", "--max-time bounded", "--path-as-is when needed", "-o evidence file for bodies"],
    evidence: ["full URL", "headers", "status", "body hash or saved body"],
    avoid: ["sending credentials to untrusted endpoints", "destructive methods unless approved"],
  },
]

export function normalizeToolName(value: string) {
  return value.trim().toLowerCase()
}

export function findKaliToolCard(name: string) {
  const normalized = normalizeToolName(name)
  return KALI_TOOL_CARDS.find(
    (card) => normalizeToolName(card.name) === normalized || card.aliases?.some((alias) => normalizeToolName(alias) === normalized),
  )
}

export function buildKaliInventory(deps: KaliCatalogDeps): KaliInventory {
  const tools = KALI_TOOL_CARDS.map((card) => {
    const candidates = [card.name, ...(card.aliases ?? [])]
    const found = candidates.map((name) => deps.which(name)).find(Boolean)
    return {
      ...card,
      present: Boolean(found),
      path: found || undefined,
    }
  })

  const categories = Object.fromEntries(
    KALI_TOOL_CATEGORIES.map((category) => {
      const items = tools.filter((tool) => tool.category === category)
      return [category, { total: items.length, present: items.filter((tool) => tool.present).length }]
    }),
  ) as KaliInventory["categories"]

  const present = tools.filter((tool) => tool.present).length
  return {
    total: tools.length,
    present,
    missing: tools.length - present,
    categories,
    tools,
  }
}

function renderCard(card: KaliToolInventoryItem | KaliToolCard) {
  const present = "present" in card ? (card.present ? `present${card.path ? ` at ${card.path}` : ""}` : "missing") : undefined
  return [
    `## ${card.name}`,
    present ? `Status: ${present}` : undefined,
    `Category: ${card.category}`,
    `Risk: ${card.risk}`,
    `Use for: ${card.useFor}`,
    "",
    "Safe defaults:",
    ...card.safeDefaults.map((item) => `- ${item}`),
    "",
    "Evidence to capture:",
    ...card.evidence.map((item) => `- ${item}`),
    "",
    "Avoid:",
    ...card.avoid.map((item) => `- ${item}`),
    card.notes?.length ? "" : undefined,
    ...(card.notes?.length ? ["Notes:", ...card.notes.map((item) => `- ${item}`)] : []),
  ]
    .filter((line): line is string => line !== undefined)
    .join("\n")
}

export function renderKaliInventory(input: {
  inventory: KaliInventory
  category?: KaliToolCategory
  includeMissing?: boolean
}) {
  const tools = input.inventory.tools
    .filter((tool) => !input.category || tool.category === input.category)
    .filter((tool) => input.includeMissing !== false || tool.present)

  const lines = [
    `# Kali tool inventory`,
    "",
    `Present: ${input.inventory.present}/${input.inventory.total}`,
    `Missing: ${input.inventory.missing}`,
    "",
    "## Categories",
    ...KALI_TOOL_CATEGORIES.map((category) => {
      const count = input.inventory.categories[category]
      return `- ${category}: ${count.present}/${count.total}`
    }),
    "",
    "## Tools",
    ...(tools.length
      ? tools.map((tool) => `- ${tool.present ? "ok" : "missing"} ${tool.name} · ${tool.category} · ${tool.risk}`)
      : ["No tools matched the requested filters."]),
  ]

  return lines.join("\n")
}

export function renderKaliCards(cards: Array<KaliToolInventoryItem | KaliToolCard>) {
  if (!cards.length) return "No matching Kali tool cards."
  return cards.map(renderCard).join("\n\n")
}
