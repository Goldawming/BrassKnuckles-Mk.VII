import type { Play } from "../play"

const play: Play = {
  id: "active-web-scan",
  name: "Active Web Scan",
  description:
    "Run a template-driven active scan against a single authorized target through the optional nuclei adapter and surface honest readiness when the adapter is unavailable.",
  args: [
    {
      name: "target",
      required: true,
      type: "string",
      description: "fully-qualified URL or host being probed (e.g., https://app.example.com)",
    },
  ],
  steps: [
    {
      kind: "tool",
      label: "Run active web scan with nuclei",
      tool: "active_web_scan",
      args: {
        target: "{{target}}",
        mode: "quick",
      },
      requires: [{ kind: "binary", id: "nuclei", label: "nuclei adapter", missingAs: "required" }],
    },
  ],
}

export default play
