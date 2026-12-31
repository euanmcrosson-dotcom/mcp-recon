/**
 * `@mcp-recon/cli` — public library surface.
 *
 * The CLI binary in `bin/recon.ts` is the daily-driver. This module
 * re-exports the same primitives so other tools can compose them
 * without spawning the CLI as a subprocess.
 *
 * v0.1 surface (per docs/SPEC.md):
 *
 *   - parseServerSpec(spec)           — string → ServerSpec
 *   - openClient(spec)                — ServerSpec → connected SDK Client
 *   - enumerate(client)               → ToolInventory (one tool inventory document)
 *   - fuzz(client, inventory)         → FuzzResults (one fuzz document)
 *
 * v0.1 weeks 3+ will add `classify`, `report`, `scan` exports here.
 */

export {
	CAVEATS_SCHEMA,
	type CaveatBindings,
	type CaveatPlan,
	type CaveatsResults,
	type FlagReason,
	planCaveats,
} from "./caveats/index.js";
export { renderCaveatsMarkdown } from "./caveats/render.js";
export {
	type AuthorityLevel,
	CLASSIFICATION_SCHEMA,
	type Classification,
	type ClassificationResults,
	classify,
	type DataClass,
	noisyOr,
	synthesizeCaveat,
} from "./classify/index.js";
export {
	DEFAULT_ENUMERATE_TIMEOUT_MS,
	DEFAULT_MAX_DESCRIPTION_CHARS,
	type EnumeratedTool,
	type EnumerateOptions,
	enumerate,
	INVENTORY_SCHEMA,
	type ToolInventory,
	TRUNCATION_MARKER,
} from "./enumerate.js";
export {
	FUZZ_SCHEMA,
	type FuzzAxis,
	type FuzzCall,
	type FuzzOptions,
	type FuzzOutcome,
	type FuzzResults,
	type FuzzToolSummary,
	fuzz,
} from "./fuzz/index.js";
export {
	type RenderInput,
	renderMarkdown,
} from "./report/index.js";
export {
	type ScanOptions,
	type ScanResult,
	scan,
} from "./scan/index.js";
export {
	closeClient,
	openClient,
	parseServerSpec,
	type ServerSpec,
} from "./transport.js";
