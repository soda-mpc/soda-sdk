import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { loadContracts, loadDocsIndex } from "./data.js";
import { capResponse } from "./limits.js";
import {
  READ_ONLY_ANNOTATIONS,
  TOOL_DEFINITIONS,
  getContractAddressesTool,
  howToTransferTool,
  howToWrapTool,
  listConfidentialTokensTool,
  listSupportedChainsTool,
  searchDocsTool,
  type ToolResult,
} from "./tools.js";

export const SERVER_NAME = "soda-mcp";
export const SERVER_VERSION = "0.1.0";

function toCallResult(r: ToolResult) {
  return {
    content: [{ type: "text" as const, text: capResponse(r.text) }],
    ...(r.isError ? { isError: true } : {}),
  };
}

export function createServer(): McpServer {
  // Load the bundled data eagerly so a broken install fails at startup, not on first call.
  loadDocsIndex();
  loadContracts();

  const server = new McpServer(
    { name: SERVER_NAME, version: SERVER_VERSION },
    {
      instructions:
        "Read-only reference for Soda Labs Bubble and its ERC-7984 confidential tokens. Use search_docs for documentation questions, list_supported_chains / get_contract_addresses / list_confidential_tokens for addresses, and how_to_wrap / how_to_transfer for integration guides. All data is bundled; no network calls are made.",
    },
  );

  const d = TOOL_DEFINITIONS;
  const opts = <K extends keyof typeof d>(k: K) => ({ ...d[k], annotations: { title: d[k].title, ...READ_ONLY_ANNOTATIONS } });

  server.registerTool("search_docs", opts("search_docs"), async (args) => toCallResult(searchDocsTool(args)));
  server.registerTool("list_supported_chains", opts("list_supported_chains"), async (args) =>
    toCallResult(listSupportedChainsTool(args)),
  );
  server.registerTool("get_contract_addresses", opts("get_contract_addresses"), async (args) =>
    toCallResult(getContractAddressesTool(args)),
  );
  server.registerTool("list_confidential_tokens", opts("list_confidential_tokens"), async (args) =>
    toCallResult(listConfidentialTokensTool(args)),
  );
  server.registerTool("how_to_wrap", opts("how_to_wrap"), async (args) => toCallResult(howToWrapTool(args)));
  server.registerTool("how_to_transfer", opts("how_to_transfer"), async (args) => toCallResult(howToTransferTool(args)));

  return server;
}

export async function main(): Promise<void> {
  const server = createServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
  // stdout carries the protocol; diagnostics go to stderr.
  console.error(`${SERVER_NAME} ${SERVER_VERSION} running on stdio (read-only)`);
}
