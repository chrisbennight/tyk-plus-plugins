// A test upstream built with the official MCP TypeScript SDK. Its tools echo
// the arguments the SDK hands them, after its own validation, so the gateway
// tests can see what a real server receives.
import { createServer } from 'node:http';
import { createMcpHandler, McpServer } from '@modelcontextprotocol/server';
import { toNodeHandler } from '@modelcontextprotocol/node';
import * as z from 'zod/v4';

const echo = args => ({ content: [{ type: 'text', text: JSON.stringify(args) }] });

const handler = createMcpHandler(() => {
    const server = new McpServer({ name: 'test-upstream-ts', version: '1' });
    // A plain object: the SDK drops members it does not declare.
    server.registerTool('plain', { inputSchema: z.object({ text: z.string() }) }, async args => echo(args));
    // An object that refuses members it does not declare.
    server.registerTool('strict', { inputSchema: z.strictObject({ text: z.string() }) }, async args => echo(args));
    // An object that passes them through.
    server.registerTool('loose', { inputSchema: z.looseObject({ text: z.string() }) }, async args => echo(args));
    // Defaults, one of them carried in an Mcp-Param header. The schema
    // advertises defaults other than the ones the SDK applies itself, so the
    // echo shows that the gateway did not fill them in.
    server.registerTool(
        'fill',
        {
            inputSchema: z.object({
                mode: z.string().default('server').meta({ default: 'gateway' }),
                zone: z.string().default('a').meta({ default: 'b', 'x-mcp-header': 'Zone' })
            })
        },
        async args => echo(args)
    );
    // An annotated argument whose default the gateway's rules refuse when a
    // call sends it, but do not see when a call leaves it out.
    server.registerTool(
        'locate',
        {
            inputSchema: z.object({
                count: z.int(),
                region: z.string().default('us').meta({ 'x-mcp-header': 'Region' })
            })
        },
        async args => echo(args)
    );
    return server;
});

// The test network is isolated, and the gateway reaches this server by its
// service name, so it listens on every address without Host checks.
const nodeHandler = toNodeHandler(handler);
createServer((req, res) => {
    if (new URL(req.url, 'http://upstream').pathname !== '/mcp') {
        res.writeHead(404).end();
        return;
    }
    void nodeHandler(req, res);
}).listen(8000, '0.0.0.0');
