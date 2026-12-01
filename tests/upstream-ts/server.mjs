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
    // echo shows whether the gateway filled them in.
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
    // An annotated argument whose default the gateway's rules refuse.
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
    // Arguments some clients send as JSON strings: an object, and a union of
    // objects, whose schema has no type of its own. The SDK would refuse such
    // a string, so the echo shows that the gateway read it. paths allows a string as well as a list, so a string
    // reaches the SDK as sent, and stays a string.
    server.registerTool(
        'find',
        {
            inputSchema: z.object({
                filter: z.object({ path: z.string() }),
                target: z.union([z.object({ page_id: z.string() }), z.object({ database_id: z.string() })]).optional(),
                paths: z.union([z.string(), z.array(z.string())]).optional()
            })
        },
        async args => echo(args)
    );
    // An object holding integers, which a client may send as strings inside
    // it. The SDK would refuse a string, so the echo shows that the gateway
    // read it.
    server.registerTool(
        'item',
        { inputSchema: z.object({ target: z.object({ item_id: z.int(), limit: z.int() }) }) },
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
