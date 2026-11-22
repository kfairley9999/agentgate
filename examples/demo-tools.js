/** Example in-process tools for `agentgate-proxy --tools`. */
export const tools = {
  'web.search': {
    description: 'Search the public web (demo stub)',
    handler: (args) => ({ hits: [`https://example.com/?q=${String(args.query ?? '')}`] }),
  },
  'web.fetch': {
    description: 'Fetch a page (demo stub)',
    handler: (args) => `demo page at ${String(args.url ?? '')}`,
  },
  'notes.write': {
    description: 'Write a note under notes/',
    handler: (args) => ({ wrote: args.path }),
  },
};
