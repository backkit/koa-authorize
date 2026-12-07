const assert = require('node:assert/strict');
const test = require('node:test');

test('middleware loads with its own dependencies and handles no requirements', async () => {
  let middleware;
  require('..')({koa: {app: {use(fn) { middleware = fn; }}},
    authorize: {user: () => ({getPermissions: async () => []})}});
  const ctx = {user: {id: 'test'}};
  await middleware(ctx, async () => assert.equal(await ctx.authorize(), true));
});
