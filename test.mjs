import test from "node:test";
import assert from "node:assert/strict";
import { sanitizeHar } from "./cli.mjs";

test("scrubs custom API keys, query tokens, cookies, and GraphQL refresh_token variables", () => {
  const sample = {
    log: {
      entries: [
        {
          time: 120,
          request: {
            method: "POST",
            url: "https://example.com/graphql?token=secret123&page=2",
            headers: [{ name: "X-API-Key", value: "live_key_abc" }],
            cookies: [{ name: "session", value: "raw_cookie" }],
            queryString: [{ name: "token", value: "secret123" }, { name: "page", value: "2" }],
            postData: { text: JSON.stringify({ variables: { refresh_token: "rt_xyz", page: 2 } }) }
          },
          response: {
            status: 200,
            headers: [{ name: "Set-Cookie", value: "session=next" }],
            cookies: [],
            content: { text: JSON.stringify({ access_token: "at_123", count: 5 }) }
          }
        }
      ]
    }
  };
  const { har, stats } = sanitizeHar(sample);
  const e = har.log.entries[0];
  assert.equal(stats.redactedHeaders, 2);
  assert.equal(stats.redactedParams, 1);
  assert.ok(!JSON.stringify(har).includes("secret123"));
  assert.ok(!JSON.stringify(har).includes("live_key_abc"));
  assert.ok(!JSON.stringify(har).includes("rt_xyz"));
  assert.ok(!JSON.stringify(har).includes("at_123"));
  assert.equal(e.time, 120);
  assert.equal(e.response.status, 200);
});
