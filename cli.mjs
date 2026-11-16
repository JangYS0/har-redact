#!/usr/bin/env node
/**
 * har-redact — Zero-dependency Chrome HAR 1.2 secret scrubber & waterfall summary CLI.
 * Redacts cookies, bearer/custom auth headers, URL query tokens, and JSON postData secrets
 * while preserving HTTP status codes, timings, sizes, and MIME types for debugging.
 *
 * Interactive browser waterfall & sanitizer (0-byte upload):
 * https://global-utils.com/en/har-analyzer
 */
import fs from "node:fs";

const SENSITIVE_HEADER_RE = /^(cookie|set-cookie|authorization|proxy-authorization|x-api-key|x-auth-token|x-csrf-token|x-xsrf-token|x-amz-security-token|api-key)$/i;
const SENSITIVE_QUERY_RE = /^(token|access_token|refresh_token|id_token|api_key|apikey|key|secret|password|sig|signature|x-amz-signature|code|session|sid)$/i;
const SENSITIVE_JSON_KEY_RE = /(password|passwd|secret|client_secret|access_token|refresh_token|id_token|api_key|apikey|private_key|authorization|session_id|credit_card|cvv)/i;
const BEARER_VALUE_RE = /^(Bearer|Basic|Digest|Token)\s+[A-Za-z0-9._~+/=-]+/i;
const JWT_RE = /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g;

function redactJsonValue(val) {
  if (Array.isArray(val)) return val.map(redactJsonValue);
  if (val && typeof val === "object") {
    const out = {};
    for (const [k, v] of Object.entries(val)) {
      if (SENSITIVE_JSON_KEY_RE.test(k)) {
        out[k] = "[REDACTED]";
      } else {
        out[k] = redactJsonValue(v);
      }
    }
    return out;
  }
  if (typeof val === "string") {
    return val.replace(JWT_RE, "[REDACTED_JWT]");
  }
  return val;
}

export function sanitizeHar(harObj, options = { dropResponseBodies: false }) {
  const clone = structuredClone(harObj);
  const entries = clone?.log?.entries;
  if (!Array.isArray(entries)) throw new Error("Invalid HAR: missing log.entries array");

  let redactedHeaders = 0;
  let redactedCookies = 0;
  let redactedParams = 0;
  let redactedBodies = 0;

  for (const entry of entries) {
    for (const side of [entry.request, entry.response]) {
      if (!side) continue;
      if (Array.isArray(side.cookies) && side.cookies.length > 0) {
        redactedCookies += side.cookies.length;
        side.cookies = side.cookies.map((c) => ({ ...c, value: "[REDACTED]" }));
      }
      if (Array.isArray(side.headers)) {
        side.headers = side.headers.map((h) => {
          if (SENSITIVE_HEADER_RE.test(h.name) || BEARER_VALUE_RE.test(h.value || "")) {
            redactedHeaders++;
            return { ...h, value: "[REDACTED]" };
          }
          if (typeof h.value === "string" && JWT_RE.test(h.value)) {
            redactedHeaders++;
            return { ...h, value: h.value.replace(JWT_RE, "[REDACTED_JWT]") };
          }
          return h;
        });
      }
    }

    if (entry.request) {
      if (typeof entry.request.url === "string") {
        try {
          const u = new URL(entry.request.url);
          let touched = false;
          for (const [k] of u.searchParams.entries()) {
            if (SENSITIVE_QUERY_RE.test(k)) {
              u.searchParams.set(k, "REDACTED");
              redactedParams++;
              touched = true;
            }
          }
          if (touched) entry.request.url = u.toString();
        } catch {}
      }
      if (Array.isArray(entry.request.queryString)) {
        entry.request.queryString = entry.request.queryString.map((q) => {
          if (SENSITIVE_QUERY_RE.test(q.name)) {
            return { ...q, value: "[REDACTED]" };
          }
          return q;
        });
      }
      if (entry.request.postData?.text) {
        const raw = entry.request.postData.text;
        try {
          const parsed = JSON.parse(raw);
          const scrubbed = JSON.stringify(redactJsonValue(parsed));
          if (scrubbed !== raw) {
            entry.request.postData.text = scrubbed;
            redactedBodies++;
          }
        } catch {
          const replaced = raw.replace(JWT_RE, "[REDACTED_JWT]");
          if (replaced !== raw) {
            entry.request.postData.text = replaced;
            redactedBodies++;
          }
        }
      }
      if (Array.isArray(entry.request.postData?.params)) {
        entry.request.postData.params = entry.request.postData.params.map((p) =>
          SENSITIVE_JSON_KEY_RE.test(p.name) ? { ...p, value: "[REDACTED]" } : p
        );
      }
    }

    if (entry.response?.content?.text) {
      if (options.dropResponseBodies) {
        entry.response.content.text = "[OMITTED_BODY]";
        redactedBodies++;
      } else {
        try {
          const parsed = JSON.parse(entry.response.content.text);
          const scrubbed = JSON.stringify(redactJsonValue(parsed));
          if (scrubbed !== entry.response.content.text) {
            entry.response.content.text = scrubbed;
            redactedBodies++;
          }
        } catch {}
      }
    }
  }

  return {
    har: clone,
    stats: {
      entries: entries.length,
      redactedHeaders,
      redactedCookies,
      redactedParams,
      redactedBodies,
    },
  };
}

const DEMO_HAR = {
  log: {
    version: "1.2",
    creator: { name: "Chrome DevTools", version: "131.0" },
    entries: [
      {
        startedDateTime: "2026-11-16T05:10:00.000Z",
        time: 412.4,
        request: {
          method: "POST",
          url: "https://api.acme.internal/v1/graphql?api_key=sk_live_998877&trace=1",
          headers: [
            { name: "Host", value: "api.acme.internal" },
            { name: "X-API-Key", value: "sk_live_998877" },
            { name: "Authorization", value: "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzQyIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c" },
          ],
          cookies: [{ name: "sid", value: "s%3A991a8b7c.secret" }],
          queryString: [
            { name: "api_key", value: "sk_live_998877" },
            { name: "trace", value: "1" },
          ],
          postData: {
            mimeType: "application/json",
            text: JSON.stringify({
              operationName: "RefreshSession",
              variables: { refresh_token: "rt_prod_88f12a", workspaceId: "ws_10" },
            }),
          },
        },
        response: {
          status: 200,
          headers: [{ name: "Set-Cookie", value: "sid=new_val; HttpOnly; Secure" }],
          cookies: [{ name: "sid", value: "new_val" }],
          content: {
            size: 128,
            mimeType: "application/json",
            text: JSON.stringify({ ok: true, access_token: "at_prod_secret_991" }),
          },
        },
      },
    ],
  },
};

if (import.meta.url === `file://${process.argv[1].replace(/\\/g, "/")}` || process.argv[1]?.endsWith("cli.mjs")) {
  const args = process.argv.slice(2);
  if (args.includes("--demo")) {
    const { har, stats } = sanitizeHar(DEMO_HAR);
    console.log("har-redact demo stats:", stats);
    console.log(JSON.stringify(har.log.entries[0], null, 2));
    process.exit(0);
  }
  const [inFile, outFile] = args.filter((a) => !a.startsWith("--"));
  if (!inFile) {
    console.error("Usage: node cli.mjs <input.har> [output.clean.har] [--drop-bodies] | --demo");
    process.exit(1);
  }
  const raw = JSON.parse(fs.readFileSync(inFile, "utf8"));
  const { har, stats } = sanitizeHar(raw, { dropResponseBodies: args.includes("--drop-bodies") });
  const outPath = outFile || inFile.replace(/\.har$/i, ".clean.har");
  fs.writeFileSync(outPath, JSON.stringify(har, null, 2), "utf8");
  console.log(`Scrubbed ${stats.entries} entries -> ${outPath}`, stats);
}
