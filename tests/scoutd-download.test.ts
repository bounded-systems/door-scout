/**
 * `download` returns the file's bytes and their SHA-256. fetch is replaced, so
 * no network is used.
 */
import { afterEach, expect, test } from "bun:test";
import { handleDownload } from "../scoutd.ts";

const saved = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = saved;
});

test("download hashes the bytes, including those above 127", async () => {
  const bytes = new Uint8Array(256).map((_, i) => i);
  globalThis.fetch = (async () => new Response(bytes)) as unknown as typeof fetch;

  const result = await handleDownload({ url: "https://github.com/o/r/archive.tar.gz" }) as {
    sha256: string;
    data: string;
  };

  // SHA-256 of the 256 byte values 0 to 255, in order.
  expect(result.sha256).toBe("40aff2e9d2d8922e47afd4648e6967497158785fbd1da870e7110266bf944880");
  expect([...Buffer.from(result.data, "base64")]).toEqual([...bytes]);
});
