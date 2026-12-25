/** Shared streaming byte-bounded readers for Request and Response bodies. */
const DEC = new TextDecoder();
const ENC = new TextEncoder();

export async function readBoundedBytes(msg, maxBytes) {
  const clRaw = msg?.headers?.get?.('content-length');
  if (clRaw !== null && clRaw !== undefined && clRaw !== '') {
    const cl = Number(clRaw);
    if (Number.isFinite(cl) && cl > maxBytes) {
      msg.body?.cancel?.().catch?.(() => {});
      return null;
    }
  }
  if (!msg?.body || typeof msg.body.getReader !== 'function') {
    if (typeof msg?.arrayBuffer === 'function') {
      const buf = new Uint8Array(await msg.arrayBuffer());
      return buf.byteLength > maxBytes ? null : buf;
    }
    const text = await msg.text();
    const buf = ENC.encode(text);
    return buf.byteLength > maxBytes ? null : buf;
  }
  const reader = msg.body.getReader();
  const chunks = [];
  let received = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value?.byteLength) continue;
      received += value.byteLength;
      if (received > maxBytes) {
        await reader.cancel().catch(() => {});
        return null;
      }
      chunks.push(value);
    }
  } catch (err) {
    await reader.cancel().catch(() => {});
    throw err;
  } finally {
    reader.releaseLock?.();
  }
  const merged = new Uint8Array(received);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return merged;
}

export async function readBoundedJson(resp, maxBytes, limitMsg = 'Response exceeds size limit') {
  const buf = await readBoundedBytes(resp, maxBytes);
  if (buf === null) throw new Error(limitMsg);
  return JSON.parse(DEC.decode(buf));
}
