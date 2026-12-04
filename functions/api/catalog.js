const encoder = new TextEncoder();
const CATALOG_KEY = "shopduc37_skin_catalog_v1";

function toBase64Url(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(str) {
  const pad = "=".repeat((4 - (str.length % 4)) % 4);
  const b64 = (str + pad).replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}

async function verifyToken(token, secret) {
  if (!token || !secret || !token.includes(".")) return null;
  const [payload, sig] = token.split(".");
  if (!payload || !sig) return null;

  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const expectedBuf = await crypto.subtle.sign("HMAC", key, encoder.encode(payload));
  const expectedSig = toBase64Url(new Uint8Array(expectedBuf));

  if (sig.length !== expectedSig.length) return null;
  let diff = 0;
  for (let i = 0; i < sig.length; i++) diff |= sig.charCodeAt(i) ^ expectedSig.charCodeAt(i);
  if (diff !== 0) return null;

  try {
    const data = JSON.parse(fromBase64Url(payload));
    if (!data?.exp || Date.now() > Number(data.exp)) return null;
    return data;
  } catch {
    return null;
  }
}

export async function onRequestGet(context) {
  const { env } = context;
  if (!env.SHOP_KV) {
    return Response.json(
      { skins: null, updatedAt: null, configured: false },
      { headers: { "Cache-Control": "no-store" } }
    );
  }
  try {
    const raw = await env.SHOP_KV.get(CATALOG_KEY);
    if (!raw) {
      return Response.json(
        { skins: null, updatedAt: null, configured: true },
        { headers: { "Cache-Control": "no-store" } }
      );
    }
    const data = JSON.parse(raw);
    return Response.json(
      {
        skins: Array.isArray(data?.skins) ? data.skins : null,
        updatedAt: data?.updatedAt || null,
        configured: true
      },
      { headers: { "Cache-Control": "no-store" } }
    );
  } catch (err) {
    return Response.json({ error: "Không thể đọc dữ liệu kho skin." }, { status: 500 });
  }
}

export async function onRequestPost(context) {
  const { request, env } = context;
  if (!env.SHOP_KV || !env.SESSION_SECRET) {
    return Response.json(
      { error: "Máy chủ chưa cấu hình KV hoặc khóa bảo mật." },
      { status: 500 }
    );
  }

  const authHeader = request.headers.get("Authorization") || "";
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
  const session = await verifyToken(token, String(env.SESSION_SECRET));
  if (!session) {
    return Response.json(
      { error: "Phiên đăng nhập hết hạn hoặc không hợp lệ. Vui lòng đăng nhập lại!" },
      { status: 401 }
    );
  }

  try {
    const body = await request.json();
    if (!Array.isArray(body?.skins)) {
      return Response.json({ error: "Danh sách skin không hợp lệ." }, { status: 400 });
    }
    const payload = {
      skins: body.skins,
      updatedAt: String(body.updatedAt || ""),
      updatedBy: session.sub || "admin"
    };
    await env.SHOP_KV.put(CATALOG_KEY, JSON.stringify(payload));
    return Response.json({ ok: true, updatedAt: payload.updatedAt });
  } catch (err) {
    return Response.json({ error: "Lỗi khi lưu kho skin lên máy chủ." }, { status: 500 });
  }
}
