const encoder = new TextEncoder();

function toBase64Url(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function signToken(payloadObj, secret) {
  const payload = toBase64Url(encoder.encode(JSON.stringify(payloadObj)));
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sigBuf = await crypto.subtle.sign("HMAC", key, encoder.encode(payload));
  const sig = toBase64Url(new Uint8Array(sigBuf));
  return `${payload}.${sig}`;
}

function timingSafeEqual(a, b) {
  const aBytes = encoder.encode(String(a || ""));
  const bBytes = encoder.encode(String(b || ""));
  if (aBytes.length !== bBytes.length) return false;
  let diff = 0;
  for (let i = 0; i < aBytes.length; i++) diff |= aBytes[i] ^ bBytes[i];
  return diff === 0;
}

export async function onRequestPost(context) {
  const { request, env } = context;
  try {
    const body = await request.json();
    const email = String(body?.email || "").trim().toLowerCase();
    const password = String(body?.password || "").trim();

    const expectedEmail = String(env.ADMIN_EMAIL || "").trim().toLowerCase();
    const expectedPass = String(env.ADMIN_PASS || "").trim();
    const secret = String(env.SESSION_SECRET || "");

    if (!expectedEmail || !expectedPass || !secret) {
      return Response.json(
        { error: "Máy chủ chưa cấu hình đủ biến môi trường bảo mật." },
        { status: 500 }
      );
    }

    if (!timingSafeEqual(email, expectedEmail) || !timingSafeEqual(password, expectedPass)) {
      return Response.json(
        { error: "Sai tài khoản hoặc mật khẩu Chủ Web!" },
        { status: 401 }
      );
    }

    const token = await signToken(
      {
        sub: expectedEmail,
        exp: Date.now() + 7 * 24 * 60 * 60 * 1000
      },
      secret
    );

    return Response.json({ ok: true, token });
  } catch (err) {
    return Response.json({ error: "Yêu cầu đăng nhập không hợp lệ." }, { status: 400 });
  }
}
