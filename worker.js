// Cloudflare Worker: Serves static frontend assets AND handles Twilio SMS & OTP API routes
// Required Secrets (add in Cloudflare Dashboard -> Workers & Pages -> Settings -> Variables and Secrets):
//   TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, TWILIO_PHONE_NUMBER, OTP_SECRET

function jsonResponse(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Headers": "Content-Type",
      "Access-Control-Allow-Methods": "POST, OPTIONS"
    }
  });
}

function normalizePhone(raw) {
  const digits = String(raw || "").replace(/[^0-9]/g, "");
  if (digits.length === 10) return "+91" + digits;
  if (digits.length === 12 && digits.startsWith("91")) return "+" + digits;
  if (digits.length >= 11) return "+" + digits;
  return "";
}

async function hmacSha256Hex(secret, message) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sigBuf = await crypto.subtle.sign("HMAC", key, enc.encode(message));
  return Array.from(new Uint8Array(sigBuf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function timingSafeEqualStr(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function generateSixDigitOtp() {
  const arr = new Uint32Array(1);
  crypto.getRandomValues(arr);
  return String(100000 + (arr[0] % 900000));
}

async function sendTwilioSms(env, to, body) {
  const { TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, TWILIO_PHONE_NUMBER } = env;
  if (!TWILIO_ACCOUNT_SID || !TWILIO_AUTH_TOKEN || !TWILIO_PHONE_NUMBER) {
    throw new Error("Twilio secrets are not configured in Cloudflare Worker Settings.");
  }
  const url = `https://api.twilio.com/2010-04-01/Accounts/${TWILIO_ACCOUNT_SID}/Messages.json`;
  const params = new URLSearchParams({ To: to, From: TWILIO_PHONE_NUMBER, Body: body });
  const auth = btoa(`${TWILIO_ACCOUNT_SID}:${TWILIO_AUTH_TOKEN}`);
  const resp = await fetch(url, {
    method: "POST",
    headers: {
      Authorization: `Basic ${auth}`,
      "Content-Type": "application/x-www-form-urlencoded"
    },
    body: params.toString()
  });
  const data = await resp.json();
  if (!resp.ok) throw new Error(data.message || `Twilio error (${resp.status})`);
  return data;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // Handle CORS preflight for /api/*
    if (url.pathname.startsWith("/api/") && request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Headers": "Content-Type",
          "Access-Control-Allow-Methods": "POST, OPTIONS"
        }
      });
    }

    // 1. POST /api/send-otp
    if (url.pathname === "/api/send-otp" && request.method === "POST") {
      try {
        const { memberId, memberName, phone } = await request.json();
        const to = normalizePhone(phone);
        if (!memberId || !to) return jsonResponse({ ok: false, error: "Valid Member ID and phone required." }, 400);

        const otp = generateSixDigitOtp();
        const exp = Date.now() + 5 * 60 * 1000;
        const secret = env.OTP_SECRET || env.TWILIO_AUTH_TOKEN || "avk-otp-secret";
        const payload = `${String(memberId).toUpperCase()}|${to}|${otp}|${exp}`;
        const sig = await hmacSha256Hex(secret, payload);
        const otpToken = btoa(JSON.stringify({ exp, sig }));

        const smsBody =
          `Akshay Vadhu Var Kendra, Jalgaon: Namaste${memberName ? " " + memberName + " ji" : ""}! ` +
          `Your login OTP for Member ID ${memberId} is ${otp} (valid 5 min). ` +
          `Do not share this code. - Parichay Mansancha, Julni Mananchi.`;

        await sendTwilioSms(env, to, smsBody);
        return jsonResponse({ ok: true, otpToken });
      } catch (err) {
        return jsonResponse({ ok: false, error: err.message || "Failed to send OTP." }, 500);
      }
    }

    // 2. POST /api/verify-otp
    if (url.pathname === "/api/verify-otp" && request.method === "POST") {
      try {
        const { memberId, phone, otp, otpToken } = await request.json();
        const to = normalizePhone(phone);
        if (!memberId || !to || !otp || !otpToken) return jsonResponse({ ok: false, error: "Missing fields." }, 400);

        const parsed = JSON.parse(atob(otpToken));
        if (!parsed.exp || Date.now() > Number(parsed.exp)) {
          return jsonResponse({ ok: false, error: "OTP expired. Please request a new OTP." }, 401);
        }
        const secret = env.OTP_SECRET || env.TWILIO_AUTH_TOKEN || "avk-otp-secret";
        const payload = `${String(memberId).toUpperCase()}|${to}|${String(otp).trim()}|${parsed.exp}`;
        const expectedSig = await hmacSha256Hex(secret, payload);
        if (!timingSafeEqualStr(String(parsed.sig || ""), expectedSig)) {
          return jsonResponse({ ok: false, error: "Invalid OTP." }, 401);
        }
        return jsonResponse({ ok: true });
      } catch (err) {
        return jsonResponse({ ok: false, error: "Invalid verification token." }, 400);
      }
    }

    // 3. POST /api/send-welcome-sms
    if (url.pathname === "/api/send-welcome-sms" && request.method === "POST") {
      try {
        const { memberId, memberName, phone, validUntil, coordPhone } = await request.json();
        const to = normalizePhone(phone);
        if (!memberId || !to) return jsonResponse({ ok: false, error: "Valid Member ID and phone required." }, 400);

        const smsBody =
          `Namaste ${memberName || "Member"} ji,\n` +
          `Welcome to Akshay Vadhu Var Kendra, Jalgaon — "Parichay Mansancha, Julni Mananchi."\n` +
          `Your profile is now live!\n` +
          `Member ID: ${memberId}\n` +
          (validUntil ? `Valid Until: ${validUntil}\n` : "") +
          `Login anytime with your Member ID & SMS OTP on this registered number.\n` +
          `Wishing your family a blessed journey ahead.\n` +
          `- Shri D. K. Deole & Team (${coordPhone || "+91 98231 49919"})`;

        await sendTwilioSms(env, to, smsBody);
        return jsonResponse({ ok: true });
      } catch (err) {
        return jsonResponse({ ok: false, error: err.message || "Failed to send Welcome SMS." }, 500);
      }
    }

    // 4. All other requests -> Serve static site files (index.html, memories/, music/, etc.)
    return env.ASSETS.fetch(request);
  }
};
