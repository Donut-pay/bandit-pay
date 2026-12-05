async function sha256(value) {
  const data = new TextEncoder().encode(value);
  const hash = await crypto.subtle.digest("SHA-256", data);
  return [...new Uint8Array(hash)]
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json" }
  });
}

async function getAdmin(request, env) {
  const token = request.headers.get("Authorization")?.replace(/^Bearer /, "");
  if (!token) throw new Error("Please log in.");

  const userResponse = await fetch(`${env.SUPABASE_URL}/auth/v1/user`, {
    headers: {
      apikey: env.SUPABASE_ANON_KEY,
      Authorization: `Bearer ${token}`
    }
  });

  if (!userResponse.ok) throw new Error("Your login has expired.");

  const user = await userResponse.json();

  const adminResponse = await fetch(
    `${env.SUPABASE_URL}/rest/v1/bandit_admins?user_id=eq.${user.id}&select=user_id`,
    {
      headers: {
        apikey: env.SUPABASE_SERVICE_ROLE_KEY,
        Authorization: `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`
      }
    }
  );

  const admins = await adminResponse.json();
  if (!adminResponse.ok || !admins.length) {
    throw new Error("You are not an authorised admin.");
  }

  return user;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (!url.pathname.startsWith("/api/")) {
      return env.ASSETS.fetch(request);
    }

    try {
      await getAdmin(request, env);

      if (request.method === "GET" && url.pathname === "/api/licenses") {
        const response = await fetch(
          `${env.SUPABASE_URL}/rest/v1/licenses?select=id,duration_days,created_at,redeemed_at,expires_at,redeemed_by,revoked_at,note&order=created_at.desc`,
          {
            headers: {
              apikey: env.SUPABASE_SERVICE_ROLE_KEY,
              Authorization: `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`
            }
          }
        );
        return new Response(await response.text(), { status: response.status });
      }

      if (request.method === "POST" && url.pathname === "/api/licenses") {
        const body = await request.json();
        const allowed = [1, 7, 30, 365, null];

        if (!allowed.includes(body.duration_days)) {
          return json({ error: "Choose a valid licence duration." }, 400);
        }

        const bytes = crypto.getRandomValues(new Uint8Array(24));
        const key = "BANDIT-" + [...bytes]
          .map(b => b.toString(16).padStart(2, "0"))
          .join("")
          .toUpperCase();

        const key_hash = await sha256(key);

        const response = await fetch(`${env.SUPABASE_URL}/rest/v1/licenses`, {
          method: "POST",
          headers: {
            apikey: env.SUPABASE_SERVICE_ROLE_KEY,
            Authorization: `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
            "Content-Type": "application/json",
            Prefer: "return=minimal"
          },
          body: JSON.stringify({
            key_hash,
            duration_days: body.duration_days,
            note: String(body.note || "").slice(0, 200)
          })
        });

        if (!response.ok) {
          return json({ error: "Could not create the licence." }, 500);
        }

        return json({ key });
      }

      const revokeMatch = url.pathname.match(/^\/api\/licenses\/([0-9a-f-]+)\/revoke$/i);

      if (request.method === "POST" && revokeMatch) {
        const response = await fetch(
          `${env.SUPABASE_URL}/rest/v1/licenses?id=eq.${revokeMatch[1]}`,
          {
            method: "PATCH",
            headers: {
              apikey: env.SUPABASE_SERVICE_ROLE_KEY,
              Authorization: `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
              "Content-Type": "application/json",
              Prefer: "return=minimal"
            },
            body: JSON.stringify({ revoked_at: new Date().toISOString() })
          }
        );

        if (!response.ok) return json({ error: "Could not revoke licence." }, 500);
        return json({ success: true });
      }

      return json({ error: "Not found." }, 404);
    } catch (error) {
      return json({ error: error.message || "Request failed." }, 401);
    }
  }
};

