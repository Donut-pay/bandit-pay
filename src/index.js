
async function sha256(value) {
  const data = new TextEncoder().encode(value);
  const hash = await crypto.subtle.digest("SHA-256", data);

  return [...new Uint8Array(hash)]
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

class ApiError extends Error {
  constructor(message, status = 400) {
    super(message);
    this.status = status;
  }
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Headers": "Authorization, Content-Type, apikey",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS"
    }
  });
}

function getBase(env) {
  if (!env.SUPABASE_URL || !env.SUPABASE_ANON_KEY ||
      !env.SUPABASE_SERVICE_ROLE_KEY) {
    throw new ApiError("Server configuration is incomplete.", 500);
  }

  return env.SUPABASE_URL.replace(/\/+$/, "");
}

// Supabase secret keys belong in the apikey header.
// They are not JWTs and must not be used as Bearer tokens.
async function dbRequest(env, path, options = {}) {
  const response = await fetch(
    `${getBase(env)}/rest/v1/${path}`,
    {
      ...options,
      headers: {
        apikey: env.SUPABASE_SERVICE_ROLE_KEY,
        "Content-Type": "application/json",
        ...(options.headers || {})
      }
    }
  );

  const text = await response.text();

  if (!response.ok) {
    throw new ApiError("Database request failed.", 500);
  }

  return text ? JSON.parse(text) : null;
}

async function getAdmin(request, env) {
  const token = request.headers.get("Authorization")
    ?.replace(/^Bearer /i, "");

  if (!token) {
    throw new ApiError("Please log in.", 401);
  }

  const userResponse = await fetch(
    `${getBase(env)}/auth/v1/user`,
    {
      headers: {
        apikey: env.SUPABASE_ANON_KEY,
        Authorization: `Bearer ${token}`
      }
    }
  );

  if (!userResponse.ok) {
    throw new ApiError("Your login has expired.", 401);
  }

  const user = await userResponse.json();

  const admins = await dbRequest(
    env,
    `bandit_admins?user_id=eq.${encodeURIComponent(user.id)}&select=user_id`
  );

  if (!admins || admins.length === 0) {
    throw new ApiError("You are not an authorised admin.", 403);
  }

  return user;
}

function validUsername(value) {
  return typeof value === "string" &&
    /^[A-Za-z0-9_.-]{1,32}$/.test(value.trim());
}

function expired(license) {
  return license.expires_at &&
    new Date(license.expires_at).getTime() <= Date.now();
}

async function findLicense(env, key) {
  if (typeof key !== "string" || key.length < 10 || key.length > 100) {
    throw new ApiError("Invalid licence key.", 400);
  }

  const hash = await sha256(key.trim().toUpperCase());

  const rows = await dbRequest(
    env,
    `licenses?key_hash=eq.${hash}&select=id,duration_days,redeemed_at,expires_at,redeemed_by,revoked_at`
  );

  if (!rows || rows.length === 0) {
    throw new ApiError("Licence key not found.", 404);
  }

  return rows[0];
}

async function handleRedeem(request, env) {
  const body = await request.json();

  if (!validUsername(body.username)) {
    throw new ApiError("Invalid Minecraft username.", 400);
  }

  const username = body.username.trim();
  const license = await findLicense(env, body.key);

  if (license.revoked_at) {
    throw new ApiError("This licence has been revoked.", 403);
  }

  if (license.redeemed_at) {
    if (
      license.redeemed_by?.toLowerCase() !== username.toLowerCase()
    ) {
      throw new ApiError("This licence belongs to another account.", 409);
    }

    if (expired(license)) {
      throw new ApiError("This licence has expired.", 403);
    }

    return json({
      success: true,
      username: license.redeemed_by,
      expires_at: license.expires_at,
      lifetime: license.expires_at === null
    });
  }

  const now = new Date();
  const expiresAt = license.duration_days === null
    ? null
    : new Date(
        now.getTime() + license.duration_days * 86400000
      ).toISOString();

  const updated = await dbRequest(
    env,
    `licenses?id=eq.${license.id}&redeemed_at=is.null&revoked_at=is.null`,
    {
      method: "PATCH",
      headers: {
        Prefer: "return=representation"
      },
      body: JSON.stringify({
        redeemed_at: now.toISOString(),
        redeemed_by: username,
        expires_at: expiresAt
      })
    }
  );

  if (!updated || updated.length === 0) {
    throw new ApiError(
      "This licence was just redeemed. Please check its status.",
      409
    );
  }

  return json({
    success: true,
    username,
    expires_at: expiresAt,
    lifetime: expiresAt === null
  });
}

async function handleVerify(request, env) {
  const body = await request.json();

  if (!validUsername(body.username)) {
    throw new ApiError("Invalid Minecraft username.", 400);
  }

  const license = await findLicense(env, body.key);
  const username = body.username.trim();

  if (license.revoked_at) {
    throw new ApiError("Licence revoked.", 403);
  }

  if (!license.redeemed_at) {
    throw new ApiError("Licence has not been redeemed.", 403);
  }

  if (
    license.redeemed_by?.toLowerCase() !== username.toLowerCase()
  ) {
    throw new ApiError("Licence belongs to another account.", 403);
  }

  if (expired(license)) {
    throw new ApiError("Licence expired.", 403);
  }

  return json({
    valid: true,
    username: license.redeemed_by,
    expires_at: license.expires_at,
    lifetime: license.expires_at === null
  });
}

async function handleCreate(request, env) {
  const body = await request.json();
  const days = body.duration_days;

  if (
    days !== null &&
    (!Number.isSafeInteger(days) || days < 1 || days > 36500)
  ) {
    throw new ApiError(
      "Duration must be between 1 and 36500 days, or Lifetime.",
      400
    );
  }

  const bytes = crypto.getRandomValues(new Uint8Array(24));

  const key = "BANDIT-" + [...bytes]
    .map(b => b.toString(16).padStart(2, "0"))
    .join("")
    .toUpperCase();

  const keyHash = await sha256(key);

  await dbRequest(env, "licenses", {
    method: "POST",
    headers: {
      Prefer: "return=minimal"
    },
    body: JSON.stringify({
      key_hash: keyHash,
      duration_days: days,
      note: String(body.note || "").slice(0, 200)
    })
  });

  // The plaintext key is returned only once.
  return json({ success: true, key });
}

async function handleList(env) {
  const licenses = await dbRequest(
    env,
    "licenses?select=id,duration_days,created_at,redeemed_at,expires_at,redeemed_by,revoked_at,note&order=created_at.desc"
  );

  return json(licenses);
}

async function handleRevoke(id, env) {
  const result = await dbRequest(
    env,
    `licenses?id=eq.${id}`,
    {
      method: "PATCH",
      headers: {
        Prefer: "return=representation"
      },
      body: JSON.stringify({
        revoked_at: new Date().toISOString()
      })
    }
  );

  if (!result || result.length === 0) {
    throw new ApiError("Licence not found.", 404);
  }

  return json({ success: true });
}

async function handleExtend(id, request, env) {
  const body = await request.json();
  const days = body.days;

  if (
    !Number.isSafeInteger(days) ||
    days < 1 ||
    days > 36500
  ) {
    throw new ApiError("Enter a valid number of days.", 400);
  }

  const rows = await dbRequest(
    env,
    `licenses?id=eq.${id}&select=id,duration_days,redeemed_at,expires_at,revoked_at`
  );

  if (!rows || rows.length === 0) {
    throw new ApiError("Licence not found.", 404);
  }

  const license = rows[0];

  if (license.revoked_at) {
    throw new ApiError("Cannot extend a revoked licence.", 400);
  }

  if (license.duration_days === null) {
    throw new ApiError("Lifetime licences do not need extending.", 400);
  }

  let update;

  if (!license.redeemed_at) {
    update = {
      duration_days: license.duration_days + days
    };
  } else {
    const currentExpiry = license.expires_at
      ? new Date(license.expires_at).getTime()
      : Date.now();

    const base = Math.max(Date.now(), currentExpiry);

    update = {
      duration_days: license.duration_days + days,
      expires_at: new Date(
        base + days * 86400000
      ).toISOString()
    };
  }

  const result = await dbRequest(
    env,
    `licenses?id=eq.${id}`,
    {
      method: "PATCH",
      headers: {
        Prefer: "return=representation"
      },
      body: JSON.stringify(update)
    }
  );

  if (!result || result.length === 0) {
    throw new ApiError("Could not extend licence.", 500);
  }

  return json({ success: true, license: result[0] });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (!path.startsWith("/api/")) {
      return env.ASSETS.fetch(request);
    }

    if (request.method === "OPTIONS") {
      return json({ success: true });
    }

    try {
      // Public endpoints used by the Minecraft mod.
      if (request.method === "POST" && path === "/api/redeem") {
        return await handleRedeem(request, env);
      }

      if (request.method === "POST" && path === "/api/verify") {
        return await handleVerify(request, env);
      }

      // All remaining endpoints require an admin login.
      await getAdmin(request, env);

      if (request.method === "GET" && path === "/api/licenses") {
        return await handleList(env);
      }

      if (request.method === "POST" && path === "/api/licenses") {
        return await handleCreate(request, env);
      }

      const revokeMatch = path.match(
        /^\/api\/licenses\/([0-9a-f-]+)\/revoke$/i
      );

      if (request.method === "POST" && revokeMatch) {
        return await handleRevoke(revokeMatch[1], env);
      }

      const extendMatch = path.match(
        /^\/api\/licenses\/([0-9a-f-]+)\/extend$/i
      );

      if (request.method === "POST" && extendMatch) {
        return await handleExtend(extendMatch[1], request, env);
      }

      throw new ApiError("Endpoint not found.", 404);

    } catch (error) {
      return json(
        {
          error: error.message || "Request failed."
        },
        error.status || 500
      );
    }
  }
};
