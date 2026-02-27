import redis from "../config/redis.js";

const SESSION_EXPIRY = 60 * 60 * 24 * 7; // 7 days

// 🔐 Create Redis session
export const createSession = async (
  userId,
  refreshToken,
  deviceHash,
  ip
) => {
  const sessionKey = `session:${userId}`;

  const sessionData = {
    userId,
    refreshToken,
    deviceHash,
    ip,
    lastActive: Date.now(),
  };

  await redis.set(
    sessionKey,
    JSON.stringify(sessionData),
    "EX",
    SESSION_EXPIRY
  );
};

// 📥 Get session
export const getSession = async (userId) => {
  const session = await redis.get(`session:${userId}`);
  return session ? JSON.parse(session) : null;
};

// 🔄 Update refresh token (rotation)
export const updateRefreshToken = async (userId, newRefreshToken) => {
  const sessionKey = `session:${userId}`;
  const session = await getSession(userId);

  if (!session) return null;

  session.refreshToken = newRefreshToken;

  await redis.set(
    sessionKey,
    JSON.stringify(session),
    "EX",
    SESSION_EXPIRY
  );
};

// ⏳ Update last active time
export const updateLastActive = async (userId) => {
  const sessionKey = `session:${userId}`;
  const session = await getSession(userId);

  if (!session) return null;

  session.lastActive = Date.now();

  await redis.set(
    sessionKey,
    JSON.stringify(session),
    "EX",
    SESSION_EXPIRY
  );
};

// ❌ Delete session
export const deleteSession = async (userId) => {
  await redis.del(`session:${userId}`);
};