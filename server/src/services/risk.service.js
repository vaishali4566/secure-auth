// increase risk score

// check threshold

// lock account logic
import redis from "../config/redis.js";

const RISK_THRESHOLD = 50;
const RISK_EXPIRY = 60 * 60; // 1 hour

const riskKey = (userId) => `risk:${userId}`;

// ➕ Add risk points
export const addRisk = async (userId, points) => {
  const key = riskKey(userId);

  const currentScore = await redis.incrby(key, points);

  // Set expiry only first time
  await redis.expire(key, RISK_EXPIRY);

  return currentScore;
};

// 📊 Get current risk score
export const getRisk = async (userId) => {
  const score = await redis.get(riskKey(userId));
  return score ? parseInt(score) : 0;
};

// 🧹 Reset risk
export const resetRisk = async (userId) => {
  await redis.del(riskKey(userId));
};

// 🚨 Check threshold
export const isRiskHigh = async (userId) => {
  const score = await getRisk(userId);
  return score >= RISK_THRESHOLD;
};