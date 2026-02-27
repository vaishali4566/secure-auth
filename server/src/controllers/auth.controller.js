import User from "../models/user.model.js";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";
import {
  createSession,
  getSession,
  updateRefreshToken,
  deleteSession,
} from "../services/session.service.js";
import { generateDeviceHash } from "../utils/deviceFingerprint.js";
import { addRisk , isRiskHigh} from "../services/risk.service.js";


const generateAccessToken = (userId) => {
  return jwt.sign({ userId }, process.env.JWT_SECRET, {
    expiresIn: "15m",
  });
};

const generateRefreshToken = (userId) => {
  return jwt.sign({ userId }, process.env.JWT_REFRESH_SECRET, {
    expiresIn: "7d",
  });
};

export const register = async (req, res) => {
  try {
    const { email, password } = req.body;

    const existingUser = await User.findOne({ email });
    if (existingUser)
      return res.status(400).json({ message: "User already exists" });

    const hashedPassword = await bcrypt.hash(password, 10);

    const user = await User.create({
      email,
      password: hashedPassword,
    });

    res.status(201).json({
      message: "User registered successfully",
      userId: user._id,
    });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
};

export const login = async (req, res) => {
  try {
    const { email, password } = req.body;

    const user = await User.findOne({ email });

    // ❌ If user not found
    if (!user) {
      return res.status(400).json({ message: "Invalid credentials" });
    }

    // 🚨 Check existing risk before proceeding
    const highRisk = await isRiskHigh(user._id.toString());
    if (highRisk) {
      return res.status(403).json({
        message: "Account temporarily locked due to suspicious activity",
      });
    }

    const isMatch = await bcrypt.compare(password, user.password);

    // ❌ Wrong password
    if (!isMatch) {
      await addRisk(user._id.toString(), 10);

      return res.status(400).json({
        message: "Invalid credentials",
      });
    }

    // ✅ Successful login — reset risk
    await resetRisk(user._id.toString());

    const accessToken = generateAccessToken(user._id);
    const refreshToken = generateRefreshToken(user._id);

    const deviceHash = generateDeviceHash(req);
    const ip = req.ip;

    await createSession(
      user._id.toString(),
      refreshToken,
      deviceHash,
      ip
    );

    res.json({
      message: "Login successful",
      accessToken,
      refreshToken,
    });

  } catch (error) {
    res.status(500).json({ message: error.message });
  }
};

export const refreshTokenHandler = async (req, res) => {
  try {
    const { refreshToken } = req.body;

    if (!refreshToken)
      return res.status(401).json({ message: "No refresh token" });

    const decoded = jwt.verify(refreshToken, process.env.JWT_REFRESH_SECRET);

    const session = await getSession(decoded.userId);

    if (!session) return res.status(401).json({ message: "Session expired" });

    // 🔥 Reuse detection
    if (session.refreshToken !== refreshToken) {
      await deleteSession(decoded.userId);
      return res.status(403).json({
        message: "Refresh token reuse detected. Session destroyed.",
      });
    }

    // Generate new tokens
    const newAccessToken = generateAccessToken(decoded.userId);
    const newRefreshToken = generateRefreshToken(decoded.userId);

    // Rotate refresh token
    await updateRefreshToken(decoded.userId, newRefreshToken);

    res.json({
      accessToken: newAccessToken,
      refreshToken: newRefreshToken,
    });
  } catch (error) {
    return res.status(403).json({ message: "Invalid refresh token" });
  }
};
