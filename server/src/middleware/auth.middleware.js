import jwt from "jsonwebtoken";
import { getSession, deleteSession, updateLastActive } 
from "../services/session.service.js";
import { generateDeviceHash } 
from "../utils/deviceFingerprint.js";

export const protect = async (req, res, next) => {
  try {
    const authHeader = req.headers.authorization;

    if (!authHeader)
      return res.status(401).json({ message: "No token provided" });

    const token = authHeader.split(" ")[1];

    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    const session = await getSession(decoded.userId);

    if (!session)
      return res.status(401).json({ message: "Session expired" });

    // 🔐 Device fingerprint check
    const currentDeviceHash = generateDeviceHash(req);

    if (session.deviceHash !== currentDeviceHash) {
      await deleteSession(decoded.userId);
      return res.status(403).json({
        message: "Device mismatch detected. Session destroyed."
      });
    }

    // 🌍 Optional: IP change check
    if (session.ip !== req.ip) {
      await deleteSession(decoded.userId);
      return res.status(403).json({
        message: "IP mismatch detected. Session destroyed."
      });
    }

    // ⏳ Update last activity
    await updateLastActive(decoded.userId);

    req.user = decoded.userId;
    next();

  } catch (error) {
    return res.status(401).json({ message: "Unauthorized" });
  }
};