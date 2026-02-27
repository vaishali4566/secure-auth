// create unique device hash for every req
import crypto from "crypto";

export const generateDeviceHash = (req) => {
  const userAgent = req.headers["user-agent"] || ""; //browser type , os, device info
  const ip = req.ip;
  const acceptLang = req.headers["accept-language"] || ""; //browser lang

  const rawString = userAgent + ip + acceptLang;

  return crypto.createHash("sha256").update(rawString).digest("hex");
};