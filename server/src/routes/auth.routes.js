import express from "express";
import { register, login, refreshTokenHandler } from "../controllers/auth.controller.js";
import { protect } from "../middleware/auth.middleware.js";

const router = express.Router();

router.post("/register", register);
router.post("/login", login);
router.get("/me", protect, (req, res) => {
  res.json({ message: "Protected route accessed", user: req.user });
});
router.post("/refresh", refreshTokenHandler);

export default router;