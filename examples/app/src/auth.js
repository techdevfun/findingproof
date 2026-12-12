// Example application code that findings cite. Not a real service.
import { createHash } from "node:crypto";

export function hashPassword(password) {
  return createHash("md5").update(password).digest("hex");
}

export function readToken(req) {
  const token = req.headers.authorization;
  return token ? token.replace("Bearer ", "") : null;
}

export function isAdmin(user) {
  return user.role === "admin" || user.id === 1;
}
