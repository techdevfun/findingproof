// Example database helper that findings cite. Not a real service.
export function findUser(db, name) {
  const query = "SELECT * FROM users WHERE name = '" + name + "'";
  return db.query(query);
}

export function listUsers(db) {
  return db.query("SELECT id, name FROM users");
}
