const bcrypt = require('bcryptjs');

// In-memory store for demo. Replace with DB in production.
const users = new Map(); // key: username -> { id, username, passwordHash, roles: string[], mfa: { enabled, secret } }
let nextId = 1;

async function createUser({ username, password, roles = ['user'] }) {
  if (users.has(username)) throw new Error('User exists');
  const passwordHash = await bcrypt.hash(password, 10);
  const user = { id: String(nextId++), username, passwordHash, roles, mfa: { enabled: false, secret: null } };
  users.set(username, user);
  return { id: user.id, username: user.username, roles: user.roles, mfa: user.mfa };
}

async function findUserByUsername(username) {
  const user = users.get(username);
  return user || null;
}

async function validateUserCredentials(username, password) {
  const user = users.get(username);
  if (!user) return null;
  const ok = await bcrypt.compare(password, user.passwordHash);
  return ok ? user : null;
}

async function setUserMfa(username, { enabled, secret }) {
  const user = users.get(username);
  if (!user) throw new Error('User not found');
  user.mfa = { enabled, secret: enabled ? secret : null };
  return { id: user.id, username: user.username, roles: user.roles, mfa: user.mfa };
}

module.exports = {
  createUser,
  findUserByUsername,
  validateUserCredentials,
  setUserMfa,
};
