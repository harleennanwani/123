const { verifyAccessToken } = require('../utils/jwt');

function authenticateJWT(req, res, next) {
  const authHeader = req.headers['authorization'];
  let token = null;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    token = authHeader.slice(7);
  } else if (req.cookies && req.cookies.access_token) {
    token = req.cookies.access_token;
  }

  if (!token) return res.status(401).json({ error: 'Missing token' });

  try {
    const payload = verifyAccessToken(token);
    req.user = payload;
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

function authorizeRoles(...requiredRoles) {
  return (req, res, next) => {
    if (!req.user) return res.status(401).json({ error: 'Unauthorized' });
    const roles = req.user.roles || [];
    const allowed = requiredRoles.some(r => roles.includes(r));
    if (!allowed) return res.status(403).json({ error: 'Forbidden' });
    next();
  };
}

module.exports = { authenticateJWT, authorizeRoles };
