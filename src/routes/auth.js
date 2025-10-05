const express = require('express');
const speakeasy = require('speakeasy');
const QRCode = require('qrcode');
const { signAccessToken, signRefreshToken, verifyRefreshToken } = require('../utils/jwt');
const { createUser, validateUserCredentials, findUserByUsername, setUserMfa } = require('../data/users');

const router = express.Router();

// Issue tokens and helper
function issueTokens(res, userPayload) {
  const access = signAccessToken(userPayload);
  const refresh = signRefreshToken({ sub: userPayload.sub });
  // Cookies are optional; clients can also read response body tokens
  const cookieOpts = {
    httpOnly: true,
    sameSite: 'lax',
    secure: !!(process.env.COOKIE_SECURE === 'true'),
  };
  res.cookie('access_token', access, { ...cookieOpts, maxAge: 15 * 60 * 1000 });
  res.cookie('refresh_token', refresh, { ...cookieOpts, maxAge: 7 * 24 * 60 * 60 * 1000 });
  return { accessToken: access, refreshToken: refresh };
}

router.post('/register', async (req, res) => {
  try {
    const { username, password, roles } = req.body;
    if (!username || !password) return res.status(400).json({ error: 'username and password required' });
    const user = await createUser({ username, password, roles });
    return res.status(201).json({ user });
  } catch (err) {
    return res.status(400).json({ error: err.message });
  }
});

// Step 1: primary auth - may require MFA step
router.post('/login', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'username and password required' });

  const user = await validateUserCredentials(username, password);
  if (!user) return res.status(401).json({ error: 'Invalid credentials' });

  const basePayload = { sub: user.id, username: user.username, roles: user.roles };

  if (user.mfa.enabled) {
    // issue a short-lived "pending" token indicating MFA is required
    const pending = signAccessToken({ ...basePayload, mfa: 'required' });
    return res.status(200).json({ mfaRequired: true, pendingToken: pending });
  }

  const tokens = issueTokens(res, basePayload);
  return res.json({ ...tokens, user: { id: user.id, username: user.username, roles: user.roles } });
});

// Step 2: verify TOTP for users with MFA enabled
router.post('/mfa/verify', async (req, res) => {
  const { username, token } = req.body; // token = TOTP code
  if (!username || !token) return res.status(400).json({ error: 'username and token required' });
  const user = await findUserByUsername(username);
  if (!user || !user.mfa.enabled || !user.mfa.secret) return res.status(400).json({ error: 'MFA not set up' });

  const verified = speakeasy.totp.verify({ secret: user.mfa.secret, encoding: 'base32', token, window: 1 });
  if (!verified) return res.status(401).json({ error: 'Invalid MFA code' });

  const payload = { sub: user.id, username: user.username, roles: user.roles };
  const tokens = issueTokens(res, payload);
  return res.json({ ...tokens, user: { id: user.id, username: user.username, roles: user.roles } });
});

// Setup MFA: generate TOTP secret and QR
router.post('/mfa/setup', async (req, res) => {
  const { username } = req.body;
  if (!username) return res.status(400).json({ error: 'username required' });
  const user = await findUserByUsername(username);
  if (!user) return res.status(404).json({ error: 'User not found' });

  const secret = speakeasy.generateSecret({ name: `JWT-MFA (${username})` });
  await setUserMfa(username, { enabled: false, secret: secret.base32 });
  const otpauth = secret.otpauth_url;
  const qrDataUrl = await QRCode.toDataURL(otpauth);
  return res.json({ secret: secret.base32, otpauth, qrDataUrl });
});

// Enable MFA after verifying one code
router.post('/mfa/enable', async (req, res) => {
  const { username, token } = req.body;
  if (!username || !token) return res.status(400).json({ error: 'username and token required' });
  const user = await findUserByUsername(username);
  if (!user || !user.mfa.secret) return res.status(400).json({ error: 'MFA setup required' });

  const ok = speakeasy.totp.verify({ secret: user.mfa.secret, encoding: 'base32', token, window: 1 });
  if (!ok) return res.status(401).json({ error: 'Invalid MFA code' });

  await setUserMfa(username, { enabled: true, secret: user.mfa.secret });
  return res.json({ message: 'MFA enabled' });
});

router.post('/refresh', (req, res) => {
  const refresh = req.cookies?.refresh_token || req.body?.refreshToken;
  if (!refresh) return res.status(400).json({ error: 'Missing refresh token' });
  try {
    const payload = verifyRefreshToken(refresh);
    const access = signAccessToken({ sub: payload.sub });
    res.cookie('access_token', access, { httpOnly: true, sameSite: 'lax', secure: !!(process.env.COOKIE_SECURE === 'true'), maxAge: 15 * 60 * 1000 });
    return res.json({ accessToken: access });
  } catch (e) {
    return res.status(401).json({ error: 'Invalid refresh token' });
  }
});

router.post('/logout', (req, res) => {
  res.clearCookie('access_token');
  res.clearCookie('refresh_token');
  return res.json({ message: 'Logged out' });
});

module.exports = router;
