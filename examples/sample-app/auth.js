// Synthetic example for the sample report. Not real code, no real keys.
import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';

export function issueSessionToken(user, privateKey) {
    return jwt.sign({ sub: user.id }, privateKey, { algorithm: 'RS256', expiresIn: '1h' });
}

export function wrapDataKey(dataKey, publicKey) {
    return crypto.publicEncrypt({ key: publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING }, dataKey);
}

export function cacheKey(parts) {
    return crypto.createHash('md5').update(parts.join('|')).digest('hex');
}
