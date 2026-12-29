export function credential(text: string) {
  return /ttl[hrc]_[A-Za-z0-9_-]{43}|ttlroom-pair-v1\.|ttlroom-grant-v1\.|ttl(?:i|invite|grant)_|inviteToken["']?\s*[:=]/i.test(
    text,
  );
}
