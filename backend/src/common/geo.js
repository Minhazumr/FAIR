'use strict';

const net = require('node:net');

const EARTH_RADIUS_METERS = 6371000;

/**
 * Compute geodesic distance in meters using the WGS-84 Haversine formula
 * with mean Earth radius R = 6,371,000 m.
 * @param {{ lat: number, lon: number }} pinA
 * @param {{ lat: number, lon: number }} pinB
 * @returns {number}
 */
function haversineMeters(pinA, pinB) {
  const toRad = (deg) => (deg * Math.PI) / 180;
  const dLat = toRad(pinB.lat - pinA.lat);
  const dLon = toRad(pinB.lon - pinA.lon);
  const lat1 = toRad(pinA.lat);
  const lat2 = toRad(pinB.lat);

  const sinHalfLat = Math.sin(dLat / 2);
  const sinHalfLon = Math.sin(dLon / 2);
  const a =
    sinHalfLat * sinHalfLat +
    Math.cos(lat1) * Math.cos(lat2) * sinHalfLon * sinHalfLon;
  const clampedA = Math.min(1, Math.max(0, a));
  const c = 2 * Math.atan2(Math.sqrt(clampedA), Math.sqrt(1 - clampedA));
  return EARTH_RADIUS_METERS * c;
}

/**
 * Parse an IPv4 address to a 32-bit unsigned integer.
 * @param {string} ip
 * @returns {number|null}
 */
function ipv4ToUint32(ip) {
  if (net.isIPv4(ip) === false) {
    return null;
  }
  const parts = ip.split('.').map(Number);
  return (((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0);
}

/**
 * Expand an IPv6 address into a 128-bit BigInt.
 * @param {string} ip
 * @returns {bigint|null}
 */
function ipv6ToBigInt(ip) {
  if (net.isIPv6(ip) === false) {
    return null;
  }
  // Handle IPv4-mapped IPv6 if present
  let normalized = ip.toLowerCase();
  const lastColon = normalized.lastIndexOf(':');
  const tail = normalized.slice(lastColon + 1);
  if (tail.includes('.')) {
    const v4 = ipv4ToUint32(tail);
    if (v4 === null) return null;
    const hi = ((v4 >>> 16) & 0xffff).toString(16);
    const lo = (v4 & 0xffff).toString(16);
    normalized = `${normalized.slice(0, lastColon)}:${hi}:${lo}`;
  }
  const halves = normalized.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - (left.length + right.length);
  if (missing < 0) return null;
  const full = [...left, ...Array(missing).fill('0'), ...right];
  let acc = 0n;
  for (const group of full) {
    acc = (acc << 16n) | BigInt(parseInt(group || '0', 16));
  }
  return acc;
}

function isPrivateOrLocalIpv4(ip) {
  const u = ipv4ToUint32(ip);
  if (u === null) return false;
  const b0 = (u >>> 24) & 0xff;
  const b1 = (u >>> 16) & 0xff;
  // 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 (link-local)
  return (
    b0 === 10 ||
    (b0 === 172 && b1 >= 16 && b1 <= 31) ||
    (b0 === 192 && b1 === 168) ||
    (b0 === 169 && b1 === 254)
  );
}

function isPrivateOrLocalIpv6(ip) {
  const v = ipv6ToBigInt(ip);
  if (v === null) return false;
  const topByte = Number(v >> 120n);
  const top10 = Number(v >> 118n);
  // ULA fc00::/7 or link-local fe80::/10
  return (topByte & 0xfe) === 0xfc || top10 === 0x3fa;
}

/**
 * Verify that two local Wi-Fi IP addresses share the same local subnet.
 * If subnet_cidr is supplied, both IPs must fall inside that CIDR (minimum /24 IPv4, /64 IPv6).
 * Otherwise checks default local /24 for IPv4 or /64 for IPv6.
 * @param {{ party_a_ip: string, party_b_ip: string, subnet_cidr?: string }} wifiIpMatch
 * @returns {{ ok: boolean, reason?: string }}
 */
function verifyWifiSubnetMatch(wifiIpMatch) {
  const { party_a_ip: ipA, party_b_ip: ipB, subnet_cidr: cidr } = wifiIpMatch;
  const familyA = net.isIP(ipA);
  const familyB = net.isIP(ipB);
  if (familyA === 0 || familyB === 0) {
    return { ok: false, reason: 'Invalid IP address format' };
  }
  if (familyA !== familyB) {
    return { ok: false, reason: 'IP address families do not match' };
  }
  if (familyA === 4 && (!isPrivateOrLocalIpv4(ipA) || !isPrivateOrLocalIpv4(ipB))) {
    return { ok: false, reason: 'Wi-Fi fallback requires private or link-local IPv4 addresses' };
  }
  if (familyA === 6 && (!isPrivateOrLocalIpv6(ipA) || !isPrivateOrLocalIpv6(ipB))) {
    return { ok: false, reason: 'Wi-Fi fallback requires ULA or link-local IPv6 addresses' };
  }

  if (cidr) {
    const slashIdx = cidr.indexOf('/');
    if (slashIdx === -1) {
      return { ok: false, reason: 'Invalid subnet_cidr format' };
    }
    const netIp = cidr.slice(0, slashIdx);
    const prefixStr = cidr.slice(slashIdx + 1);
    if (!/^\d+$/.test(prefixStr)) {
      return { ok: false, reason: 'Invalid subnet_cidr prefix' };
    }
    const prefix = Number(prefixStr);
    const netFamily = net.isIP(netIp);
    if (netFamily !== familyA) {
      return { ok: false, reason: 'subnet_cidr IP family does not match party IPs' };
    }
    if (familyA === 4) {
      if (prefix < 24 || prefix > 32) {
        return { ok: false, reason: 'IPv4 subnet_cidr prefix must be between 24 and 32' };
      }
      const mask = (~0 << (32 - prefix)) >>> 0;
      const netVal = ipv4ToUint32(netIp) & mask;
      const aVal = ipv4ToUint32(ipA) & mask;
      const bVal = ipv4ToUint32(ipB) & mask;
      if (aVal !== netVal || bVal !== netVal) {
        return { ok: false, reason: 'Party IPs are not within the specified subnet_cidr' };
      }
      return { ok: true };
    }
    if (prefix < 64 || prefix > 128) {
      return { ok: false, reason: 'IPv6 subnet_cidr prefix must be between 64 and 128' };
    }
    const shift = BigInt(128 - prefix);
    const netVal = ipv6ToBigInt(netIp) >> shift;
    const aVal = ipv6ToBigInt(ipA) >> shift;
    const bVal = ipv6ToBigInt(ipB) >> shift;
    if (aVal !== netVal || bVal !== netVal) {
      return { ok: false, reason: 'Party IPs are not within the specified subnet_cidr' };
    }
    return { ok: true };
  }

  if (familyA === 4) {
    const mask = 0xffffff00 >>> 0; // /24
    const aNet = ipv4ToUint32(ipA) & mask;
    const bNet = ipv4ToUint32(ipB) & mask;
    if (aNet !== bNet) {
      return { ok: false, reason: 'Party IPv4 addresses are not in the same /24 subnet' };
    }
    return { ok: true };
  }

  const aNet6 = ipv6ToBigInt(ipA) >> 64n;
  const bNet6 = ipv6ToBigInt(ipB) >> 64n;
  if (aNet6 !== bNet6) {
    return { ok: false, reason: 'Party IPv6 addresses are not in the same /64 prefix' };
  }
  return { ok: true };
}

module.exports = {
  EARTH_RADIUS_METERS,
  haversineMeters,
  verifyWifiSubnetMatch,
};
