'use strict';

const EARTH_RADIUS_METERS = 6371000;

/**
 * Representative campus meetup spots (Dhaka University / BUET campus area)
 * for Phase 1 pilot simulation.
 */
const CAMPUS_MEETING_SPOTS = Object.freeze([
  { lat: 23.7330, lon: 90.3929, label: 'Central Library Gate' },
  { lat: 23.7265, lon: 90.3920, label: 'Curzon Hall North Lawn' },
  { lat: 23.7341, lon: 90.3956, label: 'TSC Main Courtyard' },
  { lat: 23.7289, lon: 90.3982, label: 'Science Annex Building' },
  { lat: 23.7254, lon: 90.3887, label: 'ECE / EEE Lab Entrance' },
  { lat: 23.7362, lon: 90.3911, label: 'Arts Faculty Canteen' },
  { lat: 23.7311, lon: 90.3874, label: 'Hall Gate Bookstall' },
]);

/**
 * Compute geodesic distance in meters using the WGS-84 Haversine formula
 * with mean Earth radius R = 6,371,000 m (matching docs/fsm.md).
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
 * Compute a destination coordinate at `distanceMeters` and `bearingRadians`
 * from `origin` on a sphere of radius 6,371,000 m.
 * @param {{ lat: number, lon: number }} origin
 * @param {number} distanceMeters
 * @param {number} bearingRadians
 * @returns {{ lat: number, lon: number }}
 */
function offsetCoordinates(origin, distanceMeters, bearingRadians) {
  if (distanceMeters === 0) {
    return {
      lat: Number(origin.lat.toFixed(6)),
      lon: Number(origin.lon.toFixed(6)),
    };
  }
  const angularDistance = distanceMeters / EARTH_RADIUS_METERS;
  const lat1 = (origin.lat * Math.PI) / 180;
  const lon1 = (origin.lon * Math.PI) / 180;

  const sinLat1 = Math.sin(lat1);
  const cosLat1 = Math.cos(lat1);
  const sinAd = Math.sin(angularDistance);
  const cosAd = Math.cos(angularDistance);

  const lat2 = Math.asin(
    sinLat1 * cosAd + cosLat1 * sinAd * Math.cos(bearingRadians)
  );
  const lon2 =
    lon1 +
    Math.atan2(
      Math.sin(bearingRadians) * sinAd * cosLat1,
      cosAd - sinLat1 * Math.sin(lat2)
    );

  return {
    lat: Number(((lat2 * 180) / Math.PI).toFixed(6)),
    lon: Number((((((lon2 * 180) / Math.PI) + 540) % 360) - 180).toFixed(6)),
  };
}

module.exports = {
  EARTH_RADIUS_METERS,
  CAMPUS_MEETING_SPOTS,
  haversineMeters,
  offsetCoordinates,
};
