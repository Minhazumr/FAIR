'use strict';

/**
 * Deterministic seeded PRNG (Mulberry32) for reproducible simulation runs.
 * Uses only Node.js standard arithmetic (zero external dependencies).
 */
class SeededRng {
  /**
   * @param {number} [seed]
   */
  constructor(seed = 20261210) {
    this.seed = seed >>> 0;
    this.state = this.seed || 1;
  }

  /**
   * Returns a float in [0, 1).
   * @returns {number}
   */
  next() {
    let t = (this.state += 0x6d2b79f5);
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  }

  /**
   * Returns an integer in [min, max] inclusive.
   * @param {number} min
   * @param {number} max
   * @returns {number}
   */
  int(min, max) {
    if (max < min) {
      throw new RangeError(`Invalid int range [${min}, ${max}]`);
    }
    return min + Math.floor(this.next() * (max - min + 1));
  }

  /**
   * Returns a float in [min, max).
   * @param {number} min
   * @param {number} max
   * @returns {number}
   */
  float(min, max) {
    return min + this.next() * (max - min);
  }

  /**
   * Pick one element uniformly from a non-empty array.
   * @template T
   * @param {T[]} items
   * @returns {T}
   */
  pick(items) {
    if (!Array.isArray(items) || items.length === 0) {
      throw new RangeError('Cannot pick from empty array');
    }
    return items[Math.floor(this.next() * items.length)];
  }

  /**
   * Pick an item from weighted entries [{ value, weight }].
   * @template T
   * @param {Array<{ value: T, weight: number }>} entries
   * @returns {T}
   */
  weightedPick(entries) {
    let total = 0;
    for (const entry of entries) {
      if (entry.weight > 0) {
        total += entry.weight;
      }
    }
    if (total <= 0) {
      throw new RangeError('Total weight must be positive');
    }
    let threshold = this.next() * total;
    for (const entry of entries) {
      if (entry.weight <= 0) continue;
      threshold -= entry.weight;
      if (threshold <= 0) {
        return entry.value;
      }
    }
    return entries[entries.length - 1].value;
  }

  /**
   * Generate lowercase hex string of byteLength bytes.
   * @param {number} byteLength
   * @returns {string}
   */
  hex(byteLength) {
    let out = '';
    for (let i = 0; i < byteLength; i += 1) {
      out += this.int(0, 255).toString(16).padStart(2, '0');
    }
    return out;
  }
}

module.exports = {
  SeededRng,
};
