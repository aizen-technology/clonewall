/**
 * The step of a REA-style cloning pipeline each check makes harder. Findings carry it so a
 * report shows which part of a clone a fix makes expensive, not just a score.
 */
export const STEPS = {
  1: 'acquire the app',
  2: 'unpack it',
  3: 'recover source',
  4: 'map the API',
  5: 'attach at runtime',
  6: 'capture and replay traffic',
  7: 'pull data and reuse the backend',
  8: 'verify the clone against you',
};

const BY_ID = {
  'CW-WEB-001': 3, 'CW-WEB-002': 7, 'CW-WEB-003': 4, 'CW-WEB-004': 7, 'CW-WEB-005': 3, 'CW-WEB-006': 3, 'CW-WEB-007': 7, 'CW-WEB-008': 3, 'CW-WEB-009': 3,
  'CW-SEC-001': 7, 'CW-SEC-002': 7, 'CW-SEC-003': 6, 'CW-SEC-004': 7,
  'CW-API-001': 7, 'CW-API-002': 8, 'CW-API-003': 4, 'CW-API-004': 4, 'CW-API-005': 7, 'CW-API-006': 7, 'CW-API-007': 8, 'CW-API-008': 7, 'CW-API-009': 4, 'CW-API-010': 7,
  'CW-DEP-001': 7, 'CW-DEP-002': 7, 'CW-DEP-003': 2, 'CW-DEP-004': 1, 'CW-DEP-005': 4,
  'CW-AND-001': 3, 'CW-AND-002': 5, 'CW-AND-003': 2, 'CW-AND-004': 6, 'CW-AND-005': 8, 'CW-AND-006': 6, 'CW-AND-007': 3, 'CW-AND-008': 3,
  'CW-AND-009': 3, 'CW-AND-010': 6, 'CW-AND-011': 6, 'CW-AND-012': 5, 'CW-AND-013': 5, 'CW-AND-014': 6, 'CW-AND-015': 3,
  'CW-IOS-001': 6, 'CW-IOS-002': 5, 'CW-IOS-003': 8, 'CW-IOS-004': 5, 'CW-IOS-005': 7, 'CW-IOS-006': 2,
  'CW-ATT-001': 8, 'CW-ATT-002': 8,
  'CW-RN-001': 3, 'CW-FL-001': 3, 'CW-FL-002': 3, 'CW-FL-003': 7, 'CW-CAP-001': 5, 'CW-UNI-001': 3,
  'CW-ELE-001': 2, 'CW-ELE-002': 5, 'CW-ELE-003': 5, 'CW-ELE-004': 5, 'CW-ELE-005': 5, 'CW-ELE-006': 5, 'CW-ELE-007': 5,
  'CW-TAU-001': 5, 'CW-TAU-002': 5,
  'CW-PKG-001': 2, 'CW-PKG-002': 7, 'CW-PKG-003': 3, 'CW-PKG-004': 3, 'CW-PKG-005': 3, 'CW-PKG-006': 2, 'CW-PKG-007': 3, 'CW-PKG-008': 3,
  'CW-ML-001': 1, 'CW-WASM-001': 3,
};

export const stepOf = (id) => BY_ID[id] ?? null;
export const stepLabel = (id) => (BY_ID[id] ? `step ${BY_ID[id]}: ${STEPS[BY_ID[id]]}` : '');
