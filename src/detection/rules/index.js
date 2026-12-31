import bruteForce from './bruteForce.js';
import successAfterFailures from './successAfterFailures.js';
import suspiciousAccount from './suspiciousAccount.js';
import privilegeEscalation from './privilegeEscalation.js';
import serviceActivity from './serviceActivity.js';
import suspiciousProcess from './suspiciousProcess.js';
import suspiciousNetwork from './suspiciousNetwork.js';
import adminActivity from './adminActivity.js';

export const BUILTIN_RULES = [
  bruteForce,
  successAfterFailures,
  suspiciousAccount,
  privilegeEscalation,
  serviceActivity,
  suspiciousProcess,
  suspiciousNetwork,
  adminActivity,
];

export const RULE_MAP = new Map(BUILTIN_RULES.map((r) => [r.id, r]));
