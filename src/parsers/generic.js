import { findIPv4 } from '../util/ip.js';

// Rezervni parser za neprepoznana sporočila (drugi NAS-i, SSH, ...).
// Ujame vsaj očitne neuspele/uspešne prijave in IP naslov.

const FAIL_RX =
  /(fail(?:ed|ure)?|invalid|denied|incorrect|wrong)[^.]{0,40}(log ?in|sign ?in|auth|password)|(log ?in|sign ?in|auth(?:entication)?)[^.]{0,40}(fail(?:ed|ure)?|denied|invalid)/i;
const SUCCESS_RX = /(accepted password|accepted publickey|logged in|signed in|login success)/i;
const USER_RX = /\buser(?:name)?[\s:=]+\[?["']?([\w.@\\-]+)/i;

export function parseGeneric(msg) {
  const ip = findIPv4(msg);
  const user = USER_RX.exec(msg)?.[1] ?? null;
  if (FAIL_RX.test(msg)) return { action: 'login_fail', ip, user };
  if (SUCCESS_RX.test(msg)) return { action: 'login_success', ip, user };
  return { action: 'other', ip, user };
}
