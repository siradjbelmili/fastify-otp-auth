export class InvalidPhoneNumberError extends Error {
  constructor() {
    super('Invalid phone number');
    this.name = 'InvalidPhoneNumberError';
  }
}

/**
 * Normalises an Algerian mobile number to E.164 (+213XXXXXXXXX).
 * Accepts "0555 12 34 56", "+213555123456", "00213 555-123-456"...
 * Swap this function to support another country.
 */
export function normalizePhoneNumber(phone: string): string {
  const compact = phone.trim().replace(/[\s().-]/g, '');
  let national: string;

  if (compact.startsWith('+213')) national = compact.slice(4);
  else if (compact.startsWith('00213')) national = compact.slice(5);
  else if (compact.startsWith('0')) national = compact.slice(1);
  else national = compact;

  if (!/^[567]\d{8}$/.test(national)) throw new InvalidPhoneNumberError();
  return `+213${national}`;
}
