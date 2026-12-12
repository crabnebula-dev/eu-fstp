import { createI18n } from './i18n.js';
import { AUTH_EN, type AuthMessageId } from './messages.en.js';

/** The catalogue of the auth pages. */
export const i18n = createI18n<AuthMessageId>(AUTH_EN);

/** A message of the auth catalogue. */
export function t(id: AuthMessageId, args?: Readonly<Record<string, string>>): string {
  return i18n.label(id, args);
}
