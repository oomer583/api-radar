// Descriptions are plain text, at most 280 characters.
// This reduces prompt-injection surface in MCP output; it does not eliminate it,
// so MCP responses must also label descriptions as untrusted data.

export const MAX_DESCRIPTION = 280;

export function sanitizeDescription(raw: string): string {
  let s = String(raw ?? '');
  s = s.replace(/<script[\s\S]*?<\/script>/gi, ' ').replace(/<style[\s\S]*?<\/style>/gi, ' ');
  s = s.replace(/<[^>]*>/g, ' ');
  s = s.replace(/[<>]/g, '');
  // zero-width, bidi override/isolate and BOM characters can hide text from human reviewers
  s = s.replace(/[​-‏‪-‮⁠-⁤⁦-⁩﻿]/g, '');
  s = s.replace(/[\u0000-\u001F\u007F-\u009F]/g, ' ');
  s = s.replace(/\s+/g, ' ').trim();
  const cps = [...s]; // count code points, same as SQLite length()
  if (cps.length > MAX_DESCRIPTION) s = cps.slice(0, MAX_DESCRIPTION - 1).join('').trimEnd() + '…';
  return s;
}
