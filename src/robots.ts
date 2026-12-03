// Minimal robots.txt parser. Longest matching rule wins, Allow wins ties,
// an empty Disallow allows everything, '*' and '$' are supported.

type Group = { agents: string[]; allow: string[]; disallow: string[] };
export type Robots = Group[];

export function parseRobots(text: string): Robots {
  const groups: Group[] = [];
  let cur: Group | null = null;
  let lastWasAgent = false;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/#.*$/, '').trim();
    if (!line) continue;
    const i = line.indexOf(':');
    if (i < 0) continue;
    const field = line.slice(0, i).trim().toLowerCase();
    const value = line.slice(i + 1).trim();
    if (field === 'user-agent') {
      if (!cur || !lastWasAgent) {
        cur = { agents: [], allow: [], disallow: [] };
        groups.push(cur);
      }
      cur.agents.push(value.toLowerCase());
      lastWasAgent = true;
    } else if (field === 'allow' || field === 'disallow') {
      lastWasAgent = false;
      if (cur) (field === 'allow' ? cur.allow : cur.disallow).push(value);
    } else {
      lastWasAgent = false;
    }
  }
  return groups;
}

function ruleRegex(rule: string): RegExp {
  const anchored = rule.endsWith('$');
  const body = (anchored ? rule.slice(0, -1) : rule)
    .replace(/[.+?^${}()|[\]\\]/g, '\\$&')
    .replace(/\*/g, '.*');
  return new RegExp('^' + body + (anchored ? '$' : ''));
}

export function robotsAllows(robots: Robots, product: string, path: string): boolean {
  const p = product.toLowerCase();
  let groups = robots.filter((g) => g.agents.some((a) => a !== '*' && a !== '' && p.includes(a)));
  if (groups.length === 0) groups = robots.filter((g) => g.agents.includes('*'));
  if (groups.length === 0) return true;

  let bestLen = -1;
  let allowed = true;
  const consider = (rule: string, allow: boolean) => {
    if (rule === '') return; // empty rule matches nothing useful
    if (!ruleRegex(rule).test(path)) return;
    if (rule.length > bestLen || (rule.length === bestLen && allow)) {
      bestLen = rule.length;
      allowed = allow;
    }
  };
  for (const g of groups) {
    g.allow.forEach((r) => consider(r, true));
    g.disallow.forEach((r) => consider(r, false));
  }
  return allowed;
}
