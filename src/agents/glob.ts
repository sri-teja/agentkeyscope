// Small gitignore-style matcher for agent deny rules and ignore files.
// Supports *, **, ? and trailing-slash directories. Paths are absolute.

const esc = (s: string) => s.replace(/[.+^${}()|[\]\\]/g, '\\$&');

export function globToRegExp(pattern: string): RegExp {
  let p = pattern;
  const dirOnly = p.endsWith('/');
  if (dirOnly) p = p.slice(0, -1);
  let re = '';
  for (let i = 0; i < p.length; i++) {
    const c = p[i]!;
    if (c === '*' && p[i + 1] === '*') {
      if (p[i + 2] === '/') {
        re += '(?:.*/)?';
        i += 2;
      } else {
        re += '.*';
        i += 1;
      }
    } else if (c === '*') re += '[^/]*';
    else if (c === '?') re += '[^/]';
    else re += esc(c);
  }
  // A directory pattern (or any pattern) also covers everything inside it.
  return new RegExp(`^${re}${dirOnly ? '/.*' : '(?:/.*)?'}$`);
}

/**
 * Turn a gitignore-style line into an absolute pattern under `root`.
 * A pattern with no slash (other than a trailing one) matches at any depth.
 */
export function anchor(pattern: string, root: string): string {
  const trimmed = pattern.replace(/^\.\//, '');
  const inner = trimmed.endsWith('/') ? trimmed.slice(0, -1) : trimmed;
  if (trimmed.startsWith('/')) return root + trimmed;
  if (!inner.includes('/')) return `${root}/**/${trimmed}`;
  return `${root}/${trimmed}`;
}

export const matches = (absPattern: string, path: string) => globToRegExp(absPattern).test(path);
