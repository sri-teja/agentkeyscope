import type { Finding } from '../finder/scan.ts';

export interface CheckResult {
  /** valid: the credential works · invalid: rejected · unknown: can't tell · error: the check failed */
  status: 'valid' | 'invalid' | 'unknown' | 'error';
  /** Who the credential acts as, e.g. a GitHub login or an AWS ARN. */
  identity?: string;
  /** Things the credential can delete, overwrite or leak. Empty = nothing destructive found. */
  canDestroy: string[];
  /** Things it can read. */
  canRead: string[];
  /** Caveats, e.g. "write access unknown". */
  notes: string[];
}

export type FetchLike = (url: string, init?: RequestInit) => Promise<Response>;

export interface CheckContext {
  fetch: FetchLike;
  /** Read a file next to the finding (e.g. the AWS secret beside its key ID). Null if unreadable. */
  readFile: (path: string) => string | null;
  now: () => Date;
}

export type Checker = (finding: Finding, secret: string, ctx: CheckContext) => Promise<CheckResult>;

export const result = (r: Partial<CheckResult> & Pick<CheckResult, 'status'>): CheckResult => ({
  canDestroy: [],
  canRead: [],
  notes: [],
  ...r,
});
