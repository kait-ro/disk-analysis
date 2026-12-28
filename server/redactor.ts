import os from 'node:os';
import path from 'node:path';

export const DEFAULT_SENSITIVE_DIR_SEGMENTS = [
  '.ssh',
  '.gnupg',
  '.aws',
  '.azure',
  '.kube',
  '.password-store',
  '.pki',
  '.netrc',
  '.docker',
  'keyrings',
];

export const DEFAULT_SENSITIVE_FILENAME_PATTERNS = [
  /^\.env(\..+)?$/i,
  /id_rsa|id_ed25519|id_ecdsa/i,
  /\.pem$|\.key$|\.p12$|\.kdbx$/i,
  /cookies(\.sqlite)?$/i,
  /credentials\.json$/i,
];

export interface RedactorOptions {
  homeDir?: string;
  username?: string;
  hostname?: string;
  extraPatterns?: string[];
}

/**
 * Deterministic privacy redactor.
 * Maps usernames, hostnames, sensitive subtrees, and custom patterns to stable
 * placeholders without mutating underlying filesystem entries.
 */
export class PrivacyRedactor {
  private readonly homeDir: string;
  private readonly username: string;
  private readonly hostname: string;
  private readonly extraRegexes: RegExp[];
  private readonly tokenMap = new Map<string, string>();
  private nextIndex = 1;

  constructor(options: RedactorOptions = {}) {
    this.homeDir = (options.homeDir ?? os.homedir()).replace(/\/+$/, '');
    this.username = options.username ?? (() => {
      try {
        return os.userInfo().username;
      } catch {
        return '';
      }
    })();
    this.hostname = options.hostname ?? os.hostname();
    this.extraRegexes = [];
    for (const pat of options.extraPatterns ?? []) {
      try {
        this.extraRegexes.push(new RegExp(pat, 'gi'));
      } catch {
        // Ignore invalid user regex safely
      }
    }
  }

  get ruleCount(): number {
    return DEFAULT_SENSITIVE_DIR_SEGMENTS.length + DEFAULT_SENSITIVE_FILENAME_PATTERNS.length + this.extraRegexes.length;
  }

  get patternSummary(): string[] {
    return [
      'Home directory user segment (/home/<user> -> /home/user)',
      'Local hostname replacement',
      ...DEFAULT_SENSITIVE_DIR_SEGMENTS.map((seg) => `Sensitive subtree: */${seg}/*`),
      'Credential & key filenames (.env, id_rsa, id_ed25519, *.pem, *.key, *.kdbx, cookies)',
      ...this.extraRegexes.map((r) => `Custom pattern: /${r.source}/`),
    ];
  }

  isSensitivePath(rawPath: string): boolean {
    if (!rawPath) return false;
    const parts = rawPath.split(path.sep);
    for (const seg of parts) {
      if (DEFAULT_SENSITIVE_DIR_SEGMENTS.includes(seg)) return true;
    }
    const base = path.basename(rawPath);
    if (DEFAULT_SENSITIVE_FILENAME_PATTERNS.some((rx) => rx.test(base))) return true;
    return this.extraRegexes.some((rx) => {
      rx.lastIndex = 0;
      return rx.test(rawPath);
    });
  }

  private stablePlaceholder(key: string): string {
    const existing = this.tokenMap.get(key);
    if (existing) return existing;
    const placeholder = `[redacted-${this.nextIndex}]`;
    this.nextIndex += 1;
    this.tokenMap.set(key, placeholder);
    return placeholder;
  }

  redactString(input: string): string {
    if (!input) return input;
    let out = input;

    if (this.homeDir && this.homeDir !== '/' && out.startsWith(this.homeDir)) {
      out = `/home/user${out.slice(this.homeDir.length)}`;
    }
    out = out.replace(/^\/home\/[^/]+/, '/home/user');

    if (this.username && this.username !== 'root' && this.username !== 'user') {
      const escaped = this.username.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      out = out.replace(new RegExp(`\\b${escaped}\\b`, 'g'), 'user');
    }

    if (this.hostname && this.hostname !== 'localhost') {
      const escaped = this.hostname.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      out = out.replace(new RegExp(`\\b${escaped}\\b`, 'g'), 'host');
    }

    for (const seg of DEFAULT_SENSITIVE_DIR_SEGMENTS) {
      const marker = `/${seg}/`;
      const idx = out.indexOf(marker);
      if (idx !== -1) {
        const prefix = out.slice(0, idx + marker.length);
        const secretTail = out.slice(idx + marker.length);
        if (secretTail) {
          out = `${prefix}${this.stablePlaceholder(`${seg}:${secretTail}`)}`;
        }
      }
    }

    const base = path.basename(out);
    if (DEFAULT_SENSITIVE_FILENAME_PATTERNS.some((rx) => rx.test(base))) {
      const dir = path.dirname(out);
      const token = this.stablePlaceholder(`file:${base}`);
      out = dir === '.' ? token : `${dir}/${token}`;
    }

    for (const rx of this.extraRegexes) {
      rx.lastIndex = 0;
      out = out.replace(rx, (match) => this.stablePlaceholder(`custom:${match}`));
    }

    return out;
  }

  redactDeep<T>(value: T): T {
    if (value === null || value === undefined) return value;
    if (typeof value === 'string') return this.redactString(value) as unknown as T;
    if (Array.isArray(value)) {
      return value.map((item) => this.redactDeep(item)) as unknown as T;
    }
    if (typeof value === 'object') {
      const src = value as Record<string, unknown>;
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(src)) {
        if (k === 'path' || k === 'root_path' || k === 'target' || k === 'name' || k === 'cmd' || k === 'home_path' || k === 'config_path' || k === 'state_dir') {
          out[k] = typeof v === 'string' ? this.redactString(v) : this.redactDeep(v);
        } else if (k === 'owner' || k === 'user') {
          out[k] = typeof v === 'string' && v !== 'root' ? 'user' : v;
        } else if (k === 'top_dirs_map' && v && typeof v === 'object') {
          const mapped: Record<string, unknown> = {};
          for (const [dk, dv] of Object.entries(v as Record<string, unknown>)) {
            mapped[this.redactString(dk)] = dv;
          }
          out[k] = mapped;
        } else if (k === 'unreadable_samples' && Array.isArray(v)) {
          out[k] = v.map((s) => (typeof s === 'string' ? this.redactString(s) : s));
        } else {
          out[k] = this.redactDeep(v);
        }
      }
      return out as T;
    }
    return value;
  }
}
