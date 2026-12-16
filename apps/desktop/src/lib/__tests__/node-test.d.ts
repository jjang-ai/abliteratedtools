// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

declare module "node:test" {
  export default function test(name: string, fn: () => void | Promise<void>): void;
}

declare module "node:assert/strict" {
  const assert: {
    equal<T>(actual: T, expected: T, message?: string): void;
    deepEqual<T>(actual: T, expected: T, message?: string): void;
    ok(value: unknown, message?: string): asserts value;
    match(value: string, regExp: RegExp, message?: string): void;
    rejects(asyncFn: () => Promise<unknown>, error?: RegExp | Error): Promise<void>;
  };
  export default assert;
}

declare module "node:child_process" {
  export function execFileSync(
    file: string,
    args: readonly string[],
    options: { cwd?: string; encoding: "utf8" }
  ): string;
}

declare module "node:fs" {
  const fs: {
    existsSync(p: string): boolean;
    readFileSync(p: string, encoding: "utf8"): string;
  };
  export default fs;
}

declare module "node:path" {
  const path: {
    join(...paths: string[]): string;
    dirname(p: string): string;
  };
  export default path;
}

declare const process: {
  cwd(): string;
};
