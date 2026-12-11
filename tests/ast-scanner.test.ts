import { describe, expect, it } from 'vitest';
import { scanTypeScriptAst } from '../src/scanner/ast-scanner.js';

describe('ast-scanner', () => {
  it('ignores comments and string literals mentioning eval while catching real vulnerabilities', () => {
    const source = [
      '// Do not call eval(userInput) in production',
      'const docNote = "Never use new Function() or rejectUnauthorized: false";',
      'export function runBadCode(input: string, userId: string) {',
      '  eval(input);',
      '  exec(`rm -rf ${input}`);',
      '  return db.query(`SELECT * FROM users WHERE id = ${userId}`);',
      '}',
      'export const tlsOpts = { rejectUnauthorized: false };',
    ].join('\n');

    const findings = scanTypeScriptAst('src/unsafe.ts', source);
    const ids = findings.map((f) => f.id);

    expect(ids).toContain('AST-DYNAMIC-EVAL');
    expect(ids).toContain('AST-SHELL-INJECTION');
    expect(ids).toContain('AST-SQL-INJECTION');
    expect(ids).toContain('AST-INSECURE-TLS');
    expect(findings.every((f) => f.line >= 4)).toBe(true);
  });

  it('filters AST findings strictly to changedLineNumbers when scanning PR diffs', () => {
    const source = [
      'eval("legacy-line-1");',
      'export const clean = 42;',
      'eval("newly-added-line-3");',
    ].join('\n');

    const findings = scanTypeScriptAst('src/diffed.ts', source, {
      changedLineNumbers: new Set([2, 3]),
    });

    expect(findings).toHaveLength(1);
    expect(findings[0]?.line).toBe(3);
  });
});
