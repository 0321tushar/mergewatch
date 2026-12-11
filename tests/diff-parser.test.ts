import { describe, expect, it } from 'vitest';
import { parseAddedLinesFromPatch, parseMultiFileUnifiedDiff } from '../src/scanner/diff-parser.js';

describe('diff-parser', () => {
  it('extracts exact 1-based line numbers for added lines across hunks', () => {
    const patch = [
      '@@ -10,4 +10,5 @@ export function demo() {',
      ' const a = 1;',
      '-const oldVal = 2;',
      '+const newVal = 3;',
      '+const extra = 4;',
      ' return a + newVal;',
      '\\ No newline at end of file',
    ].join('\n');

    const added = parseAddedLinesFromPatch(patch);
    expect(added).toEqual([
      { lineNumber: 11, content: 'const newVal = 3;' },
      { lineNumber: 12, content: 'const extra = 4;' },
    ]);
  });

  it('parses multi-file git diff output into ScanFileInput entries', () => {
    const diff = [
      'diff --git a/src/auth.ts b/src/auth.ts',
      'index 1111111..2222222 100644',
      '--- a/src/auth.ts',
      '+++ b/src/auth.ts',
      '@@ -1,2 +1,3 @@',
      ' export const ok = true;',
      '+export const risk = eval("1+1");',
      'diff --git a/old.ts b/old.ts',
      'deleted file mode 100644',
      '--- a/old.ts',
      '+++ /dev/null',
      '@@ -1 +0,0 @@',
      '-export const removed = true;',
    ].join('\n');

    const files = parseMultiFileUnifiedDiff(diff);
    expect(files).toHaveLength(2);
    expect(files[0]?.filename).toBe('src/auth.ts');
    expect(files[0]?.status).toBe('modified');
    expect(files[0]?.patch).toContain('+export const risk = eval("1+1");');
    expect(files[1]?.filename).toBe('old.ts');
    expect(files[1]?.status).toBe('removed');
  });
});
