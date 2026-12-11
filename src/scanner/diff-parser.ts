import type { ChangedLine, ScanFileInput, ScanFileStatus } from '../types/security.js';

const HUNK_HEADER_RE = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/;
const DIFF_GIT_RE = /^diff --git a\/(.+?) b\/(.+)$/;

/**
 * Parses a unified Git diff patch and returns all added lines with their
 * 1-based line numbers in the new file version.
 */
export function parseAddedLinesFromPatch(patch: string): ChangedLine[] {
  const lines = patch.split(/\r?\n/);
  const addedLines: ChangedLine[] = [];

  let currentNewLine = 0;
  let inHunk = false;

  for (const rawLine of lines) {
    const hunkMatch = HUNK_HEADER_RE.exec(rawLine);
    if (hunkMatch) {
      currentNewLine = Number.parseInt(hunkMatch[1] ?? '1', 10);
      inHunk = true;
      continue;
    }

    if (!inHunk) {
      continue;
    }

    if (rawLine.startsWith('\\')) {
      // "\ No newline at end of file" does not advance line numbers
      continue;
    }

    if (rawLine.startsWith('+')) {
      addedLines.push({
        lineNumber: currentNewLine,
        content: rawLine.slice(1),
      });
      currentNewLine += 1;
      continue;
    }

    if (rawLine.startsWith('-')) {
      continue;
    }

    // Context line (typically prefixed with a single space)
    currentNewLine += 1;
  }

  return addedLines;
}

/**
 * Parses a multi-file `git diff` output into structured ScanFileInput entries.
 */
export function parseMultiFileUnifiedDiff(diffText: string): ScanFileInput[] {
  const lines = diffText.split(/\r?\n/);
  const files: ScanFileInput[] = [];

  let currentFilename: string | undefined;
  let currentStatus: ScanFileStatus = 'modified';
  let patchLines: string[] = [];

  const flushCurrent = (): void => {
    if (!currentFilename) return;
    files.push({
      filename: currentFilename,
      status: currentStatus,
      ...(patchLines.length > 0 ? { patch: patchLines.join('\n') } : {}),
    });
  };

  for (const line of lines) {
    const headerMatch = DIFF_GIT_RE.exec(line);
    if (headerMatch) {
      flushCurrent();
      currentFilename = headerMatch[2];
      currentStatus = 'modified';
      patchLines = [];
      continue;
    }

    if (!currentFilename) {
      continue;
    }

    if (line.startsWith('new file mode ')) {
      currentStatus = 'added';
      continue;
    }
    if (line.startsWith('deleted file mode ')) {
      currentStatus = 'removed';
      continue;
    }
    if (line.startsWith('rename to ')) {
      currentStatus = 'renamed';
      currentFilename = line.slice('rename to '.length).trim();
      continue;
    }

    if (
      line.startsWith('@@ ') ||
      line.startsWith('+') ||
      line.startsWith('-') ||
      line.startsWith(' ') ||
      line.startsWith('\\')
    ) {
      if (line.startsWith('+++ ') || line.startsWith('--- ')) {
        continue;
      }
      patchLines.push(line);
    }
  }

  flushCurrent();
  return files;
}
