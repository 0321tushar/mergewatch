import path from 'node:path';
import ts from 'typescript';
import type { Finding, Severity } from '../types/security.js';

const SCANNABLE_EXTENSIONS = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs']);
const SHELL_EXEC_METHODS = new Set(['exec', 'execSync']);
const SQL_QUERY_METHODS = new Set(['query', 'execute', '$queryRawUnsafe', '$executeRawUnsafe']);
const SQL_KEYWORD_RE = /\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE)\b/i;

function getScriptKind(filePath: string): ts.ScriptKind {
  const ext = path.extname(filePath).toLowerCase();
  switch (ext) {
    case '.tsx':
      return ts.ScriptKind.TSX;
    case '.jsx':
      return ts.ScriptKind.JSX;
    case '.js':
    case '.mjs':
    case '.cjs':
      return ts.ScriptKind.JS;
    default:
      return ts.ScriptKind.TS;
  }
}

export function isAstScannableFile(filePath: string): boolean {
  return SCANNABLE_EXTENSIONS.has(path.extname(filePath).toLowerCase());
}

function getCalleeName(expression: ts.LeftHandSideExpression): string | undefined {
  if (ts.isIdentifier(expression)) {
    return expression.text;
  }
  if (ts.isPropertyAccessExpression(expression)) {
    return expression.name.text;
  }
  return undefined;
}

function isDynamicExpression(node: ts.Expression): boolean {
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
    return false;
  }
  if (ts.isTemplateExpression(node)) {
    return node.templateSpans.length > 0;
  }
  if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    return true;
  }
  return true;
}

function containsSqlKeyword(node: ts.Expression): boolean {
  if (ts.isTemplateExpression(node)) {
    const combined = [node.head.text, ...node.templateSpans.map((s) => s.literal.text)].join(' ');
    return SQL_KEYWORD_RE.test(combined);
  }
  if (ts.isBinaryExpression(node)) {
    return containsSqlKeyword(node.left) || containsSqlKeyword(node.right);
  }
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
    return SQL_KEYWORD_RE.test(node.text);
  }
  return false;
}

function truncateEvidence(text: string): string {
  const singleLine = text.replace(/\s+/g, ' ').trim();
  return singleLine.length > 100 ? `${singleLine.slice(0, 97)}...` : singleLine;
}

export interface AstScanOptions {
  /** When provided, only findings on these 1-based lines are returned. */
  changedLineNumbers?: ReadonlySet<number>;
}

/**
 * Parses TypeScript/JavaScript source with the TypeScript Compiler API so
 * comments and non-executable string mentions do not produce false positives.
 */
export function scanTypeScriptAst(
  filePath: string,
  sourceText: string,
  options: AstScanOptions = {},
): Finding[] {
  if (!isAstScannableFile(filePath) || !sourceText.trim()) {
    return [];
  }

  const sourceFile = ts.createSourceFile(
    filePath,
    sourceText,
    ts.ScriptTarget.Latest,
    true,
    getScriptKind(filePath),
  );

  const findings: Finding[] = [];

  const recordFinding = (
    node: ts.Node,
    finding: Omit<Finding, 'filePath' | 'line' | 'evidence'>,
  ): void => {
    const { line } = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile));
    const lineNumber = line + 1;

    if (options.changedLineNumbers && !options.changedLineNumbers.has(lineNumber)) {
      return;
    }

    findings.push({
      ...finding,
      filePath,
      line: lineNumber,
      evidence: truncateEvidence(node.getText(sourceFile)),
    });
  };

  const visit = (node: ts.Node): void => {
    // 1. Dynamic code execution: eval(...) / new Function(...)
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === 'eval') {
      recordFinding(node, {
        id: 'AST-DYNAMIC-EVAL',
        category: 'ast-vulnerability',
        severity: 'high',
        title: 'Dynamic code execution via eval()',
        message: `eval() detected at ${filePath}; arbitrary string execution risks code injection.`,
        remediation: 'Replace eval() with structured JSON parsing, a safe expression parser, or static dispatch.',
      });
    } else if (
      ts.isNewExpression(node) &&
      ts.isIdentifier(node.expression) &&
      node.expression.text === 'Function'
    ) {
      recordFinding(node, {
        id: 'AST-NEW-FUNCTION',
        category: 'ast-vulnerability',
        severity: 'high',
        title: 'Dynamic code compilation via new Function()',
        message: `new Function() detected at ${filePath}; behaves like eval() and introduces injection risk.`,
        remediation: 'Remove dynamic Function construction and use explicit typed handlers instead.',
      });
    }

    // 2. Shell command injection: exec(...) / execSync(...) with dynamic command
    if (ts.isCallExpression(node)) {
      const calleeName = getCalleeName(node.expression);
      const firstArg = node.arguments[0];

      if (calleeName && SHELL_EXEC_METHODS.has(calleeName) && firstArg && isDynamicExpression(firstArg)) {
        recordFinding(node, {
          id: 'AST-SHELL-INJECTION',
          category: 'ast-vulnerability',
          severity: 'critical',
          title: `Potential command injection in ${calleeName}()`,
          message: `Dynamic expression passed to ${calleeName}() invokes a subshell with interpolated input.`,
          remediation: 'Use execFile() or spawn() with an explicit argument array and shell: false.',
        });
      }

      // 3. SQL string interpolation in query methods
      if (calleeName && SQL_QUERY_METHODS.has(calleeName) && firstArg) {
        const isUnsafeRaw = calleeName.endsWith('RawUnsafe');
        const isInterpolatedSql =
          (ts.isTemplateExpression(firstArg) && firstArg.templateSpans.length > 0 && containsSqlKeyword(firstArg)) ||
          (ts.isBinaryExpression(firstArg) &&
            firstArg.operatorToken.kind === ts.SyntaxKind.PlusToken &&
            containsSqlKeyword(firstArg));

        if (isUnsafeRaw || isInterpolatedSql) {
          const severity: Severity = isUnsafeRaw || isInterpolatedSql ? 'critical' : 'high';
          recordFinding(node, {
            id: 'AST-SQL-INJECTION',
            category: 'ast-vulnerability',
            severity,
            title: `Potential SQL injection in ${calleeName}()`,
            message: `SQL query built using dynamic string interpolation in ${calleeName}().`,
            remediation: 'Use parameterized/prepared statements or query builder bindings instead of string interpolation.',
          });
        }
      }
    }

    // 4. Disabled TLS certificate validation: { rejectUnauthorized: false }
    if (
      ts.isPropertyAssignment(node) &&
      ts.isIdentifier(node.name) &&
      node.name.text === 'rejectUnauthorized' &&
      node.initializer.kind === ts.SyntaxKind.FalseKeyword
    ) {
      recordFinding(node, {
        id: 'AST-INSECURE-TLS',
        category: 'ast-vulnerability',
        severity: 'high',
        title: 'TLS certificate verification disabled',
        message: 'rejectUnauthorized: false disables HTTPS/TLS certificate validation (MITM risk).',
        remediation: 'Remove rejectUnauthorized: false and configure proper CA certificates instead.',
      });
    }

    // 5. React dangerouslySetInnerHTML / DOM innerHTML assignment with dynamic value
    if (
      ts.isJsxAttribute(node) &&
      ts.isIdentifier(node.name) &&
      node.name.text === 'dangerouslySetInnerHTML'
    ) {
      recordFinding(node, {
        id: 'AST-DANGEROUS-INNER-HTML',
        category: 'ast-vulnerability',
        severity: 'medium',
        title: 'dangerouslySetInnerHTML usage detected',
        message: 'Rendering raw HTML via dangerouslySetInnerHTML can introduce XSS if input is unsanitized.',
        remediation: 'Sanitize HTML with DOMPurify before rendering or render structured React elements.',
      });
    } else if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
      ts.isPropertyAccessExpression(node.left) &&
      node.left.name.text === 'innerHTML' &&
      isDynamicExpression(node.right)
    ) {
      recordFinding(node, {
        id: 'AST-DOM-INNER-HTML',
        category: 'ast-vulnerability',
        severity: 'medium',
        title: 'Dynamic innerHTML assignment detected',
        message: 'Assigning dynamic content to innerHTML risks DOM-based XSS.',
        remediation: 'Use textContent instead of innerHTML, or sanitize HTML explicitly.',
      });
    }

    ts.forEachChild(node, visit);
  };

  visit(sourceFile);
  return findings;
}
