import { describe, expect, it } from 'vitest';
import { scanFiles } from '../src/scanner/risk-engine.js';

describe('risk-engine', () => {
  it('passes clean TypeScript PR files with riskScore 0', () => {
    const report = scanFiles([
      {
        filename: 'src/math.ts',
        status: 'modified',
        fullContent: 'export function add(a: number, b: number): number { return a + b; }',
      },
    ]);

    expect(report.verdict).toBe('pass');
    expect(report.riskScore).toBe(0);
    expect(report.findings).toHaveLength(0);
  });

  it('fails PR when high/critical finding breaches policy and caps riskScore at 100', () => {
    const fakeKey = ['AKIA', '1234567890ABCDEF'].join('');
    const report = scanFiles(
      [
        {
          filename: 'src/bad.ts',
          status: 'added',
          fullContent: [
            `const k = "${fakeKey}";`,
            'eval("1");',
            'exec(`ls ${k}`);',
          ].join('\n'),
        },
      ],
      { failOnSeverity: 'high', maxRiskScore: 50 },
    );

    expect(report.verdict).toBe('fail');
    expect(report.riskScore).toBe(100);
    expect(report.summary.bySeverity.critical).toBe(2);
    expect(report.summary.bySeverity.high).toBe(1);
  });
});
