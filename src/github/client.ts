import { Octokit } from '@octokit/rest';
import type { RiskReport, ScanFileInput, ScanFileStatus } from '../types/security.js';
import { formatMarkdownReport } from './formatter.js';

export interface PullRequestRef {
  owner: string;
  repo: string;
  prNumber: number;
  headSha: string;
}

export interface PullRequestDetails {
  ref: PullRequestRef;
  repository: string;
  title: string;
  author: string;
}

const VALID_STATUSES = new Set<ScanFileStatus>(['added', 'modified', 'removed', 'renamed']);

function normalizeFileStatus(status: string): ScanFileStatus {
  return VALID_STATUSES.has(status as ScanFileStatus) ? (status as ScanFileStatus) : 'modified';
}

export class GitHubService {
  private readonly octokit: Octokit;

  constructor(token?: string) {
    this.octokit = new Octokit(token ? { auth: token } : {});
  }

  async fetchPullRequestDetails(
    owner: string,
    repo: string,
    prNumber: number,
  ): Promise<PullRequestDetails> {
    const { data } = await this.octokit.pulls.get({
      owner,
      repo,
      pull_number: prNumber,
    });

    return {
      ref: {
        owner,
        repo,
        prNumber: data.number,
        headSha: data.head.sha,
      },
      repository: `${owner}/${repo}`,
      title: data.title,
      author: data.user?.login ?? 'unknown',
    };
  }

  async fetchPullRequestFiles(ref: PullRequestRef): Promise<ScanFileInput[]> {
    const files = await this.octokit.paginate(this.octokit.pulls.listFiles, {
      owner: ref.owner,
      repo: ref.repo,
      pull_number: ref.prNumber,
      per_page: 100,
    });

    const results: ScanFileInput[] = [];
    for (const file of files) {
      const status = normalizeFileStatus(file.status);
      let fullContent: string | undefined;

      if (status !== 'removed' && (file.changes ?? 0) < 4000) {
        fullContent = await this.fetchFileContent(ref.owner, ref.repo, file.filename, ref.headSha);
      }

      results.push({
        filename: file.filename,
        status,
        ...(file.patch ? { patch: file.patch } : {}),
        ...(fullContent !== undefined ? { fullContent } : {}),
      });
    }

    return results;
  }

  private async fetchFileContent(
    owner: string,
    repo: string,
    path: string,
    ref: string,
  ): Promise<string | undefined> {
    try {
      const response = await this.octokit.repos.getContent({ owner, repo, path, ref });
      if (!Array.isArray(response.data) && response.data.type === 'file' && response.data.content) {
        return Buffer.from(response.data.content, 'base64').toString('utf8');
      }
      return undefined;
    } catch {
      return undefined;
    }
  }

  async publishCheckRun(ref: PullRequestRef, report: RiskReport): Promise<void> {
    const markdown = formatMarkdownReport(report);
    const conclusion = report.verdict === 'pass' ? 'success' : 'failure';

    await this.octokit.checks.create({
      owner: ref.owner,
      repo: ref.repo,
      name: 'MergeWatch Security Gatekeeper',
      head_sha: ref.headSha,
      status: 'completed',
      conclusion,
      output: {
        title: `Risk Score ${report.riskScore}/100 (${report.summary.total} findings)`,
        summary: markdown,
        annotations: report.findings.slice(0, 50).map((finding) => ({
          path: finding.filePath,
          start_line: finding.line,
          end_line: finding.line,
          annotation_level:
            finding.severity === 'critical' || finding.severity === 'high'
              ? 'failure'
              : finding.severity === 'medium'
                ? 'warning'
                : 'notice',
          title: `${finding.id}: ${finding.title}`,
          message: `${finding.message}\nRemediation: ${finding.remediation}`,
        })),
      },
    });
  }

  async postPullRequestComment(ref: PullRequestRef, report: RiskReport): Promise<void> {
    await this.octokit.issues.createComment({
      owner: ref.owner,
      repo: ref.repo,
      issue_number: ref.prNumber,
      body: formatMarkdownReport(report),
    });
  }
}
