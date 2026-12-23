import {useCallback, useEffect, useRef, useState} from 'react';
import {Link, useLocation, useNavigate, useOutletContext, useParams, useSearchParams} from 'react-router-dom';
import {Card, PageHeader, Badge, DataNotice, EmptyState, Icon, InfoTooltip} from '../components/common/Ui';
import HumanReviewPanel from '../components/review/HumanReviewPanel';
import {ACTIVE_KEY, clearStaleActiveScanId, scanQuery} from '../services/liveScan';
import {api, getApiBaseUrl, getApiOrigin, getAuthSessionScope, safeSessionGet} from '../services/api';
import {verifyFindingIdentity} from '../services/reviewModel';
import {LiveFindings as LiveDashboard} from './LiveFindings';
import {
  analyzeDataflow,
  citationCheckMeta,
  citationCheckTone,
  classifyDataOrigin,
  describeDowngradeReason,
  fileName,
  findReportedId,
  firstText,
  formatShortHash,
  getCweGuide,
  humanReviewMeta,
  normalizeFailureKind,
  resolveFindingSourceHash,
  resolveSnippetHashStatus,
  runtimeVerificationMeta,
  validatedStatusMeta,
} from '../services/findingPresentation';

function useActiveScanId() {
  const [params] = useSearchParams();
  return params.get('scan_id') || safeSessionGet(ACTIVE_KEY) || '';
}

function useRemote(load, deps) {
  const [state, setState] = useState({status: 'loading', data: null, error: '', statusCode: null, errorCode: null});
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    const requestBaseUrl = getApiBaseUrl();
    const requestOrigin = getApiOrigin();
    const requestSession = getAuthSessionScope();
    let active = true;
    const isStale = () => (
      !active
      || controller.signal.aborted
      || getApiBaseUrl() !== requestBaseUrl
      || getApiOrigin() !== requestOrigin
      || getAuthSessionScope() !== requestSession
    );
    setState({status: 'loading', data: null, error: '', statusCode: null, errorCode: null});
    load(controller.signal)
      .then((data) => {
        if (isStale()) return;
        setState({status: 'success', data, error: '', statusCode: null, errorCode: null});
      })
      .catch((error) => {
        if (isStale() || error?.abortedByConfigChange) {
          return;
        }
        setState({
          status: 'error',
          data: null,
          error: error?.message || 'Không thể tải dữ liệu từ API.',
          statusCode: error?.status ?? null,
          errorCode: error?.code ?? null,
        });
      });
    return () => {
      active = false;
      controller.abort();
    };
  }, [...deps, attempt]);
  const retry = useCallback(() => setAttempt((value) => value + 1), []);
  return [state, retry];
}

function CopyHashButton({value, label = 'Sao chép SHA-256'}) {
  const [copied, setCopied] = useState(false);
  if (!value) return null;
  const copy = () => {
    navigator.clipboard?.writeText(value).then(() => {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    }).catch(() => {});
  };
  return (
    <button type="button" className="button-secondary button-compact" onClick={copy} aria-label={label} title={label}>
      <Icon name={copied ? 'Check' : 'Copy'} />
      <span>{copied ? 'Đã chép' : 'Sao chép'}</span>
    </button>
  );
}

const DETAIL_CWE_TITLES = Object.freeze({
  'CWE-89': 'CWE-89 · SQL Injection',
  'CWE-22': 'CWE-22 · Path Traversal',
});

const DETAIL_VALIDATED_LABELS = Object.freeze({
  SUPPORTED: 'Cảnh báo có cơ sở',
  REFUTED: 'Có căn cứ bác bỏ',
  UNDETERMINED: 'Chưa đủ căn cứ',
});

const DETAIL_HUMAN_LABELS = Object.freeze({
  OPEN: 'Chờ kiểm duyệt',
  CONFIRMED_TRUE: 'Xác nhận cảnh báo thật',
  CONFIRMED_FALSE: 'Xác nhận cảnh báo giả',
});

const SHORT_DOWNGRADE_CAUSES = Object.freeze({
  INVALID_CITATION: 'trích dẫn không hợp lệ',
  UNVERIFIED_HELPER_FLOW: 'luồng hàm trợ giúp chưa được kiểm chứng',
  UNVERIFIED_REFUTATION: 'đề xuất bác bỏ chưa đủ căn cứ',
  INVALID_SCHEMA: 'phản hồi mô hình sai cấu trúc',
  PROMPT_TOO_LARGE: 'ngữ cảnh vượt giới hạn prompt',
  JOB_TIMEOUT: 'vượt giới hạn thời gian xử lý',
  RESOURCE_BLOCKED: 'tài nguyên suy luận cục bộ bị giới hạn',
  DISABLED: 'chế độ chỉ chạy OpenGrep',
});

const DETAIL_TOOLTIPS = Object.freeze({
  'CWE-22': 'Nguy cơ truy cập tệp hoặc thư mục ngoài phạm vi cho phép.',
  'CWE-89': 'Nguy cơ dữ liệu đầu vào làm thay đổi cấu trúc câu lệnh SQL.',
  SHA256: 'Mã băm 256 bit dùng để đối chiếu nội dung tệp mã nguồn.',
  SNAPSHOT: 'Bản chụp mã nguồn được ghi nhận tại thời điểm quét.',
  RAW_VERDICT: 'Nhận định ban đầu do Qwen đưa ra, chưa qua kiểm chứng.',
  VALIDATED_VERDICT: 'Nhận định sau khi hệ thống áp dụng các điều kiện kiểm chứng.',
  SUPPORTED: 'Cảnh báo có cơ sở, chưa phải kết luận cuối cùng của người kiểm duyệt.',
  REFUTED: 'Nhận định bác bỏ cảnh báo, chưa đồng nghĩa với xác nhận cảnh báo giả.',
  UNDETERMINED: 'Chưa đủ căn cứ để kết luận, không đồng nghĩa với mã nguồn an toàn.',
  MATCHED: 'Trích dẫn khớp với mã nguồn theo điều kiện kiểm chứng, không đồng nghĩa với suy luận của Qwen hoàn toàn chính xác.',
  NOT_VERIFIED: 'Trích dẫn chưa được xác nhận hợp lệ qua bộ kiểm chứng.',
  INVALID_CITATION: 'Trích dẫn không đáp ứng điều kiện kiểm chứng mã nguồn.',
  VALID_CITATIONS_COUNT: 'Số lượng trích dẫn vượt qua bước kiểm chứng mã nguồn.',
  INFERENCE_TIME: 'Thời gian xử lý suy luận của mô hình, không phải tổng thời gian quét.',
  OPEN: 'Cảnh báo đang chờ người kiểm duyệt quyết định.',
  CONFIRMED_TRUE: 'Người kiểm duyệt đã xác nhận cảnh báo thật.',
  CONFIRMED_FALSE: 'Người kiểm duyệt đã xác nhận cảnh báo giả.',
  MECHANISM_CITATION: 'Đối chiếu tệp, số dòng, nội dung trích dẫn và SHA-256 để kiểm tra trích dẫn do Qwen cung cấp.',
  MECHANISM_VERDICT: 'Kiểm tra căn cứ của nhận định theo các điều kiện phân tích tĩnh được hỗ trợ. Nhận định REFUTED chỉ được giữ lại khi có căn cứ tĩnh độc lập đáp ứng điều kiện kiểm chứng.',
});

function tooltipForTerm(term) {
  return DETAIL_TOOLTIPS[String(term || '').trim().toUpperCase()] || '';
}

function DetailTermTip({term, label}) {
  const text = tooltipForTerm(term);
  if (!text) return null;
  return <InfoTooltip label={label || term} text={text} />;
}

function resolveExplanationOrValidatorError(rawExplanation, rawDowngradeReason, failureKind, downgradeInfo, {downgraded, validatedStatus}) {
  const cleanExp = String(rawExplanation || '').trim();
  const cleanDowngrade = String(rawDowngradeReason || '').trim();
  if (!cleanExp) {
    return {isValidatorError: false, viMessage: '', rawOriginal: ''};
  }

  const validatorPatterns = [
    [/citation text disagrees with source line/i, 'Nội dung trích dẫn mô hình đưa ra không khớp với dòng mã nguồn gốc.'],
    [/downgraded because citation did not match snapshot/i, 'Nhận định bị hạ cấp do trích dẫn không khớp với snapshot mã nguồn tại thời điểm quét.'],
    [/citation.*(mismatch|not found|missing|invalid|out of range|outside|disagree)/i, 'Trích dẫn do mô hình đưa ra không khớp hoặc không nằm trong đoạn mã nguồn gốc.'],
    [/(sha[-_]?256|snapshot|hash).*(mismatch|conflict|missing|invalid)/i, 'Mã băm SHA-256 hoặc snapshot trích dẫn không khớp với dữ liệu nguồn lúc quét.'],
    [/unverified helper|helper flow|helper call unresolved/i, 'Còn lời gọi hàm trợ giúp chưa được phân tích kiểm chứng đầy đủ.'],
    [/unverified refutation|refutation not proven|insufficient static evidence/i, 'Đề xuất bác bỏ chưa có đủ căn cứ phân tích tĩnh độc lập để xác nhận.'],
    [/invalid schema|json.*invalid|malformed.*response/i, 'Phản hồi của mô hình không đúng định dạng cấu trúc yêu cầu.'],
    [/prompt too large|context.*exceeded|token limit/i, 'Ngữ cảnh mã nguồn vượt quá giới hạn kích thước prompt cho phép.'],
    [/\btimeout\b|timed out/i, 'Quá thời gian xử lý cho phép khi phân tích cảnh báo.'],
    [/resource blocked|out of memory|\bvram\b/i, 'Tài nguyên chạy mô hình cục bộ bị giới hạn hoặc gián đoạn.'],
    [/opengrep[- ]only|llm disabled/i, 'Phiên phân tích chạy ở chế độ chỉ dùng OpenGrep, không suy luận Qwen.'],
  ];

  const isContextuallyValidator = Boolean(downgraded || failureKind || validatedStatus === 'UNDETERMINED');
  const matchesDowngradeText = Boolean(cleanDowngrade && cleanExp.toLowerCase() === cleanDowngrade.toLowerCase());
  const matchedPattern = isContextuallyValidator
    ? validatorPatterns.find(([regex]) => regex.test(cleanExp))
    : null;

  if (!matchesDowngradeText && !matchedPattern) {
    return {isValidatorError: false, viMessage: '', rawOriginal: cleanExp};
  }

  return {
    isValidatorError: true,
    viMessage: matchedPattern
      ? matchedPattern[1]
      : describeSpecificDowngrade(failureKind, cleanDowngrade || cleanExp, downgradeInfo),
    rawOriginal: cleanExp,
  };
}

function formatDetailRuleId(ruleId) {
  const clean = String(ruleId || '').trim();
  if (!clean) return '-';
  if (clean.length <= 34) return clean;
  const parts = clean.split('.');
  if (parts.length >= 4) {
    return `${parts[0]}...${parts.slice(-2).join('.')}`;
  }
  return `${clean.slice(0, 14)}...${clean.slice(-16)}`;
}

function formatDetailModelName(model) {
  const clean = String(model || '').trim();
  if (!clean) return 'Không chạy LLM';
  if (/^qwen3\.5[:-]9b/i.test(clean)) return 'Qwen3.5-9B';
  return clean;
}

function formatDetailSeconds(seconds) {
  if (seconds === null || seconds === undefined || seconds === '' || typeof seconds === 'boolean') return '-';
  const num = Number(seconds);
  if (!Number.isFinite(num) || num < 0) return '-';
  return `${num.toLocaleString('vi-VN', {minimumFractionDigits: 0, maximumFractionDigits: 2})} giây`;
}

function describeSpecificDowngrade(failureKind, rawReason, downgradeInfo) {
  const raw = String(rawReason || '').trim();
  if (failureKind === 'INVALID_CITATION') {
    if (/citation text disagrees|text disagrees/i.test(raw)) {
      return 'Nội dung trích dẫn không khớp với dòng mã nguồn.';
    }
    if (/line/i.test(raw) && /mismatch|out of range|invalid/i.test(raw)) {
      return 'Số dòng trích dẫn không khớp với đoạn mã nguồn.';
    }
    if (/sha[-_]?256|hash/i.test(raw) && /mismatch|conflict/i.test(raw)) {
      return 'Mã băm SHA-256 trích dẫn không khớp với snapshot nguồn.';
    }
    return 'Trích dẫn chưa hợp lệ hoặc không khớp mã nguồn gốc.';
  }
  if (failureKind === 'UNVERIFIED_HELPER_FLOW') {
    return 'Còn lời gọi hàm trợ giúp chưa được kiểm chứng độc lập.';
  }
  if (failureKind === 'UNVERIFIED_REFUTATION') {
    return 'Đề xuất bác bỏ chưa đủ căn cứ bảo mật độc lập.';
  }
  if (downgradeInfo?.viLabel) {
    return `${downgradeInfo.viLabel}.`;
  }
  return 'Chưa đủ căn cứ kiểm chứng theo điều kiện hiện có.';
}

function countValidCitations(citations, citationCheck) {
  const list = Array.isArray(citations) ? citations : [];
  const check = String(citationCheck || '').toUpperCase();
  if (list.length === 0) {
    if (check === 'MATCHED' || check === 'NOT_VERIFIED' || check === 'NONE' || check === 'INVALID') {
      return 0;
    }
    return null;
  }
  const withPerItemStatus = list.filter((c) => typeof c?.matched === 'boolean' || typeof c?.valid === 'boolean');
  if (withPerItemStatus.length === list.length) {
    return list.filter((c) => c?.matched === true || c?.valid === true).length;
  }
  if (check === 'MATCHED') return list.length;
  if (check === 'NOT_VERIFIED' || check === 'NONE' || check === 'INVALID') return 0;
  return null;
}

export function FindingPrimaryHashField({primaryHash, compactSnapshotNotice = false}) {
  const info = primaryHash || {
    status: 'UNVERIFIED',
    sha256: '',
    conflictingHashes: [],
    tone: 'neutral',
    label: 'Chưa có SHA-256',
    reason: '',
  };
  const isSnapshotMatched = info.status === 'SNAPSHOT_MATCHED' || info.verifiedAgainstSnapshot === true;
  const displayReason = compactSnapshotNotice && isSnapshotMatched
    ? 'Đối chiếu với snapshot do máy chủ ghi nhận.'
    : info.reason;
  if (info.sha256) {
    return (
      <div data-testid="finding-primary-sha" data-hash-status={info.status}>
        <div style={{display: 'flex', flexWrap: 'wrap', gap: '8px', alignItems: 'center'}}>
          <code title={info.sha256}>{formatShortHash(info.sha256, 14, 8)}</code>
          <CopyHashButton value={info.sha256} />
          <Badge tone={info.tone || 'neutral'} title={info.reason || undefined}>
            {info.label}
          </Badge>
          <InfoTooltip label="Snapshot" text={DETAIL_TOOLTIPS.SNAPSHOT} />
        </div>
        {displayReason && (
          <span
            className="panel-note"
            style={{fontSize: '12px', display: 'block', marginTop: '4px'}}
            title={info.reason || undefined}
          >
            {displayReason}
          </span>
        )}
      </div>
    );
  }
  return (
    <div data-testid="finding-primary-sha" data-hash-status={info.status}>
      <div style={{display: 'flex', flexWrap: 'wrap', gap: '8px', alignItems: 'center'}}>
        <Badge tone={info.tone || 'amber'}>{info.label || 'Chưa xác minh'}</Badge>
        <InfoTooltip label="Snapshot" text={DETAIL_TOOLTIPS.SNAPSHOT} />
      </div>
      {info.reason && (
        <span className="panel-note" style={{fontSize: '12px', display: 'block', marginTop: '4px'}}>
          {info.reason}
        </span>
      )}
      {info.status === 'CONFLICT' && Array.isArray(info.conflictingHashes) && info.conflictingHashes.length > 0 && (
        <span className="panel-note mono" style={{fontSize: '11.5px', display: 'block', marginTop: '4px'}}>
          Giá trị mâu thuẫn: {info.conflictingHashes.map((h) => formatShortHash(h, 8, 6)).join(' ≠ ')}
        </span>
      )}
    </div>
  );
}

export function SnippetViewer({snippet, evidence}) {
  const [showFullHash, setShowFullHash] = useState(false);
  const [expanded, setExpanded] = useState(false);
  const linesRef = useRef(null);
  const lines = Array.isArray(snippet?.lines) ? snippet.lines : [];
  const startLine = Number(snippet?.start?.line);
  const endLine = Number(snippet?.end?.line);
  const matched = snippet?.matched;
  const roleLabel = String(snippet?.role || 'snippet').toUpperCase();
  const hashInfo = resolveSnippetHashStatus(snippet, evidence);
  const displayPath = hashInfo.displayPath || snippet?.path || '-';
  const shortPath = fileName(displayPath) || displayPath;
  const isLongCode = lines.length > 14;

  useEffect(() => {
    if (expanded || !linesRef.current) return;
    const container = linesRef.current;
    const highlighted = container.querySelector('.v2-code-line.is-highlight');
    if (highlighted) {
      const targetTop = highlighted.offsetTop - Math.max(0, (container.clientHeight - highlighted.offsetHeight) / 2);
      container.scrollTop = Math.max(0, targetTop);
    }
  }, [expanded, displayPath, startLine, endLine, lines.length]);

  return (
    <section className="v2-code-card" aria-label={`Đoạn mã ${displayPath}`}>
      <div className="v2-code-header">
        <div className="v2-code-meta">
          <Badge tone={roleLabel === 'SINK' || roleLabel === 'FINDING' ? 'red' : 'blue'}>{roleLabel}</Badge>
          <span className="mono v2-code-path" title={displayPath}>{shortPath}</span>
          {Number.isFinite(startLine) && (
            <span className="mono" style={{color: 'var(--v2-text-secondary)'}}>
              dòng {startLine}{Number.isFinite(endLine) && endLine !== startLine ? `-${endLine}` : ''}
            </span>
          )}
        </div>
        <div style={{display: 'flex', alignItems: 'center', gap: '6px', flexWrap: 'wrap'}}>
          {hashInfo.status !== 'UNVERIFIED' && (
            <>
              <Badge tone={hashInfo.tone} title={hashInfo.reason || undefined}>
                {hashInfo.label}
              </Badge>
              <InfoTooltip label="Snapshot" text={DETAIL_TOOLTIPS.SNAPSHOT} />
            </>
          )}
          {hashInfo.sha256 && (
            <>
              <button
                type="button"
                className="button-secondary button-compact mono"
                onClick={() => setShowFullHash((v) => !v)}
                title={hashInfo.sha256}
              >
                SHA-256: {showFullHash ? 'Thu gọn' : formatShortHash(hashInfo.sha256, 6, 5)}
              </button>
              <InfoTooltip label="SHA-256" text={DETAIL_TOOLTIPS.SHA256} />
              <CopyHashButton value={hashInfo.sha256} />
            </>
          )}
        </div>
      </div>

      {hashInfo.status === 'CONFLICT' && hashInfo.conflictingHashes.length > 0 && (
        <div className="v2-hash-bar mono">
          <span className="v2-hash-text">
            Xung đột SHA-256 trên cùng tệp ({hashInfo.conflictingHashes.length} giá trị khác nhau; không hiển thị hash xác minh):{' '}
            {hashInfo.conflictingHashes.map((h) => formatShortHash(h, 8, 6)).join(' ≠ ')}
          </span>
        </div>
      )}

      {showFullHash && hashInfo.sha256 && (
        <div className="v2-hash-bar mono">
          <span className="v2-hash-text">SHA-256 đầy đủ ({hashInfo.label}): {hashInfo.sha256}</span>
        </div>
      )}

      {lines.length > 0 ? (
        <>
          <div
            ref={linesRef}
            className={`v2-code-lines${isLongCode && !expanded ? ' is-clamped' : ''}`}
          >
            {lines.map((entry) => {
              const ln = Number(entry?.line);
              const highlight = Number.isFinite(startLine) && Number.isFinite(endLine) && ln >= startLine && ln <= endLine;
              return (
                <div key={`${displayPath}-${ln}`} className={`v2-code-line ${highlight ? 'is-highlight' : ''}`}>
                  <span className="v2-line-no">{ln}</span>
                  <span className="v2-line-code">{entry?.text ?? ''}</span>
                </div>
              );
            })}
          </div>
          {isLongCode && (
            <div className="v2-code-footer">
              <span className="mono v2-code-footer-count">{lines.length} dòng mã nguồn</span>
              <button
                type="button"
                className="button-secondary button-compact"
                onClick={() => setExpanded((prev) => !prev)}
              >
                <Icon name={expanded ? 'ChevronUp' : 'ChevronDown'} />
                <span>{expanded ? 'Thu gọn' : 'Xem toàn bộ đoạn mã'}</span>
              </button>
            </div>
          )}
        </>
      ) : matched ? (
        <pre className="v2-pre-block" style={{border: 'none', borderRadius: 0}}><code>{matched}</code></pre>
      ) : (
        <p className="panel-note" style={{padding: '14px 16px', margin: 0}}>
          API không trả về các dòng mã chi tiết cho đoạn trích này.
        </p>
      )}
    </section>
  );
}

const DATAFLOW_ROLE_LABELS = Object.freeze({
  source: 'Nguồn dữ liệu (Source)',
  intermediate: 'Trung gian (Intermediate)',
  sink: 'Điểm đích (Sink)',
});

export function DataflowTraceSection({dataflow, embedded = false}) {
  const steps = Array.isArray(dataflow?.steps) ? dataflow.steps : [];
  const completeness = dataflow?.completeness || (steps.length ? 'PARTIAL' : 'NONE');

  if (!steps.length || completeness === 'NONE') {
    const emptyBody = (
      <p className="panel-note" style={{margin: 0}}>
        {dataflow?.hadInvalidInput
          ? 'Dữ liệu dataflow trace trong bằng chứng bị thiếu hoặc sai định dạng vị trí/số dòng nên hệ thống không hiển thị bước suy diễn.'
          : 'OpenGrep không ghi nhận dataflow trace chi tiết cho cảnh báo này. Vui lòng đối chiếu trực tiếp đoạn mã nguồn Java và ngữ cảnh phương thức ở mục trên.'}
      </p>
    );
    if (embedded) return emptyBody;
    return <Card title="5. Luồng dữ liệu từ OpenGrep">{emptyBody}</Card>;
  }

  const isPartial = completeness === 'PARTIAL';
  const title = isPartial
    ? '5. Luồng dữ liệu từ OpenGrep (một phần)'
    : '5. Luồng dữ liệu từ OpenGrep';

  const missingParts = [];
  if (!dataflow.hasSource) missingParts.push('điểm nguồn SOURCE');
  if (!dataflow.hasSink) missingParts.push('điểm thực thi SINK');

  const flowContent = (
    <>
      {isPartial && (
        <div className="inline-warning" role="status" style={{marginTop: 0, marginBottom: '12px'}}>
          <Icon name="AlertTriangle" />
          <span>
            Chỉ ghi nhận một phần luồng dữ liệu (thiếu {missingParts.join(' và ')}); chưa đủ căn cứ để khẳng định chuỗi Source-Sink hoàn chỉnh.
          </span>
        </div>
      )}
      {!isPartial && (dataflow.source === 'raw_trace' || dataflow.source === 'merged') && dataflow.droppedSnippetCount > 0 && (
        <p className="panel-note" style={{marginTop: 0, marginBottom: '10px', fontSize: '12px'}}>
          Đã bỏ qua {dataflow.droppedSnippetCount} mục snippet thiếu vị trí/số dòng hợp lệ và hiển thị luồng hợp lệ từ <code>raw_trace</code>.
        </p>
      )}
      <div className="v2-flow-list" role="list" aria-label="Các bước luồng dữ liệu đã kiểm tra vị trí">
        {steps.map((step, idx) => {
          const isLast = idx === steps.length - 1;
          const badgeTone = step.role === 'sink' ? 'red' : step.role === 'source' ? 'blue' : 'neutral';
          const roleLabel = DATAFLOW_ROLE_LABELS[step.role] || step.label;
          const lineSpan = step.endLine > step.startLine ? `${step.startLine}-${step.endLine}` : `${step.startLine}`;
          const fullLoc = `${step.path}:${step.startLine}${step.startCol ? `:${step.startCol}` : ''}`
            + (step.endLine > step.startLine ? `-${step.endLine}${step.endCol ? `:${step.endCol}` : ''}` : '')
            + (step.endLine === step.startLine && step.startCol && step.endCol ? `-${step.endCol}` : '');
          const shortLoc = `${fileName(step.path) || step.path}:${lineSpan}`;
          return (
            <div
              key={`${step.role}-${step.fileIdentityKey || step.path}-${step.startLine}-${step.startCol ?? ''}-${idx}`}
              role="listitem"
              className={`v2-flow-step v2-flow-step--${step.role}`}
            >
              <div className="v2-flow-rail" aria-hidden="true">
                <span className="v2-flow-dot">{idx + 1}</span>
                {!isLast && <span className="v2-flow-line" />}
              </div>
              <div className="v2-flow-card">
                <div className="v2-flow-head">
                  <div style={{display: 'flex', flexWrap: 'wrap', gap: '8px', alignItems: 'center'}}>
                    <Badge tone={badgeTone}>{step.tag}</Badge>
                    <strong style={{fontSize: '13px'}}>{roleLabel}</strong>
                  </div>
                  <span
                    className="mono wrap-value"
                    style={{fontSize: '12px', color: 'var(--v2-text-secondary)'}}
                    title={fullLoc}
                  >
                    {shortLoc}
                  </span>
                </div>
                {step.pathConflict && (
                  <p className="panel-note" style={{margin: '0 0 6px', fontSize: '12px'}}>
                    Trường path và raw_path khai báo mâu thuẫn nhau; hệ thống không tự chọn một trường và không gắn SHA-256.
                  </p>
                )}
                {step.mappingConflict && (
                  <p className="panel-note" style={{margin: '0 0 6px', fontSize: '12px'}}>
                    Đường dẫn nằm trong vùng ánh xạ path_mappings có nhiều thư mục đích mâu thuẫn; hệ thống giữ nguyên đường dẫn gốc, không áp dụng mapping cha làm fallback và không gắn SHA-256.
                  </p>
                )}
                {step.fileIdentity === 'UNMAPPED_RAW_PATH' && !step.mappingConflict && !step.pathConflict && (
                  <p className="panel-note" style={{margin: '0 0 6px', fontSize: '12px'}}>
                    Đường dẫn gốc từ OpenGrep chưa được ánh xạ chắc chắn vào thư mục mã nguồn của phiên quét; không gắn SHA-256 cho bước này.
                  </p>
                )}
                {step.fileIdentity === 'SCOPED_ABSOLUTE_ROOT' && (
                  <p className="panel-note" style={{margin: '0 0 6px', fontSize: '12px'}}>
                    Bằng chứng ghi nhận nhiều thư mục gốc mã nguồn khác nhau; bước được giữ danh tính tách biệt theo đường dẫn tuyệt đối.
                  </p>
                )}
                {step.shaConflict && (
                  <p className="panel-note" style={{margin: '0 0 6px', fontSize: '12px'}}>
                    Phát hiện xung đột SHA-256 trên cùng tệp/phiên bản nguồn ({step.conflictingHashes?.length || 2} giá trị khác nhau); không hiển thị hash chưa nhất quán.
                  </p>
                )}
                {step.ambiguousMatch && (
                  <p className="panel-note" style={{margin: '0 0 6px', fontSize: '12px'}}>
                    Bằng chứng thiếu cột nên không thể ghép duy nhất với bước tương ứng ở nguồn còn lại; bước được giữ riêng để kiểm tra thủ công.
                  </p>
                )}
                {step.code && <pre className="v2-flow-code"><code>{step.code}</code></pre>}
              </div>
            </div>
          );
        })}
      </div>
    </>
  );

  if (embedded) {
    return (
      <div className="v2-embedded-dataflow">
        {isPartial && (
          <div style={{marginBottom: '8px'}}>
            <Badge tone="amber">Bằng chứng một phần</Badge>
          </div>
        )}
        {flowContent}
      </div>
    );
  }

  return (
    <Card
      title={title}
      action={isPartial ? <Badge tone="amber">Bằng chứng một phần</Badge> : undefined}
    >
      {flowContent}
    </Card>
  );
}

function LiveDetailPage({scanId, id, detailUrl}) {
  const outlet = useOutletContext();
  const navigate = useNavigate();
  const apiOrigin = outlet?.apiOrigin || getApiOrigin();
  const authSessionScope = outlet?.authSessionScope || getAuthSessionScope();
  const apiRevision = outlet?.apiRevision ?? 0;
  const [detailState, retryDetail] = useRemote(
    (signal) => api.findingDetail(scanId, id, detailUrl, {signal}),
    [scanId, id, detailUrl, apiOrigin, authSessionScope, apiRevision],
  );
  const [explanationExpanded, setExplanationExpanded] = useState(false);
  const [serverOverride, setServerOverride] = useState(null);

  useEffect(() => {
    setServerOverride(null);
    setExplanationExpanded(false);
  }, [scanId, id, apiOrigin, authSessionScope, apiRevision]);

  useEffect(() => {
    if (detailState.status === 'error' && detailState.statusCode === 404 && detailState.errorCode === 'SCAN_NOT_FOUND') {
      clearStaleActiveScanId(scanId, authSessionScope);
    }
  }, [detailState.status, detailState.statusCode, detailState.errorCode, scanId, authSessionScope]);

  const rawDetail = detailState.status === 'success' ? detailState.data : null;
  const identityCheck = rawDetail ? verifyFindingIdentity(rawDetail, scanId, id, {requireScanId: true}) : null;
  const mismatch = Boolean(rawDetail && !identityCheck?.valid);
  const safeOverride = serverOverride && typeof serverOverride === 'object'
    && (!serverOverride.scan_id || serverOverride.scan_id === scanId)
    && (!findReportedId(serverOverride) || findReportedId(serverOverride) === id)
    ? serverOverride
    : null;
  const validDetail = rawDetail && !mismatch ? {...rawDetail, ...(safeOverride || {})} : null;
  const originInfo = classifyDataOrigin(validDetail);
  const isMockData = originInfo.isMockOrTest;

  const evidence = validDetail?.evidence || {};
  const assessment = validDetail?.assessment || {};
  const snippets = Array.isArray(evidence.snippets) ? evidence.snippets : [];
  const snapshots = evidence.snapshots && typeof evidence.snapshots === 'object' ? evidence.snapshots : {};
  const citations = Array.isArray(assessment.citations) ? assessment.citations : [];
  const reviewEvents = Array.isArray(validDetail?.review_events) ? validDetail.review_events : [];
  const rejectedDecisions = Array.isArray(validDetail?.rejected_decisions) ? validDetail.rejected_decisions : [];

  const guide = getCweGuide(validDetail?.cwe);
  const validatedStatus = String(validDetail?.validated_status ?? assessment.validated_status ?? 'UNDETERMINED').toUpperCase();
  const rawModelStatus = validDetail?.raw_model_status ?? assessment.raw_model_status ?? null;
  const humanState = String(validDetail?.human_review_state ?? 'OPEN').toUpperCase();
  const vMeta = validatedStatusMeta(validatedStatus);
  const hMeta = humanReviewMeta(humanState);
  const citationCheck = String(validDetail?.citation_check ?? assessment.citation_check ?? 'NOT_VERIFIED').toUpperCase();
  const cMeta = citationCheckMeta(citationCheck);
  const rtMeta = runtimeVerificationMeta(assessment.runtime?.model_runtime_verified);
  const downgraded = Boolean(validDetail?.validator_downgraded ?? assessment.validator_downgraded);
  const failureKind = normalizeFailureKind(validDetail?.failure_kind ?? assessment.failure_kind);
  const rawDowngradeReason = validDetail?.downgrade_reason ?? assessment.downgrade_reason ?? '';
  const downgradeInfo = (downgraded || failureKind)
    ? describeDowngradeReason(failureKind, rawDowngradeReason, citationCheck)
    : null;
  const filePath = firstText(validDetail?.file_path, evidence.path, evidence.raw_path);
  const lineNumber = firstText(validDetail?.start_line, evidence?.start?.line);
  const endLineNumber = firstText(validDetail?.end_line, evidence?.end?.line);
  const ruleId = firstText(validDetail?.rule_id, evidence.rule_id);
  // Resolve primary source hash through the exact same grounded File Identity and File Hash
  // Ledger used by Dataflow — never fall back to an unscoped relative snapshot across roots.
  const primaryHash = resolveFindingSourceHash(validDetail);
  const dataflow = analyzeDataflow(evidence);
  const findingSnippets = snippets.filter((s) => String(s?.role || '').toLowerCase() === 'finding');
  const displaySnippets = findingSnippets.length > 0 ? findingSnippets : snippets;
  const back = `/findings${scanQuery(scanId)}`;

  const shortFileName = filePath ? fileName(filePath) : 'Java';
  const rawModelNorm = rawModelStatus ? String(rawModelStatus).trim().toUpperCase() : '';
  const isActuallyDowngraded = Boolean(
    downgraded || (rawModelNorm && rawModelNorm !== 'UNDETERMINED' && rawModelNorm !== validatedStatus),
  );
  const detailHeaderTitle = validDetail
    ? (DETAIL_CWE_TITLES[guide.code] || `${guide.code} · ${guide.title}`)
    : 'Chi tiết cảnh báo';
  const detailHeaderSubtitle = validDetail
    ? `${shortFileName}${lineNumber ? ` · dòng ${lineNumber}${endLineNumber && endLineNumber !== lineNumber ? `-${endLineNumber}` : ''}` : ''}`
    : undefined;
  const shortDowngradeCause = SHORT_DOWNGRADE_CAUSES[failureKind] || 'chưa đủ căn cứ kiểm chứng';
  const validatedShortLabel = DETAIL_VALIDATED_LABELS[validatedStatus] || vMeta.viLabel;
  const humanShortLabel = DETAIL_HUMAN_LABELS[humanState] || hMeta.viLabel;
  const validCitationsCount = countValidCitations(citations, citationCheck);
  const hasUnverifiedOrInvalidCite = citationCheck !== 'MATCHED'
    || citations.some((c) => c?.matched === false || c?.valid === false);
  const rawExplanation = String(assessment.explanation || '').trim();
  const explanationAnalysis = resolveExplanationOrValidatorError(
    rawExplanation,
    rawDowngradeReason,
    failureKind,
    downgradeInfo,
    {downgraded: isActuallyDowngraded, validatedStatus},
  );
  const effectiveDowngradeText = rawDowngradeReason || (explanationAnalysis.isValidatorError ? rawExplanation : '');
  const isLongExplanation = rawExplanation.length > 340;
  const displayedExplanation = isLongExplanation && !explanationExpanded
    ? `${rawExplanation.slice(0, 320).trimEnd()}...`
    : rawExplanation;

  const cweTooltip = validDetail ? tooltipForTerm(guide.code) : '';
  const renderedHeaderTitle = validDetail && cweTooltip ? (
    <span className="v2-detail-title-with-tip">
      <span>{detailHeaderTitle}</span>
      <InfoTooltip label={detailHeaderTitle} text={cweTooltip} />
    </span>
  ) : detailHeaderTitle;

  return (
    <div className="ntk-p06-detail">
      <PageHeader
        eyebrow="CHI TIẾT CẢNH BÁO & BẰNG CHỨNG"
        title={renderedHeaderTitle}
        description={detailHeaderSubtitle}
        actions={(
          <div style={{display: 'flex', gap: '8px', flexWrap: 'wrap'}}>
            <Link to={back} className="button-secondary"><Icon name="ArrowLeft" /> Quay lại danh sách</Link>
            <Link to={`/review${scanQuery(scanId)}`} className="button-secondary"><Icon name="Shield" /> Hàng đợi kiểm duyệt</Link>
          </div>
        )}
      />

      {detailState.status === 'loading' && <DataNotice>Đang tải bằng chứng, trích dẫn mã nguồn và SHA-256 từ API…</DataNotice>}
      {detailState.status === 'error' && (
        <>
          <EmptyState title="Không tải được chi tiết cảnh báo" text={detailState.error} icon="AlertTriangle" />
          <div style={{display: 'flex', gap: '8px', flexWrap: 'wrap', marginTop: '12px'}}>
            <button type="button" className="button-primary" onClick={retryDetail}>Thử lại</button>
            {(detailState.statusCode === 401 || detailState.statusCode === 403 || /UNAUTHORIZED|Bearer Token|HTTP 401|HTTP 403/i.test(detailState.error || '')) && (
              <button type="button" className="button-secondary" onClick={() => outlet?.openConnectionPanel?.()}>
                <Icon name="KeyRound" />Nhập Bearer Token phiên
              </button>
            )}
            {detailState.statusCode === 404 && (
              <button
                type="button"
                className="button-secondary"
                onClick={() => {
                  if (detailState.errorCode === 'SCAN_NOT_FOUND') {
                    clearStaleActiveScanId(scanId);
                  }
                  navigate('/history', {replace: true});
                }}
              >
                <Icon name="ArrowLeft" />Chọn phiên trên API hiện tại
              </button>
            )}
          </div>
        </>
      )}
      {mismatch && (
        <>
          <EmptyState
            title="Định danh phiên hoặc cảnh báo không khớp"
            text={identityCheck?.error || 'API trả về mã phiên hoặc mã cảnh báo khác với mục đang mở; dữ liệu không được hiển thị.'}
            icon="AlertTriangle"
          />
          <button type="button" className="button-secondary" onClick={retryDetail}>Tải lại</button>
        </>
      )}
      {isMockData && (
        <EmptyState
          title="Dữ liệu mô phỏng (mock) bị chặn"
          text="Không hiển thị dữ liệu thử nghiệm mock như kết quả vận hành thực."
          icon="ShieldAlert"
        />
      )}

      {validDetail && !isMockData && (
        <div className="v2-detail-stack">
          {/* 1. Tóm tắt cảnh báo */}
          <Card
            title="1. Tóm tắt cảnh báo"
            className="v2-summary-card"
            action={originInfo.code !== 'REAL_SCAN' ? <Badge tone={originInfo.tone}>{originInfo.label}</Badge> : undefined}
          >
            <p className="v2-detail-section-desc">
              Tổng hợp cảnh báo do OpenGrep phát hiện, nhận định sau kiểm chứng và trạng thái kiểm duyệt.
            </p>
            <h2>{guide.title}</h2>
            <p>
              {`OpenGrep phát hiện cảnh báo ${guide.code} tại ${shortFileName}${lineNumber ? `, dòng ${lineNumber}` : ''}.`}
            </p>

            {isActuallyDowngraded && (
              <div className="inline-warning">
                <Icon name="Info" />
                <span>
                  Bộ kiểm chứng hạ nhận định xuống <strong>{validatedStatus}</strong> do {shortDowngradeCause}
                  {failureKind ? (
                    <>
                      {' '}(<code>{failureKind}</code><DetailTermTip term={failureKind} />)
                    </>
                  ) : ''}.
                </span>
              </div>
            )}
            {!isActuallyDowngraded && validatedStatus === 'UNDETERMINED' && (
              <div className="inline-warning">
                <Icon name="Info" />
                <span>
                  Cảnh báo đang ở trạng thái <strong>UNDETERMINED</strong> (chưa đủ căn cứ kết luận); hệ thống giữ lại để người kiểm duyệt xem xét mã nguồn gốc.
                </span>
              </div>
            )}
            {validatedStatus === 'REFUTED' && humanState === 'OPEN' && (
              <div className="inline-warning">
                <Icon name="Info" />
                <span>
                  Có đề xuất bác bỏ <strong>REFUTED</strong>, nhưng cảnh báo vẫn ở trạng thái <strong>OPEN</strong> cho tới khi người kiểm duyệt xác nhận.
                </span>
              </div>
            )}

            <div className="v2-dual-status">
              <div className="v2-status-box">
                <span className="v2-status-kicker">NHẬN ĐỊNH SAU KIỂM CHỨNG</span>
                <div className="v2-status-box-row">
                  <Badge tone={vMeta.tone} className="v2-status-token">{validatedStatus}</Badge>
                  <DetailTermTip term={validatedStatus} />
                  <span className="v2-status-box-title">{validatedShortLabel}</span>
                </div>
                {isActuallyDowngraded && rawModelNorm && (
                  <p className="mono" style={{fontSize: '12px'}}>
                    Ban đầu: <strong>{rawModelNorm}</strong>
                    <DetailTermTip term={rawModelNorm} />
                  </p>
                )}
              </div>
              <div className="v2-status-box v2-status-box--human">
                <span className="v2-status-kicker">QUYẾT ĐỊNH NGƯỜI KIỂM DUYỆT</span>
                <div className="v2-status-box-row">
                  <Badge tone={hMeta.tone} className="v2-status-token">{humanState}</Badge>
                  <DetailTermTip term={humanState} />
                  <span className="v2-status-box-title">{humanShortLabel}</span>
                </div>
              </div>
            </div>
          </Card>

          {/* 2. Vị trí mã nguồn */}
          <Card title="2. Vị trí mã nguồn">
            <p className="v2-detail-section-desc">
              Xác định tệp, dòng phát hiện và SHA-256 của tệp tại thời điểm quét.
            </p>
            <div className="v2-location-stack">
              <div className="v2-kv-item v2-kv-item--path">
                <span>ĐƯỜNG DẪN TỆP JAVA</span>
                <div className="v2-kv-inline-copy">
                  <strong className="mono wrap-value">{filePath || 'Chưa xác định'}</strong>
                  {filePath && <CopyHashButton value={filePath} label="Sao chép đường dẫn tệp Java" />}
                </div>
                {primaryHash.resolvedPath && primaryHash.resolvedPath !== filePath && (
                  <span className="mono panel-note wrap-value" style={{fontSize: '11.5px', display: 'block', marginTop: '4px'}}>
                    {primaryHash.resolvedPath}
                  </span>
                )}
              </div>

              <div className="v2-location-row-2">
                <div className="v2-kv-item">
                  <span>Vị trí phát hiện</span>
                  <strong className="mono">
                    Dòng {lineNumber || '-'}{endLineNumber && endLineNumber !== lineNumber ? `-${endLineNumber}` : ''}
                  </strong>
                </div>
                <div className="v2-kv-item v2-kv-item--rule demo-ui-hidden">
                  <span>Quy tắc OpenGrep</span>
                  <strong className="mono" title={ruleId || undefined}>{formatDetailRuleId(ruleId)}</strong>
                </div>
              </div>

              <div className="v2-kv-item v2-kv-item--hash">
                <span>
                  SHA-256 TỆP NGUỒN LÚC QUÉT
                  <InfoTooltip label="SHA-256" text={DETAIL_TOOLTIPS.SHA256} />
                </span>
                <FindingPrimaryHashField primaryHash={primaryHash} compactSnapshotNotice />
              </div>
            </div>
          </Card>

          {/* 3. Nhận định Qwen và kết quả kiểm chứng */}
          <Card title="3. Nhận định Qwen và kết quả kiểm chứng">
            <p className="v2-detail-section-desc">
              So sánh nhận định ban đầu của Qwen với kết quả sau khi kiểm chứng trích dẫn và căn cứ nhận định.
            </p>
            <div className="v2-mechanism-callout">
              <Icon name="Shield" />
              <span>
                <strong>Kiểm chứng căn cứ nhận định</strong>
                <InfoTooltip label="Kiểm chứng căn cứ nhận định" text={DETAIL_TOOLTIPS.MECHANISM_VERDICT} />
                {'. '}Kiểm tra căn cứ theo các điều kiện phân tích tĩnh được hỗ trợ.
              </span>
            </div>
            <div className="v2-verdict-compare">
              <div className="v2-verdict-card">
                <span className="v2-status-kicker">QWEN ĐỀ XUẤT</span>
                <div className="v2-verdict-value">
                  {rawModelNorm ? (
                    <>
                      <Badge
                        tone={validatedStatusMeta(rawModelNorm).tone}
                        className="v2-status-token"
                      >
                        {rawModelNorm}
                      </Badge>
                      <DetailTermTip term={rawModelNorm} />
                    </>
                  ) : (
                    <Badge tone="neutral" className="v2-status-token">
                      {assessment.model ? 'Chưa có dữ liệu' : 'Không chạy LLM'}
                    </Badge>
                  )}
                </div>
                <span className="v2-verdict-sub mono">
                  Raw verdict
                  <InfoTooltip label="Raw verdict" text={DETAIL_TOOLTIPS.RAW_VERDICT} />
                </span>
              </div>
              <div className="v2-verdict-arrow" aria-hidden="true">
                <Icon name="ArrowRight" />
              </div>
              <div className="v2-verdict-card v2-verdict-card--validated">
                <span className="v2-status-kicker">SAU KIỂM CHỨNG</span>
                <div className="v2-verdict-value">
                  <Badge tone={vMeta.tone} className="v2-status-token">
                    {validatedStatus}
                  </Badge>
                  <DetailTermTip term={validatedStatus} />
                </div>
                <span className="v2-verdict-sub mono">
                  Validated verdict
                  <InfoTooltip label="Validated verdict" text={DETAIL_TOOLTIPS.VALIDATED_VERDICT} />
                </span>
              </div>
            </div>

            {isActuallyDowngraded && (
              <div className="inline-warning v2-downgrade-box" style={{marginTop: '14px', marginBottom: 0}}>
                <Icon name="AlertTriangle" />
                <div>
                  <strong style={{display: 'block', fontSize: '12.5px', marginBottom: '4px'}}>Nguyên nhân hạ cấp</strong>
                  <p style={{margin: 0, fontSize: '13px'}}>
                    {describeSpecificDowngrade(failureKind, effectiveDowngradeText, downgradeInfo)}
                  </p>
                  {failureKind && (
                    <span className="mono v2-inline-token-row" style={{marginTop: '4px', fontSize: '12px'}}>
                      <span>{failureKind}</span>
                      <DetailTermTip term={failureKind} />
                    </span>
                  )}
                  {downgradeInfo?.matchedCitationNote && (
                    <span style={{display: 'block', marginTop: '4px', fontSize: '12px'}}>
                      {downgradeInfo.matchedCitationNote}
                    </span>
                  )}
                </div>
              </div>
            )}

            <div className="v2-assessment-meta-grid">
              <div className="v2-kv-item">
                <span>Trích dẫn</span>
                <div className="v2-meta-inline-val">
                  <Badge tone={cMeta.tone}>{citationCheck}</Badge>
                  <DetailTermTip term={citationCheck} />
                </div>
              </div>
              <div className="v2-kv-item">
                <span>
                  Trích dẫn hợp lệ
                  <InfoTooltip label="Trích dẫn hợp lệ" text={DETAIL_TOOLTIPS.VALID_CITATIONS_COUNT} />
                </span>
                <strong className="mono">{validCitationsCount !== null ? validCitationsCount : 'Chưa xác minh'}</strong>
              </div>
              <div className="v2-kv-item">
                <span>Mô hình</span>
                <strong className="mono" title={assessment.model || undefined}>{formatDetailModelName(assessment.model)}</strong>
              </div>
              <div className="v2-kv-item">
                <span>
                  Thời gian suy luận
                  <InfoTooltip label="Thời gian suy luận" text={DETAIL_TOOLTIPS.INFERENCE_TIME} />
                </span>
                <strong className="mono">{formatDetailSeconds(assessment.elapsed_seconds)}</strong>
              </div>
            </div>

            {!rtMeta.verified && (
              <p className="panel-note demo-ui-hidden" style={{margin: '10px 0 0', fontSize: '12px'}}>
                Runtime mô hình chưa được xác thực độc lập.
              </p>
            )}

            <div className="v2-qwen-explanation">
              <span className="v2-status-kicker">
                {explanationAnalysis.isValidatorError ? 'Chi tiết lỗi kiểm chứng' : 'Giải thích từ Qwen'}
              </span>
              {explanationAnalysis.isValidatorError ? (
                <div className="v2-validator-detail-block">
                  <p style={{margin: 0, color: 'var(--v2-text)', overflowWrap: 'anywhere'}}>
                    {explanationAnalysis.viMessage}
                  </p>
                  <code className="mono v2-validator-raw-msg">
                    Thông báo kỹ thuật gốc: {explanationAnalysis.rawOriginal}
                  </code>
                </div>
              ) : (
                <>
                  <p style={{margin: 0, color: rawExplanation ? 'var(--v2-text)' : 'var(--v2-text-muted)', overflowWrap: 'anywhere'}}>
                    {displayedExplanation || 'Chưa có giải thích từ Qwen (mô hình không chạy hoặc chưa trả về giải thích hợp lệ).'}
                  </p>
                  {isLongExplanation && (
                    <button
                      type="button"
                      className="button-secondary button-compact"
                      style={{marginTop: '8px'}}
                      onClick={() => setExplanationExpanded((v) => !v)}
                    >
                      {explanationExpanded ? 'Thu gọn' : 'Xem đầy đủ'}
                    </button>
                  )}
                </>
              )}
            </div>
          </Card>

          {/* 4. Bằng chứng mã nguồn */}
          <Card title="4. Bằng chứng mã nguồn">
            <p className="v2-detail-section-desc">
              Cung cấp trích dẫn đã kiểm chứng và mã nguồn gốc để đối chiếu trực tiếp.
            </p>
            <div className="v2-mechanism-callout">
              <Icon name="Shield" />
              <span>
                <strong>Kiểm chứng trích dẫn mã nguồn</strong>
                <InfoTooltip label="Kiểm chứng trích dẫn mã nguồn" text={DETAIL_TOOLTIPS.MECHANISM_CITATION} />
                {'. '}Đối chiếu tệp, số dòng, nội dung trích dẫn và SHA-256.
              </span>
            </div>
            <div style={{display: 'grid', gap: '16px'}}>
              <div>
                <h4 style={{fontSize: '13.5px', fontWeight: 650, color: 'var(--v2-silver)', margin: '0 0 8px'}}>
                  {citations.length === 0
                    ? 'Trích dẫn mã nguồn (0)'
                    : hasUnverifiedOrInvalidCite
                      ? `Trích dẫn từ phản hồi (${citations.length})`
                      : `Trích dẫn hợp lệ (${citations.length})`}
                </h4>
                {citations.length === 0 ? (
                  <p className="panel-note" style={{margin: 0}}>
                    Không có trích dẫn vượt qua bước đối chiếu mã nguồn.
                  </p>
                ) : (
                  <div style={{display: 'grid', gap: '10px'}}>
                    {citations.map((cite, idx) => {
                      const citeShortPath = fileName(cite.path) || cite.path;
                      const citeLineRange = `${cite.start_line}${cite.end_line && cite.end_line !== cite.start_line ? `-${cite.end_line}` : ''}`;
                      return (
                        <div key={`${cite.path}-${cite.start_line}-${idx}`} className="v2-code-card">
                          <div className="v2-code-header">
                            <div className="v2-code-meta">
                              <Badge tone={citationCheckTone(citationCheck)}>{citationCheck}</Badge>
                              <DetailTermTip term={citationCheck} />
                              <span className="mono v2-code-path" title={cite.path}>
                                {citeShortPath}:{citeLineRange}
                              </span>
                            </div>
                            <div style={{display: 'flex', alignItems: 'center', gap: '6px', flexWrap: 'wrap'}}>
                              {cite.sha256 && (
                                <>
                                  <span
                                    className="mono"
                                    style={{fontSize: '11.5px', color: 'var(--v2-text-muted)'}}
                                    title={cite.sha256}
                                  >
                                    SHA-256: {formatShortHash(cite.sha256, 6, 5)}
                                  </span>
                                  <InfoTooltip label="SHA-256" text={DETAIL_TOOLTIPS.SHA256} />
                                  <CopyHashButton value={cite.sha256} label="Sao chép Citation SHA-256" />
                                </>
                              )}
                            </div>
                          </div>
                          <pre className="v2-pre-block" style={{border: 'none', borderRadius: 0}}><code>{cite.quote || ''}</code></pre>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>

              <div>
                <h4 style={{fontSize: '13.5px', fontWeight: 650, color: 'var(--v2-silver)', margin: '0 0 10px'}}>
                  Đoạn mã Java gốc chụp tại thời điểm quét ({displaySnippets.length})
                </h4>
                {displaySnippets.length === 0 ? (
                  <p className="panel-note" style={{margin: 0}}>Không có snippet mã nguồn trong hồ sơ bằng chứng.</p>
                ) : (
                  <div style={{display: 'grid', gap: '12px'}}>
                    {displaySnippets.map((snippet, idx) => (
                      <SnippetViewer key={`${snippet.role}-${snippet.path}-${idx}`} snippet={snippet} evidence={evidence} />
                    ))}
                  </div>
                )}
              </div>

              <details className="v2-sub-details v2-evidence-dataflow-details">
                <summary>
                  Xem luồng dữ liệu từ OpenGrep{dataflow?.steps?.length ? ` (${dataflow.steps.length} bước)` : ''}
                </summary>
                <div className="v2-sub-details-body">
                  <DataflowTraceSection dataflow={dataflow} embedded />
                </div>
              </details>
            </div>
          </Card>

          {/* 5. Khuyến nghị khắc phục */}
          <Card title="5. Khuyến nghị khắc phục">
            <p className="v2-detail-section-desc">
              Đề xuất hướng xử lý nguy cơ lỗ hổng.
            </p>
            <div style={{display: 'grid', gap: '10px'}}>
              {guide.suggestion && (
                <div className="v2-status-box">
                  <span className="v2-status-kicker">Nguyên tắc phòng chống · {guide.code}</span>
                  <p style={{color: 'var(--v2-text-secondary)', fontSize: '13.5px'}}>{guide.suggestion}</p>
                </div>
              )}
              {assessment.fix_suggestion && (
                <div className="v2-status-box">
                  <span className="v2-status-kicker">Gợi ý tham khảo từ Qwen</span>
                  <p style={{color: 'var(--v2-text)', fontSize: '13.5px', overflowWrap: 'anywhere'}}>
                    {assessment.fix_suggestion}
                  </p>
                </div>
              )}
              {!assessment.fix_suggestion && !guide.suggestion && (
                <p className="panel-note" style={{margin: 0}}>
                  Chưa có khuyến nghị phòng chống tự động; vui lòng kiểm tra luồng dữ liệu trực tiếp trong mã nguồn Java.
                </p>
              )}
            </div>
          </Card>

          {/* 6. Kiểm duyệt cảnh báo (Human Review) */}
          <section aria-label="6. Kiểm duyệt cảnh báo (Human Review)">
            <HumanReviewPanel
              key={`${scanId}:${id}`}
              scanId={scanId}
              findingId={id}
              detail={validDetail}
              writable={validDetail.writable !== false}
              validatedStatus={validatedStatus}
              humanReviewState={humanState}
              reviewEvents={reviewEvents}
              rejectedDecisions={rejectedDecisions}
              compactDetailView
              onUpdated={(updated) => {
                if (updated && typeof updated === 'object') {
                  const hasIdentity = Boolean(updated.scan_id || updated.finding_id || updated.id);
                  if (!hasIdentity || verifyFindingIdentity(updated, scanId, id, {requireScanId: Boolean(updated.scan_id)}).valid) {
                    setServerOverride((prev) => ({...(prev || {}), ...updated}));
                  }
                }
              }}
            />
          </section>

          {/* Thông tin kỹ thuật nâng cao (mặc định đóng, bảo toàn đầy đủ bằng chứng gốc) */}
          <details className="v2-accordion demo-ui-hidden">
            <summary>
              <span>
                <Icon name="Layers" />
                Thông tin kỹ thuật nâng cao
              </span>
              <Icon name="ChevronDown" />
            </summary>
            <div className="v2-accordion-body">
              <details className="v2-sub-details">
                <summary>Bảng toàn vẹn tệp nguồn - Source Snapshots SHA-256 ({Object.keys(snapshots).length} tệp)</summary>
                <div className="v2-sub-details-body">
                  {primaryHash.reason && (
                    <p className="panel-note" style={{margin: '0 0 10px', fontSize: '12px'}}>
                      {primaryHash.reason}
                    </p>
                  )}
                  {Object.keys(snapshots).length === 0 ? (
                    <p className="panel-note" style={{margin: 0}}>Chưa ghi nhận snapshot SHA-256.</p>
                  ) : (
                    <div className="table-wrap">
                      <table>
                        <thead><tr><th>Đường dẫn tương đối (.java)</th><th>SHA-256</th><th>Kích thước (bytes)</th></tr></thead>
                        <tbody>
                          {Object.entries(snapshots).map(([snapPath, snapMeta]) => (
                            <tr key={snapPath}>
                              <td className="mono wrap-value">{snapPath}</td>
                              <td className="mono wrap-value">{snapMeta?.sha256 || '-'}</td>
                              <td className="mono">{snapMeta?.size ?? '-'}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              </details>

              {snippets.length > displaySnippets.length && (
                <details className="v2-sub-details">
                  <summary>Toàn bộ snippet nguồn trong bằng chứng ({snippets.length} đoạn)</summary>
                  <div className="v2-sub-details-body" style={{display: 'grid', gap: '10px'}}>
                    {snippets.map((snippet, idx) => (
                      <SnippetViewer key={`all-${snippet.role}-${snippet.path}-${idx}`} snippet={snippet} evidence={evidence} />
                    ))}
                  </div>
                </details>
              )}

              <details className="v2-sub-details">
                <summary>Trích dẫn &amp; Prompt Provenance (citation_provenance, prompt_version)</summary>
                <div className="v2-sub-details-body">
                  <pre className="v2-pre-block">
                    <code>{JSON.stringify({
                      citation_check: citationCheck,
                      citations,
                      citation_provenance: assessment.citation_provenance ?? null,
                      prompt_version: assessment.prompt_version ?? null,
                      analyzed_at: assessment.analyzed_at ?? null,
                      elapsed_seconds: assessment.elapsed_seconds ?? null,
                    }, null, 2)}</code>
                  </pre>
                </div>
              </details>

              <details className="v2-sub-details">
                <summary>Trạng thái Model &amp; Runtime (model_runtime_verified, HTTP capture hashes)</summary>
                <div className="v2-sub-details-body">
                  <p className="panel-note" style={{margin: '0 0 10px', fontSize: '12px'}}>
                    {rtMeta.label}
                  </p>
                  <pre className="v2-pre-block">
                    <code>{JSON.stringify({
                      model: assessment.model ?? null,
                      failure_kind: failureKind || null,
                      downgrade_reason: rawDowngradeReason || null,
                      transport: assessment.transport ?? null,
                      runtime: assessment.runtime ?? null,
                      security_conclusion_verified: assessment.security_conclusion_verified ?? false,
                    }, null, 2)}</code>
                  </pre>
                </div>
              </details>

              <details className="v2-sub-details">
                <summary>Dataflow Trace gốc từ OpenGrep (raw_trace)</summary>
                <div className="v2-sub-details-body">
                  <pre className="v2-pre-block">
                    <code>{JSON.stringify(evidence.raw_trace ?? null, null, 2)}</code>
                  </pre>
                </div>
              </details>

              <details className="v2-sub-details">
                <summary>Ngữ cảnh cấu trúc phương thức Java (java_context)</summary>
                <div className="v2-sub-details-body">
                  <pre className="v2-pre-block">
                    <code>{JSON.stringify(evidence.java_context ?? null, null, 2)}</code>
                  </pre>
                </div>
              </details>

              <details className="v2-sub-details">
                <summary>Lịch sử SQLite nguyên bản (review_events: {reviewEvents.length} · rejected_decisions: {rejectedDecisions.length})</summary>
                <div className="v2-sub-details-body">
                  <pre className="v2-pre-block">
                    <code>{JSON.stringify({review_events: reviewEvents, rejected_decisions: rejectedDecisions}, null, 2)}</code>
                  </pre>
                </div>
              </details>

              <details className="v2-sub-details">
                <summary>Raw Metadata &amp; Scan Provenance</summary>
                <div className="v2-sub-details-body">
                  <div style={{display: 'flex', flexWrap: 'wrap', gap: '8px', alignItems: 'center', marginBottom: '10px'}}>
                    <span className="mono" style={{fontSize: '12px', color: 'var(--v2-text-secondary)'}}>
                      Finding ID: <code className="wrap-value">{validDetail.finding_id || id}</code>
                    </span>
                    <CopyHashButton value={validDetail.finding_id || id} label="Sao chép Finding ID đầy đủ" />
                  </div>
                  <pre className="v2-pre-block">
                    <code>{JSON.stringify({
                      finding_id: validDetail.finding_id,
                      severity: validDetail.severity ?? null,
                      data_origin: originInfo.code,
                      rule_id: ruleId || null,
                      rule_message: validDetail.message ?? null,
                      alert_id: evidence.alert_id ?? validDetail.alert_id,
                      scan_id: validDetail.scan_id,
                      scan_sha256: evidence.scan_sha256 ?? validDetail.scan_sha256,
                      schema_version: evidence.schema_version,
                      collected_at: evidence.collected_at,
                      scan_provenance: evidence.scan_provenance ?? null,
                      evidence_issues: evidence.issues ?? [],
                    }, null, 2)}</code>
                  </pre>
                </div>
              </details>
            </div>
          </details>
        </div>
      )}
    </div>
  );
}

export function Results() {
  const outlet = useOutletContext();
  const apiOrigin = outlet?.apiOrigin || getApiOrigin();
  const authSessionScope = outlet?.authSessionScope || getAuthSessionScope();
  const apiRevision = outlet?.apiRevision ?? 0;
  const scanId = useActiveScanId();
  const navigate = useNavigate();
  const [scansState, setScansState] = useState({status: 'idle', items: [], error: '', statusCode: null});

  useEffect(() => {
    if (scanId) return undefined;
    const controller = new AbortController();
    const requestBaseUrl = getApiBaseUrl();
    const requestOrigin = getApiOrigin();
    const requestSession = getAuthSessionScope();
    let active = true;
    const isStale = () => (
      !active
      || controller.signal.aborted
      || getApiBaseUrl() !== requestBaseUrl
      || getApiOrigin() !== requestOrigin
      || getAuthSessionScope() !== requestSession
    );
    setScansState({status: 'loading', items: [], error: '', statusCode: null, incompleteNotice: ''});
    api.listScans({signal: controller.signal})
      .then((res) => {
        if (isStale()) return;
        const safeItems = (res.items || []).filter(
          (scan) => scan && typeof scan === 'object' && typeof scan.scan_id === 'string' && scan.scan_id.trim() && !classifyDataOrigin(scan).isMockOrTest,
        );
        const incompleteNotice = !res.supported || res.valid === false || res.truncated || res.countConsistent === false || (res.invalidItemCount ?? 0) > 0
          ? `Danh sách phiên phân tích từ API có thể chưa đầy đủ (${res.invalidReason || 'INCOMPLETE_LIST'}).`
          : '';
        setScansState({status: 'ready', items: safeItems, error: '', statusCode: null, incompleteNotice});
      })
      .catch((err) => {
        if (isStale() || err?.abortedByConfigChange) return;
        setScansState({status: 'error', items: [], error: err?.message || 'Không thể tải danh sách phiên phân tích.', statusCode: err?.status ?? null, incompleteNotice: ''});
      });
    return () => {
      active = false;
      controller.abort();
    };
  }, [scanId, apiOrigin, authSessionScope, apiRevision]);

  if (scanId) return <LiveDashboard key={`${authSessionScope}:${scanId}`} scanId={scanId} />;

  return (
    <>
      <PageHeader
        eyebrow="KẾT QUẢ PHÁT HIỆN"
        title="Chọn phiên phân tích"
        description="Mở một phiên quét có sẵn trên máy chủ API hoặc bắt đầu phân tích dự án Java mới."
        actions={<Link to="/scanner" className="button-primary"><Icon name="Plus" />Phiên phân tích mới</Link>}
      />
      {scansState.status === 'loading' && <DataNotice>Đang tải danh sách phiên phân tích từ API…</DataNotice>}
      {scansState.status === 'error' && (
        <>
          <DataNotice>Không tải được danh sách phiên phân tích: {scansState.error}</DataNotice>
          {(scansState.statusCode === 401 || scansState.statusCode === 403 || /UNAUTHORIZED|Bearer Token|HTTP 401|HTTP 403/i.test(scansState.error || '')) && (
            <button type="button" className="button-secondary" onClick={() => outlet?.openConnectionPanel?.()}>
              <Icon name="KeyRound" />Nhập Bearer Token phiên
            </button>
          )}
        </>
      )}
      {scansState.status === 'ready' && scansState.incompleteNotice && (
        <DataNotice>{scansState.incompleteNotice}</DataNotice>
      )}
      {scansState.status === 'ready' && scansState.items.length > 0 ? (
        <section className="section-block" style={{marginTop: '16px'}}>
          {scansState.items.map((scan) => {
            const scanOrigin = classifyDataOrigin(scan);
            return (
              <Card key={scan.scan_id} className="v2-scan-picker-row">
                <div className="v2-scan-picker-info">
                  <div style={{display: 'flex', flexWrap: 'wrap', gap: '6px', alignItems: 'center'}}>
                    <Badge tone="blue">{scan.input_mode || 'SCAN'}</Badge>
                    <Badge tone={scanOrigin.tone}>{scanOrigin.label}</Badge>
                  </div>
                  <h3 className="mono">{scan.repo_url || scan.file_name || scan.scan_id}</h3>
                  <p>
                    {scan.total_findings ?? '—'} cảnh báo · Qwen: SUPPORTED {scan.by_validated_status?.SUPPORTED ?? '—'},
                    REFUTED {scan.by_validated_status?.REFUTED ?? '—'}, UNDETERMINED {scan.by_validated_status?.UNDETERMINED ?? '—'} ·
                    OPEN {scan.by_human_review_state?.OPEN ?? '—'}
                  </p>
                </div>
                <button
                  type="button"
                  className="button-secondary"
                  onClick={() => navigate(`/findings${scanQuery(scan.scan_id)}`)}
                >
                  Mở kết quả <Icon name="ArrowRight" />
                </button>
              </Card>
            );
          })}
        </section>
      ) : scansState.status === 'ready' ? (
        <EmptyState
          title="Chưa có phiên phân tích nào"
          text="Nhập URL GitHub hoặc tải tệp ZIP ở trang Phân tích dự án để khởi tạo phiên quét đầu tiên."
          icon="ScanSearch"
        />
      ) : null}
    </>
  );
}

export function FindingDetail() {
  const outlet = useOutletContext();
  const authSessionScope = outlet?.authSessionScope || getAuthSessionScope();
  const scanId = useActiveScanId();
  const location = useLocation();
  const routeParams = useParams();
  const id = routeParams.id || decodeURIComponent(
    (typeof window !== 'undefined' ? window.location.hash : '').split('?')[0].split('/').pop() || '',
  );

  if (!scanId || !id) {
    return (
      <>
        <PageHeader title="Chi tiết cảnh báo" description="Chưa có phiên phân tích hoặc cảnh báo hợp lệ." />
        <EmptyState
          title={!scanId ? 'Thiếu mã phiên (scan_id)' : 'Thiếu mã cảnh báo (finding_id)'}
          text="Mở danh sách cảnh báo từ một phiên quét hợp lệ trên máy chủ API hiện tại để xem trích dẫn, luồng dữ liệu và mã nguồn Java."
          icon="Inbox"
        />
        <div style={{marginTop: '12px'}}>
          <Link to="/history" className="button-secondary">
            <Icon name="ArrowLeft" />Chọn phiên phân tích
          </Link>
        </div>
      </>
    );
  }
  return <LiveDetailPage key={`${authSessionScope}:${scanId}:${id}`} scanId={scanId} id={id} detailUrl={location.state?.detailUrl} />;
}
