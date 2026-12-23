import {useEffect, useMemo, useRef, useState} from 'react';
import {Link, useNavigate, useOutletContext} from 'react-router-dom';
import {Badge, Card, DataNotice, EmptyState, Icon, PageHeader, SectionTitle, StatCard} from '../components/common/Ui';
import {api, getApiOrigin, getAuthSessionScope} from '../services/api';
import {
  citationCheckTone,
  describeDowngradeReason,
  fileName,
  formatShortHash,
  getCweGuide,
  humanReviewMeta,
  NO_FINDINGS_NOTICE,
  normalizeFailureKind,
  resolveJavaFileCounts,
  runtimeVerificationMeta,
  validatedStatusMeta,
} from '../services/findingPresentation';
import {clearStaleActiveScanId, isConfirmedScanNotFoundError, scanQuery, useScanSelection} from '../services/liveScan';
import {buildReportViewModel, validateReportForScan} from '../services/reportModel';
import {buildAuditTimeline} from '../services/reviewModel';

function saveJson(name, payload) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(payload, null, 2)], {type: 'application/json'}));
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = name;
  anchor.click();
  URL.revokeObjectURL(url);
}

const REPORT_VALIDATED_LABELS = Object.freeze({
  SUPPORTED: 'Cảnh báo có cơ sở',
  REFUTED: 'Có căn cứ bác bỏ',
  UNDETERMINED: 'Chưa đủ căn cứ',
});

const REPORT_HUMAN_LABELS = Object.freeze({
  OPEN: 'Chờ kiểm duyệt',
  CONFIRMED_TRUE: 'Xác nhận thật',
  CONFIRMED_FALSE: 'Xác nhận giả',
});

const REPORT_AUDIT_ACTION_LABELS = Object.freeze({
  'confirm-true': 'Xác nhận thật (CONFIRMED_TRUE)',
  'confirm-false': 'Xác nhận giả (CONFIRMED_FALSE)',
  reopen: 'Mở lại (OPEN)',
});

const REPORT_STAGE_DEFINITIONS = Object.freeze([
  ['scanner_status', 'Phân tích OpenGrep'],
  ['source_integrity_status', 'Tính toàn vẹn mã nguồn'],
  ['json_sarif_parity_status', 'Đối chiếu JSON/SARIF'],
  ['qwen_inference_status', 'Suy luận Qwen'],
  ['validator_status', 'Kiểm chứng nhận định'],
  ['http_capture_status', 'Ghi nhận phản hồi HTTP'],
  ['queue_status', 'Hàng đợi kiểm duyệt'],
]);

const ANALYSIS_LIMIT_SUMMARIES = Object.freeze([
  {
    title: 'Phạm vi và giới hạn ngữ cảnh phân tích mã nguồn',
    body: 'Ngữ cảnh Java thu thập theo phương thức chứa cảnh báo và các hàm trợ giúp cùng tệp (trong giới hạn 150 dòng); chưa suy diễn chuỗi gọi hàm xuyên tệp hoặc cấu trúc phức tạp vượt độ sâu cho phép.',
  },
  {
    title: 'Giới hạn kiểm chứng nhận định và điều kiện bác bỏ cảnh báo',
    body: 'Đề xuất REFUTED chỉ được giữ lại khi có căn cứ tĩnh độc lập (kiểm tra đường dẫn hợp lệ cho CWE-22, PreparedStatement hằng số, hằng số biên dịch hoặc ép kiểu vô điều kiện); thiếu căn cứ đều hạ về UNDETERMINED.',
  },
  {
    title: 'Giới hạn xác thực runtime Qwen',
    body: 'Phản hồi HTTP 200 từ Ollama cục bộ xác nhận hoàn tất giao tiếp HTTP, không thay thế chứng thực mật mã cho trọng số mô hình (đối chiếu trạng thái model_runtime_verified).',
  },
  {
    title: 'Giới hạn định danh người kiểm duyệt và bảo vệ nhật ký SQLite',
    body: 'Tên người kiểm duyệt (actor) ghi theo khai báo vận hành; kho lưu trữ SQLite chỉ áp dụng ràng buộc nối tiếp ở tầng ứng dụng, không thay thế cơ chế chống giả mạo mức hệ điều hành.',
  },
]);

function formatUtcPlus7Timestamp(rawIso) {
  const clean = typeof rawIso === 'string' ? rawIso.trim() : '';
  if (!clean) return '-';
  const parsed = Date.parse(clean);
  if (!Number.isFinite(parsed)) return clean;
  const shifted = new Date(parsed + 7 * 60 * 60 * 1000);
  const pad = (num) => String(num).padStart(2, '0');
  return (
    `${pad(shifted.getUTCDate())}/${pad(shifted.getUTCMonth() + 1)}/${shifted.getUTCFullYear()}, ` +
    `${pad(shifted.getUTCHours())}:${pad(shifted.getUTCMinutes())}:${pad(shifted.getUTCSeconds())} (UTC+7)`
  );
}

function formatRepoDisplayName(sourceTarget) {
  const raw = typeof sourceTarget === 'string' ? sourceTarget.trim() : '';
  if (!raw) return 'Kho mã nguồn chưa xác định';
  const ghMatch = raw.match(/^https?:\/\/(?:www\.)?github\.com\/([^/\s]+\/[^/\s?#]+?)(?:\.git)?(?:[/?#].*)?$/i);
  if (ghMatch) return ghMatch[1];
  return raw;
}

function resolveStageStatusDisplay(key, rawValue) {
  if (rawValue === null || rawValue === undefined || String(rawValue).trim() === '') {
    return {
      code: 'CHƯA CÓ DỮ LIỆU',
      tone: 'neutral',
      icon: 'HelpCircle',
      iconClass: 'v2-stage-icon--muted',
      note: 'Không có trạng thái cho chặng này.',
    };
  }
  const code = String(rawValue).trim();
  const upper = code.toUpperCase();

  if (key === 'qwen_inference_status' && upper === 'ALL_HTTP_COMPLETED') {
    return {
      code,
      tone: 'blue',
      icon: 'Info',
      iconClass: 'v2-stage-icon--info',
      note: 'Hoàn tất giao tiếp HTTP với Ollama; chưa chứng minh trọng số hay tính đúng đắn của nhận định.',
    };
  }
  if (/FAIL|ERROR|BROKEN|STALE|REJECT|INVALID|CORRUPT|MISMATCH|NOT_FOUND/.test(upper)) {
    return {
      code,
      tone: 'red',
      icon: 'AlertOctagon',
      iconClass: 'v2-stage-icon--danger',
      note: 'Phát hiện lỗi hoặc trạng thái không đạt ở chặng xử lý.',
    };
  }
  if (/DOWNGRADE|WARN|PARTIAL|DEGRADED|SKIPPED|NOT_VERIFIED|UNVERIFIED|PENDING|TIMEOUT|BLOCKED|DISABLED/.test(upper)) {
    return {
      code,
      tone: 'amber',
      icon: 'AlertTriangle',
      iconClass: 'v2-stage-icon--warn',
      note: upper.includes('DOWNGRADE')
        ? 'Có nhận định bị bộ kiểm chứng hạ về UNDETERMINED.'
        : 'Trạng thái cần lưu ý hoặc hoàn thành một phần.',
    };
  }
  if (upper === 'OK' || upper === 'VERIFIED' || upper === 'MATCHED' || upper === 'VERIFIED_COMPLETE' || upper === 'OPEN_READY' || upper === 'PASSED' || upper === 'READY' || upper === 'COMPLETED') {
    return {
      code,
      tone: 'green',
      icon: 'CheckCircle',
      iconClass: 'v2-stage-icon--ok',
      note: 'Hoàn tất theo điều kiện chặng xử lý.',
    };
  }
  return {
    code,
    tone: 'neutral',
    icon: 'Info',
    iconClass: 'v2-stage-icon--info',
    note: 'Trạng thái do API cung cấp.',
  };
}

function CopyReportValueButton({value, label = 'Sao chép', iconOnly = false}) {
  const [copied, setCopied] = useState(false);
  if (!value || value === '-') return null;
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };
  return (
    <button
      type="button"
      className={`button-secondary button-compact${iconOnly ? ' v2-copy-icon-btn' : ''}`}
      onClick={copy}
      aria-label={copied ? `${label} (Đã chép)` : label}
      title={copied ? 'Đã sao chép' : label}
    >
      <Icon name={copied ? 'Check' : 'Copy'} />
      {!iconOnly && <span>{copied ? 'Đã chép' : 'Sao chép'}</span>}
    </button>
  );
}

export function selectEffectiveReportState(reportState, {reportKey, scanId}) {
  if (reportState && reportState.key === reportKey && reportState.scanId === scanId) {
    return reportState;
  }
  return {
    key: reportKey,
    scanId,
    status: scanId ? 'loading' : 'idle',
    data: null,
    error: '',
    statusCode: null,
  };
}

export function createReportLoadRunner({
  apiClient = api,
  getOrigin = getApiOrigin,
  getSession = getAuthSessionScope,
  onNotFound = clearStaleActiveScanId,
  onState,
} = {}) {
  let seq = 0;
  let activeController = null;
  return {
    load(scanId, reportKey) {
      seq += 1;
      const reqSeq = seq;
      activeController?.abort();
      activeController = null;
      if (!scanId) {
        onState?.({key: '', scanId: '', status: 'idle', data: null, error: '', statusCode: null});
        return {cancel: () => {}, promise: Promise.resolve({status: 'idle'})};
      }
      const controller = new AbortController();
      activeController = controller;
      const requestOrigin = getOrigin();
      const requestSession = getSession();
      let active = true;
      const isStale = () => (
        !active ||
        controller.signal.aborted ||
        seq !== reqSeq ||
        getOrigin() !== requestOrigin ||
        getSession() !== requestSession
      );
      onState?.({
        key: reportKey,
        scanId,
        status: 'loading',
        data: null,
        error: '',
        statusCode: null,
      });
      const promise = apiClient.report(scanId, {signal: controller.signal})
        .then((doc) => {
          if (isStale()) return {stale: true};
          const identity = validateReportForScan(doc, scanId);
          if (!identity.valid) {
            const next = {
              key: reportKey,
              scanId,
              status: 'error',
              data: null,
              error: identity.error,
              statusCode: null,
            };
            onState?.(next);
            return next;
          }
          const next = {
            key: reportKey,
            scanId,
            status: 'ready',
            data: doc,
            error: '',
            statusCode: null,
          };
          onState?.(next);
          return next;
        })
        .catch((err) => {
          if (isStale() || err?.abortedByConfigChange) return {stale: true};
          const statusCode = err?.status ?? null;
          const errorCode = err?.code ?? err?.payload?.error_code ?? null;
          if (isConfirmedScanNotFoundError(err)) {
            onNotFound?.(scanId, requestSession);
          }
          const next = {
            key: reportKey,
            scanId,
            status: 'error',
            data: null,
            error: err?.message || 'Không tải được báo cáo từ API.',
            statusCode,
            errorCode,
          };
          onState?.(next);
          return next;
        });
      return {
        cancel: () => {
          active = false;
          controller.abort();
        },
        promise,
      };
    },
    cancelAll() {
      seq += 1;
      activeController?.abort();
      activeController = null;
    },
  };
}

export default function ReportsPage() {
  const outlet = useOutletContext();
  const navigate = useNavigate();
  const apiOrigin = outlet?.apiOrigin || getApiOrigin();
  const authSessionScope = outlet?.authSessionScope || getAuthSessionScope();
  const apiRevision = outlet?.apiRevision ?? 0;
  const sel = useScanSelection(apiRevision);
  const reportKey = sel.scanId ? `${authSessionScope}|${apiOrigin}|${apiRevision}|${sel.scanId}` : '';
  const [reportState, setReportState] = useState({
    key: '',
    scanId: '',
    status: 'idle',
    data: null,
    error: '',
    statusCode: null,
  });
  const runnerRef = useRef(null);
  if (!runnerRef.current) {
    runnerRef.current = createReportLoadRunner({onState: setReportState});
  }
  const [activeAppendix, setActiveAppendix] = useState(null);

  useEffect(() => {
    setActiveAppendix(null);
    const task = runnerRef.current.load(sel.scanId, reportKey);
    return () => {
      task.cancel();
    };
  }, [sel.scanId, reportKey, apiOrigin, authSessionScope, apiRevision]);

  const effectiveReport = selectEffectiveReportState(reportState, {reportKey, scanId: sel.scanId});

  const verifiedReportData = useMemo(() => {
    if (effectiveReport.status !== 'ready' || !sel.scanId || effectiveReport.scanId !== sel.scanId) {
      return null;
    }
    return validateReportForScan(effectiveReport.data, sel.scanId).valid ? effectiveReport.data : null;
  }, [effectiveReport, sel.scanId]);

  const model = useMemo(
    () => (verifiedReportData ? buildReportViewModel(verifiedReportData, {expectedScanId: sel.scanId}) : null),
    [verifiedReportData, sel.scanId],
  );

  const canDownloadReport = Boolean(
    model &&
    model.isVerifiedRealScan &&
    !model.isMockOrTest &&
    model.canExportReport &&
    model.canExportVerifiedReport &&
    verifiedReportData &&
    effectiveReport.status === 'ready' &&
    effectiveReport.key === reportKey &&
    effectiveReport.scanId === sel.scanId,
  );

  if (sel.mode !== 'live') {
    return (
      <div className="ntk-p08-reports">
        <PageHeader title="Báo cáo phiên quét" />
        <EmptyState
          title="Chưa chọn phiên phân tích"
          text="Chọn một phiên từ Lịch sử phân tích để xem báo cáo OpenGrep, Qwen, trích dẫn SHA-256 và lịch sử kiểm duyệt Human Review."
          icon="FileText"
        />
        <div style={{marginTop: '12px'}}>
          <Link className="button-secondary" to="/history">Chọn phiên phân tích <Icon name="ArrowRight" /></Link>
        </div>
      </div>
    );
  }

  if (effectiveReport.status === 'loading' || (sel.status === 'loading' && effectiveReport.status === 'idle')) {
    return (
      <div className="ntk-p08-reports">
        <PageHeader title="Báo cáo phiên quét" description="Đang tải dữ liệu phiên phân tích..." />
        <DataNotice>Đang tải báo cáo chi tiết, bằng chứng trích dẫn và lịch sử kiểm duyệt từ API…</DataNotice>
      </div>
    );
  }

  if (effectiveReport.status === 'error') {
    const needsAuth = effectiveReport.statusCode === 401 || effectiveReport.statusCode === 403 || /UNAUTHORIZED|Bearer Token|HTTP 401|HTTP 403/i.test(effectiveReport.error || '');
    return (
      <div className="ntk-p08-reports">
        <PageHeader title="Báo cáo phiên quét" description={`Mã phiên rút gọn: ${formatShortHash(sel.scanId, 8, 8)}`} />
        <EmptyState title="Không tải được báo cáo từ API" text={effectiveReport.error} icon="AlertTriangle" />
        <div style={{display: 'flex', gap: '8px', flexWrap: 'wrap', marginTop: '12px'}}>
          {needsAuth && (
            <button type="button" className="button-secondary" onClick={() => outlet?.openConnectionPanel?.()}>
              <Icon name="KeyRound" />Nhập Bearer Token phiên
            </button>
          )}
          {effectiveReport.statusCode === 404 && (
            <button
              type="button"
              className="button-secondary"
              onClick={() => {
                if (effectiveReport.errorCode === 'SCAN_NOT_FOUND') {
                  clearStaleActiveScanId(sel.scanId);
                }
                navigate('/history', {replace: true});
              }}
            >
              <Icon name="ArrowLeft" />Chọn phiên trên API hiện tại
            </button>
          )}
        </div>
      </div>
    );
  }

  if (!model) return null;

  if (model.isMockOrTest) {
    return (
      <div className="ntk-p08-reports">
        <PageHeader title="Báo cáo phiên quét" description={formatRepoDisplayName(model.scanInfo.sourceTarget)} />
        <EmptyState
          title="Dữ liệu mô phỏng (mock) bị chặn xuất báo cáo"
          text="Hệ thống không xuất dữ liệu synthetic/mock thành bằng chứng vận hành thực."
          icon="ShieldAlert"
        />
      </div>
    );
  }

  const rtMeta = runtimeVerificationMeta(model.qwenStats.runtimeVerified);
  const javaCounts = resolveJavaFileCounts(model.scanInfo.rawSummary || {java_files_scanned: model.scanInfo.javaFilesScanned});
  const repoDisplayName = formatRepoDisplayName(model.scanInfo.sourceTarget);
  const formattedGeneratedAt = formatUtcPlus7Timestamp(model.generatedAt);
  const javaTotalDisplay = javaCounts.inventoryCount !== null
    ? javaCounts.inventoryCount
    : (javaCounts.isInconsistent ? 'Không nhất quán' : 'Chưa có số liệu');
  const javaScannedDisplay = javaCounts.scannedCount !== null
    ? javaCounts.scannedCount
    : (javaCounts.isInconsistent ? 'Không nhất quán' : 'Chưa xác minh');
  const javaIgnoredDisplay = javaCounts.ignoredCount !== null
    ? javaCounts.ignoredCount
    : (javaCounts.isInconsistent ? 'Không nhất quán' : 'Chưa xác minh');
  const auditEntries = buildAuditTimeline(model.events, model.rejectedDecisions);
  const findingLabelMap = {};
  const uniqueSnapshotRows = [];
  const seenSnapshotKeys = new Set();
  for (const row of model.findingRows) {
    if (row?.id) {
      findingLabelMap[row.id] = `${fileName(row.filePath) || row.filePath}:${row.startLine}`;
    }
    for (const snap of row.snapshots || []) {
      const snapKey = `${snap.path}::${snap.sha256}`;
      if (!seenSnapshotKeys.has(snapKey)) {
        seenSnapshotKeys.add(snapKey);
        uniqueSnapshotRows.push(snap);
      }
    }
  }
  const knownStageKeys = new Set(REPORT_STAGE_DEFINITIONS.map(([k]) => k));
  const extraStageEntries = model.stageStatuses
    ? Object.entries(model.stageStatuses).filter(([k]) => !knownStageKeys.has(k))
    : [];
  const stageRows = [
    ...REPORT_STAGE_DEFINITIONS.map(([key, label]) => ({
      key,
      label,
      value: model.stageStatuses ? model.stageStatuses[key] : null,
    })),
    ...extraStageEntries.map(([key, value]) => ({
      key,
      label: key,
      value,
    })),
  ];
  const stageAlertRows = stageRows.filter((stage) => {
    if (stage.value === null || stage.value === undefined) return false;
    const norm = String(stage.value).trim().toUpperCase();
    return /FAIL|ERROR|BROKEN|STALE|REJECT|INVALID|CORRUPT|MISMATCH|NOT_FOUND/.test(norm);
  });
  const hasVisibleScanErrors = Boolean(
    model.scanIssues.length > 0
    || model.pairedPilotExportError
    || stageAlertRows.length > 0,
  );
  const hasRealScanAlerts = Boolean(
    !rtMeta.verified
    || hasVisibleScanErrors,
  );

  return (
    <div className="ntk-p08-reports">
      <PageHeader
        title="Báo cáo phiên quét"
        description={(
          <>
            <span className="v2-report-repo-line" title={model.scanInfo.sourceTarget}>
              {repoDisplayName} · {model.dataOrigin}
            </span>
            <span className="v2-report-time-line">
              {model.generatedAt ? `Xuất lúc ${formattedGeneratedAt}` : 'Chưa có thời điểm xuất báo cáo'}
            </span>
          </>
        )}
        actions={(
          <div className="v2-report-header-actions">
            <Link to={`/findings${scanQuery(sel.scanId)}`} className="button-secondary button-compact">
              Xem cảnh báo <Icon name="ArrowRight" />
            </Link>
            <Link to={`/review${scanQuery(sel.scanId)}`} className="button-secondary button-compact">
              <Icon name="Shield" />Hàng đợi kiểm duyệt
            </Link>
            <button
              type="button"
              className="button-primary button-compact"
              disabled={!canDownloadReport}
              onClick={() => {
                if (!canDownloadReport) return;
                if (!validateReportForScan(verifiedReportData, sel.scanId).valid) return;
                const latestModel = buildReportViewModel(verifiedReportData, {expectedScanId: sel.scanId});
                if (
                  !latestModel ||
                  latestModel.isMockOrTest ||
                  !latestModel.isVerifiedRealScan ||
                  !latestModel.canExportReport ||
                  !latestModel.canExportVerifiedReport
                ) {
                  return;
                }
                saveJson(`${sel.scanId}-report.json`, verifiedReportData);
              }}
            >
              <Icon name="FileText" />Tải báo cáo JSON
            </button>
          </div>
        )}
      />

      <DataNotice>
        Nhận định <strong>REFUTED</strong> không đồng nghĩa với <strong>CONFIRMED_FALSE</strong>. Xác nhận cảnh báo giả cần quyết định của người kiểm duyệt và mã nguồn khớp SHA-256.
      </DataNotice>
      {model.isUnverified && (
        <DataNotice>
          Nguồn gốc dữ liệu báo cáo là <code>{model.dataOrigin}</code> ({model.provenanceStatus?.reason || 'UNVERIFIED_ORIGIN'}): chưa đủ bằng chứng xác minh phiên quét thực, hệ thống khóa xuất báo cáo như dữ liệu đã xác minh.
        </DataNotice>
      )}

      <div className="stats-grid v2-report-stats-grid" style={{marginTop: '14px'}}>
        <section className="card stat-card v2-report-stat-card">
          <div className="v2-report-stat-head">
            <div className="stat-icon tone-blue"><Icon name="Bug" /></div>
            <div className="stat-label">Phát hiện OpenGrep</div>
          </div>
          <div className="v2-report-stat-metrics">
            <div className="v2-report-stat-row v2-report-stat-row--total">
              <span>Tổng cảnh báo</span>
              <strong>{model.opengrepStats.totalFindings}</strong>
            </div>
            {model.cweBreakdown.length === 0 ? (
              <div className="v2-report-stat-row">
                <span>Phân bố CWE</span>
                <span>Không có</span>
              </div>
            ) : (
              model.cweBreakdown.map(([cwe, count]) => (
                <div key={cwe} className="v2-report-stat-row">
                  <span>{cwe}</span>
                  <strong>{count}</strong>
                </div>
              ))
            )}
            <div className="v2-report-stat-row">
              <span>Có dataflow trace</span>
              <strong>{model.opengrepStats.findingsWithTrace}</strong>
            </div>
          </div>
        </section>

        <section className="card stat-card v2-report-stat-card">
          <div className="v2-report-stat-head">
            <div className="stat-icon tone-blue"><Icon name="Cpu" /></div>
            <div className="stat-label">Nhận định sau kiểm chứng</div>
          </div>
          <div className="v2-report-stat-metrics">
            <div className="v2-report-stat-row">
              <span>SUPPORTED</span>
              <strong>{model.qwenStats.supported}</strong>
            </div>
            <div className="v2-report-stat-row">
              <span>REFUTED</span>
              <strong>{model.qwenStats.refuted}</strong>
            </div>
            <div className="v2-report-stat-row">
              <span>UNDETERMINED</span>
              <strong>{model.qwenStats.undetermined}</strong>
            </div>
          </div>
        </section>

        <section className="card stat-card v2-report-stat-card">
          <div className="v2-report-stat-head">
            <div className="stat-icon tone-blue"><Icon name="CheckCircle" /></div>
            <div className="stat-label">Kiểm chứng bằng chứng</div>
          </div>
          <div className="v2-report-stat-metrics">
            <div className="v2-report-stat-row">
              <span>Trích dẫn MATCHED</span>
              <strong>{model.qwenStats.matchedCitations} / {model.opengrepStats.totalFindings}</strong>
            </div>
            <div className="v2-report-stat-row">
              <span>Nhận định hạ cấp</span>
              <strong>{model.qwenStats.downgradedCount}</strong>
            </div>
          </div>
        </section>

        <section className="card stat-card v2-report-stat-card">
          <div className="v2-report-stat-head">
            <div className="stat-icon tone-blue"><Icon name="Eye" /></div>
            <div className="stat-label">Kiểm duyệt con người</div>
          </div>
          <div className="v2-report-stat-metrics">
            <div className="v2-report-stat-row">
              <span>Chờ duyệt (OPEN)</span>
              <strong>{model.humanReviewStats.unreviewedOpen}</strong>
            </div>
            <div className="v2-report-stat-row">
              <span>Thật (CONFIRMED_TRUE)</span>
              <strong>{model.humanReviewStats.confirmedTrue}</strong>
            </div>
            <div className="v2-report-stat-row">
              <span>Giả (CONFIRMED_FALSE)</span>
              <strong>{model.humanReviewStats.confirmedFalse}</strong>
            </div>
          </div>
        </section>
      </div>

      <section className="section-block">
        <SectionTitle title="1. Thông tin phiên quét" />
        <Card>
          <div className="v2-report-info-grid">
            <div className="v2-report-info-cell">
              <span>NGUỒN DỮ LIỆU</span>
              <strong>{model.dataOrigin}</strong>
            </div>
            <div className="v2-report-info-cell">
              <span>PHIÊN BẢN OPENGREP</span>
              <strong className="mono">{model.scanInfo.opengrepVersion}</strong>
            </div>
            <div className="v2-report-info-cell">
              <span>COMMIT SHA</span>
              <div className="v2-report-commit-row">
                <strong className="mono" title={model.scanInfo.resolvedCommit || undefined}>
                  {model.scanInfo.resolvedCommit ? formatShortHash(model.scanInfo.resolvedCommit, 10, 6) : '-'}
                </strong>
                {model.scanInfo.resolvedCommit && (
                  <CopyReportValueButton value={model.scanInfo.resolvedCommit} label="Sao chép Commit SHA đầy đủ" iconOnly />
                )}
              </div>
            </div>
            <div className="v2-report-info-cell" title={javaCounts.summaryNote}>
              <span>TỔNG SỐ TỆP JAVA</span>
              <strong className={typeof javaTotalDisplay === 'number' ? 'mono' : undefined}>{javaTotalDisplay}</strong>
            </div>
            <div className="v2-report-info-cell" title={javaCounts.summaryNote}>
              <span>ĐÃ QUÉT</span>
              <strong className={typeof javaScannedDisplay === 'number' ? 'mono' : undefined}>{javaScannedDisplay}</strong>
            </div>
            <div className="v2-report-info-cell" title={javaCounts.summaryNote}>
              <span>BỎ QUA</span>
              <strong className={typeof javaIgnoredDisplay === 'number' ? 'mono' : undefined}>{javaIgnoredDisplay}</strong>
            </div>
          </div>
          {(javaCounts.isInconsistent || javaCounts.coverageStatus === 'UNVERIFIED') && (
            <p className="panel-note" style={{margin: '12px 0 0', fontSize: '12.5px', color: 'var(--v2-warn-text)'}}>
              {javaCounts.summaryNote}
            </p>
          )}
        </Card>
      </section>

      <section className="section-block">
        <SectionTitle title="2. Tổng hợp cảnh báo" />
        {model.findingRows.length === 0 ? (
          <Card><p className="muted-text" style={{margin: 0}}>{NO_FINDINGS_NOTICE}</p></Card>
        ) : (
          <Card className="table-card" style={{padding: 0}}>
            <div className="table-wrap">
              <table className="v2-findings-table v2-reports-table">
                <thead>
                  <tr>
                    <th>Cảnh báo</th>
                    <th>Nhận định sau kiểm chứng</th>
                    <th>Trích dẫn</th>
                    <th>Kiểm duyệt</th>
                    <th>Thao tác</th>
                  </tr>
                </thead>
                <tbody>
                  {model.findingRows.map((row) => {
                    const guide = getCweGuide(row.cwe);
                    const shortFile = fileName(row.filePath) || row.filePath || 'Java';
                    const vMeta = validatedStatusMeta(row.validatedStatus);
                    const hMeta = humanReviewMeta(row.humanReviewState);
                    const cleanFailure = normalizeFailureKind(row.failureKind);
                    const dgInfo = (row.validatorDowngraded || cleanFailure)
                      ? describeDowngradeReason(cleanFailure, row.downgradeReason, row.citationCheck)
                      : null;
                    const rawModelNorm = row.rawModelStatus ? String(row.rawModelStatus).trim().toUpperCase() : '';
                    const showRawDiff = Boolean(rawModelNorm && rawModelNorm !== row.validatedStatus);
                    const reasonLabel = dgInfo ? (dgInfo.hasCode ? dgInfo.code : dgInfo.viLabel) : '';
                    const transitionLine = showRawDiff
                      ? `${rawModelNorm} → ${row.validatedStatus}${reasonLabel ? ` · ${reasonLabel}` : ''}`
                      : reasonLabel;
                    const citCountText = Array.isArray(row.citations) ? ` (${row.citations.length})` : '';

                    return (
                      <tr key={row.id}>
                        <td>
                          <div className="v2-report-finding-head">
                            <Badge tone="blue" className="v2-status-token">{row.cwe}</Badge>
                            <span className="v2-report-vuln-title">{guide.title}</span>
                          </div>
                          <div className="v2-report-finding-loc">
                            <strong className="mono" title={`${row.filePath}:${row.startLine}`}>
                              {shortFile}:{row.startLine}
                            </strong>
                          </div>
                          {(showRawDiff || dgInfo) && (
                            <div
                              className="v2-cell-warn mono"
                              title={dgInfo?.rawDetail || dgInfo?.note || dgInfo?.viLabel || undefined}
                            >
                              {transitionLine}
                            </div>
                          )}
                        </td>
                        <td className="v2-status-col">
                          <Badge tone={vMeta.tone} className="v2-status-token">{row.validatedStatus}</Badge>
                          <span className="v2-cell-sub">{REPORT_VALIDATED_LABELS[row.validatedStatus] || vMeta.viLabel}</span>
                        </td>
                        <td className="v2-status-col">
                          <Badge tone={citationCheckTone(row.citationCheck)} className="v2-status-token">
                            {row.citationCheck}{citCountText}
                          </Badge>
                        </td>
                        <td className="v2-status-col">
                          <Badge tone={hMeta.tone} className="v2-status-token">{row.humanReviewState}</Badge>
                          <span className="v2-cell-sub">{REPORT_HUMAN_LABELS[row.humanReviewState] || hMeta.viLabel}</span>
                        </td>
                        <td className="v2-report-actions-cell">
                          <Link
                            to={`/finding/${encodeURIComponent(row.id)}${scanQuery(sel.scanId)}`}
                            className="button-secondary button-compact"
                          >
                            <span>Xem chi tiết</span>
                            <Icon name="ArrowRight" />
                          </Link>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </Card>
        )}
      </section>

      <section className="section-block">
        <SectionTitle
          title="3. Nhật ký kiểm duyệt"
          text={`${model.humanReviewStats.eventsCount} sự kiện · ${model.humanReviewStats.rejectedCount} từ chối`}
        />
        {auditEntries.length === 0 ? (
          <Card>
            <p className="muted-text" style={{margin: 0}}>Chưa có hoạt động kiểm duyệt.</p>
          </Card>
        ) : (
          <Card className="table-card" style={{padding: 0}}>
            <div className="table-wrap">
              <table className="v2-audit-table">
                <thead>
                  <tr>
                    <th>Thời điểm</th>
                    <th>Cảnh báo</th>
                    <th>Người kiểm duyệt</th>
                    <th>Quyết định</th>
                    <th>Lý do</th>
                  </tr>
                </thead>
                <tbody>
                  {auditEntries.map((entry) => {
                    const isRejected = entry.kind === 'REJECTED';
                    const tone = isRejected
                      ? 'red'
                      : entry.action === 'confirm-false'
                        ? 'green'
                        : entry.action === 'confirm-true'
                          ? 'red'
                          : 'blue';
                    const findingShort = entry.warningId
                      ? (findingLabelMap[entry.warningId] || formatShortHash(entry.warningId, 8, 6))
                      : '-';
                    const hasDriftInfo = Boolean(entry.expectedHashes || entry.observedHashes || (isRejected && entry.detailMessage));
                    return (
                      <tr key={entry.key}>
                        <td className="mono" style={{fontSize: '12px'}} title={entry.timestamp}>
                          {formatUtcPlus7Timestamp(entry.timestamp)}
                        </td>
                        <td className="mono" style={{fontSize: '12.5px'}} title={entry.warningId || undefined}>
                          {findingShort}
                        </td>
                        <td><strong>{entry.actor}</strong></td>
                        <td>
                          <Badge tone={tone}>
                            {isRejected ? `BỊ TỪ CHỐI · ${entry.code}` : REPORT_AUDIT_ACTION_LABELS[entry.action] || entry.action}
                          </Badge>
                        </td>
                        <td>
                          <p style={{margin: 0, fontSize: '13px', overflowWrap: 'anywhere'}}>{entry.reason}</p>
                          {isRejected && entry.detailMessage && (
                            <p style={{margin: '4px 0 0', fontSize: '12px', color: 'var(--v2-danger-text)', overflowWrap: 'anywhere'}}>
                              {entry.detailMessage}
                            </p>
                          )}
                          {isRejected && entry.mismatchedPaths?.length > 0 && (
                            <p className="mono wrap-value" style={{margin: '4px 0 0', fontSize: '11.5px', color: 'var(--v2-danger-text)'}}>
                              Tệp thay đổi hoặc thiếu: {entry.mismatchedPaths.join(', ')}
                            </p>
                          )}
                          {hasDriftInfo && (
                            <details className="v2-sub-details" style={{marginTop: '6px'}}>
                              <summary>Chi tiết Source Drift SHA-256</summary>
                              <div className="v2-sub-details-body">
                                <pre className="v2-pre-block">
                                  <code>{JSON.stringify({
                                    ...(entry.warningId ? {finding_id: entry.warningId} : {}),
                                    ...(entry.expectedHashes ? {expected: entry.expectedHashes} : {}),
                                    ...(entry.observedHashes ? {observed: entry.observedHashes} : {}),
                                    ...(entry.detailMessage ? {detail_message: entry.detailMessage} : {}),
                                  }, null, 2)}</code>
                                </pre>
                              </div>
                            </details>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </Card>
        )}
      </section>

      {hasRealScanAlerts && (
        <div className={`v2-report-runtime-alerts${hasVisibleScanErrors ? '' : ' demo-ui-hidden'}`}>
          {!rtMeta.verified && (
            <p className="v2-report-alert-line demo-ui-hidden">
              <Icon name="Info" />
              <span>Trạng thái runtime Qwen: {rtMeta.label}.</span>
            </p>
          )}
          {model.scanIssues.length > 0 && (
            <div className="v2-report-alert-box">
              <strong>Lỗi / cảnh báo thu thập bằng chứng:</strong>
              <ul>
                {model.scanIssues.map((issue, idx) => <li key={`issue-${idx}`}>{String(issue)}</li>)}
              </ul>
            </div>
          )}
          {model.pairedPilotExportError && (
            <p className="inline-error">Lỗi xuất paired pilot export: {model.pairedPilotExportError}</p>
          )}
          {stageAlertRows.length > 0 && (
            <p className="v2-report-alert-line is-danger">
              <Icon name="AlertTriangle" />
              <span>
                Phát hiện chặng xử lý lỗi: {stageAlertRows.map((s) => `${s.label} (${s.value})`).join(', ')}.
              </span>
            </p>
          )}
        </div>
      )}

      <div className="v2-report-footer-bar demo-ui-hidden">
        <div className="v2-report-footer-links">
          <button
            type="button"
            className={`v2-report-link-btn${activeAppendix === 'tech' ? ' is-active' : ''}`}
            aria-expanded={activeAppendix === 'tech'}
            onClick={() => setActiveAppendix((prev) => (prev === 'tech' ? null : 'tech'))}
          >
            <Icon name="Layers" />
            <span>{activeAppendix === 'tech' ? 'Ẩn thông tin kỹ thuật & trạng thái xử lý' : 'Thông tin kỹ thuật & trạng thái xử lý'}</span>
          </button>
          <span className="v2-report-link-sep" aria-hidden="true">·</span>
          <button
            type="button"
            className={`v2-report-link-btn${activeAppendix === 'limits' ? ' is-active' : ''}`}
            aria-expanded={activeAppendix === 'limits'}
            onClick={() => setActiveAppendix((prev) => (prev === 'limits' ? null : 'limits'))}
          >
            <Icon name="Info" />
            <span>{activeAppendix === 'limits' ? 'Ẩn giới hạn phân tích đầy đủ' : `Giới hạn phân tích đầy đủ (${model.limits.length})`}</span>
          </button>
          <span className="v2-report-link-sep" aria-hidden="true">·</span>
          <Link to="/about" className="v2-report-link-anchor">
            <span>Phạm vi đề tài</span>
            <Icon name="ArrowUpRight" />
          </Link>
        </div>
      </div>

      {/* Chi tiết kỹ thuật & trạng thái xử lý (mặc định không hiển thị; giữ đầy đủ trong DOM khi mở bằng liên kết) */}
      <div className={`card v2-report-drawer${activeAppendix === 'tech' ? '' : ' is-collapsed'}`}>
        <div className="card-heading">
          <h3>Thông tin kỹ thuật &amp; trạng thái xử lý</h3>
          <button type="button" className="button-secondary button-compact" onClick={() => setActiveAppendix(null)}>
            Đóng
          </button>
        </div>

        <h4 className="v2-report-subhead">Trạng thái xử lý (stage_statuses)</h4>
        {!model.stageStatuses && (
          <DataNotice>API chưa trả về dữ liệu stage_statuses cho phiên quét này.</DataNotice>
        )}
        <div className="table-wrap" style={{marginBottom: '16px'}}>
          <table className="v2-stage-table">
            <thead>
              <tr>
                <th>Chặng xử lý</th>
                <th>Trạng thái kỹ thuật</th>
                <th>Ghi chú thực tế</th>
              </tr>
            </thead>
            <tbody>
              {stageRows.map((stage) => {
                const st = resolveStageStatusDisplay(stage.key, stage.value);
                return (
                  <tr key={stage.key}>
                    <td>
                      <span className="v2-stage-name-cell" title={stage.key}>
                        <Icon name={st.icon} className={st.iconClass} />
                        <span>{stage.label}</span>
                      </span>
                    </td>
                    <td>
                      <Badge tone={st.tone} className="v2-status-token">{st.code}</Badge>
                    </td>
                    <td style={{fontSize: '12.5px', color: 'var(--v2-text-secondary)'}}>{st.note}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        <h4 className="v2-report-subhead">Định danh, mã băm &amp; xác thực runtime</h4>
        <div className="v2-adv-kv-list" style={{marginBottom: '14px'}}>
          <div className="v2-adv-kv-row">
            <div className="v2-adv-kv-main">
              <span className="v2-adv-kv-label">Kho mã nguồn ({model.scanInfo.inputMode})</span>
              <code className="mono v2-adv-kv-value">{model.scanInfo.sourceTarget}</code>
            </div>
            <CopyReportValueButton value={model.scanInfo.sourceTarget} label="Sao chép đường dẫn kho mã nguồn" />
          </div>
          <div className="v2-adv-kv-row">
            <div className="v2-adv-kv-main">
              <span className="v2-adv-kv-label">Scan ID đầy đủ</span>
              <code className="mono v2-adv-kv-value">{model.scanInfo.scanId}</code>
            </div>
            <CopyReportValueButton value={model.scanInfo.scanId} label="Sao chép Scan ID đầy đủ" />
          </div>
          <div className="v2-adv-kv-row">
            <div className="v2-adv-kv-main">
              <span className="v2-adv-kv-label">Scan SHA-256</span>
              <code className="mono v2-adv-kv-value">{model.scanInfo.scanSha256}</code>
            </div>
            <CopyReportValueButton value={model.scanInfo.scanSha256} label="Sao chép Scan SHA-256" />
          </div>
          {model.scanInfo.resolvedCommit && (
            <div className="v2-adv-kv-row">
              <div className="v2-adv-kv-main">
                <span className="v2-adv-kv-label">Commit SHA đầy đủ</span>
                <code className="mono v2-adv-kv-value">{model.scanInfo.resolvedCommit}</code>
              </div>
              <CopyReportValueButton value={model.scanInfo.resolvedCommit} label="Sao chép Commit SHA đầy đủ" />
            </div>
          )}
          <div className="v2-adv-kv-row">
            <div className="v2-adv-kv-main">
              <span className="v2-adv-kv-label">Rules SHA-256</span>
              <code className="mono v2-adv-kv-value">{model.scanInfo.rulesSha256}</code>
            </div>
            <CopyReportValueButton value={model.scanInfo.rulesSha256} label="Sao chép Rules SHA-256" />
          </div>
          <div className="v2-adv-kv-row">
            <div className="v2-adv-kv-main">
              <span className="v2-adv-kv-label">Xác thực runtime Qwen</span>
              <span className="v2-adv-kv-value">{rtMeta.label}</span>
            </div>
          </div>
          <div className="v2-adv-kv-row">
            <div className="v2-adv-kv-main">
              <span className="v2-adv-kv-label">Phạm vi CWE</span>
              <span className="v2-adv-kv-value">
                {model.cweBreakdown.length === 0
                  ? 'NO_FINDINGS'
                  : model.cweBreakdown.map(([cwe, count]) => `${cwe}: ${count}`).join(' · ')}
              </span>
            </div>
          </div>
        </div>

        <details className="v2-sub-details" style={{marginBottom: '8px'}}>
          <summary>Source Snapshots SHA-256 ({uniqueSnapshotRows.length} tệp)</summary>
          <div className="v2-sub-details-body">
            {uniqueSnapshotRows.length === 0 ? (
              <p className="panel-note" style={{margin: 0}}>Chưa ghi nhận snapshot SHA-256.</p>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr><th>Đường dẫn tệp nguồn</th><th>SHA-256</th><th>Kích thước (bytes)</th><th></th></tr>
                  </thead>
                  <tbody>
                    {uniqueSnapshotRows.map((snap) => (
                      <tr key={`${snap.path}-${snap.sha256}`}>
                        <td className="mono wrap-value">{snap.path}</td>
                        <td className="mono wrap-value">{snap.sha256}</td>
                        <td className="mono">{snap.size ?? '-'}</td>
                        <td><CopyReportValueButton value={snap.sha256} label="Sao chép Snapshot SHA-256" /></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </details>

        <details className="v2-sub-details" style={{marginBottom: '8px'}}>
          <summary>Định danh cảnh báo, Rule ID &amp; trích dẫn kỹ thuật ({model.findingRows.length} cảnh báo)</summary>
          <div className="v2-sub-details-body" style={{display: 'grid', gap: '10px'}}>
            {model.findingRows.length === 0 ? (
              <p className="panel-note" style={{margin: 0}}>Không có cảnh báo nào trong phiên quét.</p>
            ) : (
              model.findingRows.map((row) => (
                <div key={`adv-${row.id}`} className="v2-adv-kv-row" style={{display: 'block'}}>
                  <div style={{display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', gap: '8px', alignItems: 'center'}}>
                    <code className="mono v2-adv-kv-value">{row.id}</code>
                    <CopyReportValueButton value={row.id} label="Sao chép Finding ID" />
                  </div>
                  <p className="mono wrap-value" style={{margin: '6px 0 0', fontSize: '11.5px', color: 'var(--v2-text-secondary)'}}>
                    Rule ID: {row.ruleId} · Đường dẫn: {row.filePath}:{row.startLine}
                  </p>
                  {row.citations.length > 0 && (
                    <div style={{marginTop: '6px', display: 'grid', gap: '4px'}}>
                      {row.citations.map((c, idx) => (
                        <div key={`adv-${row.id}-cite-${idx}`} className="mono wrap-value" style={{fontSize: '11.5px', color: 'var(--v2-text-muted)'}}>
                          Trích dẫn: {c.path}:{c.startLine}{c.endLine && c.endLine !== c.startLine ? `-${c.endLine}` : ''} · SHA-256: {c.sha256 || 'thiếu'}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              ))
            )}
          </div>
        </details>

        <details className="v2-sub-details">
          <summary>Runtime Provenance, Metadata báo cáo &amp; stage_statuses gốc</summary>
          <div className="v2-sub-details-body">
            <pre className="v2-pre-block">
              <code>{JSON.stringify({
                generated_at_raw: model.generatedAt ?? null,
                report_schema: model.reportSchema ?? null,
                prompt_contract: model.scanInfo.promptContract ?? null,
                collected_at: model.scanInfo.collectedAt ?? null,
                total_e2e_duration_ms: model.scanInfo.e2eMs ?? null,
                qwen_runtime_verified: model.qwenStats.runtimeVerified,
                provenance_status: model.provenanceStatus ?? null,
                scan_provenance: model.opengrepStats.provenance ?? null,
                paired_pilot_export: model.pairedPilotExport ?? null,
                stage_statuses: model.stageStatuses ?? null,
              }, null, 2)}</code>
            </pre>
          </div>
        </details>
      </div>

      {/* Giới hạn phân tích đầy đủ (mặc định không hiển thị; mở bằng liên kết nhỏ) */}
      <div className={`card v2-report-drawer${activeAppendix === 'limits' ? '' : ' is-collapsed'}`}>
        <div className="card-heading">
          <h3>Giới hạn phân tích</h3>
          <button type="button" className="button-secondary button-compact" onClick={() => setActiveAppendix(null)}>
            Đóng
          </button>
        </div>
        <div className="v2-limits-summary-grid" style={{marginBottom: '14px'}}>
          {ANALYSIS_LIMIT_SUMMARIES.map((item) => (
            <div key={item.title} className="v2-limit-card">
              <strong>{item.title}</strong>
              <p>{item.body}</p>
            </div>
          ))}
        </div>
        <h4 className="v2-report-subhead">Nguyên văn giới hạn kỹ thuật từ API ({model.limits.length})</h4>
        {model.limits.length === 0 ? (
          <p className="panel-note" style={{margin: 0}}>API không ghi nhận danh sách giới hạn kỹ thuật bổ sung cho phiên quét này.</p>
        ) : (
          <ul style={{margin: 0, paddingLeft: '20px', color: 'var(--v2-text-secondary)', fontSize: '12.5px'}}>
            {model.limits.map((lim, idx) => <li key={`lim-${idx}`}>{lim}</li>)}
          </ul>
        )}
      </div>
    </div>
  );
}
