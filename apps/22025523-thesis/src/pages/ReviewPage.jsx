import {useCallback, useEffect, useMemo, useRef, useState} from 'react';
import {Link, useNavigate, useOutletContext, useSearchParams} from 'react-router-dom';
import {Badge, Card, DataNotice, EmptyState, Icon, PageHeader, SectionTitle, StatCard} from '../components/common/Ui';
import HumanReviewPanel, {AuditTimeline} from '../components/review/HumanReviewPanel';
import {api, getApiBaseUrl, getApiOrigin, getAuthSessionScope, safeSessionGet, safeSessionSet} from '../services/api';
import {
  citationCheckTone,
  classifyDataOrigin,
  describeDowngradeReason,
  fileName,
  getCweGuide,
  humanReviewMeta,
  normalizeFailureKind,
  PRIORITY_CWES,
  validatedStatusMeta,
} from '../services/findingPresentation';
import {ACTIVE_KEY, clearStaleActiveScanId, isConfirmedScanNotFoundError, scanQuery} from '../services/liveScan';
import {verifyFindingIdentity, verifyScanPayloadIdentity} from '../services/reviewModel';
import {normalizeFinding} from '../services/scanData';

const VALIDATED_SUBLABELS = Object.freeze({
  SUPPORTED: 'Cảnh báo có cơ sở',
  REFUTED: 'Có căn cứ bác bỏ',
  UNDETERMINED: 'Chưa đủ căn cứ',
});

const HUMAN_SUBLABELS = Object.freeze({
  OPEN: 'Chờ kiểm duyệt',
  CONFIRMED_TRUE: 'Xác nhận thật',
  CONFIRMED_FALSE: 'Xác nhận giả',
});

function ReviewQueueItem({row, scanId, scopeKey, writable, onRefreshAll}) {
  const [expanded, setExpanded] = useState(false);
  const [detailState, setDetailState] = useState({key: '', data: null});
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [detailError, setDetailError] = useState('');
  const detailRequestRef = useRef({controller: null, seq: 0});
  const itemKey = `${scopeKey}::${scanId}::${row.id}`;

  const vMeta = validatedStatusMeta(row.validatedStatus);
  const hMeta = humanReviewMeta(row.humanReviewState);
  const guide = getCweGuide(row.cwe);
  const shortFile = fileName(row.file) || row.file || 'Java';
  const cleanFailure = normalizeFailureKind(row.failureKind);
  const dgInfo = (row.validatorDowngraded || cleanFailure)
    ? describeDowngradeReason(cleanFailure, row.downgradeReason, row.citationCheck)
    : null;
  const rawModelNorm = row.rawModelStatus ? String(row.rawModelStatus).trim().toUpperCase() : '';
  const showRawDiff = Boolean(rawModelNorm && rawModelNorm !== row.validatedStatus);
  const downgradeReasonLabel = dgInfo ? (dgInfo.hasCode ? dgInfo.code : dgInfo.viLabel) : '';
  const downgradeSummary = showRawDiff
    ? `${rawModelNorm} → ${row.validatedStatus}${downgradeReasonLabel ? ` · ${downgradeReasonLabel}` : ''}`
    : downgradeReasonLabel;

  useEffect(() => {
    const req = detailRequestRef.current;
    req.seq += 1;
    req.controller?.abort();
    req.controller = null;
    setDetailState({key: '', data: null});
    setDetailError('');
    setLoadingDetail(false);
    return () => {
      req.seq += 1;
      req.controller?.abort();
      req.controller = null;
    };
  }, [itemKey]);

  const loadDetail = useCallback(async () => {
    if (!scanId || !row.id) {
      setDetailState({key: '', data: null});
      setDetailError('Thiếu mã phiên (scan_id) hoặc mã cảnh báo (finding_id); không thể mở kiểm duyệt.');
      return;
    }
    if (row.scanId && row.scanId !== scanId) {
      setDetailState({key: '', data: null});
      setDetailError(`Cảnh báo ${row.id} thuộc phiên ${row.scanId}, không khớp phiên đang chọn (${scanId}); thao tác đã được dừng.`);
      return;
    }
    const req = detailRequestRef.current;
    req.controller?.abort();
    const controller = new AbortController();
    const seq = req.seq + 1;
    req.seq = seq;
    req.controller = controller;

    const requestBaseUrl = getApiBaseUrl();
    const requestOrigin = getApiOrigin();
    const requestSession = getAuthSessionScope();
    const isStale = () => (
      controller.signal.aborted ||
      req.seq !== seq ||
      getApiBaseUrl() !== requestBaseUrl ||
      getApiOrigin() !== requestOrigin ||
      getAuthSessionScope() !== requestSession
    );
    setLoadingDetail(true);
    setDetailError('');
    setDetailState({key: '', data: null});
    try {
      const doc = await api.findingDetail(scanId, row.id, row.detailUrl, {signal: controller.signal});
      if (isStale()) return;
      const identity = verifyFindingIdentity(doc, scanId, row.id, {requireScanId: true});
      if (!identity.valid) {
        setDetailState({key: '', data: null});
        setDetailError(identity.error);
        return;
      }
      if (classifyDataOrigin(doc).isMockOrTest) {
        setDetailState({key: '', data: null});
        setDetailError('Dữ liệu mô phỏng (mock) bị chặn kiểm duyệt trong giao diện vận hành thực.');
        return;
      }
      setDetailState({key: itemKey, data: doc});
    } catch (err) {
      if (err?.abortedByConfigChange || isStale()) return;
      setDetailState({key: '', data: null});
      setDetailError(err?.message || 'Không thể tải chi tiết cảnh báo từ máy chủ.');
    } finally {
      if (!isStale()) setLoadingDetail(false);
    }
  }, [scanId, row.id, row.scanId, row.detailUrl, itemKey]);

  const verifiedDetail = useMemo(() => {
    if (detailState.key !== itemKey || !detailState.data) return null;
    return verifyFindingIdentity(detailState.data, scanId, row.id, {requireScanId: true}).valid
      ? detailState.data
      : null;
  }, [detailState, itemKey, scanId, row.id]);

  const toggleExpand = () => {
    const next = !expanded;
    setExpanded(next);
    if (next && !verifiedDetail && !loadingDetail) {
      loadDetail();
    }
  };

  return (
    <>
      <tr className={expanded ? 'is-expanded' : undefined}>
        <td>
          <div className="v2-review-finding-head">
            <Badge tone="blue" className="v2-status-token">{row.cwe}</Badge>
            <span className="v2-review-vuln-title">{guide.title}</span>
          </div>
          <div className="v2-review-finding-loc">
            <strong className="mono" title={row.file}>
              {shortFile}:{row.line || '-'}
            </strong>
          </div>
          {(showRawDiff || dgInfo) && (
            <div
              className="v2-cell-warn mono"
              title={dgInfo?.rawDetail || dgInfo?.note || dgInfo?.viLabel || undefined}
            >
              {downgradeSummary}
            </div>
          )}
        </td>

        <td className="v2-status-col">
          <Badge tone={vMeta.tone} className="v2-status-token">{row.validatedStatus}</Badge>
          <span className="v2-cell-sub">{VALIDATED_SUBLABELS[row.validatedStatus] || vMeta.viLabel}</span>
        </td>

        <td className="v2-status-col">
          <Badge tone={citationCheckTone(row.citationCheck)} className="v2-status-token">
            {row.citationCheck} ({row.citationsCount})
          </Badge>
        </td>

        <td className="v2-status-col">
          <Badge tone={hMeta.tone} className="v2-status-token">{row.humanReviewState}</Badge>
          <span className="v2-cell-sub">{HUMAN_SUBLABELS[row.humanReviewState] || hMeta.viLabel}</span>
        </td>

        <td className="v2-review-actions-cell">
          <div className="v2-review-row-actions">
            <Link
              to={`/finding/${encodeURIComponent(row.id)}${scanQuery(scanId)}`}
              state={{detailUrl: row.detailUrl}}
              className="button-primary button-compact"
            >
              <span>Xem chi tiết</span>
              <Icon name="ArrowRight" />
            </Link>
            <button
              type="button"
              className="button-secondary button-compact"
              aria-expanded={expanded}
              onClick={toggleExpand}
            >
              <Icon name="Shield" />
              <span>{expanded ? 'Thu gọn' : 'Kiểm duyệt nhanh'}</span>
            </button>
          </div>
        </td>
      </tr>

      {expanded && (
        <tr className="v2-review-expand-row">
          <td colSpan={5}>
            <div className="v2-review-expand-box">
              {loadingDetail && <DataNotice>Đang tải snapshot SHA-256 và lịch sử kiểm duyệt từ API…</DataNotice>}
              {detailError && <div className="inline-error" role="alert"><Icon name="AlertTriangle" />{detailError}</div>}
              {verifiedDetail && (
                <HumanReviewPanel
                  key={itemKey}
                  scanId={scanId}
                  findingId={row.id}
                  detail={verifiedDetail}
                  writable={writable && verifiedDetail.writable !== false}
                  validatedStatus={verifiedDetail.validated_status || row.validatedStatus}
                  humanReviewState={verifiedDetail.human_review_state || row.humanReviewState}
                  reviewEvents={verifiedDetail.review_events || []}
                  rejectedDecisions={verifiedDetail.rejected_decisions || []}
                  compactQueueView
                  onUpdated={(updated) => {
                    if (updated && typeof updated === 'object') {
                      const hasIdentity = Boolean(updated.scan_id || updated.finding_id || updated.id);
                      if (!hasIdentity || verifyFindingIdentity(updated, scanId, row.id, {requireScanId: Boolean(updated.scan_id)}).valid) {
                        setDetailState((prev) => (
                          prev.key === itemKey && prev.data
                            ? {key: itemKey, data: {...prev.data, ...updated}}
                            : prev
                        ));
                      }
                    }
                    onRefreshAll();
                  }}
                />
              )}
            </div>
          </td>
        </tr>
      )}
    </>
  );
}

function LiveReviewWorkspace({scanId}) {
  const outlet = useOutletContext();
  const navigate = useNavigate();
  const apiBaseUrl = getApiBaseUrl();
  const apiOrigin = outlet?.apiOrigin || getApiOrigin();
  const authSessionScope = outlet?.authSessionScope || getAuthSessionScope();
  const apiRevision = outlet?.apiRevision ?? 0;
  const [stateFilter, setStateFilter] = useState('');
  const [validatedFilter, setValidatedFilter] = useState('');
  const [cweFilter, setCweFilter] = useState('');
  const [search, setSearch] = useState('');
  const [queueState, setQueueState] = useState({
    status: 'loading',
    data: null,
    error: '',
    syncError: '',
    statusCode: null,
    errorCode: null,
    scopeKey: '',
    refreshing: false,
  });
  const [historyState, setHistoryState] = useState({
    status: 'loading',
    data: null,
    error: '',
    syncError: '',
    statusCode: null,
    errorCode: null,
    scopeKey: '',
    refreshing: false,
  });
  const scopeKey = `${authSessionScope}|${apiBaseUrl}|${apiOrigin}|${apiRevision}|${scanId}`;
  const queueReqRef = useRef({controller: null, seq: 0});
  const historyReqRef = useRef({controller: null, seq: 0});
  const currentScopeRef = useRef(scopeKey);
  currentScopeRef.current = scopeKey;

  // Strictly decoupled GET /review-queue loader: never coupled to /review-history and
  // preserves verified same-scope queue data (and any mounted 409 STALE_SOURCE alert)
  // if a subsequent refresh fails transiently.
  const loadQueue = useCallback(() => {
    const req = queueReqRef.current;
    req.controller?.abort();
    const controller = new AbortController();
    const seq = req.seq + 1;
    req.seq = seq;
    req.controller = controller;

    const requestBaseUrl = getApiBaseUrl();
    const requestOrigin = getApiOrigin();
    const requestSession = getAuthSessionScope();
    const requestScopeKey = scopeKey;
    const isStale = () => (
      controller.signal.aborted
      || req.seq !== seq
      || currentScopeRef.current !== requestScopeKey
      || getApiBaseUrl() !== requestBaseUrl
      || getApiOrigin() !== requestOrigin
      || getAuthSessionScope() !== requestSession
    );

    setQueueState((prev) => (
      prev.scopeKey === scopeKey && prev.data
        ? {...prev, syncError: '', refreshing: true}
        : {status: 'loading', data: null, error: '', syncError: '', statusCode: null, errorCode: null, scopeKey, refreshing: true}
    ));

    api.reviewQueue(scanId, {includeAll: true}, {signal: controller.signal})
      .then((queueDoc) => {
        if (isStale()) return;
        const queueIdentity = verifyScanPayloadIdentity(queueDoc, scanId, {itemsKey: 'warnings'});
        if (!queueIdentity.valid) {
          setQueueState({
            status: 'error',
            data: null,
            error: queueIdentity.error,
            syncError: '',
            statusCode: null,
            errorCode: queueIdentity.reason || 'IDENTITY_MISMATCH',
            scopeKey,
            refreshing: false,
          });
          return;
        }
        if (classifyDataOrigin(queueDoc).isMockOrTest) {
          setQueueState({
            status: 'error',
            data: null,
            error: 'Dữ liệu mô phỏng (mock) bị chặn trong hàng đợi kiểm duyệt vận hành thực.',
            syncError: '',
            statusCode: 403,
            errorCode: 'TEST_DATA_ISOLATED',
            scopeKey,
            refreshing: false,
          });
          return;
        }
        try {
          safeSessionSet(ACTIVE_KEY, scanId);
        } catch {
          /* optional sessionStorage update */
        }
        setQueueState({
          status: 'ready',
          data: queueDoc,
          error: '',
          syncError: '',
          statusCode: null,
          errorCode: null,
          scopeKey,
          refreshing: false,
        });
      })
      .catch((err) => {
        if (isStale() || err?.abortedByConfigChange) return;
        const statusCode = err?.status ?? null;
        const errorCode = err?.code ?? err?.payload?.error_code ?? null;
        const errMsg = err?.message || 'Không tải được hàng đợi kiểm duyệt.';
        if (isConfirmedScanNotFoundError(err)) {
          clearStaleActiveScanId(scanId, requestSession);
          setQueueState({
            status: 'error',
            data: null,
            error: errMsg,
            syncError: '',
            statusCode,
            errorCode,
            scopeKey,
            refreshing: false,
          });
          return;
        }
        setQueueState((prev) => {
          // Keep already-verified queue & mounted Quick Review / 409 STALE_SOURCE panel on transient refresh failure.
          if (prev.scopeKey === scopeKey && prev.data) {
            return {
              ...prev,
              status: 'ready',
              syncError: errMsg,
              statusCode,
              errorCode,
              refreshing: false,
            };
          }
          return {
            status: 'error',
            data: null,
            error: errMsg,
            syncError: '',
            statusCode,
            errorCode,
            scopeKey,
            refreshing: false,
          };
        });
      });
  }, [scanId, scopeKey]);

  // Strictly decoupled GET /review-history loader: a 500 or network error here NEVER
  // clears queueState or unmounts Quick Review / STALE_SOURCE alerts.
  const loadHistory = useCallback(() => {
    const req = historyReqRef.current;
    req.controller?.abort();
    const controller = new AbortController();
    const seq = req.seq + 1;
    req.seq = seq;
    req.controller = controller;

    const requestBaseUrl = getApiBaseUrl();
    const requestOrigin = getApiOrigin();
    const requestSession = getAuthSessionScope();
    const requestScopeKey = scopeKey;
    const isStale = () => (
      controller.signal.aborted
      || req.seq !== seq
      || currentScopeRef.current !== requestScopeKey
      || getApiBaseUrl() !== requestBaseUrl
      || getApiOrigin() !== requestOrigin
      || getAuthSessionScope() !== requestSession
    );

    setHistoryState((prev) => (
      prev.scopeKey === scopeKey && prev.data
        ? {...prev, syncError: '', error: '', refreshing: true}
        : {status: 'loading', data: null, error: '', syncError: '', statusCode: null, errorCode: null, scopeKey, refreshing: true}
    ));

    api.scanReviewHistory(scanId, {signal: controller.signal})
      .then((historyDoc) => {
        if (isStale()) return;
        const historyIdentity = verifyScanPayloadIdentity(historyDoc, scanId);
        if (!historyIdentity.valid) {
          setHistoryState({
            status: 'error',
            data: null,
            error: historyIdentity.error,
            syncError: '',
            statusCode: null,
            errorCode: historyIdentity.reason || 'IDENTITY_MISMATCH',
            scopeKey,
            refreshing: false,
          });
          return;
        }
        setHistoryState({
          status: 'ready',
          data: historyDoc,
          error: '',
          syncError: '',
          statusCode: null,
          errorCode: null,
          scopeKey,
          refreshing: false,
        });
      })
      .catch((err) => {
        if (isStale() || err?.abortedByConfigChange) return;
        const statusCode = err?.status ?? null;
        const errorCode = err?.code ?? err?.payload?.error_code ?? null;
        const errMsg = err?.message || 'Không đồng bộ được lịch sử kiểm duyệt toàn phiên.';
        setHistoryState((prev) => {
          if (prev.scopeKey === scopeKey && prev.data) {
            return {
              ...prev,
              status: 'ready',
              syncError: errMsg,
              statusCode,
              errorCode,
              refreshing: false,
            };
          }
          return {
            status: 'error',
            data: null,
            error: errMsg,
            syncError: errMsg,
            statusCode,
            errorCode,
            scopeKey,
            refreshing: false,
          };
        });
      });
  }, [scanId, scopeKey]);

  const triggerRefreshAll = useCallback(() => {
    loadQueue();
    loadHistory();
  }, [loadQueue, loadHistory]);

  useEffect(() => {
    loadQueue();
    loadHistory();
    const qReq = queueReqRef.current;
    const hReq = historyReqRef.current;
    return () => {
      qReq.seq += 1;
      qReq.controller?.abort();
      qReq.controller = null;
      hReq.seq += 1;
      hReq.controller?.abort();
      hReq.controller = null;
    };
  }, [loadQueue, loadHistory]);

  const queueData = queueState.scopeKey === scopeKey ? queueState.data : null;
  const historyData = historyState.scopeKey === scopeKey ? historyState.data : null;
  const historyErrorText = historyState.scopeKey === scopeKey ? (historyState.syncError || historyState.error) : '';
  const queueSyncErrorText = queueState.scopeKey === scopeKey ? queueState.syncError : '';
  const queueOriginInfo = useMemo(() => (queueData ? classifyDataOrigin(queueData) : null), [queueData]);
  const counts = queueData?.counts || {};
  const writable = queueData?.writable !== false;
  const rows = useMemo(
    () => (Array.isArray(queueData?.warnings) ? queueData.warnings.map(normalizeFinding) : []),
    [queueData],
  );

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return rows.filter((row) => {
      if (stateFilter && row.humanReviewState !== stateFilter) return false;
      if (validatedFilter && row.validatedStatus !== validatedFilter) return false;
      if (cweFilter && row.cwe !== cweFilter) return false;
      if (q) {
        const hay = `${row.id} ${row.cwe} ${row.file} ${row.ruleId} ${row.title}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [rows, stateFilter, validatedFilter, cweFilter, search]);

  const cweOptions = useMemo(
    () => [...new Set([...PRIORITY_CWES, ...rows.map((r) => r.cwe).filter(Boolean)])],
    [rows],
  );
  const findingLabelMap = useMemo(() => {
    const map = {};
    for (const r of rows) {
      if (r?.id) {
        map[r.id] = `${fileName(r.file) || r.file || 'Java'}:${r.line || '-'}`;
      }
    }
    return map;
  }, [rows]);

  return (
    <div className="ntk-p07-review">
      <PageHeader
        eyebrow="HUMAN REVIEW & SOURCE DRIFT"
        title="Hàng đợi kiểm duyệt"
        actions={(
          <button type="button" className="button-secondary" onClick={triggerRefreshAll}>
            <Icon name="RotateCcw" />Làm mới
          </button>
        )}
      />

      {queueState.status === 'loading' && !queueData && <DataNotice>Đang tải hàng đợi Human Review từ SQLite…</DataNotice>}
      {queueState.status === 'error' && !queueData && (
        <>
          <EmptyState title="Không tải được hàng đợi kiểm duyệt" text={queueState.error} icon="AlertTriangle" />
          <div style={{display: 'flex', gap: '8px', flexWrap: 'wrap', marginTop: '12px'}}>
            <button type="button" className="button-primary" onClick={loadQueue}>Thử lại</button>
            {(queueState.statusCode === 401 || queueState.statusCode === 403 || /UNAUTHORIZED|Bearer Token|HTTP 401|HTTP 403/i.test(queueState.error || '')) && (
              <button type="button" className="button-secondary" onClick={() => outlet?.openConnectionPanel?.()}>
                <Icon name="KeyRound" />Nhập Bearer Token phiên
              </button>
            )}
            {queueState.statusCode === 404 && (
              <button
                type="button"
                className="button-secondary"
                onClick={() => {
                  if (queueState.errorCode === 'SCAN_NOT_FOUND') {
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

      {queueData && (
        <>
          {queueSyncErrorText && (
            <div className="inline-error" role="alert" data-testid="review-queue-sync-error" style={{marginBottom: '12px'}}>
              <Icon name="AlertTriangle" />
              <span style={{display: 'flex', flexWrap: 'wrap', gap: '8px', alignItems: 'center'}}>
                <span>
                  Không đồng bộ được bản cập nhật hàng đợi kiểm duyệt ({queueSyncErrorText}). Đang giữ nguyên dữ liệu đã xác minh và các cảnh báo hiện tại.
                </span>
                <button
                  type="button"
                  className="button-secondary button-compact"
                  disabled={queueState.refreshing}
                  onClick={loadQueue}
                >
                  <Icon name="RotateCcw" />{queueState.refreshing ? 'Đang đồng bộ…' : 'Thử đồng bộ hàng đợi'}
                </button>
              </span>
            </div>
          )}
          {historyErrorText && (
            <div className="inline-warning" role="status" data-testid="review-history-sync-banner" style={{marginBottom: '12px'}}>
              <Icon name="AlertTriangle" />
              <span style={{display: 'flex', flexWrap: 'wrap', gap: '8px', alignItems: 'center'}}>
                <span>
                  Không tải được lịch sử kiểm duyệt toàn phiên ({historyErrorText}). Hàng đợi và cảnh báo kiểm duyệt vẫn được giữ nguyên.
                </span>
                <button
                  type="button"
                  className="button-secondary button-compact"
                  disabled={historyState.refreshing}
                  onClick={loadHistory}
                >
                  <Icon name="RotateCcw" />{historyState.refreshing ? 'Đang đồng bộ…' : 'Thử tải lại lịch sử'}
                </button>
              </span>
            </div>
          )}
          {queueOriginInfo?.isUnverified && !queueOriginInfo.isMockOrTest && (
            <DataNotice>
              Nguồn gốc dữ liệu phiên quét là <code>{queueOriginInfo.code}</code> ({queueOriginInfo.label}); chưa có đủ bằng chứng xác minh phiên quét thực.
            </DataNotice>
          )}
          {!writable && (
            <DataNotice>
              Thư mục phiên quét ở chế độ chỉ đọc (<code>SCAN_READ_ONLY</code>). Bạn có thể xem hàng đợi và lịch sử, nhưng không thể ghi quyết định mới.
            </DataNotice>
          )}

          <div className="stats-grid">
            <StatCard label="Chờ kiểm duyệt (OPEN)" value={counts.open_count ?? 0} note="Chưa có quyết định" icon="Eye" />
            <StatCard label="Có căn cứ bác bỏ" value={counts.proposed_refuted_open_count ?? 0} note="REFUTED đang mở" icon="AlertTriangle" />
            <StatCard label="Chưa đủ căn cứ" value={counts.undetermined_open_count ?? 0} note="UNDETERMINED đang mở" icon="HelpCircle" />
            <StatCard
              label="Đã kiểm duyệt (Thật / Giả)"
              value={`${counts.confirmed_true_count ?? 0} / ${counts.confirmed_false_count ?? 0}`}
              note={`Tổng ${counts.total_in_scan ?? rows.length} cảnh báo`}
              icon="ShieldCheck"
            />
          </div>

          <section className="section-block">
            <SectionTitle title="Danh sách cảnh báo cần kiểm duyệt" />
            <Card className="v2-review-filter-card" style={{marginBottom: '14px'}}>
              <div className="v2-review-toolbar">
                <div className="ntk-p05-input-group v2-review-status-field">
                  <span>Trạng thái kiểm duyệt</span>
                  <div className="v2-review-status-group" role="group" aria-label="Lọc theo trạng thái người kiểm duyệt">
                    {[
                      ['', 'Tất cả'],
                      ['OPEN', 'OPEN'],
                      ['CONFIRMED_TRUE', 'CONFIRMED_TRUE'],
                      ['CONFIRMED_FALSE', 'CONFIRMED_FALSE'],
                    ].map(([val, label]) => (
                      <button
                        key={label}
                        type="button"
                        className={`v2-filter-pill v2-review-status-pill ${stateFilter === val ? 'active' : ''}`}
                        onClick={() => setStateFilter(val)}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                </div>
                <label className="ntk-p05-input-group v2-review-search-field">
                  <span>Tìm kiếm</span>
                  <input
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                    placeholder="Tìm theo tệp Java, mã cảnh báo, rule..."
                  />
                </label>
                <label className="ntk-p05-input-group v2-review-select-field">
                  <span>Loại lỗ hổng (CWE)</span>
                  <select value={cweFilter} onChange={(e) => setCweFilter(e.target.value)}>
                    <option value="">Tất cả CWE</option>
                    {cweOptions.map((c) => <option key={c} value={c}>{c}</option>)}
                  </select>
                </label>
                <label className="ntk-p05-input-group v2-review-select-field">
                  <span>Nhận định sau kiểm chứng</span>
                  <select value={validatedFilter} onChange={(e) => setValidatedFilter(e.target.value)}>
                    <option value="">Tất cả</option>
                    <option value="SUPPORTED">SUPPORTED</option>
                    <option value="REFUTED">REFUTED</option>
                    <option value="UNDETERMINED">UNDETERMINED</option>
                  </select>
                </label>
              </div>
            </Card>

            {filtered.length === 0 ? (
              <EmptyState
                title="Không có cảnh báo khớp bộ lọc"
                text="Thay đổi bộ lọc trạng thái, loại lỗ hổng, nhận định sau kiểm chứng hoặc từ khóa tìm kiếm để xem các cảnh báo khác."
              />
            ) : (
              <Card className="table-card" style={{padding: 0}}>
                <div className="table-wrap">
                  <table className="v2-findings-table v2-review-table">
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
                      {filtered.map((row) => (
                        <ReviewQueueItem
                          key={`${scopeKey}::${row.id}`}
                          row={row}
                          scanId={scanId}
                          scopeKey={scopeKey}
                          writable={writable}
                          onRefreshAll={triggerRefreshAll}
                        />
                      ))}
                    </tbody>
                  </table>
                </div>
              </Card>
            )}
          </section>

          <section className="section-block">
            <SectionTitle
              title="Nhật ký kiểm duyệt toàn phiên"
              text="Lưu vết quyết định của người kiểm duyệt"
            />
            <Card>
              {historyState.status === 'loading' && !historyData && <DataNotice>Đang tải nhật ký sự kiện kiểm duyệt…</DataNotice>}
              {historyErrorText && (
                <div className="inline-error" role="alert" data-testid="review-history-sync-error" style={{marginBottom: historyData ? '12px' : 0}}>
                  <Icon name="AlertTriangle" />
                  <span style={{display: 'flex', flexWrap: 'wrap', gap: '8px', alignItems: 'center'}}>
                    <span>Không đồng bộ được lịch sử kiểm duyệt toàn phiên: {historyErrorText}</span>
                    <button
                      type="button"
                      className="button-secondary button-compact"
                      disabled={historyState.refreshing}
                      onClick={loadHistory}
                    >
                      <Icon name="RotateCcw" />{historyState.refreshing ? 'Đang đồng bộ…' : 'Thử tải lại lịch sử'}
                    </button>
                  </span>
                </div>
              )}
              {historyData && (
                <AuditTimeline
                  events={historyData.events}
                  rejectedDecisions={historyData.rejected_decisions}
                  showWarningId
                  compactQueueLog
                  findingLabels={findingLabelMap}
                  emptyText="Chưa có hoạt động kiểm duyệt."
                />
              )}
            </Card>
          </section>
        </>
      )}
    </div>
  );
}

export default function ReviewPage() {
  const outlet = useOutletContext();
  const apiOrigin = outlet?.apiOrigin || getApiOrigin();
  const authSessionScope = outlet?.authSessionScope || getAuthSessionScope();
  const apiRevision = outlet?.apiRevision ?? 0;
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const scanId = params.get('scan_id') || safeSessionGet(ACTIVE_KEY) || '';
  const [scans, setScans] = useState({status: 'idle', items: [], error: '', statusCode: null});

  useEffect(() => {
    if (scanId) return undefined;
    const controller = new AbortController();
    const requestOrigin = getApiOrigin();
    const requestSession = getAuthSessionScope();
    let active = true;
    const isStale = () => !active || controller.signal.aborted || getApiOrigin() !== requestOrigin || getAuthSessionScope() !== requestSession;
    setScans({status: 'loading', items: [], error: '', statusCode: null});
    api.listScans({signal: controller.signal})
      .then((res) => {
        if (isStale()) return;
        const safeItems = (res.items || []).filter(
          (scan) => scan && typeof scan === 'object' && typeof scan.scan_id === 'string' && scan.scan_id.trim() && !classifyDataOrigin(scan).isMockOrTest,
        );
        setScans({status: 'ready', items: safeItems, error: '', statusCode: null});
      })
      .catch((err) => {
        if (isStale() || err?.abortedByConfigChange) return;
        setScans({status: 'error', items: [], error: err?.message || 'Không tải được danh sách phiên quét.', statusCode: err?.status ?? null});
      });
    return () => {
      active = false;
      controller.abort();
    };
  }, [scanId, apiOrigin, authSessionScope, apiRevision]);

  const apiBaseUrl = getApiBaseUrl();
  if (scanId) return <LiveReviewWorkspace key={`${authSessionScope}:${apiBaseUrl}:${scanId}`} scanId={scanId} />;

  return (
    <div className="ntk-p07-review">
      <PageHeader
        eyebrow="HUMAN REVIEW"
        title="Hàng đợi kiểm duyệt"
        description="Chọn một phiên quét để mở hàng đợi kiểm duyệt và theo dõi nhật ký quyết định."
      />
      {scans.status === 'loading' && <DataNotice>Đang tải danh sách phiên quét từ API…</DataNotice>}
      {scans.status === 'error' && (
        <>
          <DataNotice>Không tải được danh sách phiên quét: {scans.error}</DataNotice>
          {(scans.statusCode === 401 || scans.statusCode === 403 || /UNAUTHORIZED|Bearer Token|HTTP 401|HTTP 403/i.test(scans.error || '')) && (
            <button type="button" className="button-secondary" onClick={() => outlet?.openConnectionPanel?.()}>
              <Icon name="KeyRound" />Nhập Bearer Token phiên
            </button>
          )}
        </>
      )}
      {scans.status === 'ready' && scans.items.length > 0 ? (
        scans.items.map((scan) => {
          const scanOrigin = classifyDataOrigin(scan);
          return (
            <Card key={scan.scan_id} className="v2-scan-picker-row">
              <div className="v2-scan-picker-info">
                <Badge tone={scanOrigin.tone}>{scanOrigin.label}</Badge>
                <h3 className="mono">{scan.repo_url || scan.file_name || scan.scan_id}</h3>
                <p>
                  OPEN: {scan.by_human_review_state?.OPEN ?? 0} · CONFIRMED_TRUE: {scan.by_human_review_state?.CONFIRMED_TRUE ?? 0} ·
                  CONFIRMED_FALSE: {scan.by_human_review_state?.CONFIRMED_FALSE ?? 0}
                </p>
              </div>
              <button
                type="button"
                className="button-secondary"
                onClick={() => navigate(`/review${scanQuery(scan.scan_id)}`)}
              >
                Mở hàng đợi <Icon name="ArrowRight" />
              </button>
            </Card>
          );
        })
      ) : scans.status === 'ready' ? (
        <EmptyState
          title="Chưa có phiên quét nào"
          text="Mở Phân tích dự án để chạy quét mã nguồn Java trước khi kiểm duyệt."
        />
      ) : null}
    </div>
  );
}
