import {useEffect, useRef, useState} from 'react';
import {useOutletContext} from 'react-router-dom';
import {Badge, Card, DataNotice, Icon, InfoTooltip} from '../common/Ui';
import {api, getApiBaseUrl, getApiOrigin, getAuthSessionScope, hasSessionToken} from '../../services/api';
import {describeDowngradeReason, humanReviewMeta, normalizeFailureKind, resolveFindingSourceHash, validatedStatusMeta} from '../../services/findingPresentation';
import {
  buildAuditTimeline,
  evaluateSourceDriftReadiness,
  submitReviewDecision,
  validateReviewInput,
  verifyFindingIdentity,
} from '../../services/reviewModel';

const ACTION_LABELS = {
  'confirm-true': 'Xác nhận thật (CONFIRMED_TRUE)',
  'confirm-false': 'Xác nhận giả (CONFIRMED_FALSE)',
  reopen: 'Mở lại (OPEN)',
};

export function AuditTimeline({
  events = [],
  rejectedDecisions = [],
  showWarningId = false,
  emptyText = '',
  compactQueueLog = false,
  findingLabels = null,
  showTooltips = false,
}) {
  const entries = buildAuditTimeline(events, rejectedDecisions);
  if (entries.length === 0) {
    return (
      <p className="muted-text" style={{margin: 0}}>
        {emptyText || 'Chưa có quyết định kiểm duyệt hoặc lượt bị từ chối nào được ghi nhận trong SQLite.'}
      </p>
    );
  }

  return (
    <div className="v2-audit-list">
      {entries.map((entry) => {
        const isRejected = entry.kind === 'REJECTED';
        const tone = isRejected
          ? 'red'
          : entry.action === 'confirm-false'
            ? 'green'
            : entry.action === 'confirm-true'
              ? 'red'
              : 'blue';

        if (compactQueueLog) {
          const findingShortLabel = entry.warningId && findingLabels?.[entry.warningId]
            ? findingLabels[entry.warningId]
            : '';
          const shortWarningId = entry.warningId && entry.warningId.length > 18
            ? `${entry.warningId.slice(0, 8)}...${entry.warningId.slice(-6)}`
            : entry.warningId;
          const hasExtendedMeta = Boolean(
            entry.expectedHashes ||
            entry.observedHashes ||
            (entry.warningId && entry.warningId !== shortWarningId) ||
            entry.evidenceSha256 ||
            entry.detailMessage,
          );
          return (
            <div key={entry.key} className={`v2-audit-item v2-audit-item--queue ${isRejected ? 'is-rejected' : ''}`}>
              <div className="v2-audit-head">
                <div className="v2-audit-meta">
                  <Badge tone={tone}>
                    {isRejected ? `BỊ TỪ CHỐI · ${entry.code}` : ACTION_LABELS[entry.action] || entry.action}
                  </Badge>
                  {showWarningId && entry.warningId && (
                    <span className="mono v2-audit-finding" title={entry.warningId}>
                      {findingShortLabel ? `${findingShortLabel} · ` : ''}
                      {shortWarningId}
                    </span>
                  )}
                  <span>Người duyệt: <strong>{entry.actor}</strong></span>
                </div>
                <span className="mono v2-audit-time">{entry.timestamp}</span>
              </div>
              <p className="v2-audit-reason">Lý do: {entry.reason}</p>
              {isRejected && entry.detailMessage && (
                <p className="v2-audit-reject-detail">{entry.detailMessage}</p>
              )}
              {isRejected && entry.mismatchedPaths?.length > 0 && (
                <p className="mono wrap-value" style={{fontSize: '12px', color: 'var(--v2-danger-text)', margin: '4px 0 0'}}>
                  Tệp thay đổi/thiếu: {entry.mismatchedPaths.join(', ')}
                </p>
              )}
              {hasExtendedMeta && (
                <details className="v2-sub-details" style={{marginTop: '8px'}}>
                  <summary>Chi tiết đối chiếu &amp; metadata</summary>
                  <div className="v2-sub-details-body">
                    <pre className="v2-pre-block">
                      <code>{JSON.stringify({
                        ...(entry.warningId ? {finding_id: entry.warningId} : {}),
                        ...(entry.evidenceSha256 ? {evidence_sha256: entry.evidenceSha256} : {}),
                        ...(entry.expectedHashes ? {expected_hashes: entry.expectedHashes} : {}),
                        ...(entry.observedHashes ? {observed_hashes: entry.observedHashes} : {}),
                        ...(entry.detailMessage ? {detail_message: entry.detailMessage} : {}),
                      }, null, 2)}</code>
                    </pre>
                  </div>
                </details>
              )}
            </div>
          );
        }

        const actionCode = entry.action === 'confirm-true'
          ? 'CONFIRMED_TRUE'
          : entry.action === 'confirm-false'
            ? 'CONFIRMED_FALSE'
            : entry.action === 'reopen'
              ? 'OPEN'
              : '';
        const auditTipText = showTooltips
          ? (isRejected && entry.code === 'STALE_SOURCE'
            ? DETAIL_REVIEW_TOOLTIPS.SOURCE_DRIFT
            : actionCode
              ? DETAIL_REVIEW_TOOLTIPS[actionCode]
              : '')
          : '';
        const auditTipLabel = isRejected ? entry.code : actionCode;

        return (
          <div key={entry.key} className={`v2-audit-item ${isRejected ? 'is-rejected' : ''}`}>
            <div className="v2-audit-head">
              <div className="v2-audit-meta">
                <Badge tone={tone}>
                  {isRejected ? `BỊ TỪ CHỐI · ${entry.code}` : ACTION_LABELS[entry.action] || entry.action}
                </Badge>
                {auditTipText && <InfoTooltip label={auditTipLabel} text={auditTipText} />}
                {showWarningId && entry.warningId && (
                  <span className="mono wrap-value" style={{fontSize: '12px', color: 'var(--v2-silver)'}}>{entry.warningId}</span>
                )}
                <span>Người kiểm duyệt: <strong>{entry.actor}</strong></span>
              </div>
              <span className="mono v2-audit-time">{entry.timestamp}</span>
            </div>
            <p className="v2-audit-reason">Lý do: {entry.reason}</p>
            {isRejected && entry.mismatchedPaths?.length > 0 && (
              <p className="mono wrap-value" style={{fontSize: '12px', color: 'var(--v2-danger-text)', margin: '6px 0 0'}}>
                Tệp bị thay đổi hoặc thiếu: {entry.mismatchedPaths.join(', ')}
              </p>
            )}
            {(entry.expectedHashes || entry.observedHashes) && (
              <details className="v2-sub-details" style={{marginTop: '8px'}}>
                <summary>Đối chiếu SHA-256 lúc quét vs lúc kiểm duyệt</summary>
                <div className="v2-sub-details-body">
                  <pre className="v2-pre-block">
                    <code>{JSON.stringify({expected: entry.expectedHashes, observed: entry.observedHashes}, null, 2)}</code>
                  </pre>
                </div>
              </details>
            )}
          </div>
        );
      })}
    </div>
  );
}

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

const DETAIL_REVIEW_TOOLTIPS = Object.freeze({
  SUPPORTED: 'Cảnh báo có cơ sở, chưa phải kết luận cuối cùng của người kiểm duyệt.',
  REFUTED: 'Nhận định bác bỏ cảnh báo, chưa đồng nghĩa với xác nhận cảnh báo giả.',
  UNDETERMINED: 'Chưa đủ căn cứ để kết luận, không đồng nghĩa với mã nguồn an toàn.',
  OPEN: 'Cảnh báo đang chờ người kiểm duyệt quyết định.',
  CONFIRMED_TRUE: 'Người kiểm duyệt đã xác nhận cảnh báo thật.',
  CONFIRMED_FALSE: 'Người kiểm duyệt đã xác nhận cảnh báo giả.',
  HUMAN_REVIEW: 'Người kiểm duyệt xem xét bằng chứng, đưa ra quyết định và ghi nhận lý do.',
  SOURCE_DRIFT: 'Nội dung mã nguồn đã thay đổi so với thời điểm quét.',
  MECHANISM_DRIFT: 'Đối chiếu SHA-256 của mã nguồn với phiên bản tại thời điểm quét. Không cho phép xác nhận cảnh báo giả nếu mã nguồn không còn khớp.',
});

export default function HumanReviewPanel({
  scanId,
  findingId,
  detail = null,
  writable = true,
  validatedStatus = 'UNDETERMINED',
  humanReviewState = 'OPEN',
  reviewEvents = [],
  rejectedDecisions = [],
  compactDetailView = false,
  compactQueueView = false,
  onUpdated,
}) {
  const outlet = useOutletContext();
  const backendHealth = outlet?.backend?.health;
  const apiOrigin = outlet?.apiOrigin || getApiOrigin();
  const authSessionScope = outlet?.authSessionScope || getAuthSessionScope();
  const apiRevision = outlet?.apiRevision ?? 0;
  const apiBaseUrl = getApiBaseUrl();
  const panelScopeKey = `${authSessionScope}|${apiBaseUrl}|${apiOrigin}|${apiRevision}|${scanId || ''}|${findingId || ''}`;

  const [actor, setActor] = useState('');
  const [reason, setReason] = useState('');
  const [submittingAction, setSubmittingAction] = useState('');
  const [feedback, setFeedback] = useState(null);
  const [staleInfo, setStaleInfo] = useState(null);
  const [historySyncError, setHistorySyncError] = useState('');
  const [retryingHistory, setRetryingHistory] = useState(false);
  const [localEvents, setLocalEvents] = useState(null);
  const [localRejected, setLocalRejected] = useState(null);
  const inFlightRef = useRef(new Set());
  const scopeEpochRef = useRef(0);
  const currentScopeRef = useRef(panelScopeKey);
  const historyRetryControllerRef = useRef(null);
  currentScopeRef.current = panelScopeKey;

  // Strictly isolate alerts, feedback, and local rejected decisions by (session, baseUrl, origin, scanId, findingId).
  useEffect(() => {
    scopeEpochRef.current += 1;
    historyRetryControllerRef.current?.abort();
    historyRetryControllerRef.current = null;
    setSubmittingAction('');
    setFeedback(null);
    setStaleInfo(null);
    setHistorySyncError('');
    setRetryingHistory(false);
    setLocalEvents(null);
    setLocalRejected(null);
    return () => {
      scopeEpochRef.current += 1;
      historyRetryControllerRef.current?.abort();
      historyRetryControllerRef.current = null;
    };
  }, [panelScopeKey]);

  const effectiveEvents = localEvents ?? reviewEvents;
  const effectiveRejected = localRejected ?? rejectedDecisions;
  const vMeta = validatedStatusMeta(validatedStatus);
  const hMeta = humanReviewMeta(humanReviewState);
  const cleanFailure = normalizeFailureKind(detail?.failure_kind ?? detail?.assessment?.failure_kind);
  const rawDowngradeReason = detail?.downgrade_reason ?? detail?.assessment?.downgrade_reason ?? '';
  const rawModelNorm = String(detail?.raw_model_status ?? detail?.assessment?.raw_model_status ?? '').trim().toUpperCase();
  const isQueueDowngraded = Boolean(
    detail?.validator_downgraded
    ?? detail?.assessment?.validator_downgraded
    ?? (rawModelNorm && rawModelNorm !== 'UNDETERMINED' && rawModelNorm !== validatedStatus),
  );
  const dgInfo = validatedStatus === 'UNDETERMINED'
    ? describeDowngradeReason(
      cleanFailure,
      rawDowngradeReason,
      detail?.citation_check ?? detail?.assessment?.citation_check ?? '',
    )
    : null;
  const hasQueueDowngradeNotice = Boolean(isQueueDowngraded || cleanFailure || rawDowngradeReason);
  const tokenPresent = hasSessionToken();
  const writeConfigured = backendHealth?.write_auth_configured !== false;
  const identityCheck = verifyFindingIdentity(detail, scanId, findingId, {requireScanId: true});
  const hashConflict = Boolean(detail && resolveFindingSourceHash(detail).status === 'CONFLICT');
  const driftReadiness = evaluateSourceDriftReadiness(detail, {hashConflict});
  const canReview = writable && identityCheck.valid;
  const canConfirmFalse = canReview && driftReadiness.canConfirmFalse;

  // Safe GET-only retry for finding history / detail sync after a partial sync failure (never sends POST).
  const handleRetryFindingHistory = async () => {
    if (!scanId || !findingId || retryingHistory) return;
    historyRetryControllerRef.current?.abort();
    const controller = new AbortController();
    historyRetryControllerRef.current = controller;
    const reqEpoch = scopeEpochRef.current;
    const reqScope = panelScopeKey;
    const isStale = () => (
      controller.signal.aborted
      || scopeEpochRef.current !== reqEpoch
      || currentScopeRef.current !== reqScope
    );
    setRetryingHistory(true);
    setHistorySyncError('');
    try {
      const candidateHistory = await api.findingHistory(scanId, findingId, {includeRejected: true}, {signal: controller.signal});
      if (isStale()) return;
      const histScan = String(candidateHistory?.scan_id || '').trim();
      const histFinding = String(candidateHistory?.finding_id || '').trim();
      if ((histScan && histScan !== String(scanId).trim()) || (histFinding && histFinding !== String(findingId).trim())) {
        setHistorySyncError('Phản hồi lịch sử cảnh báo không khớp scan_id hoặc finding_id đang chọn.');
        return;
      }
      if (Array.isArray(candidateHistory?.events)) setLocalEvents(candidateHistory.events);
      if (Array.isArray(candidateHistory?.rejected_decisions)) setLocalRejected(candidateHistory.rejected_decisions);
      onUpdated?.({
        human_review_state: candidateHistory?.human_review_state || humanReviewState,
        review_events: Array.isArray(candidateHistory?.events) ? candidateHistory.events : effectiveEvents,
        rejected_decisions: Array.isArray(candidateHistory?.rejected_decisions) ? candidateHistory.rejected_decisions : effectiveRejected,
      });
    } catch (err) {
      if (err?.abortedByConfigChange || isStale()) return;
      setHistorySyncError(err?.message || 'Không đồng bộ được lịch sử kiểm duyệt của cảnh báo.');
    } finally {
      if (!isStale()) setRetryingHistory(false);
    }
  };

  const handleAction = async (action) => {
    setFeedback(null);
    setHistorySyncError('');

    if (!identityCheck.valid) {
      setFeedback({type: 'error', message: identityCheck.error});
      return;
    }

    if (action === 'confirm-false' && !driftReadiness.canConfirmFalse) {
      setFeedback({
        type: 'error',
        message: `Chưa đủ điều kiện kiểm tra source drift để xác nhận cảnh báo giả: ${driftReadiness.summary}`,
      });
      return;
    }

    const check = validateReviewInput({actor, reason});
    if (!check.valid) {
      setFeedback({type: 'error', message: check.error});
      return;
    }

    const reqEpoch = scopeEpochRef.current;
    const reqScope = panelScopeKey;
    const isStaleAction = () => scopeEpochRef.current !== reqEpoch || currentScopeRef.current !== reqScope;

    setSubmittingAction(action);
    const result = await submitReviewDecision({
      scanId,
      findingId,
      action,
      actor,
      reason,
      detail,
      hashConflict,
      inFlightKeys: inFlightRef.current,
    });
    if (isStaleAction()) return;
    setSubmittingAction('');

    if (result.ok) {
      const updatedIdentity = verifyFindingIdentity(result.detail, scanId, findingId, {requireScanId: true});
      if (!updatedIdentity.valid) {
        setFeedback({type: 'error', message: updatedIdentity.error});
        return;
      }
      setStaleInfo(null);
      setLocalEvents(result.detail?.review_events ?? null);
      setLocalRejected(result.detail?.rejected_decisions ?? null);
      setReason('');
      setFeedback({
        type: 'success',
        message: `Đã ghi nhận quyết định kiểm duyệt vào SQLite: ${result.detail?.human_review_state || ''}.`,
      });
      onUpdated?.(result.detail);
      return;
    }

    if (result.staleSource) {
      // Never auto-retry on 409 STALE_SOURCE; preserve exact server state (typically OPEN)
      // and keep the STALE_SOURCE warning mounted regardless of secondary history refresh errors.
      setStaleInfo({
        scopeKey: reqScope,
        message: result.message,
        humanReviewState: result.humanReviewState,
        staleDetail: result.staleDetail,
      });
      setLocalEvents(result.reviewEvents);
      setLocalRejected(result.rejectedDecisions);
      if (result.historyRefreshFailed) {
        setHistorySyncError(result.historyRefreshError || 'Không đồng bộ được lịch sử chi tiết cảnh báo sau lỗi 409.');
      }
      onUpdated?.({
        human_review_state: result.humanReviewState,
        review_events: result.reviewEvents,
        rejected_decisions: result.rejectedDecisions,
      });
      return;
    }

    if (result.abortedByConfigChange) return;

    if (result.mutatedOnServer && result.refreshFailed) {
      setHistorySyncError(result.message);
      onUpdated?.();
      return;
    }

    setFeedback({type: 'error', message: result.message});
    if (result.status === 401) {
      outlet?.openConnectionPanel?.();
    }
  };

  const busy = Boolean(submittingAction);
  const mismatchedPaths = staleInfo?.staleDetail?.mismatched_paths || [];
  const expectedHashes = staleInfo?.staleDetail?.expected_hashes || {};
  const observedHashes = staleInfo?.staleDetail?.observed_hashes || {};
  const useCompactLabels = compactDetailView || compactQueueView;
  const hasQueueHistory = effectiveEvents.length > 0 || effectiveRejected.length > 0 || Boolean(staleInfo);

  const reviewContent = (
    <>
      {compactQueueView ? (
        <div className="v2-queue-status-line" role="status">
          <span className="v2-queue-status-seg">
            <span className="v2-queue-status-label">Sau kiểm chứng:</span>
            <Badge tone={vMeta.tone} className="v2-status-token">{validatedStatus}</Badge>
            <span className="v2-queue-status-sub">({DETAIL_VALIDATED_LABELS[validatedStatus] || vMeta.viLabel})</span>
          </span>
          <span className="v2-queue-status-sep" aria-hidden="true">·</span>
          <span className="v2-queue-status-seg">
            <span className="v2-queue-status-label">Kiểm duyệt:</span>
            <Badge tone={hMeta.tone} className="v2-status-token">{humanReviewState}</Badge>
            <span className="v2-queue-status-sub">({DETAIL_HUMAN_LABELS[humanReviewState] || hMeta.viLabel})</span>
          </span>
        </div>
      ) : compactDetailView ? (
        <>
          <p className="v2-detail-section-desc">
            Cho phép người kiểm duyệt đưa ra quyết định dựa trên bằng chứng và lưu lịch sử kiểm duyệt.
          </p>
          <div className="v2-mechanism-callout">
            <Icon name="Shield" />
            <span>
              <strong>Kiểm tra phiên bản mã nguồn khi kiểm duyệt</strong>
              <InfoTooltip label="Kiểm tra phiên bản mã nguồn khi kiểm duyệt" text={DETAIL_REVIEW_TOOLTIPS.MECHANISM_DRIFT} />
              {'. '}Kiểm tra sự thay đổi mã nguồn (
              <span className="v2-inline-term">
                Source Drift
                <InfoTooltip label="Source Drift" text={DETAIL_REVIEW_TOOLTIPS.SOURCE_DRIFT} />
              </span>
              ) trước khi cho phép xác nhận cảnh báo giả.
            </span>
          </div>
          <div className="v2-compact-review-status">
            <div className="v2-compact-review-item">
              <span className="v2-compact-review-label">Nhận định sau kiểm chứng</span>
              <div className="v2-compact-review-val">
                <Badge tone={vMeta.tone}>{validatedStatus}</Badge>
                {DETAIL_REVIEW_TOOLTIPS[validatedStatus] && (
                  <InfoTooltip label={validatedStatus} text={DETAIL_REVIEW_TOOLTIPS[validatedStatus]} />
                )}
                <span>{DETAIL_VALIDATED_LABELS[validatedStatus] || vMeta.viLabel}</span>
              </div>
            </div>
            <div className="v2-compact-review-item">
              <span className="v2-compact-review-label">Trạng thái kiểm duyệt</span>
              <div className="v2-compact-review-val">
                <Badge tone={hMeta.tone}>{humanReviewState}</Badge>
                {DETAIL_REVIEW_TOOLTIPS[humanReviewState] && (
                  <InfoTooltip label={humanReviewState} text={DETAIL_REVIEW_TOOLTIPS[humanReviewState]} />
                )}
                <span>{DETAIL_HUMAN_LABELS[humanReviewState] || hMeta.viLabel}</span>
              </div>
            </div>
          </div>
        </>
      ) : (
        <div className="v2-dual-status" style={{marginTop: 0, paddingTop: 0, borderTop: 'none', marginBottom: '14px'}}>
          <div className="v2-status-box">
            <span className="v2-status-kicker">Nhận định AI (Qwen3.5-9B · Đề xuất)</span>
            <div className="v2-status-box-row">
              <Badge tone={vMeta.tone}>{validatedStatus}</Badge>
              <span className="v2-status-box-title">{vMeta.viLabel}</span>
            </div>
            <p>{vMeta.summary}</p>
          </div>
          <div className="v2-status-box v2-status-box--human">
            <span className="v2-status-kicker">Quyết định con người (SQLite · Chính thức)</span>
            <div className="v2-status-box-row">
              <Badge tone={hMeta.tone}>{humanReviewState}</Badge>
              <span className="v2-status-box-title">{hMeta.viLabel}</span>
            </div>
            <p>{hMeta.summary}</p>
          </div>
        </div>
      )}

      {!useCompactLabels && validatedStatus === 'REFUTED' && humanReviewState === 'OPEN' && (
        <DataNotice>
          AI nhận định cảnh báo có thể không chính xác (<strong>REFUTED</strong>), nhưng hệ thống không tự loại bỏ. Cảnh báo vẫn giữ trạng thái <strong>OPEN</strong> cho tới khi bạn xác nhận và máy chủ kiểm tra toàn vẹn SHA-256 thành công.
        </DataNotice>
      )}
      {compactDetailView && validatedStatus === 'REFUTED' && humanReviewState === 'OPEN' && (
        <DataNotice>
          Cảnh báo có đề xuất bác bỏ (<strong>REFUTED</strong>) và vẫn giữ trạng thái <strong>OPEN</strong> cho tới khi bạn xác nhận và máy chủ kiểm tra SHA-256 thành công.
        </DataNotice>
      )}
      {compactQueueView && validatedStatus === 'REFUTED' && humanReviewState === 'OPEN' && (
        <DataNotice>
          Có đề xuất bác bỏ (<strong>REFUTED</strong>); vẫn giữ trạng thái <strong>OPEN</strong> cho tới khi bạn xác nhận và máy chủ kiểm tra SHA-256 thành công.
        </DataNotice>
      )}
      {!compactDetailView && !compactQueueView && validatedStatus === 'UNDETERMINED' && (
        <DataNotice>
          <span>
            Trạng thái AI là <strong>UNDETERMINED</strong>
            {dgInfo ? ` — ${dgInfo.viLabel}${dgInfo.hasCode ? ` (${dgInfo.code})` : ''}` : ''}.
            {dgInfo?.matchedCitationNote ? ` ${dgInfo.matchedCitationNote}` : ''}
            {' '}Cảnh báo được giữ nguyên để kiểm tra trực tiếp mã nguồn Java.
          </span>
        </DataNotice>
      )}
      {compactQueueView && validatedStatus === 'UNDETERMINED' && hasQueueDowngradeNotice && dgInfo && (
        <div className="inline-warning v2-queue-notice">
          <Icon name="Info" />
          <span>
            {rawModelNorm && rawModelNorm !== validatedStatus ? `Hạ nhận định (${rawModelNorm} → ${validatedStatus}): ` : 'Ghi chú kiểm chứng: '}
            {dgInfo.viLabel}{dgInfo.hasCode ? ` (${dgInfo.code})` : ''}.
          </span>
        </div>
      )}
      {!identityCheck.valid && (
        <div className="inline-error" role="alert">
          <Icon name="AlertTriangle" />
          <span>{identityCheck.error}</span>
        </div>
      )}
      {identityCheck.valid && writable && !driftReadiness.canConfirmFalse && (
        <DataNotice>
          Chưa đủ điều kiện kiểm tra source drift
          {compactDetailView && <InfoTooltip label="Source Drift" text={DETAIL_REVIEW_TOOLTIPS.SOURCE_DRIFT} />}
          {' '}nên thao tác xác nhận cảnh báo giả (<code>CONFIRMED_FALSE</code>
          {compactDetailView && <InfoTooltip label="CONFIRMED_FALSE" text={DETAIL_REVIEW_TOOLTIPS.CONFIRMED_FALSE} />}
          ) đang bị khóa:{' '}
          {driftReadiness.summary}
        </DataNotice>
      )}
      {!writable && (
        <DataNotice>
          Phiên quét nằm trong vùng chỉ đọc (<code>SCAN_READ_ONLY</code>); không thể gửi quyết định kiểm duyệt mới.
        </DataNotice>
      )}
      {writable && (!tokenPresent || !writeConfigured) && (
        <DataNotice>
          <span style={{display: 'flex', flexWrap: 'wrap', gap: '8px', alignItems: 'center'}}>
            <span>
              {!writeConfigured
                ? 'Máy chủ API chưa cấu hình NTK_API_TOKEN nên các thao tác ghi đang bị khóa.'
                : 'Cần Bearer Token phiên để ghi quyết định lên API (trường actor chỉ dùng để ghi nhận nhật ký audit).'}
            </span>
            {!tokenPresent && (
              <button
                type="button"
                className="button-secondary button-compact"
                onClick={() => outlet?.openConnectionPanel?.()}
              >
                <Icon name="KeyRound" />Nhập Bearer Token phiên
              </button>
            )}
          </span>
        </DataNotice>
      )}

      <div className="v2-review-form">
        <label className="v2-field-group">
          <span>
            {compactDetailView
              ? 'Người kiểm duyệt'
              : compactQueueView
                ? 'Người kiểm duyệt *'
                : 'Người kiểm duyệt (actor ghi vào nhật ký audit, bắt buộc)'}
          </span>
          <input
            type="text"
            value={actor}
            maxLength={120}
            disabled={busy || !canReview}
            onChange={(e) => setActor(e.target.value)}
            placeholder="Ví dụ: reviewer-uet"
            aria-label="Người kiểm duyệt (actor)"
          />
        </label>

        <label className="v2-field-group">
          <span>
            {compactDetailView
              ? 'Lý do kiểm duyệt'
              : compactQueueView
                ? 'Lý do kiểm duyệt *'
                : 'Lý do kiểm duyệt (reason, bắt buộc)'}
          </span>
          <textarea
            rows={compactQueueView ? 2 : 3}
            value={reason}
            maxLength={2000}
            disabled={busy || !canReview}
            onChange={(e) => setReason(e.target.value)}
            placeholder={
              compactQueueView
                ? 'Nhập căn cứ kiểm duyệt từ mã nguồn và bằng chứng...'
                : compactDetailView
                  ? 'Ghi rõ căn cứ từ mã nguồn...'
                  : 'Ghi rõ căn cứ từ dòng mã Java thật, luồng dữ liệu hoặc biện pháp làm sạch đầu vào…'
            }
            aria-label="Lý do kiểm duyệt (reason)"
          />
        </label>

        <div className="v2-review-actions">
          <span className={compactDetailView ? 'v2-review-action-pair' : undefined} style={!compactDetailView ? {display: 'contents'} : undefined}>
            <button
              type="button"
              className={
                compactQueueView
                  ? 'button-secondary v2-queue-btn--true'
                  : compactDetailView
                    ? 'button-secondary v2-review-btn--true'
                    : 'button-primary'
              }
              disabled={busy || !canReview}
              title="CONFIRMED_TRUE"
              onClick={() => handleAction('confirm-true')}
            >
              <Icon name="ShieldAlert" />
              {submittingAction === 'confirm-true'
                ? 'Đang gửi xác nhận thật…'
                : compactQueueView
                  ? 'Xác nhận thật'
                  : compactDetailView
                    ? 'Xác nhận cảnh báo thật'
                    : 'Xác nhận cảnh báo thật (CONFIRMED_TRUE)'}
            </button>
            {compactDetailView && (
              <InfoTooltip label="CONFIRMED_TRUE" text={DETAIL_REVIEW_TOOLTIPS.CONFIRMED_TRUE} />
            )}
          </span>
          <span className={compactDetailView ? 'v2-review-action-pair' : undefined} style={!compactDetailView ? {display: 'contents'} : undefined}>
            <button
              type="button"
              className={
                compactQueueView
                  ? 'button-secondary v2-queue-btn--false'
                  : compactDetailView
                    ? 'button-secondary v2-review-btn--false'
                    : 'button-secondary'
              }
              disabled={busy || !canConfirmFalse}
              title="CONFIRMED_FALSE"
              onClick={() => handleAction('confirm-false')}
            >
              <Icon name="ShieldCheck" />
              {submittingAction === 'confirm-false'
                ? 'Đang kiểm tra SHA-256 & gửi…'
                : compactQueueView
                  ? 'Xác nhận giả'
                  : compactDetailView
                    ? 'Xác nhận cảnh báo giả'
                    : 'Xác nhận cảnh báo giả (CONFIRMED_FALSE)'}
            </button>
            {compactDetailView && (
              <InfoTooltip label="CONFIRMED_FALSE" text={DETAIL_REVIEW_TOOLTIPS.CONFIRMED_FALSE} />
            )}
          </span>
          <span className={compactDetailView ? 'v2-review-action-pair' : undefined} style={!compactDetailView ? {display: 'contents'} : undefined}>
            <button
              type="button"
              className={compactQueueView ? 'button-secondary v2-queue-btn--reopen' : 'button-secondary'}
              disabled={busy || !canReview}
              title="OPEN"
              onClick={() => handleAction('reopen')}
            >
              <Icon name="RotateCcw" />
              {submittingAction === 'reopen'
                ? 'Đang mở lại…'
                : compactQueueView
                  ? 'Mở lại'
                  : compactDetailView
                    ? 'Mở lại chờ duyệt'
                    : 'Mở lại chờ duyệt (OPEN)'}
            </button>
            {compactDetailView && (
              <InfoTooltip label="OPEN" text={DETAIL_REVIEW_TOOLTIPS.OPEN} />
            )}
          </span>
        </div>
      </div>

      {feedback?.type === 'success' && (
        <div className="inline-success" role="status">
          <Icon name="Check" /><span>{feedback.message}</span>
        </div>
      )}
      {feedback?.type === 'error' && (
        <div className="inline-error" role="alert">
          <Icon name="AlertTriangle" /><span>{feedback.message}</span>
        </div>
      )}

      {staleInfo && staleInfo.scopeKey === panelScopeKey && (
        <div className="v2-stale-alert" role="alert">
          <h4>
            <Icon name="AlertTriangle" />
            <span>
              HTTP 409 STALE_SOURCE
              {compactDetailView && <InfoTooltip label="Source Drift" text={DETAIL_REVIEW_TOOLTIPS.SOURCE_DRIFT} />}
              {' '}— Mã nguồn đã thay đổi, từ chối xác nhận cảnh báo giả
            </span>
          </h4>
          <p>
            Máy chủ phát hiện mã nguồn Java đã thay đổi hoặc bị thiếu so với mã băm SHA-256 lúc quét.
            Hệ thống không tự gửi lại và giữ nguyên trạng thái cảnh báo ở <strong>{staleInfo.humanReviewState}</strong>.
            Quyết định bị từ chối đã được ghi vào nhật ký kiểm toán bên dưới.
          </p>
          {mismatchedPaths.length > 0 && (
            <div className="v2-hash-diff-grid">
              {mismatchedPaths.map((p) => (
                <div className="v2-hash-diff-row" key={p}>
                  <strong className="mono">{p}</strong>
                  <code style={{color: 'var(--v2-text-secondary)'}}>SHA-256 lúc quét: {expectedHashes[p] || '-'}</code>
                  <code style={{color: 'var(--v2-danger-text)'}}>SHA-256 hiện tại: {observedHashes[p] || '-'}</code>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {historySyncError && (
        <div className="inline-warning" role="status" data-testid="finding-history-sync-error" style={{marginTop: '12px'}}>
          <Icon name="AlertTriangle" />
          <span style={{display: 'flex', flexWrap: 'wrap', gap: '8px', alignItems: 'center'}}>
            <span>Lỗi đồng bộ lịch sử cảnh báo: {historySyncError}</span>
            <button
              type="button"
              className="button-secondary button-compact"
              disabled={retryingHistory}
              onClick={handleRetryFindingHistory}
            >
              <Icon name="RotateCcw" />{retryingHistory ? 'Đang đồng bộ…' : 'Thử đồng bộ lịch sử cảnh báo'}
            </button>
          </span>
        </div>
      )}

      {compactQueueView ? (
        <details
          key={`${panelScopeKey}:${effectiveEvents.length}:${effectiveRejected.length}:${staleInfo ? 1 : 0}`}
          className="v2-sub-details v2-queue-history-details"
          open={hasQueueHistory}
        >
          <summary>
            Lịch sử kiểm duyệt ({effectiveEvents.length} sự kiện · {effectiveRejected.length} từ chối)
          </summary>
          <div className="v2-sub-details-body">
            <AuditTimeline
              events={effectiveEvents}
              rejectedDecisions={effectiveRejected}
              compactQueueLog
              emptyText="Chưa có quyết định kiểm duyệt hoặc lượt bị từ chối nào được ghi nhận."
            />
          </div>
        </details>
      ) : (
        <div style={{marginTop: '22px', paddingTop: '16px', borderTop: '1px solid var(--v2-border-subtle)'}}>
          <h3 style={{fontSize: '14.5px', fontWeight: 650, margin: '0 0 12px'}}>
            {compactDetailView
              ? `Lịch sử kiểm duyệt (${effectiveEvents.length} sự kiện · ${effectiveRejected.length} từ chối)`
              : `Lịch sử kiểm duyệt SQLite & Quyết định bị từ chối (${effectiveEvents.length} sự kiện · ${effectiveRejected.length} từ chối)`}
          </h3>
          <AuditTimeline
            events={effectiveEvents}
            rejectedDecisions={effectiveRejected}
            showTooltips={compactDetailView}
            emptyText={compactDetailView ? 'Chưa có quyết định kiểm duyệt hoặc lượt bị từ chối nào được ghi nhận.' : ''}
          />
        </div>
      )}
    </>
  );

  if (compactQueueView) {
    return <div className="v2-queue-quick-panel">{reviewContent}</div>;
  }

  return (
    <Card
      title={compactDetailView ? (
        <span className="v2-card-title-inline">
          <span>6. Kiểm duyệt cảnh báo (Human Review)</span>
          <InfoTooltip label="Human Review" text={DETAIL_REVIEW_TOOLTIPS.HUMAN_REVIEW} />
        </span>
      ) : 'Quyết định của người kiểm duyệt (Human Review)'}
    >
      {reviewContent}
    </Card>
  );
}
